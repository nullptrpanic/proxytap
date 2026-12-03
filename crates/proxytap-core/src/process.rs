use std::net::SocketAddr;
#[cfg(target_os = "macos")]
use std::sync::Mutex;

use proxytap_traffic::ProcessInfo;

#[cfg(any(target_os = "macos", test))]
const RECENT_PID_CACHE_CAP: usize = 8;

#[cfg(any(target_os = "macos", test))]
#[derive(Default)]
struct RecentPidCache {
    pids: [i32; RECENT_PID_CACHE_CAP],
}

#[cfg(any(target_os = "macos", test))]
impl RecentPidCache {
    fn snapshot(&self) -> [i32; RECENT_PID_CACHE_CAP] {
        self.pids
    }

    fn record(&mut self, pid: i32) {
        if pid <= 0 {
            return;
        }
        let existing_pos = self.pids.iter().position(|&p| p == pid);
        let shift_end = existing_pos.unwrap_or(RECENT_PID_CACHE_CAP - 1);
        for i in (1..=shift_end).rev() {
            self.pids[i] = self.pids[i - 1];
        }
        self.pids[0] = pid;
    }
}

#[cfg(target_os = "macos")]
static RECENT_CLIENT_PIDS: Mutex<RecentPidCache> = Mutex::new(RecentPidCache {
    pids: [0; RECENT_PID_CACHE_CAP],
});

/// Builds a friendly `ProcessInfo` from Transparent Proxy's `X-ProxyTap-App` identity tokens.
pub fn process_from_transparent_identities(identities: &[String]) -> Option<ProcessInfo> {
    if identities.is_empty() {
        return None;
    }
    let app_from_path = identities
        .iter()
        .find_map(|tok| extract_friendly_name_from_path(tok));
    let plain_name = identities
        .iter()
        .find(|tok| !tok.contains('/') && !tok.contains('.'))
        .cloned();
    let fallback = identities
        .first()
        .map(|s| s.rsplit('.').next().unwrap_or(s).to_string())?;

    let name = app_from_path.or(plain_name).unwrap_or(fallback);
    let detail = identities
        .iter()
        .find(|tok| tok.contains('/') || tok.contains('.'))
        .cloned();
    Some(ProcessInfo {
        pid: None,
        name,
        detail,
    })
}

/// Extracts a clean macOS app name (e.g. `Cursor`, `Google Chrome`, `curl`) from an executable path.
pub fn extract_friendly_name_from_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || !trimmed.contains('/') {
        return None;
    }
    for seg in trimmed.split('/') {
        if let Some(app_name) = seg.strip_suffix(".app")
            && !app_name.is_empty()
        {
            return Some(app_name.to_string());
        }
    }
    trimmed
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proxytap_pid_owns_tcp_socket(
        pid: libc::c_int,
        addr_family: libc::c_int,
        client_ip: *const u8,
        client_port: u16,
        server_port: u16,
    ) -> libc::c_int;

    fn proxytap_find_tcp_socket_pid(
        addr_family: libc::c_int,
        client_ip: *const u8,
        client_port: u16,
        server_port: u16,
        skip_pid: libc::c_int,
    ) -> libc::c_int;
}

/// Resolves the local macOS process owning a localhost client TCP socket (`peer_addr -> local_port`)
/// using Apple's native `libproc` (no root, no subprocess). Probes recently matched client PIDs
/// first (avoiding full-system `proc_listallpids` scans on burst browser connections).
#[cfg(target_os = "macos")]
pub fn resolve_local_tcp_process(peer_addr: SocketAddr, local_port: u16) -> Option<ProcessInfo> {
    if !peer_addr.ip().is_loopback() {
        return None;
    }
    let own_pid = std::process::id() as libc::c_int;
    let (addr_family, ip_bytes_v4, ip_bytes_v6) = match peer_addr.ip() {
        std::net::IpAddr::V4(v4) => (libc::AF_INET, v4.octets(), [0u8; 16]),
        std::net::IpAddr::V6(v6) => (libc::AF_INET6, [0u8; 4], v6.octets()),
    };
    let ip_ptr = if addr_family == libc::AF_INET {
        ip_bytes_v4.as_ptr()
    } else {
        ip_bytes_v6.as_ptr()
    };

    // Fast path: check recently seen local client PIDs first (1-8 syscalls vs scanning 600+ PIDs).
    let mut pid = 0;
    let recent = RECENT_CLIENT_PIDS
        .lock()
        .ok()
        .map(|g| g.snapshot())
        .unwrap_or([0; RECENT_PID_CACHE_CAP]);
    for candidate in recent {
        if candidate <= 0 || candidate == own_pid {
            continue;
        }
        // SAFETY: pure C `libproc` lookup on a single PID; validates address family + endpoints.
        if unsafe {
            proxytap_pid_owns_tcp_socket(
                candidate,
                addr_family,
                ip_ptr,
                peer_addr.port(),
                local_port,
            )
        } != 0
        {
            pid = candidate;
            break;
        }
    }

    if pid <= 0 {
        // SAFETY: pure C lookup using Apple's libproc APIs; verifies address family + loopback
        // endpoints alongside ports; returns 0 on miss.
        pid = unsafe {
            proxytap_find_tcp_socket_pid(addr_family, ip_ptr, peer_addr.port(), local_port, own_pid)
        };
    }

    if pid <= 0 {
        return None;
    }
    if pid != own_pid
        && let Ok(mut cache) = RECENT_CLIENT_PIDS.lock()
    {
        cache.record(pid);
    }
    let path = read_proc_pidpath(pid);
    let raw_name = read_proc_name(pid);
    let friendly = path
        .as_deref()
        .and_then(extract_friendly_name_from_path)
        .or(raw_name)
        .unwrap_or_else(|| format!("pid:{pid}"));

    Some(ProcessInfo {
        pid: u32::try_from(pid).ok(),
        name: friendly,
        detail: path,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn resolve_local_tcp_process(_peer_addr: SocketAddr, _local_port: u16) -> Option<ProcessInfo> {
    None
}

#[cfg(target_os = "macos")]
fn read_proc_pidpath(pid: libc::c_int) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is valid for `PROC_PIDPATHINFO_MAXSIZE` bytes.
    let len = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    let text = String::from_utf8_lossy(slice)
        .trim_end_matches('\0')
        .to_string();
    (!text.is_empty()).then_some(text)
}

#[cfg(target_os = "macos")]
fn read_proc_name(pid: libc::c_int) -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is valid for 256 bytes.
    let len = unsafe { libc::proc_name(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    let text = String::from_utf8_lossy(slice)
        .trim_end_matches('\0')
        .to_string();
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_friendly_app_or_binary_name_from_paths() {
        assert_eq!(
            extract_friendly_name_from_path(
                "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)"
            )
            .as_deref(),
            Some("Google Chrome")
        );
        assert_eq!(
            extract_friendly_name_from_path("/usr/bin/curl").as_deref(),
            Some("curl")
        );
    }

    #[cfg(target_os = "macos")]
    static PROCESS_TEST_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn resolves_own_loopback_tcp_socket_to_current_pid() {
        let _guard = PROCESS_TEST_MUTEX.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let client_fut = tokio::net::TcpStream::connect(server_addr);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
        let _client = client_res.unwrap();
        let (_server, peer_addr) = accept_res.unwrap();

        let info = resolve_local_tcp_process(peer_addr, server_addr.port())
            .expect("should resolve local process on macOS");
        assert_eq!(info.pid, Some(std::process::id()));
        assert!(!info.name.is_empty());
    }

    #[test]
    fn recent_pid_cache_keeps_mru_order_deduplicates_and_evicts_oldest() {
        let mut cache = RecentPidCache::default();
        cache.record(0);
        cache.record(-5);
        assert_eq!(cache.snapshot(), [0; RECENT_PID_CACHE_CAP]);

        for pid in 101..=108 {
            cache.record(pid);
        }
        assert_eq!(cache.snapshot(), [108, 107, 106, 105, 104, 103, 102, 101]);

        // Re-recording an existing PID moves it to the front without duplicating.
        cache.record(103);
        assert_eq!(cache.snapshot(), [103, 108, 107, 106, 105, 104, 102, 101]);

        // Recording a brand new PID evicts the least-recently-used tail (101).
        cache.record(200);
        assert_eq!(cache.snapshot(), [200, 103, 108, 107, 106, 105, 104, 102]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn child_socket_helper_for_mru_test() {
        use std::io::Read;
        let Ok(addr) = std::env::var("PROXYTAP_TEST_CONNECT_ADDR") else {
            return;
        };
        if let Ok(mut stream) = std::net::TcpStream::connect(&addr) {
            let mut buf = [0u8; 16];
            let _ = stream.read(&mut buf);
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn resolves_child_process_loopback_socket_and_populates_mru_cache() {
        let _guard = PROCESS_TEST_MUTEX.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let exe = std::env::current_exe().expect("current test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "--exact",
                "process::tests::child_socket_helper_for_mru_test",
                "--ignored",
                "--nocapture",
            ])
            .env("PROXYTAP_TEST_CONNECT_ADDR", server_addr.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn child test process");
        let child_pid = child.id();

        let (server_stream, peer_addr) =
            tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                .await
                .expect("child process must connect to local listener")
                .unwrap();

        // First lookup populates `RECENT_CLIENT_PIDS`; second lookup exercises the MRU fast path.
        let first = resolve_local_tcp_process(peer_addr, server_addr.port())
            .expect("first lookup must resolve child process");
        assert_eq!(first.pid, Some(child_pid));

        let cached_snapshot = RECENT_CLIENT_PIDS.lock().unwrap().snapshot();
        assert_eq!(
            cached_snapshot[0], child_pid as libc::c_int,
            "resolved non-self child PID must be placed at front of MRU cache"
        );

        let second = resolve_local_tcp_process(peer_addr, server_addr.port())
            .expect("second lookup via MRU fast path must also resolve child process");
        assert_eq!(second.pid, Some(child_pid));

        drop(server_stream);
        let _ = child.wait();
    }
}
