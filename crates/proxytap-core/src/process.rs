use std::net::SocketAddr;

use proxytap_traffic::ProcessInfo;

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
    fn proxytap_find_tcp_socket_pid(
        addr_family: libc::c_int,
        client_ip: *const u8,
        client_port: u16,
        server_port: u16,
        skip_pid: libc::c_int,
    ) -> libc::c_int;
}

/// Resolves the local macOS process owning a localhost client TCP socket (`peer_addr -> local_port`)
/// using Apple's native `libproc` (no root, no subprocess).
#[cfg(target_os = "macos")]
pub fn resolve_local_tcp_process(peer_addr: SocketAddr, local_port: u16) -> Option<ProcessInfo> {
    if !peer_addr.ip().is_loopback() {
        return None;
    }
    let own_pid = std::process::id() as libc::c_int;
    // SAFETY: pure C lookup using Apple's libproc APIs; verifies address family + loopback
    // endpoints alongside ports; returns 0 on miss.
    let pid = match peer_addr.ip() {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            unsafe {
                proxytap_find_tcp_socket_pid(
                    libc::AF_INET,
                    octets.as_ptr(),
                    peer_addr.port(),
                    local_port,
                    own_pid,
                )
            }
        }
        std::net::IpAddr::V6(v6) => {
            let octets = v6.octets();
            unsafe {
                proxytap_find_tcp_socket_pid(
                    libc::AF_INET6,
                    octets.as_ptr(),
                    peer_addr.port(),
                    local_port,
                    own_pid,
                )
            }
        }
    };
    if pid <= 0 {
        return None;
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
    #[tokio::test]
    async fn resolves_own_loopback_tcp_socket_to_current_pid() {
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
}
