use super::runtime::MitmRuntime;
use shadowsocks_service::local::loadbalancing::PingBalancer;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use proxytap_mitm::MitmFlowContext;
use proxytap_mitm::net_match::{
    is_builtin_bypass_host, normalize_host, normalize_ip, strip_brackets,
};
use proxytap_traffic::ProcessInfo;

pub const INTERNAL_TOKEN_HEADER: &str = "x-proxytap-token";
pub const INTERNAL_APP_HEADER: &str = "x-proxytap-app";
pub const INTERNAL_ROUTE_HEADER: &str = "x-proxytap-route";
pub const INTERNAL_UPSTREAM_HEADER: &str = "x-proxytap-upstream";
pub const INTERNAL_UPSTREAM_AUTH_HEADER: &str = "x-proxytap-upstream-auth";
pub const INTERNAL_REMOTE_IP_HEADER: &str = "x-proxytap-remote-ip";

pub(crate) const MAX_CONNECT_HEADER_BYTES: usize = 8 * 1024;
pub(crate) const MAX_TLS_CLIENT_HELLO_RECORD_BYTES: usize = 18_432;
pub(crate) const MAX_TLS_CLIENT_HELLO_TOTAL_BYTES: usize = 64 * 1024;
pub(crate) const SELF_LOOP_DIAL_ERR: &str = "blocked self-loop dial to local ProxyTap listener";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpstreamHttpProxy {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) basic_auth: Option<String>,
}

#[derive(Clone)]
pub(crate) enum UpstreamDialMode {
    Direct,
    Shadowsocks(PingBalancer),
    HttpProxy(Arc<UpstreamHttpProxy>),
}

impl UpstreamDialMode {
    pub(crate) fn for_host(self, host: &str, runtime: Option<&MitmRuntime>) -> Self {
        if runtime.map_or_else(
            || is_builtin_bypass_host(host),
            |rt| rt.should_route_direct(host),
        ) {
            Self::Direct
        } else {
            self
        }
    }
}

pub(crate) struct ParsedConnect {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) remote_ip: Option<String>,
    pub(crate) from_transparent: bool,
    pub(crate) app_identities: Vec<String>,
    /// Populated at ingress when System Proxy synchronously resolved the local client process.
    pub(crate) resolved_process: Option<ProcessInfo>,
    /// True once ingress already attempted local process resolution (avoids duplicate `libproc`).
    pub(crate) process_lookup_attempted: bool,
    pub(crate) transparent_direct: bool,
    pub(crate) upstream_proxy: Option<UpstreamHttpProxy>,
    pub(crate) header_end: usize,
}

pub(crate) fn literal_or_loopback_ip(host: &str) -> Option<String> {
    let stripped = strip_brackets(host.trim());
    if stripped.parse::<IpAddr>().is_ok() {
        return Some(stripped.to_string());
    }
    if stripped.eq_ignore_ascii_case("localhost") {
        return Some("127.0.0.1".to_string());
    }
    None
}

pub(crate) fn build_flow_context(parsed: &ParsedConnect) -> MitmFlowContext {
    let stripped = strip_brackets(&parsed.host);
    let (hostname, remote_ip) = if stripped.parse::<IpAddr>().is_ok() {
        (None, Some(stripped.to_string()))
    } else {
        (Some(parsed.host.clone()), parsed.remote_ip.clone())
    };
    MitmFlowContext {
        pid: None,
        verified_self_component: false,
        app_identities: parsed.app_identities.clone(),
        hostname,
        remote_ip,
        enforce_app_filter: true,
    }
}

pub(crate) fn could_be_connect_prefix(buf: &[u8]) -> bool {
    const PREFIX: &[u8] = b"CONNECT ";
    let check_len = buf.len().min(PREFIX.len());
    buf[..check_len]
        .iter()
        .zip(&PREFIX[..check_len])
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

pub(crate) fn parse_authority_with_default(
    authority: &str,
    default_port: u16,
) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((ipv6.to_string(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Some((host.to_string(), port));
    }
    Some((trimmed.to_string(), default_port))
}

pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn split_crlf_lines(mut raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if raw.is_empty() {
            return None;
        }
        if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
            let line = &raw[..pos];
            raw = &raw[pos + 2..];
            Some(line)
        } else {
            let line = raw;
            raw = &[];
            Some(line)
        }
    })
}

pub(crate) fn parse_connect_request(
    raw_headers: &[u8],
    expected_token: &str,
) -> Option<ParsedConnect> {
    let mut lines = split_crlf_lines(raw_headers);
    let req_line = std::str::from_utf8(lines.next()?).ok()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    if !method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let authority = parts.next()?;
    let (host, port) = parse_authority(authority)?;

    let mut token_match = false;
    let mut raw_apps: Option<String> = None;
    let mut raw_route: Option<String> = None;
    let mut raw_upstream: Option<String> = None;
    let mut raw_upstream_auth: Option<String> = None;
    let mut raw_remote_ip: Option<String> = None;

    for raw_line in lines {
        if raw_line.is_empty() {
            break;
        }
        let Some(colon) = raw_line.iter().position(|&b| b == b':') else {
            continue;
        };
        let Ok(key) = std::str::from_utf8(&raw_line[..colon]) else {
            continue;
        };
        let key = key.trim();
        // Tolerate non-UTF-8 obs-text in unrelated third-party headers without failing CONNECT
        // parsing; internal ProxyTap control headers must still be valid UTF-8.
        let Ok(val) = std::str::from_utf8(&raw_line[colon + 1..]) else {
            continue;
        };
        let val = val.trim();
        if key.eq_ignore_ascii_case(INTERNAL_TOKEN_HEADER) {
            token_match = !expected_token.is_empty() && val == expected_token;
        } else if key.eq_ignore_ascii_case(INTERNAL_APP_HEADER) {
            raw_apps = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_ROUTE_HEADER) {
            raw_route = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_UPSTREAM_HEADER) {
            raw_upstream = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_UPSTREAM_AUTH_HEADER) {
            raw_upstream_auth = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_REMOTE_IP_HEADER) {
            raw_remote_ip = Some(val.to_string());
        }
    }

    let (from_transparent, app_identities, transparent_direct, upstream_proxy, remote_ip) =
        if token_match {
            let apps = raw_apps
                .unwrap_or_default()
                .split('|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            let direct = raw_route
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("direct"));
            let upstream = if raw_route
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("upstream"))
            {
                let (u_host, u_port) = parse_authority(raw_upstream.as_deref()?)?;
                let basic_auth = raw_upstream_auth
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'));
                Some(UpstreamHttpProxy {
                    host: u_host,
                    port: u_port,
                    basic_auth,
                })
            } else {
                None
            };
            let remote_ip = raw_remote_ip
                .as_deref()
                .map(strip_brackets)
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(|ip| ip.to_string());
            (true, apps, direct, upstream, remote_ip)
        } else {
            (false, Vec::new(), false, None, None)
        };

    Some(ParsedConnect {
        host,
        port,
        remote_ip,
        from_transparent,
        app_identities,
        resolved_process: None,
        process_lookup_attempted: false,
        transparent_direct,
        upstream_proxy,
        header_end: raw_headers.len(),
    })
}

pub(crate) fn parse_authority(authority: &str) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        if port == 0 || ip.is_empty() {
            return None;
        }
        return Some((ip.to_string(), port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 || host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

pub(crate) fn is_loopback_or_unspecified_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

#[cfg(unix)]
fn local_interface_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes a heap-allocated linked list freed via `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return out;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            if family == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                out.push(IpAddr::V4(ip));
            } else if family == libc::AF_INET6 {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                out.push(normalize_ip(IpAddr::V6(ip)));
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    out
}

#[cfg(not(unix))]
fn local_interface_ips() -> Vec<IpAddr> {
    Vec::new()
}

pub(crate) fn is_self_proxy_socket_with_ifaces(
    sock: SocketAddr,
    local_addr: SocketAddr,
    iface_ips: &[IpAddr],
) -> bool {
    if local_addr.port() == 0 || sock.port() != local_addr.port() {
        return false;
    }
    let sock_ip = normalize_ip(sock.ip());
    if is_loopback_or_unspecified_ip(sock_ip) {
        return true;
    }
    let listen_ip = normalize_ip(local_addr.ip());
    if sock_ip == listen_ip {
        return true;
    }
    if listen_ip.is_unspecified() && iface_ips.iter().any(|&ip| normalize_ip(ip) == sock_ip) {
        return true;
    }
    false
}

pub(crate) fn is_self_proxy_socket(sock: SocketAddr, local_addr: SocketAddr) -> bool {
    if local_addr.port() == 0 || sock.port() != local_addr.port() {
        return false;
    }
    let sock_ip = normalize_ip(sock.ip());
    if is_loopback_or_unspecified_ip(sock_ip) {
        return true;
    }
    let listen_ip = normalize_ip(local_addr.ip());
    if sock_ip == listen_ip {
        return true;
    }
    if listen_ip.is_unspecified() {
        let iface_ips = local_interface_ips();
        return is_self_proxy_socket_with_ifaces(sock, local_addr, &iface_ips);
    }
    false
}

pub(crate) fn is_self_proxy_host(raw: &str, port: u16, local_addr: SocketAddr) -> bool {
    if local_addr.port() == 0 || port != local_addr.port() {
        return false;
    }
    if is_loopback_host(raw) {
        return true;
    }
    normalize_host(raw)
        .parse::<IpAddr>()
        .is_ok_and(|ip| is_self_proxy_socket(SocketAddr::new(ip, port), local_addr))
}

pub(crate) fn is_loopback_host(raw: &str) -> bool {
    let norm = normalize_host(raw);
    if norm == "localhost" || norm.ends_with(".localhost") {
        return true;
    }
    norm.parse::<IpAddr>()
        .is_ok_and(is_loopback_or_unspecified_ip)
}
