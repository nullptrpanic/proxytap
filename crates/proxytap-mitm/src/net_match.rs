use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Removes surrounding `[...]` brackets from an IPv6 literal if present.
pub fn strip_brackets(raw: &str) -> &str {
    raw.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
}

/// Formats `host:port`, wrapping bare IPv6 literals in `[...]` when not already bracketed.
pub fn format_host_port(host: &str, port: u16) -> String {
    let stripped = strip_brackets(host.trim());
    if stripped.contains(':') {
        format!("[{stripped}]:{port}")
    } else {
        format!("{stripped}:{port}")
    }
}

/// Normalizes a hostname or IP literal: trims whitespace, strips IPv6 brackets and `%scope` zone
/// IDs, trims trailing DNS root dots (`.`), and lowercases ASCII characters.
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = strip_brackets(trimmed);
    let without_scope = stripped.split('%').next().unwrap_or(stripped);
    without_scope.trim_end_matches('.').to_ascii_lowercase()
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into their IPv4 equivalent.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Returns true if `host` (domain or IP literal) is loopback, link-local, or private RFC1918/ULA LAN.
pub fn is_builtin_bypass_host(host: &str) -> bool {
    let trimmed = normalize_host(host);
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "localhost" || trimmed.ends_with(".localhost") || trimmed.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_bypass_ip(ip);
    }
    false
}

/// Returns true if `ip` is loopback, private RFC1918/ULA, link-local, unspecified, broadcast, or multicast.
pub fn is_bypass_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_bypass_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Parses an inclusive IPv4 or IPv6 range (`a-b`, with `a <= b` and same IP family).
pub fn parse_ip_range(raw: &str) -> Option<(IpAddr, IpAddr)> {
    let (lhs, rhs) = raw.trim().split_once('-')?;
    if rhs.contains('-') {
        return None;
    }
    let start = strip_brackets(lhs.trim()).parse::<IpAddr>().ok()?;
    let end = strip_brackets(rhs.trim()).parse::<IpAddr>().ok()?;
    match (start, end) {
        (IpAddr::V4(a), IpAddr::V4(b)) if u32::from(a) <= u32::from(b) => {
            Some((IpAddr::V4(a), IpAddr::V4(b)))
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if u128::from(a) <= u128::from(b) => {
            Some((IpAddr::V6(a), IpAddr::V6(b)))
        }
        _ => None,
    }
}

pub fn ip_range_contains(range: &str, target: IpAddr) -> bool {
    let Some((start, end)) = parse_ip_range(range) else {
        return false;
    };
    match (start, end, target) {
        (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(t)) => {
            let tv = u32::from(t);
            tv >= u32::from(s) && tv <= u32::from(e)
        }
        (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V6(t)) => t.to_ipv4_mapped().is_some_and(|v4| {
            let tv = u32::from(v4);
            tv >= u32::from(s) && tv <= u32::from(e)
        }),
        (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(t)) => {
            let tv = u128::from(t);
            tv >= u128::from(s) && tv <= u128::from(e)
        }
        _ => false,
    }
}

pub fn exact_ip_equals(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x == y,
        (IpAddr::V6(x), IpAddr::V6(y)) => x == y,
        (IpAddr::V4(x), IpAddr::V6(y)) => y.to_ipv4_mapped() == Some(x),
        (IpAddr::V6(x), IpAddr::V4(y)) => x.to_ipv4_mapped() == Some(y),
    }
}

pub fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((net_s, prefix_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = strip_brackets(net_s.trim()).parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_s.trim().parse::<u32>() else {
        return false;
    };
    match (net_ip, ip) {
        (IpAddr::V4(net), IpAddr::V4(target)) => ipv4_in_cidr(net, target, prefix),
        (IpAddr::V6(net), IpAddr::V6(target)) => ipv6_in_cidr(net, target, prefix),
        (IpAddr::V4(net), IpAddr::V6(target)) => target
            .to_ipv4_mapped()
            .is_some_and(|v4| ipv4_in_cidr(net, v4, prefix)),
        _ => false,
    }
}

fn ipv4_in_cidr(net: Ipv4Addr, target: Ipv4Addr, prefix: u32) -> bool {
    if prefix > 32 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(net) & mask) == (u32::from(target) & mask)
}

fn ipv6_in_cidr(net: Ipv6Addr, target: Ipv6Addr, prefix: u32) -> bool {
    if prefix > 128 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix);
    (u128::from(net) & mask) == (u128::from(target) & mask)
}

/// Returns true when a single host rule token is an IP literal, CIDR block, or IP range
/// (as opposed to `*`, empty, or a domain/wildcard hostname).
pub fn is_ip_cidr_or_range_pattern(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return false;
    }
    if trimmed.contains('/') {
        let Some((net_s, prefix_s)) = trimmed.split_once('/') else {
            return false;
        };
        return strip_brackets(net_s.trim()).parse::<IpAddr>().is_ok()
            && prefix_s.trim().parse::<u32>().is_ok();
    }
    if parse_ip_range(trimmed).is_some() {
        return true;
    }
    strip_brackets(trimmed).parse::<IpAddr>().is_ok()
}

/// Strict `*`-only wildcard matching (case-sensitive; callers normalize case beforehand).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn matches_apps(patterns: &[String], identities: &[String]) -> bool {
    if patterns.is_empty()
        || patterns
            .iter()
            .any(|p| p.trim().is_empty() || p.trim() == "*")
    {
        return true;
    }
    if identities.is_empty() {
        return false;
    }
    patterns.iter().any(|pat| {
        let p = pat.trim().to_ascii_lowercase();
        identities
            .iter()
            .any(|id| wildcard_match(&p, &id.trim().to_ascii_lowercase()))
    })
}

pub fn matches_hosts(patterns: &[String], hostname: Option<&str>, remote_ip: Option<&str>) -> bool {
    if patterns.is_empty()
        || patterns
            .iter()
            .any(|p| p.trim().is_empty() || p.trim() == "*")
    {
        return true;
    }
    let norm_host = hostname.map(normalize_host).filter(|s| !s.is_empty());
    let parsed_ip = remote_ip
        .map(normalize_host)
        .and_then(|s| s.parse::<IpAddr>().ok())
        .or_else(|| norm_host.as_deref().and_then(|h| h.parse::<IpAddr>().ok()));

    patterns.iter().any(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return true;
        }
        if trimmed.contains('/') {
            return parsed_ip.is_some_and(|ip| cidr_contains(trimmed, ip));
        }
        if parse_ip_range(trimmed).is_some() {
            return parsed_ip.is_some_and(|ip| ip_range_contains(trimmed, ip));
        }
        if let Ok(pat_ip) = strip_brackets(trimmed).parse::<IpAddr>() {
            return parsed_ip.is_some_and(|ip| exact_ip_equals(pat_ip, ip));
        }
        let pat = normalize_host(trimmed);
        norm_host
            .as_deref()
            .is_some_and(|host| wildcard_match(&pat, host))
    })
}

/// Evaluates whether a hostname should be routed via proxy under PAC domain sets:
/// walks from most-specific hostname up to parent domains; more-specific rules win,
/// and `direct_domains` wins ties at the exact same specificity level.
pub fn pac_domain_should_proxy(
    host: &str,
    proxy_domains: &HashSet<String>,
    direct_domains: &HashSet<String>,
) -> bool {
    let h = normalize_host(host);
    if h.is_empty() || !h.contains('.') || is_builtin_bypass_host(&h) || h.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    let mut current: &str = &h;
    loop {
        if direct_domains.contains(current) {
            return false;
        }
        if proxy_domains.contains(current) {
            return true;
        }
        match current.find('.') {
            Some(idx) => current = &current[idx + 1..],
            None => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host_strips_brackets_scope_and_trailing_dots() {
        assert_eq!(normalize_host("[fe80::1%en0]"), "fe80::1");
        assert_eq!(normalize_host("Api.Example.COM..."), "api.example.com");
        assert_eq!(normalize_host("  [::ffff:1.2.3.4]  "), "::ffff:1.2.3.4");
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_exact_cidr_and_range() {
        let mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        assert!(exact_ip_equals("1.2.3.4".parse().unwrap(), mapped));
        assert!(cidr_contains("1.2.3.0/24", mapped));
        assert!(ip_range_contains("1.2.3.1-1.2.3.10", mapped));
        assert!(matches_hosts(
            &["1.2.3.0/24".to_string()],
            None,
            Some("::ffff:1.2.3.4")
        ));
    }

    #[test]
    fn ipv6_non_byte_aligned_cidrs_match_accurately() {
        assert!(cidr_contains(
            "2001:db8::/33",
            "2001:db8:7fff::1".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "2001:db8::/33",
            "2001:db8:8000::1".parse().unwrap()
        ));
        assert!(cidr_contains(
            "2001:db8::/127",
            "2001:db8::1".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "2001:db8::/127",
            "2001:db8::2".parse().unwrap()
        ));
    }
}
