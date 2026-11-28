use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::SELF_SIGNING_IDENTIFIERS;
use crate::model::{
    ResolvedProxyEndpoint, TransparentAction, TransparentMode, TransparentRule,
    TransparentRuntimeSnapshot,
};

#[derive(Debug, Clone, Default)]
pub struct FlowContext {
    pub pid: Option<u32>,
    /// All process attribution identities (signing ID, executable basename, full path,
    /// enclosing `.app` bundle name/ID, and ancestor process identities).
    pub app_identities: Vec<String>,
    /// Resolved target hostname (from `remoteHostname`, TLS SNI, or HTTP `Host:`) if available.
    pub hostname: Option<String>,
    /// Destination IP literal if available.
    pub remote_ip: Option<String>,
    pub remote_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchDecision {
    Proxy(ResolvedProxyEndpoint),
    Direct,
    Block,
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

fn is_bypass_ip(ip: IpAddr) -> bool {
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

fn is_self_process(flow: &FlowContext, host_pid: u32) -> bool {
    if host_pid > 0 && flow.pid == Some(host_pid) {
        return true;
    }
    flow.app_identities.iter().any(|ident| {
        let lower = ident.trim().to_ascii_lowercase();
        SELF_SIGNING_IDENTIFIERS.iter().any(|prefix| {
            lower == *prefix
                || lower.starts_with(&format!("{prefix}."))
                || lower == "proxytap-app"
                || lower == "proxytap-daemon"
                || lower == "proxytap.app"
        })
    })
}

/// Evaluates a TCP flow using the exact same priority order enforced by the Swift extension:
/// 1. Built-in immutable anti-loop rules (ProxyTap itself + loopback/LAN) -> `Direct`
/// 2. Master switch inactive guard (`proxy_active == false`) -> `Direct`
/// 3. User custom Proxifier rules (top-to-bottom, first enabled match wins)
/// 4. Lowest-priority default fallback rule (PAC domain sets for `Pac`; default proxy for `Global`/`Manual`).
pub fn evaluate_flow(snapshot: &TransparentRuntimeSnapshot, flow: &FlowContext) -> MatchDecision {
    // 1. Built-in immutable anti-loop bypass (cannot be overridden by any user rule).
    if is_self_process(flow, snapshot.host_pid) {
        return MatchDecision::Direct;
    }
    if let Some(ip) = flow.remote_ip.as_deref()
        && is_builtin_bypass_host(ip)
    {
        return MatchDecision::Direct;
    }
    if let Some(host) = flow.hostname.as_deref()
        && is_builtin_bypass_host(host)
    {
        return MatchDecision::Direct;
    }

    // 2. Defensive master-switch fail-open.
    if !snapshot.proxy_active {
        return MatchDecision::Direct;
    }

    // 3. Ordered user custom Proxifier rules.
    for rule in &snapshot.rules {
        if !rule.enabled {
            continue;
        }
        if rule_matches(rule, flow) {
            return match rule.action {
                TransparentAction::Direct => MatchDecision::Direct,
                TransparentAction::Block => MatchDecision::Block,
                TransparentAction::Proxy => {
                    let target = snapshot.resolve_proxy(rule.proxy_id.as_deref());
                    if target.host.is_empty() || target.port == 0 {
                        MatchDecision::Direct
                    } else {
                        MatchDecision::Proxy(target)
                    }
                }
            };
        }
    }

    // 4. Lowest-priority default fallback rule.
    let default_target = snapshot.resolve_proxy(None);
    if default_target.host.is_empty() || default_target.port == 0 {
        return MatchDecision::Direct;
    }

    match snapshot.mode {
        TransparentMode::Global | TransparentMode::Manual => MatchDecision::Proxy(default_target),
        TransparentMode::Pac => {
            let Some(host) = flow.hostname.as_deref() else {
                return MatchDecision::Direct;
            };
            if pac_should_proxy(
                host,
                snapshot.pac_proxy_domains.as_deref().unwrap_or(&[]),
                snapshot.pac_direct_domains.as_deref().unwrap_or(&[]),
            ) {
                MatchDecision::Proxy(default_target)
            } else {
                MatchDecision::Direct
            }
        }
    }
}

fn rule_matches(rule: &TransparentRule, flow: &FlowContext) -> bool {
    matches_apps(&rule.apps, &flow.app_identities)
        && matches_ports(&rule.ports, flow.remote_port)
        && matches_hosts(
            &rule.hosts,
            flow.hostname.as_deref(),
            flow.remote_ip.as_deref(),
        )
}

fn matches_apps(patterns: &[String], identities: &[String]) -> bool {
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

fn matches_ports(patterns: &[String], port: u16) -> bool {
    if patterns.is_empty()
        || patterns
            .iter()
            .any(|p| p.trim().is_empty() || p.trim() == "*")
    {
        return true;
    }
    patterns.iter().any(|raw| {
        raw.split(',').any(|token| {
            let t = token.trim();
            if t == "*" {
                return true;
            }
            if let Some((start_s, end_s)) = t.split_once('-') {
                if let (Ok(start), Ok(end)) =
                    (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
                {
                    return port >= start.min(end) && port <= start.max(end);
                }
                return false;
            }
            t.parse::<u16>().map(|p| p == port).unwrap_or(false)
        })
    })
}

fn matches_hosts(patterns: &[String], hostname: Option<&str>, remote_ip: Option<&str>) -> bool {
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
        let pat = normalize_host(raw);
        if pat.is_empty() || pat == "*" {
            return true;
        }
        // CIDR check
        if pat.contains('/') {
            if let Some(ip) = parsed_ip {
                return cidr_contains(&pat, ip);
            }
            return false;
        }
        // Exact IP literal check
        if let Ok(pat_ip) = pat.parse::<IpAddr>() {
            return parsed_ip == Some(pat_ip);
        }
        // Domain / wildcard check
        if let Some(host) = norm_host.as_deref() {
            if let Some(suffix) = pat.strip_prefix("*.") {
                return host == suffix || host.ends_with(&format!(".{suffix}"));
            }
            if pat.contains('*') {
                return wildcard_match(&pat, host);
            }
            return host == pat || host.ends_with(&format!(".{pat}"));
        }
        false
    })
}

pub fn pac_should_proxy(host: &str, proxy_domains: &[String], direct_domains: &[String]) -> bool {
    let h = normalize_host(host);
    if h.is_empty() || !h.contains('.') || is_builtin_bypass_host(&h) || h.parse::<IpAddr>().is_ok()
    {
        return false;
    }

    let direct_set: HashSet<&str> = direct_domains.iter().map(String::as_str).collect();
    let proxy_set: HashSet<&str> = proxy_domains.iter().map(String::as_str).collect();
    // Walk from most-specific hostname up to parent domains (matching generated PAC JS & Swift):
    // more-specific rule wins, and direct wins ties at the exact same specificity level.
    let mut current: &str = &h;
    loop {
        if direct_set.contains(current) {
            return false;
        }
        if proxy_set.contains(current) {
            return true;
        }
        match current.find('.') {
            Some(idx) => current = &current[idx + 1..],
            None => return false,
        }
    }
}

fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((net_s, prefix_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_s.trim().parse::<IpAddr>() else {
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
            .map(|v4| ipv4_in_cidr(net, v4, prefix))
            .unwrap_or(false),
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

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TransparentProxyServer;

    fn base_snapshot(mode: TransparentMode) -> TransparentRuntimeSnapshot {
        TransparentRuntimeSnapshot {
            cmd: "update_config".to_string(),
            proxy_active: true,
            mode,
            local_http_host: "127.0.0.1".to_string(),
            local_http_port: 1087,
            default_proxy_id: None,
            proxies: vec![TransparentProxyServer {
                id: "corp".to_string(),
                name: "公司代理".to_string(),
                host: "10.9.0.1".to_string(),
                port: 8080,
                username: None,
                password: None,
            }],
            host_pid: 4242,
            ss_server_host: Some("1.2.3.4".to_string()),
            ss_server_port: 8388,
            rules: Vec::new(),
            pac_proxy_domains: Some(vec!["google.com".to_string(), "github.com".to_string()]),
            pac_direct_domains: Some(vec!["cn.google.com".to_string()]),
        }
    }

    #[test]
    fn builtin_bypass_always_beats_catch_all_proxy_rule() {
        let mut snap = base_snapshot(TransparentMode::Global);
        snap.rules.push(TransparentRule {
            id: "r1".to_string(),
            name: "All Proxy".to_string(),
            enabled: true,
            apps: vec!["*".to_string()],
            hosts: vec!["*".to_string()],
            ports: vec!["*".to_string()],
            action: TransparentAction::Proxy,
            proxy_id: None,
        });

        // Self PID bypass
        assert_eq!(
            evaluate_flow(
                &snap,
                &FlowContext {
                    pid: Some(4242),
                    hostname: Some("google.com".to_string()),
                    remote_ip: Some("142.250.1.1".to_string()),
                    remote_port: 443,
                    ..Default::default()
                }
            ),
            MatchDecision::Direct
        );

        // Self signing ID bypass
        assert_eq!(
            evaluate_flow(
                &snap,
                &FlowContext {
                    app_identities: vec!["com.nullptrpanic.proxytap".to_string()],
                    hostname: Some("google.com".to_string()),
                    remote_ip: Some("142.250.1.1".to_string()),
                    remote_port: 443,
                    ..Default::default()
                }
            ),
            MatchDecision::Direct
        );

        // Loopback & LAN bypass
        for ip in ["127.0.0.1", "127.0.0.5", "::1", "192.168.1.20", "10.0.0.8"] {
            assert_eq!(
                evaluate_flow(
                    &snap,
                    &FlowContext {
                        remote_ip: Some(ip.to_string()),
                        remote_port: 80,
                        ..Default::default()
                    }
                ),
                MatchDecision::Direct,
                "expected loopback/LAN {ip} to bypass"
            );
        }
    }

    #[test]
    fn custom_rules_precedence_and_custom_proxy_routing() {
        let mut snap = base_snapshot(TransparentMode::Global);
        snap.rules = vec![
            TransparentRule {
                id: "r-block".to_string(),
                name: "Block ads".to_string(),
                enabled: true,
                apps: vec![],
                hosts: vec!["*.ads.example.com".to_string()],
                ports: vec!["80,443".to_string()],
                action: TransparentAction::Block,
                proxy_id: None,
            },
            TransparentRule {
                id: "r-corp".to_string(),
                name: "Terminal to corp".to_string(),
                enabled: true,
                apps: vec!["com.apple.Terminal".to_string(), "curl".to_string()],
                hosts: vec!["100.64.0.0/10".to_string()],
                ports: vec!["8000-9000".to_string()],
                action: TransparentAction::Proxy,
                proxy_id: Some("corp".to_string()),
            },
        ];

        assert_eq!(
            evaluate_flow(
                &snap,
                &FlowContext {
                    hostname: Some("sub.ads.example.com".to_string()),
                    remote_port: 443,
                    ..Default::default()
                }
            ),
            MatchDecision::Block
        );

        match evaluate_flow(
            &snap,
            &FlowContext {
                app_identities: vec!["curl".to_string()],
                remote_ip: Some("100.64.12.3".to_string()),
                remote_port: 8443,
                ..Default::default()
            },
        ) {
            MatchDecision::Proxy(ep) => {
                assert_eq!(ep.host, "10.9.0.1");
                assert_eq!(ep.port, 8080);
            }
            other => panic!("expected corp proxy, got {other:?}"),
        }
    }

    #[test]
    fn lowest_priority_fallback_respects_pac_global_and_manual_modes() {
        let pac_snap = base_snapshot(TransparentMode::Pac);
        assert!(matches!(
            evaluate_flow(
                &pac_snap,
                &FlowContext {
                    hostname: Some("www.google.com".to_string()),
                    remote_port: 443,
                    ..Default::default()
                }
            ),
            MatchDecision::Proxy(ep) if ep.port == 1087
        ));
        assert_eq!(
            evaluate_flow(
                &pac_snap,
                &FlowContext {
                    hostname: Some("cn.google.com".to_string()),
                    remote_port: 443,
                    ..Default::default()
                }
            ),
            MatchDecision::Direct
        );
        assert_eq!(
            evaluate_flow(
                &pac_snap,
                &FlowContext {
                    hostname: Some("baidu.com".to_string()),
                    remote_port: 443,
                    ..Default::default()
                }
            ),
            MatchDecision::Direct
        );

        // Manual mode forwards unmatched traffic to lowest-priority default proxy.
        let mut manual_snap = base_snapshot(TransparentMode::Manual);
        manual_snap.local_http_port = 2087;
        match evaluate_flow(
            &manual_snap,
            &FlowContext {
                hostname: Some("example.org".to_string()),
                remote_port: 443,
                ..Default::default()
            },
        ) {
            MatchDecision::Proxy(ep) => {
                assert_eq!(ep.host, "127.0.0.1");
                assert_eq!(ep.port, 2087);
            }
            other => panic!("expected default local proxy in Manual mode, got {other:?}"),
        }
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

    #[test]
    fn pac_routing_matches_shared_cross_language_fixture() {
        #[derive(serde::Deserialize)]
        struct Case {
            host: String,
            expect_proxy: bool,
        }
        #[derive(serde::Deserialize)]
        struct Fixture {
            proxy_domains: Vec<String>,
            direct_domains: Vec<String>,
            cases: Vec<Case>,
        }

        let raw = include_str!("../../../tests/fixtures/pac_routing_cases.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("valid fixture json");
        for case in fixture.cases {
            let actual =
                pac_should_proxy(&case.host, &fixture.proxy_domains, &fixture.direct_domains);
            assert_eq!(
                actual, case.expect_proxy,
                "matcher mismatch for host {}",
                case.host
            );
        }
    }
}
