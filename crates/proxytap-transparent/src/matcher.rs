use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{
    ResolvedProxyEndpoint, TransparentAction, TransparentRule, TransparentRuntimeSnapshot,
};

#[derive(Debug, Clone, Default)]
pub struct FlowContext {
    pub pid: Option<u32>,
    /// True ONLY when the peer was cryptographically verified as an authentic ProxyTap component
    /// (exact bundle ID + Apple Developer Team ID). Never inferred from `app_identities`.
    pub verified_self_component: bool,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMatchOrigin {
    BuiltinLoopback,
    ProxyInactive,
    CustomRule {
        index: usize,
        id: String,
        name: String,
    },
    DefaultFallback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailedMatchResult {
    pub origin: RuleMatchOrigin,
    pub decision: MatchDecision,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTokenError {
    InvalidCidr,
    InvalidIpRange,
    UnsupportedWildcard,
    InvalidWhitespace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTokenKind {
    Any,
    Ipv4Cidr,
    Ipv6Cidr,
    IpRange,
    ExactIp,
    WildcardDomain,
    ExactDomain,
    Invalid(HostTokenError),
}

impl HostTokenKind {
    pub const fn is_valid(self) -> bool {
        !matches!(self, HostTokenKind::Invalid(_))
    }
}

/// Splits a multi-line / comma / semicolon rule field into trimmed non-empty tokens.
pub fn split_rule_tokens(raw: &str) -> Vec<String> {
    raw.split(['\n', '\r', ',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Validates an application wildcard pattern (only `*` is allowed as a wildcard).
pub fn validate_app_token(raw: &str) -> Result<(), HostTokenError> {
    let t = raw.trim();
    if t.contains('?') || t.contains('[') || t.contains(']') {
        return Err(HostTokenError::UnsupportedWildcard);
    }
    Ok(())
}

/// Classifies and validates a single target-host rule token (wildcard domain, exact domain,
/// IPv4/IPv6 CIDR, inclusive IPv4/IPv6 range `a-b`, exact IP, or `*`).
pub fn classify_host_token(raw: &str) -> Option<HostTokenKind> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t == "*" {
        return Some(HostTokenKind::Any);
    }
    if t.contains('/') {
        let Some((net_s, prefix_s)) = t.split_once('/') else {
            return Some(HostTokenKind::Invalid(HostTokenError::InvalidCidr));
        };
        if prefix_s.contains('/') || net_s.chars().any(char::is_whitespace) {
            return Some(HostTokenKind::Invalid(HostTokenError::InvalidCidr));
        }
        let prefix_trim = prefix_s.trim();
        if prefix_trim.is_empty() || !prefix_trim.bytes().all(|b| b.is_ascii_digit()) {
            return Some(HostTokenKind::Invalid(HostTokenError::InvalidCidr));
        }
        let Ok(prefix) = prefix_trim.parse::<u32>() else {
            return Some(HostTokenKind::Invalid(HostTokenError::InvalidCidr));
        };
        return match strip_brackets(net_s.trim()).parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) if prefix <= 32 => Some(HostTokenKind::Ipv4Cidr),
            Ok(IpAddr::V6(_)) if prefix <= 128 => Some(HostTokenKind::Ipv6Cidr),
            _ => Some(HostTokenKind::Invalid(HostTokenError::InvalidCidr)),
        };
    }
    if let Some((lhs, rhs)) = t.split_once('-') {
        let lhs_is_ip = strip_brackets(lhs.trim()).parse::<IpAddr>().is_ok();
        let rhs_is_ip = !rhs.contains('-') && strip_brackets(rhs.trim()).parse::<IpAddr>().is_ok();
        if lhs_is_ip || rhs_is_ip {
            return if parse_ip_range(t).is_some() {
                Some(HostTokenKind::IpRange)
            } else {
                Some(HostTokenKind::Invalid(HostTokenError::InvalidIpRange))
            };
        }
    }
    if strip_brackets(t).parse::<IpAddr>().is_ok() {
        return Some(HostTokenKind::ExactIp);
    }
    if t.chars().any(char::is_whitespace) {
        return Some(HostTokenKind::Invalid(HostTokenError::InvalidWhitespace));
    }
    if t.contains('?') || t.contains('[') || t.contains(']') {
        return Some(HostTokenKind::Invalid(HostTokenError::UnsupportedWildcard));
    }
    if t.contains('*') {
        Some(HostTokenKind::WildcardDomain)
    } else {
        Some(HostTokenKind::ExactDomain)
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
    if flow.verified_self_component {
        return true;
    }
    host_pid > 0 && flow.pid == Some(host_pid)
}

/// Evaluates a TCP flow using the exact same priority order enforced by the Swift extension:
/// 1. Built-in immutable anti-loop rules (ProxyTap itself + loopback/LAN) -> `Direct`
/// 2. Master switch inactive guard (`proxy_active == false`) -> `Direct`
/// 3. User custom Proxifier rules (top-to-bottom, first enabled match wins)
/// 4. Lowest-priority default fallback rule -> default proxy server (decoupled from PAC/Global/Manual mode).
pub fn evaluate_flow(snapshot: &TransparentRuntimeSnapshot, flow: &FlowContext) -> MatchDecision {
    evaluate_flow_detailed(snapshot, flow).decision
}

/// Same evaluation as [`evaluate_flow`], also returning which preset or custom rule matched.
pub fn evaluate_flow_detailed(
    snapshot: &TransparentRuntimeSnapshot,
    flow: &FlowContext,
) -> DetailedMatchResult {
    // 1. Built-in immutable anti-loop bypass (cannot be overridden by any user rule).
    if is_self_process(flow, snapshot.host_pid) {
        return DetailedMatchResult {
            origin: RuleMatchOrigin::BuiltinLoopback,
            decision: MatchDecision::Direct,
        };
    }
    if let Some(ip) = flow.remote_ip.as_deref()
        && is_builtin_bypass_host(ip)
    {
        return DetailedMatchResult {
            origin: RuleMatchOrigin::BuiltinLoopback,
            decision: MatchDecision::Direct,
        };
    }
    if let Some(host) = flow.hostname.as_deref()
        && is_builtin_bypass_host(host)
    {
        return DetailedMatchResult {
            origin: RuleMatchOrigin::BuiltinLoopback,
            decision: MatchDecision::Direct,
        };
    }

    // 2. Defensive master-switch fail-open.
    if !snapshot.proxy_active {
        return DetailedMatchResult {
            origin: RuleMatchOrigin::ProxyInactive,
            decision: MatchDecision::Direct,
        };
    }

    // 3. Ordered user custom Proxifier rules.
    for (index, rule) in snapshot.rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        if rule_matches(rule, flow) {
            let decision = match rule.action {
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
            return DetailedMatchResult {
                origin: RuleMatchOrigin::CustomRule {
                    index,
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                },
                decision,
            };
        }
    }

    // 4. Lowest-priority default fallback rule (decoupled from system proxy PAC/Global/Manual mode).
    let decision = match snapshot.default_action {
        TransparentAction::Direct => MatchDecision::Direct,
        TransparentAction::Block => MatchDecision::Block,
        TransparentAction::Proxy => {
            let default_target = snapshot.resolve_proxy(None);
            if default_target.host.is_empty() || default_target.port == 0 {
                MatchDecision::Direct
            } else {
                MatchDecision::Proxy(default_target)
            }
        }
    };
    DetailedMatchResult {
        origin: RuleMatchOrigin::DefaultFallback,
        decision,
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
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return true;
        }
        // CIDR check
        if trimmed.contains('/') {
            if let Some(ip) = parsed_ip {
                return cidr_contains(trimmed, ip);
            }
            return false;
        }
        // Inclusive IPv4 / IPv6 range check (e.g. 1.1.1.1-2.2.2.2)
        if parse_ip_range(trimmed).is_some() {
            if let Some(ip) = parsed_ip {
                return ip_range_contains(trimmed, ip);
            }
            return false;
        }
        // Exact IP literal check
        if let Ok(pat_ip) = strip_brackets(trimmed).parse::<IpAddr>() {
            return parsed_ip
                .map(|ip| exact_ip_equals(pat_ip, ip))
                .unwrap_or(false);
        }
        // Strict `*`-only wildcard / exact domain check (case-insensitive)
        let pat = normalize_host(trimmed);
        if let Some(host) = norm_host.as_deref() {
            return wildcard_match(&pat, host);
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

fn strip_brackets(raw: &str) -> &str {
    raw.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
}

fn parse_ip_range(raw: &str) -> Option<(IpAddr, IpAddr)> {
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

fn ip_range_contains(range: &str, target: IpAddr) -> bool {
    let Some((start, end)) = parse_ip_range(range) else {
        return false;
    };
    match (start, end, target) {
        (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(t)) => {
            let tv = u32::from(t);
            tv >= u32::from(s) && tv <= u32::from(e)
        }
        (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V6(t)) => t
            .to_ipv4_mapped()
            .map(|v4| {
                let tv = u32::from(v4);
                tv >= u32::from(s) && tv <= u32::from(e)
            })
            .unwrap_or(false),
        (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(t)) => {
            let tv = u128::from(t);
            tv >= u128::from(s) && tv <= u128::from(e)
        }
        _ => false,
    }
}

fn exact_ip_equals(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x == y,
        (IpAddr::V6(x), IpAddr::V6(y)) => x == y,
        (IpAddr::V4(x), IpAddr::V6(y)) => y.to_ipv4_mapped() == Some(x),
        (IpAddr::V6(x), IpAddr::V4(y)) => x.to_ipv4_mapped() == Some(y),
    }
}

fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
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
    let trimmed = raw.trim();
    let stripped = strip_brackets(trimmed);
    let without_scope = stripped.split('%').next().unwrap_or(stripped);
    without_scope.trim_end_matches('.').to_ascii_lowercase()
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
    use crate::model::{TransparentMode, TransparentProxyServer};

    fn base_snapshot(mode: TransparentMode) -> TransparentRuntimeSnapshot {
        TransparentRuntimeSnapshot {
            cmd: "update_config".to_string(),
            proxy_active: true,
            mode,
            local_http_host: "127.0.0.1".to_string(),
            local_http_port: 1087,
            default_action: TransparentAction::Proxy,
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
            mitm: Default::default(),
            mitm_internal_token: None,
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
            ports: vec![],
            action: TransparentAction::Proxy,
            proxy_id: None,
        });

        let self_res = evaluate_flow_detailed(
            &snap,
            &FlowContext {
                pid: Some(4242),
                hostname: Some("google.com".to_string()),
                remote_ip: Some("142.250.1.1".to_string()),
                remote_port: 443,
                ..Default::default()
            },
        );
        assert_eq!(self_res.origin, RuleMatchOrigin::BuiltinLoopback);
        assert_eq!(self_res.decision, MatchDecision::Direct);

        assert_eq!(
            evaluate_flow(
                &snap,
                &FlowContext {
                    verified_self_component: true,
                    app_identities: vec!["com.nullptrpanic.proxytap".to_string()],
                    hostname: Some("google.com".to_string()),
                    remote_ip: Some("142.250.1.1".to_string()),
                    remote_port: 443,
                    ..Default::default()
                }
            ),
            MatchDecision::Direct
        );

        // Unverified / spoofed process names or signing-ID prefixes must NOT bypass user rules!
        assert!(matches!(
            evaluate_flow(
                &snap,
                &FlowContext {
                    verified_self_component: false,
                    app_identities: vec![
                        "proxytap-app".to_string(),
                        "com.nullptrpanic.proxytap".to_string(),
                        "com.nullptrpanic.proxytap.evil".to_string(),
                    ],
                    hostname: Some("google.com".to_string()),
                    remote_ip: Some("142.250.1.1".to_string()),
                    remote_port: 443,
                    ..Default::default()
                }
            ),
            MatchDecision::Proxy(_)
        ));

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
                ports: vec![],
                action: TransparentAction::Block,
                proxy_id: None,
            },
            TransparentRule {
                id: "r-corp".to_string(),
                name: "Terminal to corp".to_string(),
                enabled: true,
                apps: vec!["com.apple.Terminal".to_string(), "curl".to_string()],
                hosts: vec!["100.64.0.0/10".to_string(), "1.1.1.1-2.2.2.2".to_string()],
                ports: vec![],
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

        let detailed = evaluate_flow_detailed(
            &snap,
            &FlowContext {
                app_identities: vec!["curl".to_string()],
                remote_ip: Some("1.2.3.4".to_string()),
                remote_port: 8443,
                ..Default::default()
            },
        );
        assert_eq!(
            detailed.origin,
            RuleMatchOrigin::CustomRule {
                index: 1,
                id: "r-corp".to_string(),
                name: "Terminal to corp".to_string()
            }
        );
        match detailed.decision {
            MatchDecision::Proxy(ep) => {
                assert_eq!(ep.host, "10.9.0.1");
                assert_eq!(ep.port, 8080);
            }
            other => panic!("expected corp proxy, got {other:?}"),
        }
    }

    #[test]
    fn default_fallback_is_decoupled_from_system_proxy_mode() {
        for mode in [
            TransparentMode::Pac,
            TransparentMode::Global,
            TransparentMode::Manual,
        ] {
            let mut snap = base_snapshot(mode);
            snap.local_http_port = 2087;
            let detailed = evaluate_flow_detailed(
                &snap,
                &FlowContext {
                    hostname: Some("baidu.com".to_string()),
                    remote_port: 443,
                    ..Default::default()
                },
            );
            assert_eq!(detailed.origin, RuleMatchOrigin::DefaultFallback);
            assert!(
                matches!(detailed.decision, MatchDecision::Proxy(ep) if ep.host == "127.0.0.1" && ep.port == 2087),
                "expected mode {mode:?} to fall through to default proxy"
            );
        }

        // Default fallback can also be configured as Direct (e.g. dual PAC + Transparent Proxy).
        let mut direct_default = base_snapshot(TransparentMode::Pac);
        direct_default.default_action = TransparentAction::Direct;
        let res = evaluate_flow_detailed(
            &direct_default,
            &FlowContext {
                hostname: Some("baidu.com".to_string()),
                remote_port: 443,
                ..Default::default()
            },
        );
        assert_eq!(res.origin, RuleMatchOrigin::DefaultFallback);
        assert_eq!(res.decision, MatchDecision::Direct);
    }

    #[test]
    fn host_token_classification_and_validation() {
        assert_eq!(classify_host_token("*"), Some(HostTokenKind::Any));
        assert_eq!(
            classify_host_token("100.64.0.0/10"),
            Some(HostTokenKind::Ipv4Cidr)
        );
        assert_eq!(
            classify_host_token("2001:db8::/32"),
            Some(HostTokenKind::Ipv6Cidr)
        );
        assert_eq!(
            classify_host_token("1.1.1.1-2.2.2.2"),
            Some(HostTokenKind::IpRange)
        );
        assert_eq!(
            classify_host_token("2001:db8::1-2001:db8::ff"),
            Some(HostTokenKind::IpRange)
        );
        assert_eq!(
            classify_host_token("2.2.2.2-1.1.1.1"),
            Some(HostTokenKind::Invalid(HostTokenError::InvalidIpRange))
        );
        assert_eq!(
            classify_host_token("1.1.1.1-not-an-ip"),
            Some(HostTokenKind::Invalid(HostTokenError::InvalidIpRange))
        );
        assert_eq!(
            classify_host_token("10.0.0.1/33"),
            Some(HostTokenKind::Invalid(HostTokenError::InvalidCidr))
        );
        assert_eq!(classify_host_token("8.8.8.8"), Some(HostTokenKind::ExactIp));
        assert_eq!(
            classify_host_token("*.baidu.com"),
            Some(HostTokenKind::WildcardDomain)
        );
        assert_eq!(
            classify_host_token("my-hyphen-domain.com"),
            Some(HostTokenKind::ExactDomain)
        );
        assert_eq!(
            classify_host_token("foo?.example.com"),
            Some(HostTokenKind::Invalid(HostTokenError::UnsupportedWildcard))
        );
        assert_eq!(
            classify_host_token("foo[0].example.com"),
            Some(HostTokenKind::Invalid(HostTokenError::UnsupportedWildcard))
        );
        assert_eq!(validate_app_token("*Chrome*"), Ok(()));
        assert_eq!(
            validate_app_token("Chrome?"),
            Err(HostTokenError::UnsupportedWildcard)
        );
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

    #[test]
    fn transparent_rules_match_shared_cross_language_fixture() {
        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            mode: TransparentMode,
            app: String,
            #[serde(default)]
            verified_self: bool,
            hostname: Option<String>,
            remote_ip: Option<String>,
            expect: String,
        }
        #[derive(serde::Deserialize)]
        struct Fixture {
            proxies: Vec<TransparentProxyServer>,
            rules: Vec<TransparentRule>,
            cases: Vec<Case>,
        }

        let raw = include_str!("../../../tests/fixtures/transparent_rule_cases.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("valid transparent fixture");

        for case in fixture.cases {
            let snap = TransparentRuntimeSnapshot {
                cmd: "update_config".to_string(),
                proxy_active: true,
                mode: case.mode,
                local_http_host: "127.0.0.1".to_string(),
                local_http_port: 1087,
                default_action: TransparentAction::Proxy,
                default_proxy_id: None,
                proxies: fixture.proxies.clone(),
                host_pid: 4242,
                ss_server_host: Some("9.9.9.9".to_string()),
                ss_server_port: 8388,
                rules: fixture.rules.clone(),
                mitm: Default::default(),
                mitm_internal_token: None,
                pac_proxy_domains: Some(vec!["google.com".to_string()]),
                pac_direct_domains: Some(vec!["cn.google.com".to_string()]),
            };
            let decision = evaluate_flow(
                &snap,
                &FlowContext {
                    pid: Some(123),
                    verified_self_component: case.verified_self,
                    app_identities: vec![case.app.clone()],
                    hostname: case.hostname.clone(),
                    remote_ip: case.remote_ip.clone(),
                    remote_port: 443,
                },
            );
            let actual = match decision {
                MatchDecision::Direct => "direct",
                MatchDecision::Block => "block",
                MatchDecision::Proxy(ep) if ep.is_local_builtin => "local_proxy",
                MatchDecision::Proxy(ep) if ep.id.as_deref() == Some("corp") => "corp_proxy",
                MatchDecision::Proxy(_) => "other_proxy",
            };
            assert_eq!(actual, case.expect, "case '{}' failed", case.name);
        }
    }
}
