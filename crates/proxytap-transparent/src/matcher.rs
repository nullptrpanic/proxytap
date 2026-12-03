use std::collections::HashSet;
use std::net::IpAddr;

pub use proxytap_mitm::net_match::is_builtin_bypass_host;
use proxytap_mitm::net_match::{
    matches_apps, matches_hosts, pac_domain_should_proxy, parse_ip_range, strip_brackets,
};

use crate::model::{
    ResolvedProxyEndpoint, TransparentAction, TransparentMode, TransparentRule,
    TransparentRuntimeSnapshot,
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
/// 4. Lowest-priority default fallback rule:
///    - `Direct` / `Block` -> honored verbatim
///    - `Proxy` + `mode == Pac` -> follows unified PAC (`pac_proxy_domains` / `pac_direct_domains`)
///    - `Proxy` + `mode == Global | Manual` -> routes via default proxy server.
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

    // 4. Lowest-priority default fallback rule:
    //    When `default_action == Proxy` and `mode == Pac`, honor unified PAC routing
    //    (`pac_proxy_domains` / `pac_direct_domains`) so Transparent Proxy and System Proxy
    //    make identical Direct-vs-Proxy decisions regardless of MITM state.
    let decision = match snapshot.default_action {
        TransparentAction::Direct => MatchDecision::Direct,
        TransparentAction::Block => MatchDecision::Block,
        TransparentAction::Proxy => {
            let should_proxy = if snapshot.mode == TransparentMode::Pac {
                let proxy_set: HashSet<String> =
                    snapshot.pac_proxy_domains.iter().cloned().collect();
                let direct_set: HashSet<String> =
                    snapshot.pac_direct_domains.iter().cloned().collect();
                flow.hostname
                    .as_deref()
                    .is_some_and(|h| pac_domain_should_proxy(h, &proxy_set, &direct_set))
            } else {
                true
            };
            if !should_proxy {
                MatchDecision::Direct
            } else {
                let default_target = snapshot.resolve_proxy(None);
                if default_target.host.is_empty() || default_target.port == 0 {
                    MatchDecision::Direct
                } else {
                    MatchDecision::Proxy(default_target)
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{TransparentMode, TransparentProxyServer};
    use proxytap_mitm::net_match::{cidr_contains, pac_domain_should_proxy};
    use std::collections::HashSet;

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
                name: "Corp Proxy".to_string(),
                host: "10.9.0.1".to_string(),
                port: 8080,
                username: None,
                password: None,
            }],
            host_pid: 4242,
            ss_server_host: Some("1.2.3.4".to_string()),
            ss_server_port: 8388,
            rules: Vec::new(),
            pac_proxy_domains: Vec::new(),
            pac_direct_domains: Vec::new(),
            mitm: Default::default(),
            mitm_internal_token: None,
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
    fn default_fallback_honors_unified_pac_and_global_modes() {
        // PAC mode routes GFWList/user-rule domains via proxy and non-PAC domestic domains direct.
        let mut pac_snap = base_snapshot(TransparentMode::Pac);
        pac_snap.local_http_port = 2087;
        pac_snap.pac_proxy_domains = vec![
            "openai.com".to_string(),
            "chatgpt.com".to_string(),
            "google".to_string(),
            "google.com".to_string(),
        ];
        pac_snap.pac_direct_domains = vec!["dl.google.com".to_string()];

        let chatgpt = evaluate_flow_detailed(
            &pac_snap,
            &FlowContext {
                hostname: Some("chat.openai.com".to_string()),
                remote_port: 443,
                ..Default::default()
            },
        );
        assert_eq!(chatgpt.origin, RuleMatchOrigin::DefaultFallback);
        assert!(matches!(
            chatgpt.decision,
            MatchDecision::Proxy(ep) if ep.host == "127.0.0.1" && ep.port == 2087
        ));

        let antigravity = evaluate_flow_detailed(
            &pac_snap,
            &FlowContext {
                hostname: Some("antigravity.google".to_string()),
                remote_port: 443,
                ..Default::default()
            },
        );
        assert!(matches!(antigravity.decision, MatchDecision::Proxy(_)));

        let feishu = evaluate_flow_detailed(
            &pac_snap,
            &FlowContext {
                hostname: Some("msg16-frontier-hl.feishu.cn".to_string()),
                remote_port: 443,
                ..Default::default()
            },
        );
        assert_eq!(feishu.origin, RuleMatchOrigin::DefaultFallback);
        assert_eq!(feishu.decision, MatchDecision::Direct);

        let dl_google = evaluate_flow_detailed(
            &pac_snap,
            &FlowContext {
                hostname: Some("dl.google.com".to_string()),
                remote_port: 443,
                ..Default::default()
            },
        );
        assert_eq!(dl_google.decision, MatchDecision::Direct);

        // Global / Manual modes route unmatched flows via default proxy.
        for mode in [TransparentMode::Global, TransparentMode::Manual] {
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

        // Explicit `default_action = Direct` always stays direct even for PAC proxy domains.
        let mut direct_default = pac_snap;
        direct_default.default_action = TransparentAction::Direct;
        let res = evaluate_flow_detailed(
            &direct_default,
            &FlowContext {
                hostname: Some("chat.openai.com".to_string()),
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
        let proxy_set: HashSet<String> = fixture.proxy_domains.into_iter().collect();
        let direct_set: HashSet<String> = fixture.direct_domains.into_iter().collect();
        for case in fixture.cases {
            let actual = pac_domain_should_proxy(&case.host, &proxy_set, &direct_set);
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
            #[serde(default)]
            pac_proxy_domains: Vec<String>,
            #[serde(default)]
            pac_direct_domains: Vec<String>,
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
                pac_proxy_domains: fixture.pac_proxy_domains.clone(),
                pac_direct_domains: fixture.pac_direct_domains.clone(),
                mitm: Default::default(),
                mitm_internal_token: None,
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
