use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{MitmConfig, MitmRule, MitmRuleAction};

#[derive(Debug, Clone, Default)]
pub struct MitmFlowContext {
    pub pid: Option<u32>,
    /// True ONLY when the caller cryptographically verified the peer as an authentic ProxyTap
    /// component (exact bundle ID + Apple Developer Team ID). Never inferred from `app_identities`.
    pub verified_self_component: bool,
    pub app_identities: Vec<String>,
    pub hostname: Option<String>,
    pub remote_ip: Option<String>,
    /// True when process identity is available (e.g. Transparent Proxy).
    /// False when evaluated in host-only contexts (e.g. PAC / plain System Proxy),
    /// in which case app filters are ignored.
    pub enforce_app_filter: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MitmMatchOrigin {
    Disabled,
    SelfProcess,
    CustomRule {
        index: usize,
        id: String,
        name: String,
    },
    NoMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitmMatchResult {
    pub origin: MitmMatchOrigin,
    pub decrypt: bool,
}

/// Evaluates whether a connection should be TLS-decrypted by the MITM engine.
///
/// Priority order:
/// 1. Master switch (`config.enabled == false`) -> `decrypt = false`
/// 2. Silent engine-level anti-loop for ProxyTap's own process -> `decrypt = false`
///    (Note: `127.0.0.1` / `localhost` are NOT hard-blocked so local HTTPS dev servers can be decrypted.)
/// 3. Ordered enabled user MITM rules (top-to-bottom, first match wins)
/// 4. Unmatched fallback -> `decrypt = false` (safe pass-through).
pub fn evaluate_mitm(
    config: &MitmConfig,
    flow: &MitmFlowContext,
    host_pid: u32,
) -> MitmMatchResult {
    if !config.enabled {
        return MitmMatchResult {
            origin: MitmMatchOrigin::Disabled,
            decrypt: false,
        };
    }

    if is_self_process(flow, host_pid) {
        return MitmMatchResult {
            origin: MitmMatchOrigin::SelfProcess,
            decrypt: false,
        };
    }

    for (index, rule) in config.rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        if rule_matches(rule, flow) {
            return MitmMatchResult {
                origin: MitmMatchOrigin::CustomRule {
                    index,
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                },
                decrypt: rule.action == MitmRuleAction::Decrypt,
            };
        }
    }

    MitmMatchResult {
        origin: MitmMatchOrigin::NoMatch,
        decrypt: false,
    }
}

/// Convenience helper for PAC / System Proxy mode (host-only, no app identity available).
pub fn evaluate_mitm_for_pac_host(config: &MitmConfig, host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let stripped = strip_brackets(trimmed);
    let (hostname, remote_ip) = if stripped.parse::<IpAddr>().is_ok() {
        (None, Some(stripped.to_string()))
    } else {
        (Some(trimmed.to_string()), None)
    };
    evaluate_mitm(
        config,
        &MitmFlowContext {
            pid: None,
            verified_self_component: false,
            app_identities: Vec::new(),
            hostname,
            remote_ip,
            enforce_app_filter: false,
        },
        0,
    )
    .decrypt
}

pub(crate) fn rule_matches(rule: &MitmRule, flow: &MitmFlowContext) -> bool {
    let app_ok = if flow.enforce_app_filter {
        matches_apps(&rule.apps, &flow.app_identities)
    } else {
        true
    };
    app_ok
        && matches_hosts(
            &rule.hosts,
            flow.hostname.as_deref(),
            flow.remote_ip.as_deref(),
        )
}

pub(crate) fn is_self_process(flow: &MitmFlowContext, host_pid: u32) -> bool {
    if flow.verified_self_component {
        return true;
    }
    host_pid > 0 && flow.pid == Some(host_pid)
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

pub(crate) fn strip_brackets(raw: &str) -> &str {
    raw.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = strip_brackets(trimmed);
    let without_scope = stripped.split('%').next().unwrap_or(stripped);
    without_scope.trim_end_matches('.').to_ascii_lowercase()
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

    #[test]
    fn flat_mitm_rules_support_default_all_loopback_wildcard_ip_range_and_app_filter() {
        let default_cfg = MitmConfig {
            enabled: true,
            ..MitmConfig::default()
        };

        // Default starter rules: skip Apple pinning hosts, decrypt everything else including loopback.
        assert!(!evaluate_mitm_for_pac_host(&default_cfg, "id.apple.com"));
        assert!(!evaluate_mitm_for_pac_host(&default_cfg, "www.icloud.com"));
        assert!(evaluate_mitm_for_pac_host(&default_cfg, "www.google.com"));
        assert!(evaluate_mitm_for_pac_host(&default_cfg, "127.0.0.1"));
        assert!(evaluate_mitm_for_pac_host(&default_cfg, "localhost"));

        // ProxyTap's own process is silently bypassed to avoid self-loops.
        let self_flow = evaluate_mitm(
            &default_cfg,
            &MitmFlowContext {
                pid: Some(4242),
                hostname: Some("www.google.com".to_string()),
                enforce_app_filter: true,
                ..Default::default()
            },
            4242,
        );
        assert!(!self_flow.decrypt);
        assert_eq!(self_flow.origin, MitmMatchOrigin::SelfProcess);

        // Verified self component is bypassed, while spoofed names / unverified bundle IDs in
        // `app_identities` must NEVER bypass user MITM rules!
        let verified_self = evaluate_mitm(
            &default_cfg,
            &MitmFlowContext {
                verified_self_component: true,
                hostname: Some("www.google.com".to_string()),
                enforce_app_filter: true,
                ..Default::default()
            },
            0,
        );
        assert!(!verified_self.decrypt);
        assert_eq!(verified_self.origin, MitmMatchOrigin::SelfProcess);

        let spoofed = evaluate_mitm(
            &default_cfg,
            &MitmFlowContext {
                app_identities: vec![
                    "proxytap-app".to_string(),
                    "com.nullptrpanic.proxytap".to_string(),
                    "com.nullptrpanic.proxytap.evil".to_string(),
                ],
                hostname: Some("www.google.com".to_string()),
                enforce_app_filter: true,
                ..Default::default()
            },
            0,
        );
        assert!(
            spoofed.decrypt,
            "spoofed plain names or unverified bundle IDs must NOT bypass MITM rules"
        );

        // Custom ordered rules with app filter and IP range.
        let cfg = MitmConfig {
            enabled: true,
            rules: vec![
                MitmRule {
                    id: "r1".to_string(),
                    name: "Skip apple".to_string(),
                    enabled: true,
                    apps: vec!["*".to_string()],
                    hosts: vec!["*.apple.com".to_string()],
                    action: MitmRuleAction::Bypass,
                    header_rewrites: Vec::new(),
                },
                MitmRule {
                    id: "r2".to_string(),
                    name: "Decrypt baidu & range".to_string(),
                    enabled: true,
                    apps: vec!["*Chrome*".to_string()],
                    hosts: vec!["*.baidu.com".to_string(), "1.1.1.1-2.2.2.2".to_string()],
                    action: MitmRuleAction::Decrypt,
                    header_rewrites: Vec::new(),
                },
            ],
            ..MitmConfig::default()
        };

        // Host-only mode ignores app filters and matches *.baidu.com + IP range.
        assert!(evaluate_mitm_for_pac_host(&cfg, "www.baidu.com"));
        assert!(evaluate_mitm_for_pac_host(&cfg, "1.2.3.4"));
        assert!(!evaluate_mitm_for_pac_host(&cfg, "baidu.com"));
        assert!(!evaluate_mitm_for_pac_host(&cfg, "www.apple.com"));

        // App-aware mode enforces app filter; unmatched falls back to NoMatch (pass-through).
        let safari = evaluate_mitm(
            &cfg,
            &MitmFlowContext {
                app_identities: vec!["Safari".to_string()],
                hostname: Some("www.baidu.com".to_string()),
                enforce_app_filter: true,
                ..Default::default()
            },
            0,
        );
        assert!(!safari.decrypt);
        assert_eq!(safari.origin, MitmMatchOrigin::NoMatch);

        let chrome = evaluate_mitm(
            &cfg,
            &MitmFlowContext {
                app_identities: vec!["Google Chrome".to_string()],
                hostname: Some("www.baidu.com".to_string()),
                enforce_app_filter: true,
                ..Default::default()
            },
            0,
        );
        assert!(chrome.decrypt);

        // Deleting all rules safely defaults to pass-through.
        let empty = MitmConfig {
            enabled: true,
            rules: Vec::new(),
            ..MitmConfig::default()
        };
        assert!(!evaluate_mitm_for_pac_host(&empty, "www.google.com"));
    }
}
