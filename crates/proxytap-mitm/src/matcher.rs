use std::net::IpAddr;

use crate::model::{MitmConfig, MitmRule, MitmRuleAction};
use crate::net_match::{matches_apps, matches_hosts, strip_brackets};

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
