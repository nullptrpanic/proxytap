use std::borrow::Cow;
use std::net::IpAddr;

use crate::model::{
    MitmConfig, MitmRule, MitmRuleAction, UrlRewriteRule, UrlRuleAction, UrlScheme,
};
use crate::net_match::{
    is_ip_cidr_or_range_pattern, matches_apps, matches_hosts, strip_brackets, wildcard_match,
};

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

/// Information about a whole-host `*` HTTPS block rule that can drop a CONNECT tunnel immediately
/// without even dialing upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedConnectMatch {
    pub card_id: String,
    pub card_name: String,
    pub rule_id: String,
    pub rule_url: String,
}

/// Matches a full `path_and_query` (e.g., `/`, `/?tn=123`, `/api/v1/user?id=1`) against a rule's
/// `path` pattern:
/// - empty `""` or `"/"` matches exact `"/"` only (no query string)
/// - `"*"` or `"/*"` matches all paths and queries
/// - otherwise `*` matches 0 or more characters against the full `path_and_query`.
pub fn matches_url_path(pattern: &str, path_and_query: &str) -> bool {
    let req = if path_and_query.is_empty() {
        "/"
    } else {
        path_and_query
    };
    let pat = pattern.trim();
    if pat.is_empty() || pat == "/" {
        return req == "/";
    }
    if pat == "*" || pat == "/*" {
        return true;
    }
    let norm_pat = if pat.starts_with('/') {
        Cow::Borrowed(pat)
    } else {
        Cow::Owned(format!("/{pat}"))
    };
    wildcard_match(&norm_pat, req)
}

pub(crate) fn card_apps_match(rule: &MitmRule, flow: &MitmFlowContext) -> bool {
    if flow.enforce_app_filter {
        matches_apps(&rule.apps, &flow.app_identities)
    } else {
        true
    }
}

pub(crate) fn url_rule_host_matches(url_rule: &UrlRewriteRule, flow: &MitmFlowContext) -> bool {
    let trimmed = url_rule.host.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return true;
    }
    matches_hosts(
        std::slice::from_ref(&url_rule.host),
        flow.hostname.as_deref(),
        flow.remote_ip.as_deref(),
    )
}

/// Evaluates whether a connection should be TLS-decrypted by the MITM engine.
///
/// Priority order:
/// 1. Master switch (`config.enabled == false`) -> `decrypt = false`
/// 2. Silent engine-level anti-loop for ProxyTap's own process -> `decrypt = false`
/// 3. Ordered enabled user cards (top-to-bottom, first match wins):
///    - `Bypass` card: matches ANY enabled URL rule host -> `decrypt = false` (TLS passthrough)
///    - `Decrypt` card: matches ANY enabled URL rule whose scheme allows `https` (`*` or `https`)
///      and host matches -> `decrypt = true`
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
        if !rule.enabled || !card_apps_match(rule, flow) {
            continue;
        }
        let url_rules = rule.effective_url_rules();
        let matched = match rule.action {
            MitmRuleAction::Bypass => url_rules
                .iter()
                .any(|u| u.enabled && url_rule_host_matches(u, flow)),
            MitmRuleAction::Decrypt => url_rules
                .iter()
                .any(|u| u.enabled && u.scheme.matches("https") && url_rule_host_matches(u, flow)),
        };
        if matched {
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

/// Checks whether an HTTPS `CONNECT` / TLS ClientHello target hits a whole-host `*` Block rule
/// before dialing upstream. Returns `Some` when MITM is enabled and an enabled HTTPS whole-host
/// `Block` rule is reached with no earlier `Bypass`, `RETURN` (`stop_after_match`), path-specific
/// `Block`, or unresolved IP/CIDR terminal rule overriding it. Non-terminal `Rewrite` rules above
/// a whole-host `Block` fall through and are superseded by the `Block`.
pub fn evaluate_connect_host_block(
    config: &MitmConfig,
    flow: &MitmFlowContext,
    host_pid: u32,
) -> Option<BlockedConnectMatch> {
    if !config.enabled || is_self_process(flow, host_pid) {
        return None;
    }
    let unresolved_ip = flow.remote_ip.is_none();
    for rule in &config.rules {
        if !rule.enabled || !card_apps_match(rule, flow) {
            continue;
        }
        let url_rules = rule.effective_url_rules();
        if rule.action == MitmRuleAction::Bypass {
            if url_rules
                .iter()
                .any(|u| u.enabled && url_rule_host_matches(u, flow))
            {
                return None;
            }
            if unresolved_ip
                && url_rules
                    .iter()
                    .any(|u| u.enabled && is_ip_cidr_or_range_pattern(&u.host))
            {
                // Earlier Bypass rule depends on unresolved remote IP -> do not pre-block.
                return None;
            }
            continue;
        }
        for u in url_rules.iter().filter(|u| u.enabled) {
            if !u.scheme.matches("https") {
                continue;
            }
            if url_rule_host_matches(u, flow) {
                if u.action == UrlRuleAction::Block {
                    if u.is_all_paths() {
                        return Some(BlockedConnectMatch {
                            card_id: rule.id.clone(),
                            card_name: rule.name.clone(),
                            rule_id: u.id.clone(),
                            rule_url: u.formatted_url(),
                        });
                    }
                    // Path-specific Block must decrypt and evaluate per HTTP request path.
                    return None;
                }
                if u.stop_after_match {
                    // Earlier RETURN rule stops evaluation on all or some paths of this host.
                    return None;
                }
                // Non-terminal Rewrite continues to subsequent rules (which may still Block).
                continue;
            }
            if unresolved_ip && u.is_terminal() && is_ip_cidr_or_range_pattern(&u.host) {
                return None;
            }
        }
    }
    None
}

/// Checks whether a `CONNECT host:port` request can be blocked BEFORE dialing upstream:
/// - Port 443: delegates to `evaluate_connect_host_block` (HTTPS `*` whole-host Block).
/// - Port 80: checks plaintext HTTP (`http` / `*`) whole-host Block (independent of MITM toggle
///   and active even inside `Bypass` cards).
/// - Non-80/443 ports: matches ONLY when MITM is enabled and an enabled `Decrypt` card's
///   whole-host `*` Block with `UrlScheme::Any` is reached without an earlier `Bypass`/`RETURN`.
pub fn evaluate_connect_pre_dial_block(
    config: &MitmConfig,
    flow: &MitmFlowContext,
    port: u16,
    host_pid: u32,
) -> Option<BlockedConnectMatch> {
    if port == 443 {
        return evaluate_connect_host_block(config, flow, host_pid);
    }
    if is_self_process(flow, host_pid) {
        return None;
    }
    let unresolved_ip = flow.remote_ip.is_none();
    if port == 80 {
        for rule in &config.rules {
            if !rule.enabled || !card_apps_match(rule, flow) {
                continue;
            }
            for u in rule.effective_url_rules().iter().filter(|u| u.enabled) {
                if !u.scheme.matches("http") {
                    continue;
                }
                if url_rule_host_matches(u, flow) {
                    if u.action == UrlRuleAction::Block {
                        if u.is_all_paths() {
                            return Some(BlockedConnectMatch {
                                card_id: rule.id.clone(),
                                card_name: rule.name.clone(),
                                rule_id: u.id.clone(),
                                rule_url: u.formatted_url(),
                            });
                        }
                        return None;
                    }
                    if u.stop_after_match {
                        return None;
                    }
                    continue;
                }
                if unresolved_ip && u.is_terminal() && is_ip_cidr_or_range_pattern(&u.host) {
                    return None;
                }
            }
        }
        return None;
    }

    // Non-80/443 port: only pre-block if `UrlScheme::Any` whole-host Block matches under MITM.
    if !config.enabled {
        return None;
    }
    for rule in &config.rules {
        if !rule.enabled || !card_apps_match(rule, flow) {
            continue;
        }
        let url_rules = rule.effective_url_rules();
        if rule.action == MitmRuleAction::Bypass {
            if url_rules
                .iter()
                .any(|u| u.enabled && url_rule_host_matches(u, flow))
            {
                return None;
            }
            if unresolved_ip
                && url_rules
                    .iter()
                    .any(|u| u.enabled && is_ip_cidr_or_range_pattern(&u.host))
            {
                return None;
            }
            continue;
        }
        for u in url_rules.iter().filter(|u| u.enabled) {
            if url_rule_host_matches(u, flow) {
                if u.action == UrlRuleAction::Block {
                    if u.scheme == UrlScheme::Any && u.is_all_paths() {
                        return Some(BlockedConnectMatch {
                            card_id: rule.id.clone(),
                            card_name: rule.name.clone(),
                            rule_id: u.id.clone(),
                            rule_url: u.formatted_url(),
                        });
                    }
                    return None;
                }
                if u.stop_after_match {
                    return None;
                }
                continue;
            }
            if unresolved_ip && u.is_terminal() && is_ip_cidr_or_range_pattern(&u.host) {
                return None;
            }
        }
    }
    None
}

/// Returns `true` when an IP-only CONNECT flow (no hostname yet) is NOT already matched by a
/// higher-priority `Bypass` rule and could match an enabled domain-based HTTPS rule (Decrypt or
/// Block) once the TLS ClientHello SNI is peeked.
pub fn might_match_https_after_sni(
    config: &MitmConfig,
    flow: &MitmFlowContext,
    host_pid: u32,
) -> bool {
    if !config.enabled || is_self_process(flow, host_pid) {
        return false;
    }
    for rule in &config.rules {
        if !rule.enabled || !card_apps_match(rule, flow) {
            continue;
        }
        let url_rules = rule.effective_url_rules();
        match rule.action {
            MitmRuleAction::Bypass => {
                if url_rules
                    .iter()
                    .any(|u| u.enabled && url_rule_host_matches(u, flow))
                {
                    return false;
                }
            }
            MitmRuleAction::Decrypt => {
                for u in url_rules.iter().filter(|u| u.enabled) {
                    if !u.scheme.matches("https") {
                        continue;
                    }
                    if url_rule_host_matches(u, flow) {
                        return true;
                    }
                    let h = u.host.trim();
                    if !h.is_empty() && h != "*" && !is_ip_cidr_or_range_pattern(h) {
                        return true;
                    }
                }
            }
        }
    }
    false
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

pub(crate) fn is_self_process(flow: &MitmFlowContext, host_pid: u32) -> bool {
    if flow.verified_self_component {
        return true;
    }
    host_pid > 0 && flow.pid == Some(host_pid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::UrlScheme;

    #[test]
    fn mitm_config_detects_enabled_app_filters_ignoring_disabled_or_wildcard_cards() {
        let mut cfg = MitmConfig::default();
        assert!(!cfg.has_enabled_app_filters());

        cfg.rules.push(MitmRule {
            id: "r-star".to_string(),
            name: "Wildcard".to_string(),
            enabled: true,
            apps: vec!["*".to_string()],
            ..MitmRule::default()
        });
        assert!(!cfg.has_enabled_app_filters());

        cfg.rules.push(MitmRule {
            id: "r-off".to_string(),
            name: "Disabled Lark".to_string(),
            enabled: false,
            apps: vec!["Lark".to_string()],
            ..MitmRule::default()
        });
        assert!(!cfg.has_enabled_app_filters());

        cfg.rules.last_mut().unwrap().enabled = true;
        assert!(cfg.has_enabled_app_filters());
    }

    #[test]
    fn url_path_matcher_enforces_root_wildcard_and_query_rules() {
        // Empty or `/` matches ONLY exact root `/` (no query string).
        assert!(matches_url_path("", "/"));
        assert!(matches_url_path("/", "/"));
        assert!(!matches_url_path("", "/?tn=123"));
        assert!(!matches_url_path("/", "/?tn=123"));
        assert!(!matches_url_path("/", "/api"));

        // `*` or `/*` matches everything including root and query strings.
        assert!(matches_url_path("*", "/"));
        assert!(matches_url_path("*", "/?tn=123"));
        assert!(matches_url_path("*", "/v1/user?id=1"));
        assert!(matches_url_path("/*", "/v1/user?id=1"));

        // Wildcards match full `path + query`.
        assert!(matches_url_path("/track/*", "/track/beacon?evt=click"));
        assert!(matches_url_path(
            "/v1/profile?from=*",
            "/v1/profile?from=web"
        ));
        assert!(!matches_url_path("/v1/profile", "/v1/profile?from=web"));
        assert!(matches_url_path("api/*", "/api/items"));
    }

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

        // Verified self component is bypassed, while spoofed names must NEVER bypass user rules.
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
        assert!(spoofed.decrypt);

        // HTTP-only URL rule on a Decrypt card must NOT force HTTPS decryption.
        let http_only_cfg = MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "http-only".to_string(),
                name: "HTTP Only".to_string(),
                enabled: true,
                action: MitmRuleAction::Decrypt,
                url_rules: vec![UrlRewriteRule {
                    id: "u1".to_string(),
                    enabled: true,
                    scheme: UrlScheme::Http,
                    host: "plain.example.com".to_string(),
                    path: "*".to_string(),
                    action: UrlRuleAction::Rewrite,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..MitmConfig::default()
        };
        assert!(
            !evaluate_mitm_for_pac_host(&http_only_cfg, "plain.example.com"),
            "http-only URL rule should not decrypt HTTPS"
        );

        // Legacy rules (hosts without url_rules) continue matching seamlessly.
        let legacy_cfg = MitmConfig {
            enabled: true,
            rules: vec![
                MitmRule {
                    id: "r1".to_string(),
                    name: "Skip apple".to_string(),
                    enabled: true,
                    apps: vec!["*".to_string()],
                    hosts: vec!["*.apple.com".to_string()],
                    action: MitmRuleAction::Bypass,
                    ..Default::default()
                },
                MitmRule {
                    id: "r2".to_string(),
                    name: "Decrypt baidu & range".to_string(),
                    enabled: true,
                    apps: vec!["*Chrome*".to_string()],
                    hosts: vec!["*.baidu.com".to_string(), "1.1.1.1-2.2.2.2".to_string()],
                    action: MitmRuleAction::Decrypt,
                    ..Default::default()
                },
            ],
            ..MitmConfig::default()
        };
        assert!(evaluate_mitm_for_pac_host(&legacy_cfg, "www.baidu.com"));
        assert!(evaluate_mitm_for_pac_host(&legacy_cfg, "1.2.3.4"));
        assert!(!evaluate_mitm_for_pac_host(&legacy_cfg, "baidu.com"));
        assert!(!evaluate_mitm_for_pac_host(&legacy_cfg, "www.apple.com"));

        // App-aware mode enforces app filter; unmatched falls back to NoMatch.
        let safari = evaluate_mitm(
            &legacy_cfg,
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
            &legacy_cfg,
            &MitmFlowContext {
                app_identities: vec!["Google Chrome".to_string()],
                hostname: Some("www.baidu.com".to_string()),
                enforce_app_filter: true,
                ..Default::default()
            },
            0,
        );
        assert!(chrome.decrypt);

        // Whole-host `*` block vs path-specific block at CONNECT layer.
        let block_cfg = MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "blk".to_string(),
                name: "Blocks".to_string(),
                enabled: true,
                action: MitmRuleAction::Decrypt,
                url_rules: vec![
                    UrlRewriteRule {
                        id: "b1".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Any,
                        host: "ads.example.com".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Block,
                        ..Default::default()
                    },
                    UrlRewriteRule {
                        id: "b2".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Https,
                        host: "www.example.com".to_string(),
                        path: "/track/*".to_string(),
                        action: UrlRuleAction::Block,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..MitmConfig::default()
        };
        let ads_flow = MitmFlowContext {
            hostname: Some("ads.example.com".to_string()),
            ..Default::default()
        };
        assert!(evaluate_connect_host_block(&block_cfg, &ads_flow, 0).is_some());
        assert!(evaluate_connect_pre_dial_block(&block_cfg, &ads_flow, 8443, 0).is_some());
        let partial_flow = MitmFlowContext {
            hostname: Some("www.example.com".to_string()),
            ..Default::default()
        };
        assert!(evaluate_connect_host_block(&block_cfg, &partial_flow, 0).is_none());

        // Case-sensitive path & query matching (RFC 3986).
        assert!(matches_url_path("/Report?id=A", "/Report?id=A"));
        assert!(!matches_url_path("/report?id=a", "/Report?id=A"));
        assert!(!matches_url_path("/Report?id=a", "/Report?id=A"));
        assert!(matches_url_path("/Report?id=*", "/Report?id=A"));

        // IP CONNECT with domain-only Block rule still triggers SNI peek unless earlier Bypass matches IP.
        let ip_only_flow = MitmFlowContext {
            remote_ip: Some("1.2.3.4".to_string()),
            ..Default::default()
        };
        assert!(might_match_https_after_sni(&block_cfg, &ip_only_flow, 0));

        let bypass_ip_cfg = MitmConfig {
            enabled: true,
            rules: vec![
                MitmRule {
                    id: "bp-ip".to_string(),
                    name: "Bypass IP".to_string(),
                    enabled: true,
                    action: MitmRuleAction::Bypass,
                    url_rules: vec![UrlRewriteRule {
                        id: "bp1".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Http,
                        host: "1.2.3.0/24".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                block_cfg.rules[0].clone(),
            ],
            ..MitmConfig::default()
        };
        assert!(!might_match_https_after_sni(
            &bypass_ip_cfg,
            &ip_only_flow,
            0
        ));
    }
}
