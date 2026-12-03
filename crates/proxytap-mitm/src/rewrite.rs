use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::json_rewrite::JsonBodyRewriteAction;
use crate::matcher::{
    MitmFlowContext, card_apps_match, is_self_process, matches_url_path, url_rule_host_matches,
};
use crate::model::{MitmConfig, MitmRuleAction, UrlRuleAction};
use crate::net_match::{is_ip_cidr_or_range_pattern, strip_brackets};

/// Target HTTP message direction for a header rewrite action.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HeaderRewriteTarget {
    #[default]
    Request,
    Response,
}

/// Operation applied to matching HTTP headers (ModHeader-style).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HeaderRewriteOp {
    /// Insert if absent; replace all existing same-name headers if present.
    #[default]
    Set,
    /// Replace all existing same-name headers ONLY if present; do nothing if absent.
    #[serde(alias = "modify")]
    Replace,
    /// Keep existing headers and append an additional header line.
    Append,
    /// Remove all headers matching the name (case-insensitive).
    Remove,
}

/// A single ModHeader-style header mutation inside a `MitmRule`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HeaderRewriteAction {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub target: HeaderRewriteTarget,
    #[serde(default)]
    pub op: HeaderRewriteOp,
    pub name: String,
    #[serde(default)]
    pub value: String,
}

impl HeaderRewriteAction {
    /// Returns true if this action is enabled and passes all syntax and safety checks.
    pub fn is_active_and_valid(&self) -> bool {
        self.enabled && validate_header_action(self).is_ok()
    }
}

/// Validation failure for a `HeaderRewriteAction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderValidationError {
    EmptyName,
    InvalidName(String),
    ForbiddenName(String),
    InvalidValue(String),
    /// `Host` cannot be appended/removed and requires a valid non-empty RFC 3986 authority.
    InvalidHostRewrite,
}

/// Transport/hop-by-hop headers whose modification would corrupt HTTP/1.1 or HTTP/2 framing.
const FORBIDDEN_HEADER_NAMES: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "te",
    "trailer",
];

/// Returns true if `name` is empty, an HTTP/2 pseudo-header (`:...`), or a protected framing header.
pub fn is_forbidden_header_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        return true;
    }
    FORBIDDEN_HEADER_NAMES
        .iter()
        .any(|forbidden| trimmed.eq_ignore_ascii_case(forbidden))
}

/// RFC 9110 §5.6.2 HTTP field-name token validation (`1*tchar`).
pub fn is_valid_header_name_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Validates a header value for HTTP/1.1 & HTTP/2 wire safety (rejecting CR, LF, NUL, and control chars).
pub fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Validates a `Host` / HTTP/2 `:authority` value: non-empty RFC 3986 `host[:port]` with no whitespace.
fn is_valid_host_authority_value(value: &str) -> bool {
    if value.is_empty() || value != value.trim() {
        return false;
    }
    if value
        .bytes()
        .any(|b| b.is_ascii_whitespace() || !(0x21..0x7f).contains(&b))
    {
        return false;
    }
    if let Some(rest) = value.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok_and(|port| port > 0));
    }
    let (host, port_opt) = match value.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (value, None),
    };
    if host.is_empty() || host.contains('/') || host.contains('@') || host.contains('?') {
        return false;
    }
    if let Some(p) = port_opt
        && (p.is_empty() || !p.parse::<u16>().is_ok_and(|port| port > 0))
    {
        return false;
    }
    host.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'%'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            )
    })
}

/// Validates a single `HeaderRewriteAction` for UI save checks and defensive core enforcement.
pub fn validate_header_action(action: &HeaderRewriteAction) -> Result<(), HeaderValidationError> {
    let trimmed_name = action.name.trim();
    if trimmed_name.is_empty() {
        return Err(HeaderValidationError::EmptyName);
    }
    if is_forbidden_header_name(trimmed_name) {
        return Err(HeaderValidationError::ForbiddenName(
            trimmed_name.to_string(),
        ));
    }
    if !is_valid_header_name_token(trimmed_name) {
        return Err(HeaderValidationError::InvalidName(trimmed_name.to_string()));
    }
    if trimmed_name.eq_ignore_ascii_case("host") {
        if matches!(action.op, HeaderRewriteOp::Append | HeaderRewriteOp::Remove) {
            return Err(HeaderValidationError::InvalidHostRewrite);
        }
        if !is_valid_host_authority_value(&action.value) {
            return Err(HeaderValidationError::InvalidHostRewrite);
        }
        return Ok(());
    }
    if action.op != HeaderRewriteOp::Remove && !is_valid_header_value(&action.value) {
        return Err(HeaderValidationError::InvalidValue(
            trimmed_name.to_string(),
        ));
    }
    Ok(())
}

/// Unified policy plan evaluated for a single HTTP/HTTPS request (Block OR accumulated Header + JSON rewrites).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpRequestPolicy {
    pub matched_rule_index: Option<usize>,
    pub matched_rule_id: Option<String>,
    pub matched_rule_name: Option<String>,
    pub matched_url_rule_id: Option<String>,
    pub matched_url_rule_pattern: Option<String>,
    /// True when a matching `Block` URL rule terminated evaluation (drop immediately; all rewrites ignored).
    pub blocked: bool,
    /// True when a matching `Rewrite` URL rule with `stop_after_match = true` (`RETURN`) stopped evaluation early.
    pub stopped_early: bool,
    pub request_ops: Vec<HeaderRewriteAction>,
    pub response_ops: Vec<HeaderRewriteAction>,
    pub request_json_ops: Vec<JsonBodyRewriteAction>,
    pub response_json_ops: Vec<JsonBodyRewriteAction>,
}

impl HttpRequestPolicy {
    pub fn is_empty(&self) -> bool {
        !self.blocked
            && self.request_ops.is_empty()
            && self.response_ops.is_empty()
            && self.request_json_ops.is_empty()
            && self.response_json_ops.is_empty()
    }

    pub fn has_request_json_rewrites(&self) -> bool {
        !self.blocked && !self.request_json_ops.is_empty()
    }

    pub fn has_response_json_rewrites(&self) -> bool {
        !self.blocked && !self.response_json_ops.is_empty()
    }
}

/// Legacy type alias kept for callers expecting `HeaderRewritePlan`.
pub type HeaderRewritePlan = HttpRequestPolicy;

/// Evaluates which URL rule policy (Block or accumulated Header + JSON Body rewrites) applies to
/// an HTTP/HTTPS request (cards top-to-bottom, URL rules inside each card top-to-bottom):
///
/// - `Block`: terminal — discards any earlier accumulated rewrites and drops immediately.
/// - `Rewrite` (`stop_after_match == false`): accumulates Header & JSON Body rewrites in order
///   and continues evaluating subsequent matching URL rules and lower enabled cards.
/// - `Rewrite` (`stop_after_match == true`, i.e. `RETURN`): applies this rule's rewrites (if any)
///   and terminates evaluation immediately so no lower rules or cards execute.
/// - For `https://`: a `Bypass` card matching the host terminates evaluation immediately (leaving
///   any higher-priority `Decrypt` rewrites intact and preventing lower cards from executing).
/// - For `http://`: `Bypass` cards STILL evaluate their enabled `http` / `*` URL rules, enabling
///   plaintext HTTP rewrites, `RETURN`, and blocks even while HTTPS is skipped or MITM is off.
pub fn evaluate_request_policy(
    config: &MitmConfig,
    flow: &MitmFlowContext,
    scheme: &str,
    path_and_query: &str,
    host_pid: u32,
) -> HttpRequestPolicy {
    evaluate_request_policy_pre_resolve(config, flow, scheme, path_and_query, host_pid).0
}

/// Evaluates an HTTP/HTTPS request policy AND indicates (`needs_ip_resolution == true`) when
/// `flow.remote_ip` is currently `None` while at least one unreached/skipped enabled rule matching
/// `(apps, scheme, path)` depends on an IP/CIDR/IP-range pattern before evaluation terminates.
pub fn evaluate_request_policy_pre_resolve(
    config: &MitmConfig,
    flow: &MitmFlowContext,
    scheme: &str,
    path_and_query: &str,
    host_pid: u32,
) -> (HttpRequestPolicy, bool) {
    if is_self_process(flow, host_pid) {
        return (HttpRequestPolicy::default(), false);
    }
    let is_https = scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss");
    if is_https && !config.enabled {
        return (HttpRequestPolicy::default(), false);
    }
    let unresolved_ip = flow.remote_ip.is_none();
    let mut saw_unresolved_ip_rule = false;

    let mut acc = HttpRequestPolicy::default();
    let mut matched_card_names: Vec<String> = Vec::new();
    let mut matched_url_patterns: Vec<String> = Vec::new();

    'cards: for (index, rule) in config.rules.iter().enumerate() {
        if !rule.enabled || !card_apps_match(rule, flow) {
            continue;
        }
        let url_rules = rule.effective_url_rules();
        if is_https && rule.action == MitmRuleAction::Bypass {
            if url_rules
                .iter()
                .any(|u| u.enabled && url_rule_host_matches(u, flow))
            {
                break 'cards;
            }
            if unresolved_ip
                && url_rules
                    .iter()
                    .any(|u| u.enabled && is_ip_cidr_or_range_pattern(&u.host))
            {
                saw_unresolved_ip_rule = true;
            }
            continue;
        }

        for url_rule in url_rules.iter() {
            if !url_rule.enabled {
                continue;
            }
            if !url_rule.scheme.matches(scheme) || !matches_url_path(&url_rule.path, path_and_query)
            {
                continue;
            }
            if !url_rule_host_matches(url_rule, flow) {
                if unresolved_ip && is_ip_cidr_or_range_pattern(&url_rule.host) {
                    saw_unresolved_ip_rule = true;
                }
                continue;
            }

            if url_rule.action == UrlRuleAction::Block {
                return (
                    HttpRequestPolicy {
                        matched_rule_index: Some(index),
                        matched_rule_id: Some(rule.id.clone()),
                        matched_rule_name: Some(rule.name.clone()),
                        matched_url_rule_id: Some(url_rule.id.clone()),
                        matched_url_rule_pattern: Some(url_rule.formatted_url()),
                        blocked: true,
                        ..HttpRequestPolicy::default()
                    },
                    saw_unresolved_ip_rule,
                );
            }

            let mut added_any = false;
            for action in &url_rule.header_rewrites {
                if !action.is_active_and_valid() {
                    continue;
                }
                let normalized = HeaderRewriteAction {
                    id: action.id.clone(),
                    enabled: true,
                    target: action.target,
                    op: action.op,
                    name: action.name.trim().to_string(),
                    value: action.value.clone(),
                };
                match normalized.target {
                    HeaderRewriteTarget::Request => acc.request_ops.push(normalized),
                    HeaderRewriteTarget::Response => acc.response_ops.push(normalized),
                }
                added_any = true;
            }

            for action in &url_rule.json_rewrites {
                if !action.is_active_and_valid() {
                    continue;
                }
                let normalized = JsonBodyRewriteAction {
                    id: action.id.clone(),
                    enabled: true,
                    target: action.target,
                    op: action.op,
                    path: action.path.trim().to_string(),
                    value: action.value.clone(),
                };
                match normalized.target {
                    HeaderRewriteTarget::Request => acc.request_json_ops.push(normalized),
                    HeaderRewriteTarget::Response => acc.response_json_ops.push(normalized),
                }
                added_any = true;
            }

            if added_any || url_rule.stop_after_match {
                if acc.matched_rule_index.is_none() {
                    acc.matched_rule_index = Some(index);
                    acc.matched_rule_id = Some(rule.id.clone());
                    acc.matched_url_rule_id = Some(url_rule.id.clone());
                }
                if added_any {
                    if !rule.name.is_empty() && !matched_card_names.contains(&rule.name) {
                        matched_card_names.push(rule.name.clone());
                    }
                    let pat = url_rule.formatted_url();
                    if !matched_url_patterns.contains(&pat) {
                        matched_url_patterns.push(pat);
                    }
                }
            }

            if url_rule.stop_after_match {
                acc.stopped_early = true;
                if matched_card_names.is_empty() && !rule.name.is_empty() {
                    matched_card_names.push(rule.name.clone());
                }
                if matched_url_patterns.is_empty() {
                    matched_url_patterns.push(url_rule.formatted_url());
                }
                break 'cards;
            }
        }
    }

    if !matched_card_names.is_empty() {
        acc.matched_rule_name = Some(matched_card_names.join(" + "));
    }
    if !matched_url_patterns.is_empty() {
        acc.matched_url_rule_pattern = Some(matched_url_patterns.join(" + "));
    }

    (acc, saw_unresolved_ip_rule)
}

/// Legacy host-only rewrite evaluation wrapper (defaults to `http` + `/`).
pub fn evaluate_header_rewrite(
    config: &MitmConfig,
    flow: &MitmFlowContext,
    host_pid: u32,
) -> HeaderRewritePlan {
    evaluate_request_policy(config, flow, "http", "/", host_pid)
}

/// Host-only helper for PAC generation / testing: returns true when plaintext `http://` traffic
/// to `host` matches an enabled card/URL rule with at least one active HTTP block or rewrite.
pub fn evaluate_pac_http_rewrite_host(config: &MitmConfig, host: &str) -> bool {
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
    let flow = MitmFlowContext {
        pid: None,
        verified_self_component: false,
        app_identities: Vec::new(),
        hostname,
        remote_ip,
        enforce_app_filter: false,
    };
    for rule in config.rules.iter().filter(|r| r.enabled) {
        for u in rule.effective_url_rules().iter().filter(|u| u.enabled) {
            if !u.scheme.matches("http") || !url_rule_host_matches(u, &flow) {
                continue;
            }
            if u.has_enabled_active_action() {
                return true;
            }
            if u.is_all_paths() && u.stop_after_match {
                return false;
            }
        }
    }
    false
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{MitmRule, MitmRuleAction};

    fn sample_action(
        id: &str,
        target: HeaderRewriteTarget,
        op: HeaderRewriteOp,
        name: &str,
        value: &str,
    ) -> HeaderRewriteAction {
        HeaderRewriteAction {
            id: id.to_string(),
            enabled: true,
            target,
            op,
            name: name.to_string(),
            value: value.to_string(),
        }
    }

    #[test]
    fn forbidden_headers_and_control_chars_are_rejected() {
        for bad in [
            "",
            ":authority",
            ":path",
            "Content-Length",
            "content-length",
            "Transfer-Encoding",
            "Connection",
            "Keep-Alive",
            "Proxy-Connection",
            "Upgrade",
            "TE",
            "Trailer",
        ] {
            assert!(is_forbidden_header_name(bad), "should forbid {bad:?}");
            let act = sample_action(
                "a1",
                HeaderRewriteTarget::Request,
                HeaderRewriteOp::Set,
                bad,
                "1",
            );
            assert!(validate_header_action(&act).is_err());
        }

        let bad_name = sample_action(
            "a2",
            HeaderRewriteTarget::Request,
            HeaderRewriteOp::Set,
            "Bad Header Name",
            "1",
        );
        assert!(matches!(
            validate_header_action(&bad_name),
            Err(HeaderValidationError::InvalidName(_))
        ));

        for bad_val in ["a\r\nb", "a\nb", "a\0b", "bad\x7fval"] {
            let act = sample_action(
                "a3",
                HeaderRewriteTarget::Request,
                HeaderRewriteOp::Set,
                "X-Test",
                bad_val,
            );
            assert!(
                matches!(
                    validate_header_action(&act),
                    Err(HeaderValidationError::InvalidValue(_))
                ),
                "should reject value {bad_val:?}"
            );
        }

        // Remove ignores value field even if leftover text existed.
        let rm = sample_action(
            "a4",
            HeaderRewriteTarget::Response,
            HeaderRewriteOp::Remove,
            "Content-Security-Policy",
            "ignored\r\n",
        );
        assert!(validate_header_action(&rm).is_ok());

        // Valid custom header with UTF-8 / tab / case-sensitive value passes.
        let ok = sample_action(
            "a5",
            HeaderRewriteTarget::Request,
            HeaderRewriteOp::Append,
            "X-Debug-Env",
            "Staging-Canary\t1",
        );
        assert!(validate_header_action(&ok).is_ok());

        // Replace op validates value safety and round-trips via serde.
        let rep = sample_action(
            "a6",
            HeaderRewriteTarget::Request,
            HeaderRewriteOp::Replace,
            "x-lgw-os-type",
            "0",
        );
        assert!(validate_header_action(&rep).is_ok());
        let json = serde_json::to_string(&rep).expect("serialize replace");
        assert!(json.contains("\"op\":\"replace\""));
        let decoded: HeaderRewriteAction = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded.op, HeaderRewriteOp::Replace);

        let bad_rep = sample_action(
            "a7",
            HeaderRewriteTarget::Request,
            HeaderRewriteOp::Replace,
            "x-lgw-os-type",
            "0\r\nEvil: 1",
        );
        assert!(matches!(
            validate_header_action(&bad_rep),
            Err(HeaderValidationError::InvalidValue(_))
        ));
    }

    #[test]
    fn first_match_wins_and_rewrites_http_even_when_mitm_is_off() {
        let cfg = MitmConfig {
            enabled: false, // MITM OFF!
            rules: vec![
                MitmRule {
                    id: "r1".to_string(),
                    name: "Apple skip".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    hosts: vec!["*.apple.com".to_string()],
                    action: MitmRuleAction::Bypass,
                    header_rewrites: Vec::new(),
                    ..Default::default()
                },
                MitmRule {
                    id: "r2".to_string(),
                    name: "Lark debug".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    hosts: vec!["*.larkoffice.com".to_string()],
                    action: MitmRuleAction::Decrypt,
                    header_rewrites: vec![
                        sample_action(
                            "a1",
                            HeaderRewriteTarget::Request,
                            HeaderRewriteOp::Set,
                            "X-Debug",
                            "Canary",
                        ),
                        sample_action(
                            "a2",
                            HeaderRewriteTarget::Response,
                            HeaderRewriteOp::Append,
                            "Set-Cookie",
                            "dbg=1; Path=/",
                        ),
                        HeaderRewriteAction {
                            id: "a3".to_string(),
                            enabled: false,
                            target: HeaderRewriteTarget::Request,
                            op: HeaderRewriteOp::Remove,
                            name: "X-Disabled".to_string(),
                            value: String::new(),
                        },
                    ],
                    ..Default::default()
                },
                MitmRule {
                    id: "r3".to_string(),
                    name: "All".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    hosts: vec!["*".to_string()],
                    action: MitmRuleAction::Decrypt,
                    header_rewrites: vec![sample_action(
                        "a4",
                        HeaderRewriteTarget::Request,
                        HeaderRewriteOp::Set,
                        "X-Global",
                        "1",
                    )],
                    ..Default::default()
                },
            ],
            ..MitmConfig::default()
        };

        // Apple hits r1 (Bypass -> stop_after_match=true) and does NOT fall through to r3 (*).
        assert!(!evaluate_pac_http_rewrite_host(&cfg, "id.apple.com"));

        // Lark hits r2 even though MITM is disabled, and accumulates r3 (*) below it!
        let lark_plan = evaluate_header_rewrite(
            &cfg,
            &MitmFlowContext {
                hostname: Some("open.larkoffice.com".to_string()),
                ..Default::default()
            },
            0,
        );
        assert_eq!(lark_plan.matched_rule_id.as_deref(), Some("r2"));
        assert_eq!(lark_plan.request_ops.len(), 2);
        assert_eq!(lark_plan.request_ops[0].name, "X-Debug");
        assert_eq!(lark_plan.request_ops[0].value, "Canary");
        assert_eq!(lark_plan.request_ops[1].name, "X-Global");
        assert_eq!(lark_plan.request_ops[1].value, "1");
        assert_eq!(lark_plan.response_ops.len(), 1);
        assert_eq!(lark_plan.response_ops[0].op, HeaderRewriteOp::Append);

        // Other domains hit r3 (*).
        assert!(evaluate_pac_http_rewrite_host(&cfg, "example.org"));

        // Self process is still excluded to prevent proxy loops.
        let self_plan = evaluate_header_rewrite(
            &cfg,
            &MitmFlowContext {
                pid: Some(999),
                hostname: Some("open.larkoffice.com".to_string()),
                enforce_app_filter: true,
                ..Default::default()
            },
            999,
        );
        assert!(self_plan.is_empty());
    }

    #[test]
    fn old_mitm_rule_json_without_header_rewrites_deserializes_cleanly() {
        let legacy_json = r#"{
            "id": "r1",
            "name": "Legacy",
            "enabled": true,
            "apps": [],
            "hosts": ["*.example.com"],
            "action": "decrypt"
        }"#;
        let parsed: MitmRule = serde_json::from_str(legacy_json).expect("parse legacy rule");
        assert!(parsed.header_rewrites.is_empty());
        assert!(!parsed.has_enabled_header_rewrites());
    }

    #[test]
    fn host_header_rewrite_requires_valid_authority_and_forbids_append_or_remove() {
        for op in [HeaderRewriteOp::Append, HeaderRewriteOp::Remove] {
            let act = sample_action("h1", HeaderRewriteTarget::Request, op, "Host", "a.com");
            assert!(
                matches!(
                    validate_header_action(&act),
                    Err(HeaderValidationError::InvalidHostRewrite)
                ),
                "Host with {op:?} must be rejected"
            );
        }

        for bad_host in [
            "",
            "   ",
            "a.com/path",
            "bad host",
            "a.com:99999",
            "a.com:0",
            "[::1",
        ] {
            let act = sample_action(
                "h2",
                HeaderRewriteTarget::Request,
                HeaderRewriteOp::Set,
                "Host",
                bad_host,
            );
            assert!(
                matches!(
                    validate_header_action(&act),
                    Err(HeaderValidationError::InvalidHostRewrite)
                ),
                "invalid Host authority {bad_host:?} must be rejected"
            );
        }

        for ok_host in [
            "api.example.com",
            "api.example.com:8443",
            "127.0.0.1:8080",
            "[::1]:8080",
        ] {
            let act = sample_action(
                "h3",
                HeaderRewriteTarget::Request,
                HeaderRewriteOp::Replace,
                "Host",
                ok_host,
            );
            assert!(
                validate_header_action(&act).is_ok(),
                "valid Host authority {ok_host:?} must pass"
            );
        }
    }

    #[test]
    fn url_policy_evaluates_scheme_path_query_block_json_and_bypass_http_semantics() {
        use crate::json_rewrite::{JsonBodyRewriteAction, JsonRewriteOp};
        use crate::model::{UrlRewriteRule, UrlRuleAction, UrlScheme};

        let cfg = MitmConfig {
            enabled: true,
            rules: vec![
                MitmRule {
                    id: "c1".to_string(),
                    name: "Baidu Suite".to_string(),
                    enabled: true,
                    action: MitmRuleAction::Decrypt,
                    url_rules: vec![
                        UrlRewriteRule {
                            id: "u-block".to_string(),
                            enabled: true,
                            scheme: UrlScheme::Any,
                            host: "*.baidu.com".to_string(),
                            path: "/track/*".to_string(),
                            action: UrlRuleAction::Block,
                            stop_after_match: false,
                            // Residual rewrite ops must be ignored when action == Block
                            header_rewrites: vec![sample_action(
                                "h-ignored",
                                HeaderRewriteTarget::Request,
                                HeaderRewriteOp::Set,
                                "X-Ignored",
                                "1",
                            )],
                            json_rewrites: vec![JsonBodyRewriteAction {
                                id: "j-ignored".to_string(),
                                enabled: true,
                                target: HeaderRewriteTarget::Response,
                                op: JsonRewriteOp::Edit,
                                path: "ok".to_string(),
                                value: "false".to_string(),
                            }],
                        },
                        UrlRewriteRule {
                            id: "u-api".to_string(),
                            enabled: true,
                            scheme: UrlScheme::Https,
                            host: "api.baidu.com".to_string(),
                            path: "/v1/*".to_string(),
                            action: UrlRuleAction::Rewrite,
                            stop_after_match: false,
                            header_rewrites: vec![sample_action(
                                "h1",
                                HeaderRewriteTarget::Request,
                                HeaderRewriteOp::Set,
                                "X-Env",
                                "canary",
                            )],
                            json_rewrites: vec![
                                JsonBodyRewriteAction {
                                    id: "j1".to_string(),
                                    enabled: true,
                                    target: HeaderRewriteTarget::Request,
                                    op: JsonRewriteOp::Edit,
                                    path: "test.name".to_string(),
                                    value: "alice".to_string(),
                                },
                                JsonBodyRewriteAction {
                                    id: "j2".to_string(),
                                    enabled: true,
                                    target: HeaderRewriteTarget::Response,
                                    op: JsonRewriteOp::Add,
                                    path: "location.[0].flag".to_string(),
                                    value: "true".to_string(),
                                },
                                JsonBodyRewriteAction {
                                    id: "j-bad".to_string(),
                                    enabled: true,
                                    target: HeaderRewriteTarget::Response,
                                    op: JsonRewriteOp::Edit,
                                    path: "invalid..path".to_string(),
                                    value: "1".to_string(),
                                },
                            ],
                        },
                        UrlRewriteRule {
                            id: "u-root".to_string(),
                            enabled: true,
                            scheme: UrlScheme::Http,
                            host: "api.baidu.com".to_string(),
                            path: "/".to_string(),
                            action: UrlRuleAction::Rewrite,
                            stop_after_match: false,
                            header_rewrites: vec![sample_action(
                                "h-root",
                                HeaderRewriteTarget::Response,
                                HeaderRewriteOp::Set,
                                "X-Root",
                                "yes",
                            )],
                            json_rewrites: Vec::new(),
                        },
                    ],
                    ..Default::default()
                },
                MitmRule {
                    id: "c2".to_string(),
                    name: "Bypass HTTPS but rewrite HTTP".to_string(),
                    enabled: true,
                    action: MitmRuleAction::Bypass,
                    url_rules: vec![UrlRewriteRule {
                        id: "u-bypass-http".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Any,
                        host: "*.apple.com".to_string(),
                        path: "/config*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: false,
                        header_rewrites: vec![sample_action(
                            "h-apple",
                            HeaderRewriteTarget::Request,
                            HeaderRewriteOp::Set,
                            "X-Plain-Http",
                            "1",
                        )],
                        json_rewrites: Vec::new(),
                    }],
                    ..Default::default()
                },
            ],
            ..MitmConfig::default()
        };

        let baidu_flow = MitmFlowContext {
            hostname: Some("api.baidu.com".to_string()),
            ..Default::default()
        };

        // 1. Block rule wins and suppresses header & JSON ops.
        let blocked = evaluate_request_policy(&cfg, &baidu_flow, "https", "/track/click?id=9", 0);
        assert!(blocked.blocked);
        assert_eq!(blocked.matched_url_rule_id.as_deref(), Some("u-block"));
        assert!(blocked.request_ops.is_empty());
        assert!(blocked.response_json_ops.is_empty());

        // 2. HTTPS /v1/* collects header + valid JSON ops (filters out invalid path).
        let api_plan = evaluate_request_policy(&cfg, &baidu_flow, "https", "/v1/user?from=web", 0);
        assert!(!api_plan.blocked);
        assert_eq!(api_plan.matched_url_rule_id.as_deref(), Some("u-api"));
        assert_eq!(api_plan.request_ops.len(), 1);
        assert_eq!(api_plan.request_json_ops.len(), 1);
        assert_eq!(api_plan.response_json_ops.len(), 1);
        assert_eq!(api_plan.response_json_ops[0].path, "location.[0].flag");

        // 3. Scheme mismatch: HTTP /v1/user does NOT match u-api (https only).
        let http_v1 = evaluate_request_policy(&cfg, &baidu_flow, "http", "/v1/user", 0);
        assert!(http_v1.is_empty());

        // 4. Exact root `/` matches `/` only, NOT `/?q=1`.
        let root_ok = evaluate_request_policy(&cfg, &baidu_flow, "http", "/", 0);
        assert_eq!(root_ok.matched_url_rule_id.as_deref(), Some("u-root"));
        let root_query = evaluate_request_policy(&cfg, &baidu_flow, "http", "/?q=1", 0);
        assert!(root_query.is_empty());

        // 5. Bypass card stops HTTPS policy evaluation, but still rewrites plaintext HTTP!
        let apple_flow = MitmFlowContext {
            hostname: Some("swscan.apple.com".to_string()),
            ..Default::default()
        };
        let apple_https = evaluate_request_policy(&cfg, &apple_flow, "https", "/config.json", 0);
        assert!(apple_https.is_empty());
        let apple_http = evaluate_request_policy(&cfg, &apple_flow, "http", "/config.json", 0);
        assert_eq!(
            apple_http.matched_url_rule_id.as_deref(),
            Some("u-bypass-http")
        );
        assert_eq!(apple_http.request_ops.len(), 1);

        // 6. MITM disabled stops HTTPS policy evaluation while preserving plaintext HTTP.
        let mut disabled_cfg = cfg.clone();
        disabled_cfg.enabled = false;
        assert!(
            evaluate_request_policy(&disabled_cfg, &baidu_flow, "https", "/v1/user", 0).is_empty()
        );
        assert!(
            evaluate_request_policy(&disabled_cfg, &baidu_flow, "https", "/track/click", 0)
                .is_empty()
        );
        assert!(
            evaluate_request_policy(&disabled_cfg, &baidu_flow, "http", "/track/click", 0).blocked
        );

        // 7. Legacy multi-host migration generates unique HeaderRewriteAction IDs per URL rule.
        let legacy = MitmRule {
            id: "legacy-multi".to_string(),
            name: "Legacy Multi".to_string(),
            enabled: true,
            hosts: vec!["*.a.example".to_string(), "*.b.example".to_string()],
            action: MitmRuleAction::Decrypt,
            header_rewrites: vec![sample_action(
                "act-1",
                HeaderRewriteTarget::Request,
                HeaderRewriteOp::Set,
                "X-Test",
                "1",
            )],
            ..Default::default()
        };
        let eff = legacy.effective_url_rules();
        assert_eq!(eff.len(), 2);
        assert_ne!(eff[0].header_rewrites[0].id, eff[1].header_rewrites[0].id);

        // 8. Pre-resolve IP deferral: earlier CIDR RETURN prevents premature domain Block.
        let cidr_first_cfg = MitmConfig {
            enabled: true,
            rules: vec![
                MitmRule {
                    id: "c-cidr".to_string(),
                    name: "Allow LAN CIDR".to_string(),
                    enabled: true,
                    action: MitmRuleAction::Decrypt,
                    url_rules: vec![UrlRewriteRule {
                        id: "u-cidr".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Http,
                        host: "10.0.0.0/8".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: true,
                        header_rewrites: vec![sample_action(
                            "h-lan",
                            HeaderRewriteTarget::Request,
                            HeaderRewriteOp::Set,
                            "X-Lan",
                            "1",
                        )],
                        json_rewrites: Vec::new(),
                    }],
                    ..Default::default()
                },
                MitmRule {
                    id: "c-blk".to_string(),
                    name: "Block Domain".to_string(),
                    enabled: true,
                    action: MitmRuleAction::Decrypt,
                    url_rules: vec![UrlRewriteRule {
                        id: "u-blk".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Http,
                        host: "*.corp.internal".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Block,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            ..MitmConfig::default()
        };
        let unresolved_corp = MitmFlowContext {
            hostname: Some("api.corp.internal".to_string()),
            remote_ip: None,
            ..Default::default()
        };
        let (pre_pol, needs_ip) =
            evaluate_request_policy_pre_resolve(&cidr_first_cfg, &unresolved_corp, "http", "/", 0);
        assert!(pre_pol.blocked);
        assert!(
            needs_ip,
            "earlier CIDR RETURN rule must defer pre-dial domain Block until IP is resolved"
        );
        let resolved_lan = MitmFlowContext {
            hostname: Some("api.corp.internal".to_string()),
            remote_ip: Some("10.1.2.3".to_string()),
            ..Default::default()
        };
        let post_pol = evaluate_request_policy(&cidr_first_cfg, &resolved_lan, "http", "/", 0);
        assert!(!post_pol.blocked);
        assert!(post_pol.stopped_early);
        assert_eq!(post_pol.matched_url_rule_id.as_deref(), Some("u-cidr"));
    }

    #[test]
    fn rewrite_accumulates_across_rules_block_terminates_and_return_stops_subsequent_rules() {
        use crate::json_rewrite::{JsonBodyRewriteAction, JsonRewriteOp};
        use crate::matcher::evaluate_connect_host_block;
        use crate::model::{UrlRewriteRule, UrlRuleAction, UrlScheme};

        let cfg = MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "c-chain".to_string(),
                name: "Chain Suite".to_string(),
                enabled: true,
                action: MitmRuleAction::Decrypt,
                url_rules: vec![
                    // 1. Specific path RETURN (empty rewrite = whitelist shield)
                    UrlRewriteRule {
                        id: "u-allow-health".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Https,
                        host: "sec.larkoffice.com".to_string(),
                        path: "/health*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: true,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    },
                    // 2. Rewrite & continue (accumulates with #4)
                    UrlRewriteRule {
                        id: "u-rw-specific".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Any,
                        host: "*.larkoffice.com".to_string(),
                        path: "/api/*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: false,
                        header_rewrites: vec![sample_action(
                            "h-spec",
                            HeaderRewriteTarget::Request,
                            HeaderRewriteOp::Set,
                            "X-Specific",
                            "1",
                        )],
                        json_rewrites: vec![JsonBodyRewriteAction {
                            id: "j-spec".to_string(),
                            enabled: true,
                            target: HeaderRewriteTarget::Request,
                            op: JsonRewriteOp::Edit,
                            path: "a".to_string(),
                            value: "1".to_string(),
                        }],
                    },
                    // 3. Rewrite & RETURN (applies #2 + #3, skips #4 and #5!)
                    UrlRewriteRule {
                        id: "u-rw-return".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Https,
                        host: "vip.larkoffice.com".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: true,
                        header_rewrites: vec![sample_action(
                            "h-vip",
                            HeaderRewriteTarget::Request,
                            HeaderRewriteOp::Set,
                            "X-Vip",
                            "yes",
                        )],
                        json_rewrites: Vec::new(),
                    },
                    // 4. Broad wildcard Rewrite & continue
                    UrlRewriteRule {
                        id: "u-rw-broad".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Any,
                        host: "*.larkoffice.com".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: false,
                        header_rewrites: vec![sample_action(
                            "h-broad",
                            HeaderRewriteTarget::Request,
                            HeaderRewriteOp::Set,
                            "X-Broad",
                            "2",
                        )],
                        json_rewrites: vec![JsonBodyRewriteAction {
                            id: "j-broad".to_string(),
                            enabled: true,
                            target: HeaderRewriteTarget::Response,
                            op: JsonRewriteOp::Edit,
                            path: "b".to_string(),
                            value: "2".to_string(),
                        }],
                    },
                    // 5. Block rule BELOW broad Rewrite: still blocks non-RETURN hosts!
                    UrlRewriteRule {
                        id: "u-block-sec".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Https,
                        host: "sec.larkoffice.com".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Block,
                        stop_after_match: false,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    },
                    // 6. Another whole-host Block below non-RETURN rewrites (no earlier RETURN!)
                    UrlRewriteRule {
                        id: "u-block-bad".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Https,
                        host: "bad.larkoffice.com".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Block,
                        stop_after_match: false,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    },
                ],
                ..Default::default()
            }],
            ..MitmConfig::default()
        };

        // Case A: open.larkoffice.com/api/v1 accumulates #2 AND #4 in order!
        let open_flow = MitmFlowContext {
            hostname: Some("open.larkoffice.com".to_string()),
            ..Default::default()
        };
        let open_pol = evaluate_request_policy(&cfg, &open_flow, "https", "/api/v1", 0);
        assert!(!open_pol.blocked);
        assert!(!open_pol.stopped_early);
        assert_eq!(open_pol.request_ops.len(), 2);
        assert_eq!(open_pol.request_ops[0].name, "X-Specific");
        assert_eq!(open_pol.request_ops[1].name, "X-Broad");
        assert_eq!(open_pol.request_json_ops.len(), 1);
        assert_eq!(open_pol.response_json_ops.len(), 1);
        assert_eq!(
            open_pol.matched_url_rule_pattern.as_deref(),
            Some("*://*.larkoffice.com/api/* + *://*.larkoffice.com/*")
        );

        // Case B: vip.larkoffice.com/api/v1 accumulates #2 + #3, then STOPS on RETURN (skips #4!)
        let vip_flow = MitmFlowContext {
            hostname: Some("vip.larkoffice.com".to_string()),
            ..Default::default()
        };
        let vip_pol = evaluate_request_policy(&cfg, &vip_flow, "https", "/api/v1", 0);
        assert!(!vip_pol.blocked);
        assert!(vip_pol.stopped_early);
        assert_eq!(vip_pol.request_ops.len(), 2);
        assert_eq!(vip_pol.request_ops[0].name, "X-Specific");
        assert_eq!(vip_pol.request_ops[1].name, "X-Vip");
        assert!(vip_pol.response_json_ops.is_empty());

        // Case C: sec.larkoffice.com/health hits #1 RETURN (whitelisted, skips #2/#4/#5 Block!)
        let sec_flow = MitmFlowContext {
            hostname: Some("sec.larkoffice.com".to_string()),
            ..Default::default()
        };
        let sec_health = evaluate_request_policy(&cfg, &sec_flow, "https", "/healthz", 0);
        assert!(!sec_health.blocked);
        assert!(sec_health.stopped_early);
        assert!(sec_health.is_empty());

        // Case D: sec.larkoffice.com/api/report accumulates #2/#4 then hits #5 Block -> BLOCKED with 0 rewrites!
        let sec_report = evaluate_request_policy(&cfg, &sec_flow, "https", "/api/report", 0);
        assert!(sec_report.blocked);
        assert!(sec_report.request_ops.is_empty());
        assert!(sec_report.request_json_ops.is_empty());
        assert_eq!(
            sec_report.matched_url_rule_id.as_deref(),
            Some("u-block-sec")
        );

        // Case E: Pre-dial host block:
        // - `sec.larkoffice.com` has an earlier path-specific RETURN (#1) -> must NOT pre-dial block!
        assert!(evaluate_connect_host_block(&cfg, &sec_flow, 0).is_none());
        // - `bad.larkoffice.com` only has non-RETURN Rewrites (#2, #4) above #6 whole-host Block -> MUST pre-dial block!
        let bad_flow = MitmFlowContext {
            hostname: Some("bad.larkoffice.com".to_string()),
            ..Default::default()
        };
        let bad_pre = evaluate_connect_host_block(&cfg, &bad_flow, 0)
            .expect("non-RETURN rewrites above whole-host Block must not shadow pre-dial Block");
        assert_eq!(bad_pre.rule_id, "u-block-bad");
    }
}
