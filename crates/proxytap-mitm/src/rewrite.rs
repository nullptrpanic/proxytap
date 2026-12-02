use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::matcher::{MitmFlowContext, is_self_process, rule_matches};
use crate::model::MitmConfig;
use crate::net_match::strip_brackets;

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

/// Ordered header rewrite actions to apply for a matched HTTP/HTTPS request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderRewritePlan {
    pub matched_rule_index: Option<usize>,
    pub matched_rule_id: Option<String>,
    pub matched_rule_name: Option<String>,
    pub request_ops: Vec<HeaderRewriteAction>,
    pub response_ops: Vec<HeaderRewriteAction>,
}

impl HeaderRewritePlan {
    pub fn is_empty(&self) -> bool {
        self.request_ops.is_empty() && self.response_ops.is_empty()
    }
}

/// Evaluates which header rewrite plan applies to a flow (top-to-bottom, first-match-wins).
///
/// Important: This intentionally does **not** require `config.enabled == true` or
/// `rule.action == Decrypt`, because plaintext `http://` requests must be rewritten whenever a
/// rule matches even when MITM TLS decryption is turned off. For `https://`, callers only invoke
/// this after TLS decryption has already been authorized and completed.
pub fn evaluate_header_rewrite(
    config: &MitmConfig,
    flow: &MitmFlowContext,
    host_pid: u32,
) -> HeaderRewritePlan {
    if is_self_process(flow, host_pid) {
        return HeaderRewritePlan::default();
    }

    for (index, rule) in config.rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        if !rule_matches(rule, flow) {
            continue;
        }

        let mut request_ops = Vec::new();
        let mut response_ops = Vec::new();
        for action in &rule.header_rewrites {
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
                HeaderRewriteTarget::Request => request_ops.push(normalized),
                HeaderRewriteTarget::Response => response_ops.push(normalized),
            }
        }

        if request_ops.is_empty() && response_ops.is_empty() {
            return HeaderRewritePlan::default();
        }

        return HeaderRewritePlan {
            matched_rule_index: Some(index),
            matched_rule_id: Some(rule.id.clone()),
            matched_rule_name: Some(rule.name.clone()),
            request_ops,
            response_ops,
        };
    }

    HeaderRewritePlan::default()
}

/// Host-only helper for PAC generation / testing: returns true when plaintext `http://` traffic
/// to `host` matches an enabled rule with at least one enabled valid header rewrite action.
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
    !evaluate_header_rewrite(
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
    .is_empty()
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
                },
            ],
            ..MitmConfig::default()
        };

        // First match wins: Apple hits r1 (0 rewrites) and does NOT fall through to r3 (*).
        assert!(!evaluate_pac_http_rewrite_host(&cfg, "id.apple.com"));

        // Lark hits r2 even though MITM is disabled!
        let lark_plan = evaluate_header_rewrite(
            &cfg,
            &MitmFlowContext {
                hostname: Some("open.larkoffice.com".to_string()),
                ..Default::default()
            },
            0,
        );
        assert_eq!(lark_plan.matched_rule_id.as_deref(), Some("r2"));
        assert_eq!(lark_plan.request_ops.len(), 1);
        assert_eq!(lark_plan.request_ops[0].name, "X-Debug");
        assert_eq!(lark_plan.request_ops[0].value, "Canary");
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
}
