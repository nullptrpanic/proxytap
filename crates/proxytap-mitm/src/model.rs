use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::json_rewrite::JsonBodyRewriteAction;
use crate::rewrite::HeaderRewriteAction;

/// Card-level TLS handling mode (`Decrypt` = allow HTTPS MITM decryption; `Bypass` = skip HTTPS
/// TLS decryption while still allowing plaintext `http://` rules inside the same card).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MitmRuleAction {
    #[default]
    Decrypt,
    Bypass,
}

/// Scheme filter for an individual URL rule inside a `MitmRule` card.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UrlScheme {
    #[default]
    #[serde(alias = "*")]
    Any,
    Http,
    Https,
}

impl UrlScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "*",
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub fn matches(self, scheme: &str) -> bool {
        let lower = scheme.trim().to_ascii_lowercase();
        let is_https = matches!(lower.as_str(), "https" | "wss");
        let is_http = matches!(lower.as_str(), "http" | "ws");
        match self {
            Self::Any => is_http || is_https,
            Self::Http => is_http,
            Self::Https => is_https,
        }
    }
}

/// Action executed when a `UrlRewriteRule` matches an HTTP/HTTPS request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UrlRuleAction {
    #[default]
    Rewrite,
    Block,
}

/// One URL rule inside a configuration card (`| Scheme | Domain | Path |` + Block or Header/JSON rewrites).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UrlRewriteRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub scheme: UrlScheme,
    /// Target host pattern (`*` wildcard domain, IPv4/IPv6 range `a-b`, CIDR, exact IP). Empty == `*`.
    #[serde(default = "default_star")]
    pub host: String,
    /// Path + Query wildcard pattern:
    /// - empty or `/` matches exact root `/` only (no query)
    /// - `*` or `/*` matches all paths and queries
    /// - otherwise `*` matches 0+ chars across full `path_and_query`.
    #[serde(default = "default_star")]
    pub path: String,
    #[serde(default)]
    pub action: UrlRuleAction,
    /// When `true` (`RETURN`), stop evaluating subsequent URL rules and lower cards immediately
    /// after applying this rule. When `false` (default), `Rewrite` rules accumulate and continue
    /// evaluating subsequent matching rules. (`Block` is always terminal regardless of this flag.)
    #[serde(default)]
    pub stop_after_match: bool,
    #[serde(default)]
    pub header_rewrites: Vec<HeaderRewriteAction>,
    #[serde(default)]
    pub json_rewrites: Vec<JsonBodyRewriteAction>,
}

impl Default for UrlRewriteRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            scheme: UrlScheme::Any,
            host: "*".to_string(),
            path: "*".to_string(),
            action: UrlRuleAction::Rewrite,
            stop_after_match: false,
            header_rewrites: Vec::new(),
            json_rewrites: Vec::new(),
        }
    }
}

impl UrlRewriteRule {
    pub fn is_terminal(&self) -> bool {
        self.action == UrlRuleAction::Block || self.stop_after_match
    }
    pub fn is_all_paths(&self) -> bool {
        let p = self.path.trim();
        p == "*" || p == "/*"
    }

    pub fn formatted_url(&self) -> String {
        let sch = self.scheme.as_str();
        let host = {
            let h = self.host.trim();
            if h.is_empty() { "*" } else { h }
        };
        let raw_path = self.path.trim();
        if raw_path.is_empty() || raw_path == "/" {
            format!("{sch}://{host}/")
        } else if raw_path == "*" {
            format!("{sch}://{host}/*")
        } else if raw_path.starts_with('/') {
            format!("{sch}://{host}{raw_path}")
        } else {
            format!("{sch}://{host}/{raw_path}")
        }
    }

    pub fn has_enabled_header_rewrites(&self) -> bool {
        self.action == UrlRuleAction::Rewrite
            && self
                .header_rewrites
                .iter()
                .any(HeaderRewriteAction::is_active_and_valid)
    }

    pub fn has_enabled_json_rewrites(&self) -> bool {
        self.action == UrlRuleAction::Rewrite
            && self
                .json_rewrites
                .iter()
                .any(JsonBodyRewriteAction::is_active_and_valid)
    }

    /// Returns true if this URL rule performs any active mutation or block (ignoring no-op decrypt rules).
    pub fn has_enabled_active_action(&self) -> bool {
        self.enabled
            && (self.action == UrlRuleAction::Block
                || self.has_enabled_header_rewrites()
                || self.has_enabled_json_rewrites())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional app patterns (`*` wildcard). Enforced when process identity is available;
    /// ignored when process identity is unavailable.
    #[serde(default)]
    pub apps: Vec<String>,
    /// Legacy host patterns retained solely for seamless migration of existing config files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub action: MitmRuleAction,
    /// Legacy card-level header rewrites retained solely for seamless migration of existing configs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_rewrites: Vec<HeaderRewriteAction>,
    /// Unified ordered URL rules belonging to this configuration card (first match wins).
    #[serde(default)]
    pub url_rules: Vec<UrlRewriteRule>,
}

impl Default for MitmRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            apps: Vec::new(),
            hosts: Vec::new(),
            action: MitmRuleAction::Decrypt,
            header_rewrites: Vec::new(),
            url_rules: Vec::new(),
        }
    }
}

impl MitmRule {
    /// Returns the effective URL rules for this card, transparently synthesizing entries from
    /// legacy `hosts` + `header_rewrites` when `url_rules` is empty.
    pub fn effective_url_rules(&self) -> Cow<'_, [UrlRewriteRule]> {
        if !self.url_rules.is_empty() {
            return Cow::Borrowed(&self.url_rules);
        }
        let hosts: Vec<String> = if self.hosts.is_empty() {
            vec!["*".to_string()]
        } else {
            self.hosts.clone()
        };
        let scheme = match self.action {
            MitmRuleAction::Bypass => UrlScheme::Http,
            MitmRuleAction::Decrypt => UrlScheme::Any,
        };
        let multi_host = hosts.len() > 1;
        let stop_after_match =
            self.action == MitmRuleAction::Bypass && self.header_rewrites.is_empty();
        let migrated = hosts
            .into_iter()
            .enumerate()
            .map(|(idx, host)| UrlRewriteRule {
                id: format!("{}-u{}", self.id, idx + 1),
                enabled: true,
                scheme,
                host,
                path: "*".to_string(),
                action: UrlRuleAction::Rewrite,
                stop_after_match,
                header_rewrites: self
                    .header_rewrites
                    .iter()
                    .map(|act| {
                        let mut cloned = act.clone();
                        if multi_host {
                            cloned.id = format!("{}-u{}", act.id, idx + 1);
                        }
                        cloned
                    })
                    .collect(),
                json_rewrites: Vec::new(),
            })
            .collect();
        Cow::Owned(migrated)
    }

    /// Migrates legacy `hosts`/`header_rewrites` into `url_rules` in place so subsequent saves
    /// persist strictly in the new unified format.
    pub fn normalize_legacy(&mut self) {
        if self.url_rules.is_empty() {
            self.url_rules = self.effective_url_rules().into_owned();
        }
        self.hosts.clear();
        self.header_rewrites.clear();
    }

    /// Collects the host patterns of enabled URL rules on this card (used by PAC generation).
    pub fn effective_enabled_hosts(&self) -> Vec<String> {
        self.effective_url_rules()
            .iter()
            .filter(|u| u.enabled)
            .map(|u| {
                let h = u.host.trim();
                if h.is_empty() {
                    "*".to_string()
                } else {
                    h.to_string()
                }
            })
            .collect()
    }

    /// Returns true when this card has at least one enabled URL rule that actively blocks or
    /// rewrites plaintext `http://` traffic (even when MITM TLS decryption is disabled or bypassed).
    pub fn has_enabled_http_actions(&self) -> bool {
        self.effective_url_rules()
            .iter()
            .any(|u| u.scheme.matches("http") && u.has_enabled_active_action())
    }

    /// Returns true when this card has at least one enabled, valid header or JSON rewrite or block.
    pub fn has_enabled_header_rewrites(&self) -> bool {
        self.has_enabled_http_actions()
            || self
                .effective_url_rules()
                .iter()
                .any(UrlRewriteRule::has_enabled_active_action)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<MitmRule>,
    /// Tracks whether starter rules have been seeded once so intentionally clearing all rules
    /// persists as an empty list instead of re-seeding defaults on restart.
    #[serde(default)]
    pub rules_initialized: bool,
}

impl MitmConfig {
    /// Editable, toggleable, deletable starter cards shipped on fresh setups:
    /// 1. Skip Apple system hosts (TLS pinning) so iCloud/App Store stay intact out of the box.
    /// 2. Decrypt everything else (`*://*/*`).
    pub fn default_rules() -> Vec<MitmRule> {
        let apple_hosts = [
            "*.apple.com",
            "*.icloud.com",
            "*.mzstatic.com",
            "*.cdn-apple.com",
        ];
        vec![
            MitmRule {
                id: "mitm-apple-pinning".to_string(),
                name: "Apple 系统服务（防证书固定）".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: Vec::new(),
                action: MitmRuleAction::Bypass,
                header_rewrites: Vec::new(),
                url_rules: apple_hosts
                    .iter()
                    .enumerate()
                    .map(|(idx, host)| UrlRewriteRule {
                        id: format!("mitm-apple-{}", idx + 1),
                        enabled: true,
                        scheme: UrlScheme::Http,
                        host: (*host).to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: true,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    })
                    .collect(),
            },
            MitmRule {
                id: "mitm-default-all".to_string(),
                name: "全部".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: Vec::new(),
                action: MitmRuleAction::Decrypt,
                header_rewrites: Vec::new(),
                url_rules: vec![UrlRewriteRule {
                    id: "mitm-default-all-1".to_string(),
                    enabled: true,
                    scheme: UrlScheme::Any,
                    host: "*".to_string(),
                    path: "*".to_string(),
                    action: UrlRuleAction::Rewrite,
                    stop_after_match: false,
                    header_rewrites: Vec::new(),
                    json_rewrites: Vec::new(),
                }],
            },
        ]
    }

    /// Returns true when at least one enabled card has an active HTTP block/rewrite rule.
    pub fn has_enabled_http_actions(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.enabled && rule.has_enabled_http_actions())
    }

    /// Returns true when at least one enabled card filters by specific non-wildcard app patterns.
    pub fn has_enabled_app_filters(&self) -> bool {
        self.rules.iter().any(|rule| {
            rule.enabled
                && !rule.apps.is_empty()
                && !rule
                    .apps
                    .iter()
                    .any(|p| p.trim().is_empty() || p.trim() == "*")
        })
    }

    /// Backwards-compatible alias used by PAC & proxy checks for any active HTTP action.
    pub fn has_enabled_header_rewrites(&self) -> bool {
        self.has_enabled_http_actions()
    }
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rules: Self::default_rules(),
            rules_initialized: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_star() -> String {
    "*".to_string()
}
