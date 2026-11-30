use serde::{Deserialize, Serialize};

use crate::rewrite::HeaderRewriteAction;

/// Retained only for backwards-compatible deserialization of older `config.json` files.
/// MITM rules now use a single flat first-match-wins list with no special locked scope cards.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmScope {
    #[default]
    Whitelist,
    AllExcept,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MitmRuleAction {
    #[default]
    Decrypt,
    Bypass,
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
    /// Target host patterns (`*` wildcard domain, IPv4/IPv6 range `a-b`, CIDR, exact IP).
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub action: MitmRuleAction,
    /// Optional ModHeader-style HTTP/HTTPS header rewrites applied when this rule matches.
    #[serde(default)]
    pub header_rewrites: Vec<HeaderRewriteAction>,
}

impl MitmRule {
    /// Returns true when this rule has at least one enabled, valid header rewrite action.
    pub fn has_enabled_header_rewrites(&self) -> bool {
        self.header_rewrites
            .iter()
            .any(HeaderRewriteAction::is_active_and_valid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Legacy field kept for backwards-compatible JSON loading; evaluation uses `rules` directly.
    #[serde(default)]
    pub scope: MitmScope,
    #[serde(default)]
    pub rules: Vec<MitmRule>,
    /// Tracks whether starter rules have been seeded once so intentionally clearing all rules
    /// persists as an empty list instead of re-seeding defaults on restart.
    #[serde(default)]
    pub rules_initialized: bool,
}

impl MitmConfig {
    /// Editable, toggleable, deletable starter rules shipped on fresh setups:
    /// 1. Skip Apple system hosts (TLS pinning) so iCloud/App Store stay intact out of the box.
    /// 2. Decrypt everything else (`*`).
    ///
    /// Users can freely edit, disable, reorder, or delete either rule.
    pub fn default_rules() -> Vec<MitmRule> {
        vec![
            MitmRule {
                id: "mitm-apple-pinning".to_string(),
                name: "Apple 系统服务（防证书固定）".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec![
                    "*.apple.com".to_string(),
                    "*.icloud.com".to_string(),
                    "*.mzstatic.com".to_string(),
                    "*.cdn-apple.com".to_string(),
                ],
                action: MitmRuleAction::Bypass,
                header_rewrites: Vec::new(),
            },
            MitmRule {
                id: "mitm-default-all".to_string(),
                name: "全部".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
                header_rewrites: Vec::new(),
            },
        ]
    }

    /// Returns true when at least one enabled rule has an enabled, valid header rewrite action.
    pub fn has_enabled_header_rewrites(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.enabled && rule.has_enabled_header_rewrites())
    }
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scope: MitmScope::AllExcept,
            rules: Self::default_rules(),
            rules_initialized: true,
        }
    }
}

fn default_true() -> bool {
    true
}
