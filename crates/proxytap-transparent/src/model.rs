use proxytap_mitm::MitmConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransparentMode {
    #[default]
    Pac,
    Global,
    Manual,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransparentAction {
    #[default]
    Proxy,
    Direct,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentProxyServer {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// Validates that a proxy host token is safe for HTTP CONNECT authority & headers:
/// non-empty, no ASCII control characters, no whitespace, and no URI delimiters (`/`, `?`, `#`, `@`, `\`).
pub fn is_valid_proxy_host(raw: &str) -> bool {
    let host = raw.trim();
    if host.is_empty() {
        return false;
    }
    !host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\'))
}

/// Per-rule (or default fallback) UDP policy in Transparent Proxy mode.
/// When `block` is true, outbound non-LAN UDP packets whose destination port is not matched by
/// `allow_ports` (e.g. `53`, `123`, `0-123`) are rejected so QUIC/HTTP3 falls back to TCP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpPolicy {
    #[serde(default)]
    pub block: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_ports: Vec<String>,
}

impl UdpPolicy {
    pub fn is_default(&self) -> bool {
        !self.block && self.allow_ports.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub action: TransparentAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<String>,
    #[serde(default, skip_serializing_if = "UdpPolicy::is_default")]
    pub udp: UdpPolicy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub default_action: TransparentAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_proxy_id: Option<String>,
    #[serde(default, skip_serializing_if = "UdpPolicy::is_default")]
    pub default_udp: UdpPolicy,
    #[serde(default)]
    pub proxies: Vec<TransparentProxyServer>,
    #[serde(default)]
    pub rules: Vec<TransparentRule>,
}

impl TransparentConfig {
    /// Resolves the effective target proxy for `proxy_id` (or `default_proxy_id` when omitted).
    /// Always falls back cleanly to the auto-adapting local ProxyTap HTTP server if `None`,
    /// `"local"`, or if a referenced custom proxy ID no longer exists.
    pub fn resolve_proxy_endpoint(
        &self,
        proxy_id: Option<&str>,
        local_http_host: &str,
        local_http_port: u16,
    ) -> ResolvedProxyEndpoint {
        let effective_id = proxy_id.or(self.default_proxy_id.as_deref());
        if let Some(id) = effective_id
            && !id.is_empty()
            && id != "local"
            && let Some(custom) = self
                .proxies
                .iter()
                .find(|p| p.id == id && is_valid_proxy_host(&p.host) && p.port > 0)
        {
            return ResolvedProxyEndpoint {
                id: Some(custom.id.clone()),
                name: custom.name.clone(),
                host: custom.host.trim().to_string(),
                port: custom.port,
                username: custom.username.clone().filter(|u| !u.is_empty()),
                password: custom.password.clone().filter(|p| !p.is_empty()),
                is_local_builtin: false,
            };
        }

        ResolvedProxyEndpoint {
            id: None,
            name: "Local ProxyTap HTTP Proxy".to_string(),
            host: local_http_host.trim().to_string(),
            port: local_http_port,
            username: None,
            password: None,
            is_local_builtin: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedProxyEndpoint {
    pub id: Option<String>,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub is_local_builtin: bool,
}

impl ResolvedProxyEndpoint {
    pub fn display_address(&self) -> String {
        proxytap_mitm::net_match::format_host_port(&self.host, self.port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparentBridgeErrorCode {
    Unknown,
    ActivateTimeout,
    ActivateFailed,
    LoadConfigTimeout,
    LoadConfigFailed,
    PermissionDenied,
    SavePrefsTimeout,
    SavePrefsFailed,
    ReloadPrefsTimeout,
    ReloadPrefsFailed,
    SyncTimeout,
    SyncNoAck,
    SyncInvalidResponse,
    SyncRejected,
    SyncFailed,
    EmptyConfig,
    InvalidUtf8,
    NulByte,
    StartTunnelFailed,
    TunnelDisconnected,
    StopUnhealthyTimeout,
    WaitDisconnectTimeout,
    NotConfigured,
    NotConnected,
    StopTimeout,
    ExtensionVersionMismatch,
    NeedsApproval,
    NotInApplications,
    NotReady,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransparentBridgeError {
    pub code: TransparentBridgeErrorCode,
    pub detail: Option<String>,
}

impl TransparentBridgeError {
    pub fn new(code: TransparentBridgeErrorCode) -> Self {
        Self { code, detail: None }
    }

    pub fn with_detail(code: TransparentBridgeErrorCode, detail: impl Into<String>) -> Self {
        let d = detail.into();
        Self {
            code,
            detail: (!d.trim().is_empty()).then_some(d),
        }
    }
}

impl std::fmt::Display for TransparentBridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.detail.as_deref() {
            Some(detail) => write!(f, "{:?}: {detail}", self.code),
            None => write!(f, "{:?}", self.code),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransparentStatus {
    NotInApplications,
    NotInstalled,
    NeedsApproval,
    Stopped,
    Starting,
    Running,
    Error(TransparentBridgeError),
}

/// Wire JSON snapshot sent to `NETransparentProxyProvider` via `startVPNTunnel` options
/// and `sendProviderMessage` (in memory only — never persisted to `providerConfiguration`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentRuntimeSnapshot {
    pub cmd: String,
    pub proxy_active: bool,
    pub mode: TransparentMode,
    pub local_http_host: String,
    pub local_http_port: u16,
    #[serde(default)]
    pub default_action: TransparentAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_proxy_id: Option<String>,
    #[serde(default, skip_serializing_if = "UdpPolicy::is_default")]
    pub default_udp: UdpPolicy,
    #[serde(default)]
    pub proxies: Vec<TransparentProxyServer>,
    pub host_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss_server_host: Option<String>,
    #[serde(default)]
    pub ss_server_port: u16,
    #[serde(default)]
    pub rules: Vec<TransparentRule>,
    /// Compiled PAC proxy domains (GFWList + user rules) enforced by default fallback when
    /// `mode == TransparentMode::Pac` so Transparent Proxy and System Proxy share identical routing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pac_proxy_domains: Vec<String>,
    /// Compiled PAC direct override domains (`@@||...`) taking precedence over `pac_proxy_domains`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pac_direct_domains: Vec<String>,
    #[serde(default)]
    pub mitm: MitmConfig,
    /// Per-process secret token authenticated by the local HTTP/MITM proxy when the
    /// NetworkExtension attaches `X-ProxyTap-App` / `X-ProxyTap-Route` headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitm_internal_token: Option<String>,
}

impl TransparentRuntimeSnapshot {
    pub fn has_active_udp_blocking(&self) -> bool {
        self.proxy_active
            && (self.default_udp.block || self.rules.iter().any(|r| r.enabled && r.udp.block))
    }

    pub fn resolve_proxy(&self, proxy_id: Option<&str>) -> ResolvedProxyEndpoint {
        let cfg = TransparentConfig {
            enabled: self.proxy_active,
            default_action: self.default_action,
            default_proxy_id: self.default_proxy_id.clone(),
            default_udp: self.default_udp.clone(),
            proxies: self.proxies.clone(),
            rules: Vec::new(),
        };
        cfg.resolve_proxy_endpoint(proxy_id, &self.local_http_host, self.local_http_port)
    }

    pub fn to_json_string(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_disabled_and_empty() {
        let cfg: TransparentConfig = serde_json::from_str("{}").expect("deserialize empty object");
        assert!(!cfg.enabled);
        assert!(cfg.default_proxy_id.is_none());
        assert!(cfg.proxies.is_empty());
        assert!(cfg.rules.is_empty());
    }

    #[test]
    fn resolve_proxy_tracks_dynamic_local_host_and_port() {
        let cfg = TransparentConfig::default();
        let ep1 = cfg.resolve_proxy_endpoint(None, "127.0.0.1", 1087);
        assert!(ep1.is_local_builtin);
        assert_eq!(ep1.host, "127.0.0.1");
        assert_eq!(ep1.port, 1087);

        let ep2 = cfg.resolve_proxy_endpoint(None, "127.0.0.1", 2087);
        assert!(ep2.is_local_builtin);
        assert_eq!(ep2.port, 2087);
    }

    #[test]
    fn resolve_proxy_supports_custom_and_dangling_id_fallback() {
        let cfg = TransparentConfig {
            enabled: true,
            default_action: TransparentAction::Proxy,
            default_proxy_id: Some("corp".to_string()),
            default_udp: UdpPolicy::default(),
            proxies: vec![TransparentProxyServer {
                id: "corp".to_string(),
                name: "Corp Proxy".to_string(),
                host: "10.0.0.5".to_string(),
                port: 8080,
                username: Some("alice".to_string()),
                password: Some("secret".to_string()),
            }],
            rules: Vec::new(),
        };

        let custom = cfg.resolve_proxy_endpoint(None, "127.0.0.1", 1087);
        assert!(!custom.is_local_builtin);
        assert_eq!(custom.host, "10.0.0.5");
        assert_eq!(custom.port, 8080);
        assert_eq!(custom.username.as_deref(), Some("alice"));

        // Explicit dangling ID falls back cleanly to local ProxyTap HTTP proxy.
        let fallback = cfg.resolve_proxy_endpoint(Some("deleted-id"), "127.0.0.1", 1999);
        assert!(fallback.is_local_builtin);
        assert_eq!(fallback.host, "127.0.0.1");
        assert_eq!(fallback.port, 1999);
    }
}
