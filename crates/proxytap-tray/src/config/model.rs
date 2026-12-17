use proxytap_core::pac::effective_connect_host;
use proxytap_core::{EndpointConfig, ShadowsocksCipher, UpstreamEndpoint};
pub use proxytap_i18n::AppLanguage;
use proxytap_mitm::MitmConfig;
use proxytap_transparent::{TransparentConfig, TransparentMode};
use serde::{Deserialize, Serialize};

pub type CipherMethod = ShadowsocksCipher;

pub const DEFAULT_GFWLIST_URL: &str =
    "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt";
pub const DEFAULT_LOG_MAX_SIZE_MB: u64 = 10;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Pac,
    Global,
}

impl<'de> Deserialize<'de> for ProxyMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "pac" | "manual" => Ok(Self::Pac),
            "global" => Ok(Self::Global),
            other => Err(serde::de::Error::unknown_variant(other, &["pac", "global"])),
        }
    }
}

impl From<ProxyMode> for TransparentMode {
    fn from(mode: ProxyMode) -> Self {
        match mode {
            ProxyMode::Pac => TransparentMode::Pac,
            ProxyMode::Global => TransparentMode::Global,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    pub id: String,
    pub remark: String,
    pub host: String,
    pub port: u16,
    #[serde(flatten, deserialize_with = "read_protocol")]
    pub protocol: UpstreamProtocol,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum UpstreamProtocol {
    Shadowsocks {
        method: CipherMethod,
        password: String,
    },
    Http {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
}

impl std::fmt::Debug for UpstreamProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shadowsocks { method, .. } => f.debug_tuple("Shadowsocks").field(method).finish(),
            Self::Http { .. } => f.write_str("Http"),
        }
    }
}

// Untagged records from earlier releases are always SS. Never infer HTTP from missing fields.
fn read_protocol<'de, D: serde::Deserializer<'de>>(d: D) -> Result<UpstreamProtocol, D::Error> {
    let mut fields = serde_json::Map::deserialize(d)?;
    fields
        .entry("protocol")
        .or_insert_with(|| "shadowsocks".into());
    serde_json::from_value(fields.into()).map_err(serde::de::Error::custom)
}

impl ServerConfig {
    pub fn display_label(&self) -> String {
        let trimmed = self.remark.trim();
        if trimmed.is_empty() {
            format_host_port(&self.host, self.port)
        } else {
            trimmed.to_string()
        }
    }

    pub fn to_endpoint(&self) -> UpstreamEndpoint {
        match &self.protocol {
            UpstreamProtocol::Shadowsocks { method, password } => {
                UpstreamEndpoint::Shadowsocks(EndpointConfig {
                    host: self.host.clone(),
                    port: self.port,
                    cipher: *method,
                    password: password.clone(),
                })
            }
            UpstreamProtocol::Http { username, password } => UpstreamEndpoint::Http {
                host: self.host.clone(),
                port: self.port,
                username: username.clone(),
                password: password.clone(),
            },
        }
    }
}

pub use proxytap_mitm::net_match::format_host_port;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpConfig {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_http_port")]
    pub port: u16,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            port: default_http_port(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacConfig {
    #[serde(default = "default_gfwlist_url")]
    pub gfwlist_url: String,
    #[serde(default)]
    pub last_updated: Option<String>,
    #[serde(default)]
    pub rule_count: usize,
}

impl Default for PacConfig {
    fn default() -> Self {
        Self {
            gfwlist_url: default_gfwlist_url(),
            last_updated: None,
            rule_count: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: ProxyMode,
    /// Independent toggle controlling whether ProxyTap applies PAC / Global mode to macOS System Proxy.
    /// Can coexist with Transparent Proxy, or both can be off to run only the local HTTP proxy port.
    #[serde(default = "default_true")]
    pub system_proxy_enabled: bool,
    #[serde(default)]
    pub language: AppLanguage,
    #[serde(default)]
    pub selected_server: Option<String>,
    #[serde(default)]
    pub servers: Vec<ServerConfig>,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub pac: PacConfig,
    #[serde(default)]
    pub log_dir: Option<String>,
    #[serde(default = "default_log_max_size_mb")]
    pub log_max_size_mb: u64,
    #[serde(default)]
    pub launch_at_login: bool,
    #[serde(default)]
    pub transparent: TransparentConfig,
    #[serde(default)]
    pub mitm: MitmConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ProxyMode::Pac,
            system_proxy_enabled: true,
            language: AppLanguage::Zh,
            selected_server: None,
            servers: Vec::new(),
            http: HttpConfig::default(),
            pac: PacConfig::default(),
            log_dir: None,
            log_max_size_mb: default_log_max_size_mb(),
            launch_at_login: false,
            transparent: TransparentConfig::default(),
            mitm: MitmConfig::default(),
        }
    }
}

impl Config {
    pub fn uses_system_proxy(&self) -> bool {
        self.system_proxy_enabled
    }

    pub fn selected(&self) -> Option<&ServerConfig> {
        let id = self.selected_server.as_deref()?;
        self.servers.iter().find(|s| s.id == id)
    }

    pub fn effective_http_connect_host(&self) -> &str {
        effective_connect_host(&self.http.listen_addr)
    }

    pub fn http_proxy_url(&self) -> String {
        format!(
            "http://{}",
            format_host_port(self.effective_http_connect_host(), self.http.port)
        )
    }

    pub fn shell_export_command(&self) -> String {
        let url = self.http_proxy_url();
        format!("export http_proxy={url} https_proxy={url} all_proxy={url}")
    }

    pub fn log_max_size_bytes(&self) -> u64 {
        self.log_max_size_mb.saturating_mul(1024 * 1024)
    }
}

fn default_listen_addr() -> String {
    "127.0.0.1".to_string()
}

fn default_http_port() -> u16 {
    1087
}

fn default_gfwlist_url() -> String {
    DEFAULT_GFWLIST_URL.to_string()
}

fn default_true() -> bool {
    true
}

fn default_log_max_size_mb() -> u64 {
    DEFAULT_LOG_MAX_SIZE_MB
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_listen_addr_brackets_host_in_proxy_url_and_shell_export() {
        let mut cfg = Config::default();
        cfg.http.listen_addr = "::1".to_string();
        cfg.http.port = 1087;

        assert_eq!(cfg.http_proxy_url(), "http://[::1]:1087");
        assert_eq!(
            cfg.shell_export_command(),
            "export http_proxy=http://[::1]:1087 https_proxy=http://[::1]:1087 all_proxy=http://[::1]:1087"
        );
    }

    #[test]
    fn legacy_config_with_pac_port_deserializes_cleanly() {
        let legacy_json = r#"{
            "enabled": true,
            "mode": "pac",
            "pac": {
                "port": 1089,
                "gfwlist_url": "https://example.com/gfwlist.txt",
                "rule_count": 42
            }
        }"#;
        let cfg: Config =
            serde_json::from_str(legacy_json).expect("legacy config must deserialize");
        assert!(cfg.enabled);
        assert_eq!(cfg.mode, ProxyMode::Pac);
        assert_eq!(cfg.pac.gfwlist_url, "https://example.com/gfwlist.txt");
        assert_eq!(cfg.pac.rule_count, 42);
    }
}
