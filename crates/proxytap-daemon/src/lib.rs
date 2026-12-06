pub mod mutation;
pub mod protocol;
pub mod sc_prefs;
pub mod service;
pub mod xpc;

use thiserror::Error;

pub const APP_BUNDLE_ID: &str = "com.nullptrpanic.proxytap";
pub const DAEMON_LABEL: &str = "com.nullptrpanic.proxytap.daemon";
pub const DAEMON_PLIST_NAME: &str = "com.nullptrpanic.proxytap.daemon.plist";
pub const TEAM_ID: &str = "3U9S9CK5PJ";
pub const DAEMON_VERSION: &str = env!("PROXYTAP_DAEMON_BUILD_VERSION");

pub const GLOBAL_EXCEPTIONS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "127.0.0.0/8",
    "::1",
    "*.local",
    "169.254.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fe80::/10",
    "fc00::/7",
];

pub use protocol::{DaemonErrorCode, DaemonMode, DaemonRequest, DaemonResponse};
pub use service::{DaemonStatus, SysProxyClient};
pub use xpc::run_daemon_server;

#[derive(Debug, Error)]
pub enum SysProxyError {
    #[error("invalid system proxy request ({code:?}){}", format_opt_detail(.detail))]
    InvalidRequest {
        code: DaemonErrorCode,
        detail: Option<String>,
    },
    #[error("background helper registration failed: {0}")]
    ServiceManagement(String),
    #[error("system proxy helper XPC error ({code:?}){}", format_opt_detail(.detail))]
    Xpc {
        code: DaemonErrorCode,
        detail: Option<String>,
    },
    #[error("system proxy helper transport error ({code:?}){}", format_opt_detail(.detail))]
    XpcTransport {
        code: DaemonErrorCode,
        detail: Option<String>,
    },
    #[error("macOS network proxy configuration error ({code:?}){}", format_opt_detail(.detail))]
    SystemConfiguration {
        code: DaemonErrorCode,
        detail: Option<String>,
    },
    #[error("daemon protocol serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

fn format_opt_detail(detail: &Option<String>) -> String {
    match detail.as_deref().map(str::trim) {
        Some(d) if !d.is_empty() => format!(": {d}"),
        _ => String::new(),
    }
}

impl SysProxyError {
    pub fn invalid_request(code: DaemonErrorCode) -> Self {
        Self::InvalidRequest { code, detail: None }
    }

    pub fn xpc(code: DaemonErrorCode) -> Self {
        Self::Xpc { code, detail: None }
    }

    pub fn xpc_with_detail(code: DaemonErrorCode, detail: impl Into<String>) -> Self {
        Self::Xpc {
            code,
            detail: Some(detail.into()),
        }
    }

    pub fn xpc_transport(code: DaemonErrorCode) -> Self {
        Self::XpcTransport { code, detail: None }
    }

    pub fn sys_config(code: DaemonErrorCode) -> Self {
        Self::SystemConfiguration { code, detail: None }
    }

    pub fn sys_config_with_detail(code: DaemonErrorCode, detail: impl Into<String>) -> Self {
        Self::SystemConfiguration {
            code,
            detail: Some(detail.into()),
        }
    }

    pub fn from_response(resp: DaemonResponse, fallback: DaemonErrorCode) -> Self {
        Self::SystemConfiguration {
            code: resp.error_code.unwrap_or(fallback),
            detail: resp.error,
        }
    }

    pub fn to_daemon_response(&self) -> DaemonResponse {
        match self {
            Self::InvalidRequest { code, detail }
            | Self::Xpc { code, detail }
            | Self::XpcTransport { code, detail }
            | Self::SystemConfiguration { code, detail } => match detail {
                Some(d) => DaemonResponse::err_code_with_detail(*code, d.clone()),
                None => DaemonResponse::err_code(*code),
            },
            Self::ServiceManagement(d) => {
                DaemonResponse::err_code_with_detail(DaemonErrorCode::Unknown, d.clone())
            }
            Self::Serialization(e) => DaemonResponse::err_code_with_detail(
                DaemonErrorCode::RequestParseFailed,
                e.to_string(),
            ),
        }
    }
}
