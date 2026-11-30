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
pub const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const GLOBAL_EXCEPTIONS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "::1",
    "*.local",
    "169.254.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

pub use protocol::{DaemonMode, DaemonRequest, DaemonResponse};
pub use service::{DaemonStatus, SysProxyClient};
pub use xpc::run_daemon_server;

#[derive(Debug, Error)]
pub enum SysProxyError {
    #[error("无效的系统代理请求：{0}")]
    InvalidRequest(String),
    #[error("服务注册失败：{0}")]
    ServiceManagement(String),
    #[error("与系统代理后台服务通信失败：{0}")]
    Xpc(String),
    #[error("与系统代理后台服务通信超时或中断：{0}")]
    XpcTransport(String),
    #[error("写入 macOS 系统网络配置失败：{0}")]
    SystemConfiguration(String),
    #[error("协议序列化失败：{0}")]
    Serialization(#[from] serde_json::Error),
}
