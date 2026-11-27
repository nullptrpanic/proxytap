pub mod backend;
pub mod bridge;
pub mod matcher;
pub mod model;

pub const EXTENSION_BUNDLE_ID: &str = "com.nullptrpanic.proxytap.extension";
pub const TRANSPARENT_MANAGER_DESC: &str = "ProxyTap Transparent Proxy";

pub const SELF_SIGNING_IDENTIFIERS: &[&str] = &[
    "com.nullptrpanic.proxytap",
    "com.nullptrpanic.proxytap.extension",
    "com.nullptrpanic.proxytap.daemon",
];

pub use backend::{
    NoopTransparentProxyBackend, RealTransparentProxyBackend, TransparentError,
    TransparentProxyBackend,
};
pub use matcher::{FlowContext, MatchDecision, evaluate_flow, is_builtin_bypass_host};
pub use model::{
    ResolvedProxyEndpoint, TransparentAction, TransparentConfig, TransparentMode,
    TransparentProxyServer, TransparentRule, TransparentRuntimeSnapshot, TransparentStatus,
};
