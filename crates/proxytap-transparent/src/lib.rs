pub mod backend;
pub mod bridge;
pub mod matcher;
pub mod model;

pub const SELF_SIGNING_IDENTIFIERS: &[&str] = &[
    "com.nullptrpanic.proxytap",
    "com.nullptrpanic.proxytap.extension",
    "com.nullptrpanic.proxytap.daemon",
];

pub use backend::{
    NoopTransparentProxyBackend, RealTransparentProxyBackend, TransparentError,
    TransparentProxyBackend,
};
pub use matcher::{
    DetailedMatchResult, FlowContext, HostTokenError, HostTokenKind, MatchDecision, PortTokenError,
    PortTokenKind, RuleMatchOrigin, UdpDecision, classify_host_token, classify_port_token,
    evaluate_flow, evaluate_flow_detailed, evaluate_udp_flow, is_builtin_bypass_host,
    matches_udp_allow_ports, split_rule_tokens, udp_flow_may_be_blocked, validate_app_token,
};
pub use model::{
    ResolvedProxyEndpoint, TransparentAction, TransparentBridgeError, TransparentBridgeErrorCode,
    TransparentConfig, TransparentMode, TransparentProxyServer, TransparentRule,
    TransparentRuntimeSnapshot, TransparentStatus, UdpPolicy, is_valid_proxy_host,
};
