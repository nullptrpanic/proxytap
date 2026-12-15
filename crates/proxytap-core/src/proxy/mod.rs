pub(crate) mod body_rewrite;
pub(crate) mod connect;
pub(crate) mod dial;
mod exchange;
pub(crate) mod http_relay;
pub(crate) mod plain_http;
pub(crate) mod runtime;
pub(crate) mod telemetry_body;
pub(crate) mod tls_mitm;
pub(crate) mod upstream_tls;
pub(crate) mod ws_bridge;

#[cfg(test)]
#[path = "tests_mitm.rs"]
mod tests_mitm;

#[cfg(test)]
#[path = "tests_relay.rs"]
mod tests_relay;

pub use connect::{
    INTERNAL_APP_HEADER, INTERNAL_REMOTE_IP_HEADER, INTERNAL_ROUTE_HEADER, INTERNAL_TOKEN_HEADER,
    INTERNAL_UPSTREAM_AUTH_HEADER, INTERNAL_UPSTREAM_HEADER,
};
pub use dial::PrefixedStream;
pub use runtime::{LocalRoutePolicy, MitmRuntime};
pub use tls_mitm::serve_http_or_mitm_connection;
