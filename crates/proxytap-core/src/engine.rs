use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use thiserror::Error;
use tokio::runtime::{Builder, Runtime};
use tokio_util::sync::CancellationToken;

use crate::pac::{PacError, fetch_gfwlist as fetch_gfwlist_async};
use crate::proxy::{LocalRoutePolicy, MitmRuntime};
use crate::shadowsocks::{EndpointConfig, ShadowsocksError, ShadowsocksHttpServer};
use proxytap_mitm::MitmConfig;
use proxytap_traffic::TrafficReporter;

#[derive(Clone, PartialEq, Eq)]
pub enum UpstreamEndpoint {
    Shadowsocks(EndpointConfig),
    Http {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
}

impl UpstreamEndpoint {
    pub fn valid_http_host(host: &str) -> bool {
        let host = host.trim();
        if host.contains([':', '[', ']']) {
            return proxytap_mitm::net_match::strip_brackets(host)
                .parse::<std::net::Ipv6Addr>()
                .is_ok();
        }
        !host.is_empty()
            && !host.chars().any(|c| {
                c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '@' | '\\')
            })
    }

    pub fn valid_http_auth(user: &str, pass: &str) -> bool {
        if user.is_empty() {
            return pass.is_empty();
        }
        !user.trim().is_empty()
            && !user.contains(':')
            && !user.chars().chain(pass.chars()).any(char::is_control)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ListenerAction {
    Start,
    Switch,
}

#[derive(Debug, Clone)]
pub struct EngineStartSpec {
    pub http_listen_addr: String,
    pub http_port: u16,
    pub endpoint: EndpointConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineStatus {
    pub running: bool,
    pub http_addr: Option<SocketAddr>,
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("failed to create async runtime: {0}")]
    Runtime(#[from] std::io::Error),
    #[error("{0}")]
    Shadowsocks(#[from] ShadowsocksError),
    #[error("{0}")]
    Pac(#[from] PacError),
    #[error("proxy engine is not running")]
    NotRunning,
    #[error("proxy engine internal lock poisoned")]
    LockPoisoned,
}

pub trait ProxyEngine: Send + Sync {
    /// Existing SS-only engine implementations continue to work and reject other protocols.
    fn apply_upstream(
        &self,
        listen: &str,
        port: u16,
        endpoint: &UpstreamEndpoint,
        action: ListenerAction,
    ) -> Result<EngineStatus, CoreError> {
        let UpstreamEndpoint::Shadowsocks(ss) = endpoint else {
            return Err(ShadowsocksError::InvalidServerConfig(
                "engine does not support HTTP upstreams".into(),
            )
            .into());
        };
        match action {
            ListenerAction::Start => self.start(&EngineStartSpec {
                http_listen_addr: listen.to_owned(),
                http_port: port,
                endpoint: ss.clone(),
            }),
            ListenerAction::Switch => self.switch_endpoint(listen, port, ss),
        }
    }

    fn start(&self, spec: &EngineStartSpec) -> Result<EngineStatus, CoreError>;
    fn switch_endpoint(
        &self,
        http_listen_addr: &str,
        http_port: u16,
        endpoint: &EndpointConfig,
    ) -> Result<EngineStatus, CoreError>;
    fn stop(&self);
    fn status(&self) -> EngineStatus;
    fn update_mitm_config(&self, _config: MitmConfig) {}
    fn update_mitm_ca_trusted(&self, _trusted: bool) {}
    fn update_route_policy(&self, _policy: LocalRoutePolicy) {}
    fn fetch_gfwlist(&self, url: &str, http_proxy: Option<&str>) -> Result<String, CoreError>;
    fn shutdown(&self);
}

struct RunningServices {
    http: ShadowsocksHttpServer,
    session_conn_cancel: CancellationToken,
}

pub struct LocalProxyEngine {
    runtime: Runtime,
    /// Serializes `start()` and `stop()` so concurrent background requests never race
    /// on port bindings or leak an overwritten server instance.
    lifecycle_lock: Mutex<()>,
    running: Mutex<Option<RunningServices>>,
    mitm_runtime: Mutex<Option<Arc<MitmRuntime>>>,
    traffic_reporter: Mutex<TrafficReporter>,
}

fn engine_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(4, 8)
}

impl LocalProxyEngine {
    pub fn new() -> Result<Self, CoreError> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(engine_worker_threads())
            .thread_name("proxytap-core")
            .enable_all()
            .build()?;
        Ok(Self {
            runtime,
            lifecycle_lock: Mutex::new(()),
            running: Mutex::new(None),
            mitm_runtime: Mutex::new(None),
            traffic_reporter: Mutex::new(TrafficReporter::noop()),
        })
    }

    pub fn attach_mitm_runtime(&self, mitm_runtime: Arc<MitmRuntime>) {
        if let Ok(mut guard) = self.mitm_runtime.lock() {
            *guard = Some(mitm_runtime);
        }
    }

    pub fn attach_traffic_reporter(&self, reporter: TrafficReporter) {
        if let Ok(mut guard) = self.traffic_reporter.lock() {
            *guard = reporter;
        }
    }

    fn current_mitm_runtime(&self) -> Option<Arc<MitmRuntime>> {
        self.mitm_runtime.lock().ok().and_then(|g| g.clone())
    }

    fn current_traffic_reporter(&self) -> TrafficReporter {
        self.traffic_reporter
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_else(TrafficReporter::noop)
    }

    fn stop_inner(&self, existing: Option<RunningServices>) {
        if let Some(services) = existing {
            services.session_conn_cancel.cancel();
            self.runtime.block_on(async {
                services.http.shutdown().await;
            });
        }
    }
}

impl ProxyEngine for LocalProxyEngine {
    fn start(&self, spec: &EngineStartSpec) -> Result<EngineStatus, CoreError> {
        self.apply_upstream(
            &spec.http_listen_addr,
            spec.http_port,
            &UpstreamEndpoint::Shadowsocks(spec.endpoint.clone()),
            ListenerAction::Start,
        )
    }

    fn switch_endpoint(
        &self,
        listen: &str,
        port: u16,
        endpoint: &EndpointConfig,
    ) -> Result<EngineStatus, CoreError> {
        self.apply_upstream(
            listen,
            port,
            &UpstreamEndpoint::Shadowsocks(endpoint.clone()),
            ListenerAction::Switch,
        )
    }

    fn apply_upstream(
        &self,
        listen: &str,
        port: u16,
        endpoint: &UpstreamEndpoint,
        action: ListenerAction,
    ) -> Result<EngineStatus, CoreError> {
        let _lifecycle = self
            .lifecycle_lock
            .lock()
            .map_err(|_| CoreError::LockPoisoned)?;
        let prev = self
            .running
            .lock()
            .map_err(|_| CoreError::LockPoisoned)?
            .take();
        let session_conn_cancel = match action {
            ListenerAction::Start => {
                self.stop_inner(prev);
                CancellationToken::new()
            }
            ListenerAction::Switch => {
                // Keep old tunnels alive across switches. A later stop cancels the entire session.
                let prev = prev.ok_or(CoreError::NotRunning)?;
                self.runtime.block_on(prev.http.shutdown_listener_only());
                prev.session_conn_cancel
            }
        };
        let started = self.runtime.block_on(ShadowsocksHttpServer::start_upstream(
            listen,
            port,
            endpoint,
            session_conn_cancel.clone(),
            self.current_mitm_runtime(),
            self.current_traffic_reporter(),
        ));
        let http = started.inspect_err(|_| session_conn_cancel.cancel())?;
        let status = EngineStatus {
            running: true,
            http_addr: Some(http.local_addr()),
        };
        *self.running.lock().map_err(|_| CoreError::LockPoisoned)? = Some(RunningServices {
            http,
            session_conn_cancel,
        });
        Ok(status)
    }

    fn stop(&self) {
        let _lifecycle = self.lifecycle_lock.lock();
        let existing = self.running.lock().ok().and_then(|mut g| g.take());
        self.stop_inner(existing);
    }

    fn status(&self) -> EngineStatus {
        let Ok(guard) = self.running.lock() else {
            return EngineStatus::default();
        };
        match guard.as_ref() {
            Some(s) => EngineStatus {
                running: true,
                http_addr: Some(s.http.local_addr()),
            },
            None => EngineStatus::default(),
        }
    }

    fn update_mitm_config(&self, config: MitmConfig) {
        if let Some(rt) = self.current_mitm_runtime() {
            rt.update_config(config);
        }
    }

    fn update_mitm_ca_trusted(&self, trusted: bool) {
        if let Some(rt) = self.current_mitm_runtime() {
            rt.set_ca_trusted(trusted);
        }
    }

    fn update_route_policy(&self, policy: LocalRoutePolicy) {
        if let Some(rt) = self.current_mitm_runtime() {
            rt.update_route_policy(policy);
        }
    }

    fn fetch_gfwlist(&self, url: &str, http_proxy: Option<&str>) -> Result<String, CoreError> {
        self.runtime
            .block_on(fetch_gfwlist_async(url, http_proxy))
            .map_err(CoreError::Pac)
    }

    fn shutdown(&self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_runtime_allocates_enough_workers_to_avoid_two_thread_starvation() {
        let engine = LocalProxyEngine::new().expect("create engine");
        let workers = engine.runtime.metrics().num_workers();
        assert!(
            (4..=8).contains(&workers),
            "LocalProxyEngine should run 4..=8 Tokio worker threads so concurrent TLS/proxy work cannot starve, got {workers}"
        );
    }
}
