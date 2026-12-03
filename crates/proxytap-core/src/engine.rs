use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use thiserror::Error;
use tokio::runtime::{Builder, Runtime};
use tokio_util::sync::CancellationToken;

use crate::pac::{PacError, PacServer, fetch_gfwlist as fetch_gfwlist_async};
use crate::proxy::{MitmPacRoutePolicy, MitmRuntime};
use crate::shadowsocks::{EndpointConfig, ShadowsocksError, ShadowsocksHttpServer};
use proxytap_mitm::MitmConfig;
use proxytap_traffic::TrafficReporter;

#[derive(Debug, Clone)]
pub struct EngineStartSpec {
    pub http_listen_addr: String,
    pub http_port: u16,
    pub pac_port: u16,
    pub endpoint: EndpointConfig,
    pub pac_script: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineStatus {
    pub running: bool,
    pub http_addr: Option<SocketAddr>,
    pub pac_addr: Option<SocketAddr>,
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
    fn start(&self, spec: &EngineStartSpec) -> Result<EngineStatus, CoreError>;
    fn switch_endpoint(
        &self,
        http_listen_addr: &str,
        http_port: u16,
        endpoint: &EndpointConfig,
    ) -> Result<EngineStatus, CoreError>;
    fn stop(&self);
    fn status(&self) -> EngineStatus;
    fn update_pac_script(&self, pac_script: String);
    fn update_mitm_config(&self, _config: MitmConfig) {}
    fn update_mitm_ca_trusted(&self, _trusted: bool) {}
    fn update_mitm_pac_policy(&self, _policy: MitmPacRoutePolicy) {}
    fn fetch_gfwlist(&self, url: &str, http_proxy: Option<&str>) -> Result<String, CoreError>;
    fn shutdown(&self);
}

struct RunningServices {
    http: ShadowsocksHttpServer,
    pac: PacServer,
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
                tokio::join!(services.pac.shutdown(), services.http.shutdown());
            });
        }
    }
}

impl ProxyEngine for LocalProxyEngine {
    fn start(&self, spec: &EngineStartSpec) -> Result<EngineStatus, CoreError> {
        let _lifecycle = self
            .lifecycle_lock
            .lock()
            .map_err(|_| CoreError::LockPoisoned)?;
        let prev = {
            let mut guard = self.running.lock().map_err(|_| CoreError::LockPoisoned)?;
            guard.take()
        };
        self.stop_inner(prev);

        let mitm_rt = self.current_mitm_runtime();
        let traffic_rep = self.current_traffic_reporter();
        let started = self.runtime.block_on(async {
            let session_conn_cancel = CancellationToken::new();
            let (http_res, pac_res) = tokio::join!(
                ShadowsocksHttpServer::start_with_mitm_and_traffic(
                    &spec.http_listen_addr,
                    spec.http_port,
                    &spec.endpoint,
                    session_conn_cancel.clone(),
                    mitm_rt,
                    traffic_rep,
                ),
                PacServer::start(spec.pac_port, spec.pac_script.clone()),
            );

            match (http_res, pac_res) {
                (Ok(http), Ok(pac)) => Ok(RunningServices {
                    http,
                    pac,
                    session_conn_cancel,
                }),
                (Ok(http), Err(pac_err)) => {
                    // Roll back HTTP listener cleanly so no socket leaks on partial failure.
                    http.shutdown().await;
                    Err(CoreError::Pac(pac_err))
                }
                (Err(http_err), Ok(pac)) => {
                    // Roll back PAC listener cleanly so no socket leaks on partial failure.
                    pac.shutdown().await;
                    Err(CoreError::Shadowsocks(http_err))
                }
                (Err(http_err), Err(_)) => Err(CoreError::Shadowsocks(http_err)),
            }
        })?;

        let status = EngineStatus {
            running: true,
            http_addr: Some(started.http.local_addr()),
            pac_addr: Some(started.pac.local_addr()),
        };
        let mut guard = self.running.lock().map_err(|_| CoreError::LockPoisoned)?;
        *guard = Some(started);
        Ok(status)
    }

    fn switch_endpoint(
        &self,
        http_listen_addr: &str,
        http_port: u16,
        endpoint: &EndpointConfig,
    ) -> Result<EngineStatus, CoreError> {
        let _lifecycle = self
            .lifecycle_lock
            .lock()
            .map_err(|_| CoreError::LockPoisoned)?;
        let prev = {
            let mut guard = self.running.lock().map_err(|_| CoreError::LockPoisoned)?;
            guard.take()
        };
        let Some(RunningServices {
            http,
            pac,
            session_conn_cancel,
        }) = prev
        else {
            return Err(CoreError::NotRunning);
        };

        let mitm_rt = self.current_mitm_runtime();
        let traffic_rep = self.current_traffic_reporter();
        let started = self.runtime.block_on(async {
            // Stop only the listening socket so existing in-flight tunnels finish cleanly
            // across endpoint switches; a later `stop()` cancels `session_conn_cancel` and
            // aborts all tunnels (both pre-switch and post-switch).
            http.shutdown_listener_only().await;
            match ShadowsocksHttpServer::start_with_mitm_and_traffic(
                http_listen_addr,
                http_port,
                endpoint,
                session_conn_cancel.clone(),
                mitm_rt,
                traffic_rep,
            )
            .await
            {
                Ok(new_http) => Ok(RunningServices {
                    http: new_http,
                    pac,
                    session_conn_cancel,
                }),
                Err(err) => {
                    // Release PAC listener & active tunnels so failed hot-swap leaves no orphan socket.
                    session_conn_cancel.cancel();
                    pac.shutdown().await;
                    Err(CoreError::Shadowsocks(err))
                }
            }
        })?;

        let status = EngineStatus {
            running: true,
            http_addr: Some(started.http.local_addr()),
            pac_addr: Some(started.pac.local_addr()),
        };
        let mut guard = self.running.lock().map_err(|_| CoreError::LockPoisoned)?;
        *guard = Some(started);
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
                pac_addr: Some(s.pac.local_addr()),
            },
            None => EngineStatus::default(),
        }
    }

    fn update_pac_script(&self, pac_script: String) {
        if let Ok(guard) = self.running.lock()
            && let Some(services) = guard.as_ref()
        {
            services.pac.update_pac(pac_script);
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

    fn update_mitm_pac_policy(&self, policy: MitmPacRoutePolicy) {
        if let Some(rt) = self.current_mitm_runtime() {
            rt.update_pac_policy(policy);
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
            "LocalProxyEngine should run 4..=8 Tokio worker threads so concurrent TLS/PAC work cannot starve, got {workers}"
        );
    }
}
