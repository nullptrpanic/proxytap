mod mitm_service;
mod pac_service;
mod sysproxy_coord;
mod transparent_coord;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use proxytap_core::pac::{compile_rules, decode_gfwlist, generate_pac_with_mitm};
use proxytap_core::{CoreError, EngineStartSpec, EngineStatus, ProxyEngine};
use proxytap_daemon::SysProxyError;
use proxytap_logger::{
    FileLogHandle, LOG_FILE_NAME, LoggerEntry, error, info, resolve_log_dir, warn,
};
use proxytap_mitm::{CaError, CaTrustStatus, MitmCaManager, MitmConfig};
use proxytap_traffic::{TrafficConfig, TrafficHub, TrafficReporter};
use proxytap_transparent::{
    NoopTransparentProxyBackend, TransparentAction, TransparentBridgeError, TransparentError,
    TransparentProxyBackend, TransparentProxyServer, TransparentRule, TransparentStatus, UdpPolicy,
};
use thiserror::Error;

use crate::config::{
    AppLanguage, Config, ConfigError, ConfigStore, HttpConfig, PacConfig, ProxyMode, ServerConfig,
    SsUrlError, parse_ss_url,
};
use crate::node_ca_env::{LaunchEnvBackend, NodeCaEnvSync, NoopLaunchEnvBackend};
use crate::tray::{TrayServerItem, TraySnapshot};

pub use mitm_service::MitmToggleOutcome;
pub use pac_service::pac_url_with_timestamp;
pub use sysproxy_coord::{RealSysProxyBackend, SysProxyBackend};

use pac_service::{CachedPac, hash_mitm_config};
use transparent_coord::{
    TransparentFollowUp, TransparentUpdate, bump_transparent_cancel_epoch, bump_transparent_epoch,
    sanitize_transparent_proxy_refs, transparent_needs_reconcile,
};

#[derive(Debug, Error)]
pub enum ControllerError {
    #[error("no server selected")]
    NoServerSelected,
    #[error("selected server not found")]
    ServerNotFound,
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("{0}")]
    SsUrl(#[from] SsUrlError),
    #[error("{0}")]
    Core(#[from] CoreError),
    #[error("{0}")]
    SysProxy(#[from] SysProxyError),
    #[error("{0}")]
    Transparent(#[from] TransparentError),
    #[error("config saved to disk, but failed to sync to transparent proxy extension: {0}")]
    TransparentSyncFailed(TransparentBridgeError),
    #[error("{0}")]
    MitmCa(#[from] CaError),
    #[error("failed to read or clear log file: {0}")]
    LogIo(#[from] std::io::Error),
    #[error("controller state lock poisoned")]
    LockPoisoned,
}

struct ControllerState {
    config: Config,
    helper_needs_approval: bool,
    sysproxy_applied: bool,
    pending_sysproxy_clear: bool,
    transparent_status: TransparentStatus,
    /// Monotonically incremented on every transparent-affecting state change (enable/disable,
    /// mode/server/preferences/MITM/transparent-rule edits, rollback, shutdown) so slow
    /// NE IPC calls can detect staleness and skip superseded operations or issue compensating stops.
    transparent_epoch: u64,
    /// Last `transparent_epoch` that the extension explicitly confirmed applying via `start()` or
    /// `sync_config()`, tracked separately from the on-disk config version.
    transparent_applied_epoch: Option<u64>,
    /// Set when the last attempt to push the latest persisted config to the extension failed,
    /// ensuring an identical retry save (or watchdog tick) does not skip re-syncing.
    transparent_sync_dirty: bool,
    /// Incremented ONLY on explicit disable/rollback/shutdown so an in-flight
    /// `set_transparent_enabled(true)` distinguishes a concurrent cancel from a live config edit.
    transparent_cancel_epoch: u64,
    /// Incremented on every explicit `enabled` state transition so `reconcile_on_launch` never
    /// overrides a concurrent user disable after releasing locks for slow NE status checks.
    enabled_intent_epoch: u64,
    /// Incremented on every `update_gfwlist` start and every `gfwlist_url` preference edit so
    /// slower concurrent or stale-URL GFWList fetches are discarded instead of overwriting newer rules.
    gfwlist_epoch: u64,
    cached_pac: Option<CachedPac>,
}

/// Captures a startup/switch rollback failure alongside the cancel epoch when the caller must
/// stop the transparent proxy extension AFTER releasing `op_lock` (preserving the strict lock
/// hierarchy without stopping a newer concurrently re-enabled tunnel).
struct RollbackFailure {
    err: ControllerError,
    stop_transparent_epoch: Option<u64>,
}

/// Strict lock acquisition hierarchy (no lock ever acquires an earlier lock):
///   1. `op_lock` (local engine / sysproxy / PAC / MITM mutations) — NEVER acquires `transparent_lock`
///   2. `transparent_lock` (slow NE IPC) — NEVER acquires `op_lock`
///   3. `persist_lock` (serializes `config.json` writes so disk I/O never holds `state`)
///   4. `state` (microsecond-only pure in-memory reads/writes; UI snapshot reads never block on I/O)
pub struct TrayAppController<
    E: ProxyEngine,
    B: SysProxyBackend,
    T: TransparentProxyBackend = NoopTransparentProxyBackend,
> {
    store: ConfigStore,
    engine: Arc<E>,
    sysproxy: Arc<B>,
    transparent: Arc<T>,
    mitm_ca: Arc<MitmCaManager>,
    mitm_internal_token: String,
    node_ca_env: NodeCaEnvSync,
    traffic_hub: Arc<TrafficHub>,
    log_handle: Option<FileLogHandle>,
    /// Set once `shutdown()` begins; prevents any in-flight or subsequent background task
    /// from re-enabling the proxy engine, system proxy, or transparent proxy extension.
    shutting_down: AtomicBool,
    op_lock: Mutex<()>,
    transparent_lock: Mutex<()>,
    persist_lock: Mutex<()>,
    state: Mutex<ControllerState>,
}

impl<E: ProxyEngine, B: SysProxyBackend> TrayAppController<E, B, NoopTransparentProxyBackend> {
    pub fn new(
        store: ConfigStore,
        engine: Arc<E>,
        sysproxy: Arc<B>,
        log_handle: Option<FileLogHandle>,
    ) -> Result<Self, ControllerError> {
        Self::with_transparent(
            store,
            engine,
            sysproxy,
            Arc::new(NoopTransparentProxyBackend),
            log_handle,
        )
    }
}

impl<E: ProxyEngine, B: SysProxyBackend, T: TransparentProxyBackend> TrayAppController<E, B, T> {
    pub fn with_transparent(
        store: ConfigStore,
        engine: Arc<E>,
        sysproxy: Arc<B>,
        transparent: Arc<T>,
        log_handle: Option<FileLogHandle>,
    ) -> Result<Self, ControllerError> {
        let mut config = store.load()?;
        let mitm_ca = Arc::new(MitmCaManager::new(store.app_support_dir().clone()));
        let mitm_internal_token = uuid::Uuid::new_v4().simple().to_string();
        let traffic_hub = TrafficHub::new(TrafficConfig::default());
        let mut cached_pac = None;
        if config.pac.rule_count == 0
            && let Ok(text) = decode_gfwlist(&store.read_gfwlist_b64())
        {
            let compiled = compile_rules(&text, &store.read_user_rules_lossy());
            let mitm_for_pac = (!config.transparent.enabled).then_some(&config.mitm);
            let pac_script = generate_pac_with_mitm(
                &compiled,
                mitm_for_pac,
                &config.http.listen_addr,
                config.http.port,
            );
            let rule_count = compiled.rule_count();
            let mitm_hash = mitm_for_pac.map_or(0, hash_mitm_config);
            config.pac.rule_count = rule_count;
            cached_pac = Some(CachedPac {
                listen_addr: config.http.listen_addr.clone(),
                http_port: config.http.port,
                pac_embeds_mitm: mitm_for_pac.is_some(),
                mitm_hash,
                pac_script,
                proxy_domains: compiled.proxy_domains.into_iter().collect(),
                direct_domains: compiled.direct_domains.into_iter().collect(),
                rule_count,
            });
        }
        Ok(Self {
            store,
            engine,
            sysproxy,
            transparent,
            mitm_ca,
            mitm_internal_token,
            node_ca_env: NodeCaEnvSync::new(Arc::new(NoopLaunchEnvBackend)),
            traffic_hub,
            log_handle,
            shutting_down: AtomicBool::new(false),
            op_lock: Mutex::new(()),
            transparent_lock: Mutex::new(()),
            persist_lock: Mutex::new(()),
            state: Mutex::new(ControllerState {
                config,
                helper_needs_approval: false,
                sysproxy_applied: false,
                pending_sysproxy_clear: false,
                transparent_status: TransparentStatus::Stopped,
                transparent_epoch: 0,
                transparent_applied_epoch: None,
                transparent_sync_dirty: false,
                transparent_cancel_epoch: 0,
                enabled_intent_epoch: 0,
                gfwlist_epoch: 0,
                cached_pac,
            }),
        })
    }

    pub fn with_launch_env(mut self, backend: Arc<dyn LaunchEnvBackend>) -> Self {
        self.node_ca_env = NodeCaEnvSync::new(backend);
        self
    }

    fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Persists a cloned candidate config under `persist_lock` WITHOUT holding `state` across
    /// disk I/O, guaranteeing UI reads never block on fsync and in-memory state never diverges
    /// from disk when `store.save()` fails.
    fn save_and_commit<R>(
        &self,
        mutate_cfg: impl FnOnce(&mut Config) -> Result<R, ControllerError>,
        commit_state: impl FnOnce(&mut ControllerState, &R),
    ) -> Result<(Config, R), ControllerError> {
        self.save_and_commit_if(|_| true, mutate_cfg, commit_state)?
            .ok_or(ControllerError::LockPoisoned)
    }

    /// Like [`Self::save_and_commit`], but atomically evaluates `can_commit(&guard)` under
    /// `persist_lock` before persisting so a superseded background start can never overwrite
    /// a concurrent disable or shutdown.
    fn save_and_commit_if<R>(
        &self,
        can_commit: impl FnOnce(&ControllerState) -> bool,
        mutate_cfg: impl FnOnce(&mut Config) -> Result<R, ControllerError>,
        commit_state: impl FnOnce(&mut ControllerState, &R),
    ) -> Result<Option<(Config, R)>, ControllerError> {
        let _persist = self
            .persist_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let (next_cfg, meta) = {
            let guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if !can_commit(&guard) {
                return Ok(None);
            }
            let mut next_cfg = guard.config.clone();
            let meta = mutate_cfg(&mut next_cfg)?;
            (next_cfg, meta)
        };
        // Synchronous disk I/O executes strictly outside `self.state`.
        self.store.save(&next_cfg)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        guard.config = next_cfg.clone();
        commit_state(&mut guard, &meta);
        Ok(Some((next_cfg, meta)))
    }

    pub fn config(&self) -> Config {
        self.state
            .lock()
            .map(|s| s.config.clone())
            .unwrap_or_default()
    }

    pub fn engine_status(&self) -> EngineStatus {
        self.engine.status()
    }

    pub fn traffic_hub(&self) -> Arc<TrafficHub> {
        Arc::clone(&self.traffic_hub)
    }

    pub fn traffic_reporter(&self) -> TrafficReporter {
        self.traffic_hub.reporter()
    }

    pub fn has_pending_sysproxy_clear(&self) -> bool {
        self.state
            .lock()
            .map(|g| g.pending_sysproxy_clear)
            .unwrap_or(false)
    }

    pub fn has_unsynced_transparent_config(&self) -> bool {
        self.state
            .lock()
            .map(|g| g.transparent_sync_dirty)
            .unwrap_or(false)
    }

    pub fn tray_snapshot(&self) -> TraySnapshot {
        let Ok(guard) = self.state.lock() else {
            return TraySnapshot::default();
        };
        let cfg = &guard.config;
        let selected_id = cfg.selected_server.as_deref();
        let servers = cfg
            .servers
            .iter()
            .map(|s| TrayServerItem {
                id: s.id.clone(),
                label: s.display_label(),
                selected: selected_id == Some(s.id.as_str()),
            })
            .collect();
        let selected_server_label = cfg.selected().map(ServerConfig::display_label);
        let uses_sysproxy = cfg.uses_system_proxy();
        TraySnapshot {
            enabled: cfg.enabled,
            mode: cfg.mode,
            system_proxy_enabled: uses_sysproxy,
            language: cfg.language,
            helper_needs_approval: cfg.enabled && uses_sysproxy && guard.helper_needs_approval,
            transparent_enabled: cfg.transparent.enabled,
            transparent_status: guard.transparent_status.clone(),
            mitm_enabled: cfg.mitm.enabled,
            servers,
            selected_server_label,
            http_listen_addr: cfg.http.listen_addr.clone(),
            http_port: cfg.http.port,
            pac_port: cfg.pac.port,
        }
    }

    pub fn reconcile_on_launch(&self) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let mitm_active = self.config().mitm.enabled
                && self.mitm_ca.check_trust_status() == CaTrustStatus::Trusted;
            self.sync_node_ca_env(mitm_active);
        }
        let (launch_enabled, launch_transparent_enabled, launch_intent_epoch) = self
            .state
            .lock()
            .map(|g| {
                (
                    g.config.enabled,
                    g.config.transparent.enabled,
                    g.enabled_intent_epoch,
                )
            })
            .unwrap_or((false, false, 0));
        // Skip NETransparentProxyManager IPC when transparent proxy is disabled so launch
        // and immediate tray toggles never wait on the system-extension query.
        if launch_transparent_enabled {
            let needs_clear_enabled = {
                let _tp = self
                    .transparent_lock
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                if self.is_shutting_down() {
                    return Ok(());
                }
                let tp_status = self.transparent.status();
                if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = tp_status.clone();
                    tp_status == TransparentStatus::NeedsApproval
                        && guard.config.transparent.enabled
                } else {
                    false
                }
            };
            if needs_clear_enabled && !self.is_shutting_down() {
                let _ = self.save_and_commit_if(
                    |g| {
                        g.config.transparent.enabled
                            && g.transparent_status == TransparentStatus::NeedsApproval
                    },
                    |cfg| {
                        cfg.transparent.enabled = false;
                        Ok(())
                    },
                    |guard, _| {
                        guard.cached_pac = None;
                    },
                );
            }
        }
        if !launch_enabled || self.is_shutting_down() {
            return Ok(());
        }
        let outcome = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let still_wanted = self
                .state
                .lock()
                .map(|g| g.config.enabled && g.enabled_intent_epoch == launch_intent_epoch)
                .unwrap_or(false);
            if !still_wanted {
                return Ok(());
            }
            self.set_enabled_locked(true, || {})
        };
        let tp_follow_up = self.finish_op_outcome(outcome)?;
        self.run_transparent_follow_up(tp_follow_up);
        Ok(())
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<(), ControllerError> {
        self.set_enabled_with_progress(enabled, || {})
    }

    pub fn set_enabled_with_progress<F: FnOnce()>(
        &self,
        enabled: bool,
        on_local_ready: F,
    ) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        let outcome = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            self.set_enabled_locked(enabled, on_local_ready)
        };
        let tp_follow_up = self.finish_op_outcome(outcome)?;
        // Execute potentially slow transparent-proxy NE IPC outside `op_lock`.
        self.run_transparent_follow_up(tp_follow_up);
        Ok(())
    }

    fn set_enabled_locked<F: FnOnce()>(
        &self,
        enabled: bool,
        on_local_ready: F,
    ) -> Result<TransparentFollowUp, RollbackFailure> {
        if self.is_shutting_down() {
            return Ok(TransparentFollowUp::None);
        }

        if !enabled {
            let (prev_cfg, had_sysproxy_applied) = self
                .state
                .lock()
                .map(|g| (g.config.clone(), g.sysproxy_applied))
                .unwrap_or_else(|_| (self.config(), false));

            // Clear system proxy BEFORE tearing down local listeners so a daemon / SCPreferences
            // failure never strands macOS pointing at a dead local port.
            if let Err(err) = self.clear_system_proxy_if_needed(1) {
                let entry = LoggerEntry::new().with_error(&err);
                warn!(
                    entry = entry,
                    "clear system proxy on disable failed; keeping local proxy active"
                );
                return Err(RollbackFailure {
                    err: ControllerError::SysProxy(err),
                    stop_transparent_epoch: None,
                });
            }

            let mut need_stop_tp = false;
            let mut stop_epoch = 0;
            if let Err(err) = self.save_and_commit(
                |cfg| {
                    cfg.enabled = false;
                    Ok(())
                },
                |guard, _| {
                    guard.enabled_intent_epoch = guard.enabled_intent_epoch.wrapping_add(1);
                    need_stop_tp = transparent_needs_reconcile(
                        guard.config.transparent.enabled,
                        &guard.transparent_status,
                    );
                    guard.helper_needs_approval = false;
                    guard.sysproxy_applied = false;
                    guard.pending_sysproxy_clear = false;
                    guard.transparent_status = TransparentStatus::Stopped;
                    stop_epoch = bump_transparent_cancel_epoch(guard);
                },
            ) {
                // Persistence failed after clearing system proxy while engine & in-memory
                // `enabled` remain active: compensate by re-applying system proxy so OS settings
                // do not diverge from the still-enabled runtime state.
                if had_sysproxy_applied
                    && prev_cfg.enabled
                    && prev_cfg.uses_system_proxy()
                    && !self.is_shutting_down()
                {
                    self.apply_system_proxy_for_mode(prev_cfg.mode, &prev_cfg);
                }
                return Err(RollbackFailure {
                    err,
                    stop_transparent_epoch: None,
                });
            }

            self.engine.stop();
            // Local listeners are already torn down and state persisted; let the UI
            // reflect the change immediately before NE teardown finishes.
            on_local_ready();

            info!("proxytap disabled");
            return Ok(if need_stop_tp {
                TransparentFollowUp::Stop { epoch: stop_epoch }
            } else {
                TransparentFollowUp::None
            });
        }

        let cfg = self.config();
        self.start_engine_or_rollback(&cfg)?;

        if self.is_shutting_down() {
            self.engine.stop();
            return Ok(TransparentFollowUp::None);
        }

        let mut start_epoch = 0;
        let next_cfg = match self.save_and_commit(
            |cfg| {
                cfg.enabled = true;
                Ok(())
            },
            |guard, _| {
                guard.enabled_intent_epoch = guard.enabled_intent_epoch.wrapping_add(1);
                start_epoch = bump_transparent_epoch(guard);
            },
        ) {
            Ok((next_cfg, _)) => next_cfg,
            Err(err) => {
                // Persistence failed after starting local engine; stop engine so runtime
                // remains consistent with persisted & in-memory `enabled = false`.
                self.engine.stop();
                return Err(RollbackFailure {
                    err,
                    stop_transparent_epoch: None,
                });
            }
        };

        // Local HTTP + PAC engine is live and config saved; update tray immediately
        // instead of blocking user feedback behind daemon cold-spawn + SCPreferences.
        on_local_ready();

        if self.is_shutting_down() {
            self.engine.stop();
            let _ = self.sysproxy.clear_if_approved();
            return Ok(TransparentFollowUp::None);
        }

        self.apply_system_proxy_for_mode(next_cfg.mode, &next_cfg);

        if self.is_shutting_down() {
            self.engine.stop();
            let _ = self.sysproxy.clear_if_approved();
            return Ok(TransparentFollowUp::None);
        }

        info!("proxytap enabled");
        Ok(if next_cfg.transparent.enabled {
            TransparentFollowUp::Start { epoch: start_epoch }
        } else {
            TransparentFollowUp::None
        })
    }

    pub fn toggle_enabled_with_progress<F: FnOnce()>(
        &self,
        on_local_ready: F,
    ) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        let outcome = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let next = !self.config().enabled;
            self.set_enabled_locked(next, on_local_ready)
        };
        let tp_follow_up = self.finish_op_outcome(outcome)?;
        self.run_transparent_follow_up(tp_follow_up);
        Ok(())
    }

    pub fn set_mode(&self, mode: ProxyMode) -> Result<(), ControllerError> {
        self.set_mode_with_progress(mode, || {})
    }

    pub fn set_mode_with_progress<F: FnOnce()>(
        &self,
        mode: ProxyMode,
        on_local_ready: F,
    ) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        let (tp_follow_up, clear_err) = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let mut epoch = 0;
            let (cfg, _) = self.save_and_commit(
                |cfg| {
                    cfg.mode = mode;
                    Ok(())
                },
                |guard, _| {
                    if mode == ProxyMode::Manual {
                        guard.helper_needs_approval = false;
                    }
                    epoch = bump_transparent_epoch(guard);
                },
            )?;
            self.sync_engine_mitm_state(&cfg);
            on_local_ready();

            let mut clear_err = None;
            let follow_up = if cfg.enabled && !self.is_shutting_down() {
                if mode == ProxyMode::Manual {
                    if let Err(err) = self.clear_system_proxy_if_needed(1) {
                        let entry = LoggerEntry::new().with_error(&err);
                        warn!(entry = entry, "clear system proxy on Manual mode failed");
                        clear_err = Some(err);
                    }
                } else if cfg.uses_system_proxy() {
                    self.apply_system_proxy_for_mode(mode, &cfg);
                    if self.is_shutting_down() {
                        let _ = self.sysproxy.clear_if_approved();
                        return Ok(());
                    }
                }
                if cfg.transparent.enabled {
                    TransparentFollowUp::Sync { epoch }
                } else {
                    TransparentFollowUp::None
                }
            } else {
                TransparentFollowUp::None
            };
            (follow_up, clear_err)
        };
        self.run_transparent_follow_up(tp_follow_up);
        if let Some(err) = clear_err {
            return Err(ControllerError::SysProxy(err));
        }
        Ok(())
    }

    pub fn set_system_proxy_enabled(&self, enabled: bool) -> Result<(), ControllerError> {
        self.set_system_proxy_enabled_with_progress(enabled, || {})
    }

    pub fn set_system_proxy_enabled_with_progress<F: FnOnce()>(
        &self,
        enabled: bool,
        on_local_ready: F,
    ) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        let (tp_follow_up, clear_err) = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let mut epoch = 0;
            let (cfg, mode_changed) = self.save_and_commit(
                |cfg| {
                    let prev_mode = cfg.mode;
                    cfg.system_proxy_enabled = enabled;
                    if enabled && cfg.mode == ProxyMode::Manual {
                        cfg.mode = ProxyMode::Pac;
                    }
                    Ok(cfg.mode != prev_mode)
                },
                |guard, &mode_changed| {
                    if !enabled {
                        guard.helper_needs_approval = false;
                    }
                    if mode_changed {
                        epoch = bump_transparent_epoch(guard);
                    }
                },
            )?;
            self.sync_engine_mitm_state(&cfg);
            on_local_ready();

            let mut clear_err = None;
            let follow_up = if cfg.enabled && !self.is_shutting_down() {
                if cfg.uses_system_proxy() {
                    self.apply_system_proxy_for_mode(cfg.mode, &cfg);
                    if self.is_shutting_down() {
                        let _ = self.sysproxy.clear_if_approved();
                        return Ok(());
                    }
                } else if let Err(err) = self.clear_system_proxy_if_needed(1) {
                    let entry = LoggerEntry::new().with_error(&err);
                    warn!(entry = entry, "clear system proxy on toggle off failed");
                    clear_err = Some(err);
                }
                if mode_changed && cfg.transparent.enabled {
                    TransparentFollowUp::Sync { epoch }
                } else {
                    TransparentFollowUp::None
                }
            } else {
                TransparentFollowUp::None
            };
            (follow_up, clear_err)
        };
        self.run_transparent_follow_up(tp_follow_up);
        if let Some(err) = clear_err {
            return Err(ControllerError::SysProxy(err));
        }
        Ok(())
    }

    pub fn select_server(&self, server_id: &str) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        let outcome = (|| -> Result<TransparentFollowUp, RollbackFailure> {
            let _op = self.op_lock.lock().map_err(|_| RollbackFailure {
                err: ControllerError::LockPoisoned,
                stop_transparent_epoch: None,
            })?;
            if self.is_shutting_down() {
                return Ok(TransparentFollowUp::None);
            }
            let mut epoch = 0;
            let (cfg, _) = self
                .save_and_commit(
                    |cfg| {
                        if !cfg.servers.iter().any(|s| s.id == server_id) {
                            return Err(ControllerError::ServerNotFound);
                        }
                        cfg.selected_server = Some(server_id.to_string());
                        Ok(())
                    },
                    |guard, _| {
                        epoch = bump_transparent_epoch(guard);
                    },
                )
                .map_err(|err| RollbackFailure {
                    err,
                    stop_transparent_epoch: None,
                })?;

            if cfg.enabled && !self.is_shutting_down() {
                self.switch_endpoint_or_rollback(&cfg)?;
                if cfg.transparent.enabled {
                    Ok(TransparentFollowUp::Sync { epoch })
                } else {
                    Ok(TransparentFollowUp::None)
                }
            } else {
                Ok(TransparentFollowUp::None)
            }
        })();
        let tp_follow_up = self.finish_op_outcome(outcome)?;
        self.run_transparent_follow_up(tp_follow_up);
        Ok(())
    }

    pub fn import_ss_url(&self, raw: &str) -> Result<ServerConfig, ControllerError> {
        let server = parse_ss_url(raw)?;
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let server_clone = server.clone();
        self.save_and_commit(
            move |cfg| {
                if cfg.selected_server.is_none() {
                    cfg.selected_server = Some(server_clone.id.clone());
                }
                cfg.servers.push(server_clone);
                Ok(())
            },
            |_, _| {},
        )?;
        Ok(server)
    }

    pub fn save_servers(
        &self,
        servers: Vec<ServerConfig>,
        selected_server: Option<String>,
    ) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        let outcome = (|| -> Result<TransparentFollowUp, RollbackFailure> {
            let _op = self.op_lock.lock().map_err(|_| RollbackFailure {
                err: ControllerError::LockPoisoned,
                stop_transparent_epoch: None,
            })?;
            if self.is_shutting_down() {
                return Ok(TransparentFollowUp::None);
            }
            let mut epoch = 0;
            let (cfg, prev_enabled) = self
                .save_and_commit(
                    |cfg| {
                        let prev_enabled = cfg.enabled;
                        let resolved_selected = selected_server
                            .filter(|id| servers.iter().any(|s| s.id == *id))
                            .or_else(|| servers.first().map(|s| s.id.clone()));
                        cfg.servers = servers;
                        cfg.selected_server = resolved_selected;
                        Ok(prev_enabled)
                    },
                    |guard, _| {
                        epoch = bump_transparent_epoch(guard);
                    },
                )
                .map_err(|err| RollbackFailure {
                    err,
                    stop_transparent_epoch: None,
                })?;

            if prev_enabled && !self.is_shutting_down() {
                if cfg.selected().is_some() {
                    self.switch_endpoint_or_rollback(&cfg)?;
                    if cfg.transparent.enabled {
                        Ok(TransparentFollowUp::Sync { epoch })
                    } else {
                        Ok(TransparentFollowUp::None)
                    }
                } else {
                    self.set_enabled_locked(false, || {})
                }
            } else {
                Ok(TransparentFollowUp::None)
            }
        })();
        let tp_follow_up = self.finish_op_outcome(outcome)?;
        self.run_transparent_follow_up(tp_follow_up);
        Ok(())
    }

    pub fn save_preferences(
        &self,
        language: AppLanguage,
        http: HttpConfig,
        pac: PacConfig,
        log_dir: Option<String>,
        log_max_size_mb: u64,
        launch_at_login: bool,
    ) -> Result<(), ControllerError> {
        self.save_preferences_inner(
            language,
            http,
            pac,
            log_dir,
            log_max_size_mb,
            launch_at_login,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_all_preferences(
        &self,
        language: AppLanguage,
        http: HttpConfig,
        pac: PacConfig,
        log_dir: Option<String>,
        log_max_size_mb: u64,
        launch_at_login: bool,
        default_action: TransparentAction,
        default_proxy_id: Option<String>,
        default_udp: UdpPolicy,
        proxies: Vec<TransparentProxyServer>,
        rules: Vec<TransparentRule>,
        mitm: MitmConfig,
    ) -> Result<(), ControllerError> {
        self.save_preferences_inner(
            language,
            http,
            pac,
            log_dir,
            log_max_size_mb,
            launch_at_login,
            Some(TransparentUpdate {
                default_action,
                default_proxy_id,
                default_udp,
                proxies,
                rules,
            }),
            Some(mitm),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn save_preferences_inner(
        &self,
        language: AppLanguage,
        http: HttpConfig,
        pac: PacConfig,
        log_dir: Option<String>,
        log_max_size_mb: u64,
        launch_at_login: bool,
        transparent_update: Option<TransparentUpdate>,
        mitm_update: Option<MitmConfig>,
    ) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        let outcome = (|| -> Result<TransparentFollowUp, RollbackFailure> {
            let _op = self.op_lock.lock().map_err(|_| RollbackFailure {
                err: ControllerError::LockPoisoned,
                stop_transparent_epoch: None,
            })?;
            if self.is_shutting_down() {
                return Ok(TransparentFollowUp::None);
            }
            let normalized_log_dir = log_dir
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let sanitized_transparent = transparent_update.map(|mut tp| {
                sanitize_transparent_proxy_refs(
                    &mut tp.default_proxy_id,
                    &tp.proxies,
                    &mut tp.rules,
                );
                tp
            });

            let live = self.engine.status();
            let live_mismatch = live.running
                && ((http.port != 0 && live.http_addr.is_some_and(|a| a.port() != http.port))
                    || (pac.port != 0 && live.pac_addr.is_some_and(|a| a.port() != pac.port)));

            if self.log_handle.is_some() {
                let dir = resolve_log_dir(normalized_log_dir.as_deref());
                FileLogHandle::validate_dir(&dir).map_err(|e| RollbackFailure {
                    err: ControllerError::LogIo(e),
                    stop_transparent_epoch: None,
                })?;
            }

            let prev_login_item = self.config().launch_at_login;
            let login_item_changed = prev_login_item != launch_at_login;
            if login_item_changed {
                self.sysproxy
                    .set_login_item(launch_at_login)
                    .map_err(|e| RollbackFailure {
                        err: ControllerError::SysProxy(e),
                        stop_transparent_epoch: None,
                    })?;
            }

            let mut epoch = 0;
            let mut should_sync_tp = false;
            let (next_cfg, (_prev_cfg, network_changed, _transparent_changed, mitm_changed)) =
                match self.save_and_commit(
                    |cfg| {
                        let prev = cfg.clone();
                        let http_changed = prev.http != http;
                        let network_changed =
                            http_changed || prev.pac.port != pac.port || live_mismatch;
                        cfg.language = language;
                        cfg.http = http;
                        cfg.pac.port = pac.port;
                        cfg.pac.gfwlist_url = pac.gfwlist_url;
                        cfg.log_dir = normalized_log_dir;
                        cfg.log_max_size_mb = log_max_size_mb;
                        cfg.launch_at_login = launch_at_login;
                        if let Some(tp) = sanitized_transparent {
                            cfg.transparent.default_action = tp.default_action;
                            cfg.transparent.default_proxy_id = tp.default_proxy_id;
                            cfg.transparent.default_udp = tp.default_udp;
                            cfg.transparent.proxies = tp.proxies;
                            cfg.transparent.rules = tp.rules;
                        }
                        let mitm_changed = if let Some(mut effective_mitm) = mitm_update {
                            // Preserve live `mitm.enabled` under lock so a concurrent tray MITM toggle
                            // or CA trust watchdog disable is never overwritten by a stale snapshot.
                            effective_mitm.enabled = prev.mitm.enabled;
                            let changed = prev.mitm != effective_mitm;
                            cfg.mitm = effective_mitm;
                            changed
                        } else {
                            false
                        };
                        let transparent_changed = prev.transparent != cfg.transparent;
                        Ok((prev, network_changed, transparent_changed, mitm_changed))
                    },
                    |guard, &(ref prev, network_changed, transparent_changed, mitm_changed)| {
                        if prev.http != guard.config.http || mitm_changed {
                            guard.cached_pac = None;
                        }
                        if prev.pac.gfwlist_url != guard.config.pac.gfwlist_url {
                            guard.gfwlist_epoch = guard.gfwlist_epoch.wrapping_add(1);
                        }
                        // Advance `transparent_epoch` whenever any transparent-snapshot field changes
                        // OR an earlier extension sync failed (`transparent_sync_dirty`), while leaving
                        // unrelated language/log/login-item saves untouched when already synced.
                        let retry_dirty = guard.transparent_sync_dirty
                            && guard.config.enabled
                            && guard.config.transparent.enabled;
                        should_sync_tp =
                            network_changed || transparent_changed || mitm_changed || retry_dirty;
                        if should_sync_tp {
                            epoch = bump_transparent_epoch(guard);
                            if guard.config.enabled && guard.config.transparent.enabled {
                                guard.transparent_sync_dirty = true;
                            }
                        }
                    },
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        if login_item_changed {
                            let _ = self.sysproxy.set_login_item(prev_login_item);
                        }
                        return Err(RollbackFailure {
                            err,
                            stop_transparent_epoch: None,
                        });
                    }
                };

            if let Some(handle) = &self.log_handle {
                let dir = resolve_log_dir(next_cfg.log_dir.as_deref());
                if let Err(err) = handle.set_config(dir, next_cfg.log_max_size_bytes()) {
                    let entry = LoggerEntry::new().with_error(&err);
                    warn!(entry = entry, "failed to apply persisted log configuration");
                }
            }

            if mitm_changed {
                let mitm_active = if next_cfg.mitm.enabled {
                    let trusted = self.mitm_ca.check_trust_status() == CaTrustStatus::Trusted;
                    self.engine.update_mitm_ca_trusted(trusted);
                    trusted
                } else {
                    false
                };
                self.sync_node_ca_env(mitm_active);
                self.engine.update_mitm_config(next_cfg.mitm.clone());
            }

            if next_cfg.enabled && network_changed && !self.is_shutting_down() {
                self.start_engine_or_rollback(&next_cfg)?;
                if next_cfg.uses_system_proxy() && !self.is_shutting_down() {
                    self.apply_system_proxy_for_mode(next_cfg.mode, &next_cfg);
                    if self.is_shutting_down() {
                        let _ = self.sysproxy.clear_if_approved();
                        self.engine.stop();
                        return Ok(TransparentFollowUp::None);
                    }
                }
            } else if next_cfg.enabled && mitm_changed && !self.is_shutting_down() {
                self.hot_reload_pac_for_mitm_locked(&next_cfg);
            }

            if next_cfg.enabled
                && next_cfg.transparent.enabled
                && should_sync_tp
                && !self.is_shutting_down()
            {
                Ok(TransparentFollowUp::Sync { epoch })
            } else {
                Ok(TransparentFollowUp::None)
            }
        })();
        let tp_follow_up = self.finish_op_outcome(outcome)?;
        self.run_transparent_follow_up_strict(tp_follow_up)
    }

    pub fn shell_export_command(&self) -> String {
        self.config().shell_export_command()
    }

    pub fn log_size_bytes(&self) -> u64 {
        if let Some(handle) = &self.log_handle {
            return handle.size_bytes();
        }
        let path = self.log_path();
        std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
    }

    pub fn clear_logs(&self) -> Result<(), ControllerError> {
        if let Some(handle) = &self.log_handle {
            handle.clear()?;
        } else {
            let path = self.log_path();
            if path.exists() {
                std::fs::write(path, b"")?;
            }
        }
        Ok(())
    }

    pub fn log_path(&self) -> PathBuf {
        if let Some(handle) = &self.log_handle {
            return handle.log_path();
        }
        let cfg = self.config();
        resolve_log_dir(cfg.log_dir.as_deref()).join(LOG_FILE_NAME)
    }

    pub fn shutdown(&self) {
        // Flip shutdown gate & invalidate any in-flight transparent-proxy operations FIRST.
        self.shutting_down.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.state.lock() {
            bump_transparent_cancel_epoch(&mut guard);
        }

        // Wait for any in-flight `op_lock` holder (which checks `shutting_down` and exits
        // promptly), then RELEASE `op_lock` before touching `transparent_lock` so we never
        // nest `op_lock -> transparent_lock`. Since `shutting_down == true`, no subsequent
        // `op_lock` caller can re-enable engine/sysproxy/transparent.
        let (should_clear_sysproxy, should_stop_tp) = {
            let _op = self.op_lock.lock();
            let engine_running = self.engine.status().running;
            self.state
                .lock()
                .map(|guard| {
                    let clear_sys = guard.sysproxy_applied
                        || guard.pending_sysproxy_clear
                        || (guard.config.enabled && guard.config.uses_system_proxy())
                        || (engine_running && guard.config.uses_system_proxy());
                    let stop_tp = transparent_needs_reconcile(
                        guard.config.transparent.enabled,
                        &guard.transparent_status,
                    );
                    (clear_sys, stop_tp)
                })
                .unwrap_or((true, false))
        };

        // Run system-proxy cleanup and transparent-proxy stop concurrently so a slow NE IPC
        // call can never delay restoring macOS system proxy before the quit deadline.
        std::thread::scope(|s| {
            if should_stop_tp {
                s.spawn(|| {
                    let _tp = self.transparent_lock.lock();
                    if let Err(err) = self.transparent.stop() {
                        let entry = LoggerEntry::new().with_error(&err);
                        warn!(entry = entry, "stop transparent proxy on shutdown failed");
                    }
                });
            }
            if should_clear_sysproxy {
                s.spawn(|| {
                    let _ = self.sysproxy.clear_if_approved();
                });
            }
            s.spawn(|| {
                self.sync_node_ca_env(false);
            });
        });
        if let Ok(mut guard) = self.state.lock() {
            guard.sysproxy_applied = false;
            guard.pending_sysproxy_clear = false;
            guard.transparent_status = TransparentStatus::Stopped;
        }
        self.engine.shutdown();
    }

    /// Runs any deferred transparent-proxy stop after `op_lock` has been dropped.
    fn finish_op_outcome(
        &self,
        outcome: Result<TransparentFollowUp, RollbackFailure>,
    ) -> Result<TransparentFollowUp, ControllerError> {
        match outcome {
            Ok(follow_up) => Ok(follow_up),
            Err(failure) => {
                if let Some(epoch) = failure.stop_transparent_epoch {
                    self.stop_transparent_after_rollback(epoch);
                }
                Err(failure.err)
            }
        }
    }

    fn start_engine_or_rollback(&self, cfg: &Config) -> Result<(), RollbackFailure> {
        self.sync_engine_mitm_state(cfg);
        let spec = match self.build_start_spec(cfg) {
            Ok(spec) => spec,
            Err(err) => {
                let stop_tp_epoch = self.rollback_after_startup_failure(&err);
                return Err(RollbackFailure {
                    err,
                    stop_transparent_epoch: stop_tp_epoch,
                });
            }
        };
        if let Err(err) = self.engine.start(&spec) {
            let ctrl_err = ControllerError::Core(err);
            let stop_tp_epoch = self.rollback_after_startup_failure(&ctrl_err);
            return Err(RollbackFailure {
                err: ctrl_err,
                stop_transparent_epoch: stop_tp_epoch,
            });
        }
        Ok(())
    }

    fn switch_endpoint_or_rollback(&self, cfg: &Config) -> Result<(), RollbackFailure> {
        if !self.engine.status().running {
            return self.start_engine_or_rollback(cfg);
        }
        let server = match cfg.selected() {
            Some(server) => server,
            None => {
                let err = ControllerError::NoServerSelected;
                let stop_tp_epoch = self.rollback_after_startup_failure(&err);
                return Err(RollbackFailure {
                    err,
                    stop_transparent_epoch: stop_tp_epoch,
                });
            }
        };
        match self.engine.switch_endpoint(
            &cfg.http.listen_addr,
            cfg.http.port,
            &server.to_endpoint(),
        ) {
            Ok(_) => Ok(()),
            Err(CoreError::NotRunning) => self.start_engine_or_rollback(cfg),
            Err(err) => {
                let ctrl_err = ControllerError::Core(err);
                let stop_tp_epoch = self.rollback_after_startup_failure(&ctrl_err);
                Err(RollbackFailure {
                    err: ctrl_err,
                    stop_transparent_epoch: stop_tp_epoch,
                })
            }
        }
    }

    /// Rolls back `enabled = false` and clears system proxy after an engine startup failure.
    /// Disk I/O happens strictly outside `state` lock via `persist_lock`, and transparent-proxy
    /// stop is deferred to the caller AFTER `op_lock` is released (returning `Some(cancel_epoch)`
    /// so a newer concurrent re-enable can never be killed by a stale rollback).
    fn rollback_after_startup_failure(&self, err: &ControllerError) -> Option<u64> {
        let (was_enabled, stop_tp_epoch, force_clear_sysproxy) = {
            let _persist = self.persist_lock.lock();
            let (was_enabled, stop_tp_epoch, force_clear, cfg_to_save) = {
                let Ok(mut guard) = self.state.lock() else {
                    return None;
                };
                let was_enabled = guard.config.enabled;
                let stop_tp = transparent_needs_reconcile(
                    guard.config.transparent.enabled,
                    &guard.transparent_status,
                );
                let force_clear = was_enabled && guard.config.uses_system_proxy();
                guard.config.enabled = false;
                guard.helper_needs_approval = false;
                guard.transparent_status = TransparentStatus::Stopped;
                let cancel_epoch = bump_transparent_cancel_epoch(&mut guard);
                let cfg_to_save = was_enabled.then(|| guard.config.clone());
                (
                    was_enabled,
                    stop_tp.then_some(cancel_epoch),
                    force_clear,
                    cfg_to_save,
                )
            };
            if let Some(cfg) = cfg_to_save {
                let _ = self.store.save(&cfg);
            }
            (was_enabled, stop_tp_epoch, force_clear)
        };
        if !was_enabled && stop_tp_epoch.is_none() && !force_clear_sysproxy {
            return None;
        }
        if force_clear_sysproxy && let Ok(mut guard) = self.state.lock() {
            guard.pending_sysproxy_clear = true;
        }
        let _ = self.clear_system_proxy_if_needed(0);
        let entry = LoggerEntry::new().with_error(err);
        error!(
            entry = entry,
            "engine start failed; rolled back to off and cleared system proxy"
        );
        stop_tp_epoch
    }

    fn build_start_spec(&self, cfg: &Config) -> Result<EngineStartSpec, ControllerError> {
        let server = cfg.selected().ok_or(ControllerError::NoServerSelected)?;
        let cached = self.get_or_compile_pac(cfg);
        Ok(EngineStartSpec {
            http_listen_addr: cfg.http.listen_addr.clone(),
            http_port: cfg.http.port,
            pac_port: cfg.pac.port,
            endpoint: server.to_endpoint(),
            pac_script: cached.pac_script,
        })
    }
}
