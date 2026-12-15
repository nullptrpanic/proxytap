mod mitm_service;
mod pac_service;
mod preferences;
mod sysproxy_coord;
mod transparent_coord;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use proxytap_core::pac::decode_gfwlist;
use proxytap_core::{CoreError, EngineStartSpec, EngineStatus, ProxyEngine};
use proxytap_daemon::SysProxyError;
use proxytap_logger::{
    FileLogHandle, LOG_FILE_NAME, LoggerEntry, error, info, resolve_log_dir, warn,
};
use proxytap_mitm::{CaError, CaTrustStatus, MitmCaManager};
use proxytap_traffic::{TrafficConfig, TrafficHub, TrafficReporter};
use proxytap_transparent::{
    NoopTransparentProxyBackend, TransparentBridgeError, TransparentError, TransparentProxyBackend,
    TransparentStatus,
};
use thiserror::Error;

use crate::config::{
    Config, ConfigError, ConfigStore, ProxyMode, ServerConfig, SsUrlError, parse_ss_url,
};
use crate::node_ca_env::{LaunchEnvBackend, NodeCaEnvSync, NoopLaunchEnvBackend};
use crate::tray::{TrayServerItem, TraySnapshot};

pub use mitm_service::MitmToggleOutcome;
pub use sysproxy_coord::{ProxyRecovery, RealSysProxyBackend, SysProxyBackend};

use pac_service::CachedPac;
use sysproxy_coord::SystemProxyState;
use transparent_coord::{
    TransparentFollowUp, bump_transparent_cancel_epoch, bump_transparent_epoch,
    transparent_needs_reconcile,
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
    daemon_version_mismatch: Option<String>,
    system_proxy: SystemProxyState,
    transparent_status: TransparentStatus,
    /// Monotonically incremented on every transparent-affecting state change (enable/disable,
    /// mode/server/preferences/MITM/transparent-rule edits, rollback, shutdown) so slow
    /// NE IPC calls can detect staleness and skip superseded operations or issue compensating stops.
    transparent_epoch: u64,
    /// Do not release the local listener until the extension has acknowledged stop.
    pending_transparent_stop: bool,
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

impl From<ControllerError> for RollbackFailure {
    fn from(err: ControllerError) -> Self {
        Self {
            err,
            stop_transparent_epoch: None,
        }
    }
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
            let fresh = CachedPac::compile(&text, &store.read_user_rules_lossy());
            config.pac.rule_count = fresh.rule_count;
            cached_pac = Some(fresh);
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
                daemon_version_mismatch: None,
                system_proxy: SystemProxyState::Idle,
                transparent_status: TransparentStatus::Stopped,
                transparent_epoch: 0,
                pending_transparent_stop: false,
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
            .map(|g| g.system_proxy == SystemProxyState::ClearPending)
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
            daemon_version_mismatch: if cfg.enabled && uses_sysproxy {
                guard.daemon_version_mismatch.clone()
            } else {
                None
            },
            transparent_enabled: cfg.transparent.enabled,
            transparent_status: guard.transparent_status.clone(),
            mitm_enabled: cfg.mitm.enabled,
            servers,
            selected_server_label,
            http_listen_addr: cfg.http.listen_addr.clone(),
            http_port: cfg.http.port,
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
            let (needs_clear_enabled, leftover) = {
                let _tp = self
                    .transparent_lock
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                if self.is_shutting_down() {
                    return Ok(());
                }
                let tp_status = self.transparent.status();
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                let needs_approval = tp_status == TransparentStatus::NeedsApproval
                    && guard.config.transparent.enabled;
                // The previous process may have exited before a requested stop finished.
                // Keep the user's armed preference for the next explicit enable.
                let leftover = (!guard.config.enabled
                    && matches!(
                        tp_status,
                        TransparentStatus::Running | TransparentStatus::Starting
                    ))
                .then_some(guard.transparent_epoch);
                guard.transparent_status = tp_status;
                (needs_approval, leftover)
            };
            if let Some(epoch) = leftover {
                return self.run_transparent_follow_up(TransparentFollowUp::Stop { epoch });
            }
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
                    |_, _| {},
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
        // Launch reports extension failures via the snapshot and retains automatic recovery.
        let _ = self.run_transparent_follow_up(tp_follow_up);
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
        self.run_transparent_follow_up(tp_follow_up)
    }

    fn disable_locked(
        &self,
        on_local_ready: impl FnOnce(),
        edit: impl FnOnce(&mut Config),
    ) -> Result<TransparentFollowUp, RollbackFailure> {
        let (prev_cfg, had_system_proxy) = self
            .state
            .lock()
            .map(|g| (g.config.clone(), g.system_proxy != SystemProxyState::Idle))
            .unwrap_or_else(|_| (self.config(), false));

        // Clear system proxy BEFORE tearing down local listeners so a daemon / SCPreferences
        // failure never strands macOS pointing at a dead local port.
        if let Err(err) = self.clear_system_proxy_if_needed(1) {
            let entry = LoggerEntry::new().with_error(&err);
            warn!(
                entry = entry,
                "clear system proxy on disable failed; keeping local proxy active"
            );
            return Err(ControllerError::SysProxy(err).into());
        }

        let mut need_stop_tp = false;
        let mut stop_epoch = 0;
        if let Err(err) = self.save_and_commit(
            |cfg| {
                edit(cfg);
                cfg.enabled = false;
                Ok(())
            },
            |guard, _| {
                guard.enabled_intent_epoch = guard.enabled_intent_epoch.wrapping_add(1);
                need_stop_tp = guard.pending_transparent_stop
                    || transparent_needs_reconcile(
                        guard.config.transparent.enabled,
                        &guard.transparent_status,
                    );
                guard.helper_needs_approval = false;
                guard.system_proxy = SystemProxyState::Idle;
                guard.pending_transparent_stop = need_stop_tp;
                stop_epoch = bump_transparent_cancel_epoch(guard);
            },
        ) {
            // Persistence failed after clearing system proxy while engine & in-memory
            // `enabled` remain active: compensate by re-applying system proxy so OS settings
            // do not diverge from the still-enabled runtime state.
            if had_system_proxy
                && prev_cfg.enabled
                && prev_cfg.uses_system_proxy()
                && !self.is_shutting_down()
            {
                let _ = self.apply_system_proxy(&prev_cfg);
            }
            return Err(err.into());
        }

        if !need_stop_tp {
            self.engine.stop();
        }
        on_local_ready();
        Ok(if need_stop_tp {
            TransparentFollowUp::Stop { epoch: stop_epoch }
        } else {
            TransparentFollowUp::None
        })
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
            return self.disable_locked(on_local_ready, |_| {});
        }

        let cfg = self.config();
        self.start_engine_or_rollback(&cfg)?;

        if self.is_shutting_down() {
            self.engine.stop();
            return Ok(TransparentFollowUp::None);
        }

        let mut start_epoch = 0;
        let mut record_start = |guard: &mut ControllerState, _: &()| {
            guard.enabled_intent_epoch = guard.enabled_intent_epoch.wrapping_add(1);
            start_epoch = bump_transparent_epoch(guard);
        };
        let next_cfg = if cfg.enabled {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            record_start(&mut guard, &());
            guard.config.clone()
        } else {
            match self.save_and_commit(
                |cfg| {
                    cfg.enabled = true;
                    Ok(())
                },
                record_start,
            ) {
                Ok((next_cfg, _)) => next_cfg,
                Err(err) => {
                    // Persistence failed after starting local engine; stop engine so runtime
                    // remains consistent with persisted & in-memory `enabled = false`.
                    self.engine.stop();
                    return Err(err.into());
                }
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

        let _ = self.apply_system_proxy(&next_cfg);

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
        self.run_transparent_follow_up(tp_follow_up)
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
        let tp_follow_up = {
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
                    epoch = bump_transparent_epoch(guard);
                },
            )?;
            self.engine
                .update_route_policy(self.build_route_policy(cfg.mode));
            on_local_ready();

            if cfg.enabled && !self.is_shutting_down() {
                if cfg.transparent.enabled {
                    TransparentFollowUp::Sync { epoch }
                } else {
                    TransparentFollowUp::None
                }
            } else {
                TransparentFollowUp::None
            }
        };
        self.run_transparent_follow_up(tp_follow_up)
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
        let clear_err = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let (cfg, _) = self.save_and_commit(
                |cfg| {
                    cfg.system_proxy_enabled = enabled;
                    Ok(())
                },
                |guard, _| {
                    if !enabled {
                        guard.helper_needs_approval = false;
                        guard.daemon_version_mismatch = None;
                    }
                },
            )?;
            on_local_ready();

            let mut clear_err = None;
            if cfg.enabled && !self.is_shutting_down() {
                if cfg.uses_system_proxy() {
                    clear_err = self.apply_system_proxy(&cfg).err();
                    if self.is_shutting_down() {
                        let _ = self.sysproxy.clear_if_approved();
                        return Ok(());
                    }
                } else if let Err(err) = self.clear_system_proxy_if_needed(1) {
                    let entry = LoggerEntry::new().with_error(&err);
                    warn!(entry = entry, "clear system proxy on toggle off failed");
                    clear_err = Some(err);
                }
            }
            clear_err
        };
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
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(TransparentFollowUp::None);
            }
            let mut epoch = 0;
            let (cfg, _) = self.save_and_commit(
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
            )?;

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
        self.run_transparent_follow_up(tp_follow_up)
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
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(TransparentFollowUp::None);
            }
            if servers.is_empty() && self.config().enabled {
                return self.disable_locked(
                    || {},
                    |cfg| {
                        cfg.servers.clear();
                        cfg.selected_server = None;
                    },
                );
            }
            let mut epoch = 0;
            let (cfg, endpoint_changed) = self.save_and_commit(
                |cfg| {
                    let old = cfg.selected().map(ServerConfig::to_endpoint);
                    cfg.selected_server = selected_server
                        .filter(|id| servers.iter().any(|s| s.id == *id))
                        .or_else(|| servers.first().map(|s| s.id.clone()));
                    cfg.servers = servers;
                    Ok(old != cfg.selected().map(ServerConfig::to_endpoint))
                },
                |guard, changed| {
                    if *changed {
                        epoch = bump_transparent_epoch(guard);
                    }
                },
            )?;
            if cfg.enabled && endpoint_changed && !self.is_shutting_down() {
                self.switch_endpoint_or_rollback(&cfg)?;
                if cfg.transparent.enabled {
                    return Ok(TransparentFollowUp::Sync { epoch });
                }
            }
            Ok(TransparentFollowUp::None)
        })();
        let tp_follow_up = self.finish_op_outcome(outcome)?;
        self.run_transparent_follow_up(tp_follow_up)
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
                    let clear_sys = guard.system_proxy != SystemProxyState::Idle
                        || (guard.config.enabled && guard.config.uses_system_proxy())
                        || (engine_running && guard.config.uses_system_proxy());
                    let stop_tp = guard.pending_transparent_stop
                        || transparent_needs_reconcile(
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
            guard.system_proxy = SystemProxyState::Idle;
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
                if let Some(epoch) = failure.stop_transparent_epoch
                    && let Err(err) =
                        self.run_transparent_follow_up(TransparentFollowUp::Stop { epoch })
                {
                    let entry = LoggerEntry::new().with_error(&err);
                    warn!(entry = entry, "extension stop pending after rollback");
                }
                Err(failure.err)
            }
        }
    }

    fn start_engine_or_rollback(&self, cfg: &Config) -> Result<(), RollbackFailure> {
        self.engine.update_mitm_config(cfg.mitm.clone());
        self.engine
            .update_route_policy(self.build_route_policy(cfg.mode));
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
            guard.system_proxy = SystemProxyState::ClearPending;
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
        Ok(EngineStartSpec {
            http_listen_addr: cfg.http.listen_addr.clone(),
            http_port: cfg.http.port,
            endpoint: server.to_endpoint(),
        })
    }
}
