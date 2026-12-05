use proxytap_core::ProxyEngine;
use proxytap_logger::{LoggerEntry, info, warn};
use proxytap_mitm::MitmConfig;
use proxytap_transparent::{
    DetailedMatchResult, FlowContext, TransparentAction, TransparentBridgeError,
    TransparentBridgeErrorCode, TransparentError, TransparentMode, TransparentProxyBackend,
    TransparentProxyServer, TransparentRule, TransparentRuntimeSnapshot, TransparentStatus,
    UdpPolicy, evaluate_flow_detailed,
};

use super::sysproxy_coord::SysProxyBackend;
use super::{ControllerError, ControllerState, TrayAppController};
use crate::config::{Config, ProxyMode};

pub(super) enum TransparentFollowUp {
    None,
    Stop { epoch: u64 },
    Start { epoch: u64 },
    Sync { epoch: u64 },
}

pub(super) struct TransparentUpdate {
    pub(super) default_action: TransparentAction,
    pub(super) default_proxy_id: Option<String>,
    pub(super) default_udp: UdpPolicy,
    pub(super) proxies: Vec<TransparentProxyServer>,
    pub(super) rules: Vec<TransparentRule>,
}

pub(super) fn transparent_error_to_bridge(err: &TransparentError) -> TransparentBridgeError {
    match err {
        TransparentError::NotInApplications => {
            TransparentBridgeError::new(TransparentBridgeErrorCode::NotInApplications)
        }
        TransparentError::NeedsApproval => {
            TransparentBridgeError::new(TransparentBridgeErrorCode::NeedsApproval)
        }
        TransparentError::Bridge(bridge_err) => bridge_err.clone(),
        TransparentError::Serialization(ser_err) => TransparentBridgeError::with_detail(
            TransparentBridgeErrorCode::Unknown,
            ser_err.to_string(),
        ),
    }
}

pub(super) fn sanitize_transparent_proxy_refs(
    default_proxy_id: &mut Option<String>,
    proxies: &[TransparentProxyServer],
    rules: &mut [TransparentRule],
) {
    let valid_proxy =
        |id: &str| !id.is_empty() && id != "local" && proxies.iter().any(|p| p.id == id);
    *default_proxy_id = default_proxy_id.take().filter(|id| valid_proxy(id));
    for rule in rules {
        rule.proxy_id = rule.proxy_id.take().filter(|id| valid_proxy(id));
    }
}

pub(super) fn bump_transparent_epoch(guard: &mut ControllerState) -> u64 {
    guard.transparent_epoch = guard.transparent_epoch.wrapping_add(1);
    guard.transparent_epoch
}

pub(super) fn bump_transparent_cancel_epoch(guard: &mut ControllerState) -> u64 {
    guard.transparent_cancel_epoch = guard.transparent_cancel_epoch.wrapping_add(1);
    guard.transparent_applied_epoch = None;
    guard.transparent_sync_dirty = false;
    bump_transparent_epoch(guard)
}

pub(super) fn transparent_needs_reconcile(
    transparent_enabled: bool,
    status: &TransparentStatus,
) -> bool {
    transparent_enabled
        || !matches!(
            status,
            TransparentStatus::Stopped
                | TransparentStatus::NotInstalled
                | TransparentStatus::NotInApplications
        )
}

pub(super) fn is_transparent_approved_or_ready(status: &TransparentStatus) -> bool {
    !matches!(
        status,
        TransparentStatus::NeedsApproval
            | TransparentStatus::NotInApplications
            | TransparentStatus::Error(_)
    )
}

impl<E: ProxyEngine, B: SysProxyBackend, T: TransparentProxyBackend> TrayAppController<E, B, T> {
    /// Lightweight state snapshot for the transparent proxy watchdog loop (avoids building
    /// a full `TraySnapshot` with server lists on every poll tick).
    pub fn transparent_watchdog_state(&self) -> (bool, bool, bool, TransparentStatus) {
        let Ok(guard) = self.state.lock() else {
            return (false, false, false, TransparentStatus::Stopped);
        };
        let enabled = guard.config.enabled;
        let transparent_enabled = guard.config.transparent.enabled;
        let ready = self.is_local_proxy_ready(&guard.config);
        (
            enabled,
            transparent_enabled,
            ready,
            guard.transparent_status.clone(),
        )
    }

    /// Returns `true` only when ProxyTap is enabled, a valid server is selected, and the local
    /// HTTP/PAC engine is actually listening — preventing the transparent extension from
    /// diverting traffic to an unbound local port.
    pub(super) fn is_local_proxy_ready(&self, cfg: &Config) -> bool {
        cfg.enabled && cfg.selected().is_some() && self.engine.status().running
    }

    pub(super) fn is_transparent_recovery_ready(&self, cfg: &Config) -> bool {
        cfg.transparent.enabled && self.is_local_proxy_ready(cfg)
    }

    pub fn transparent_status(&self) -> TransparentStatus {
        let status = self.transparent.status();
        if let Ok(mut guard) = self.state.lock() {
            guard.transparent_status = status.clone();
        }
        status
    }

    /// Reconciles live transparent proxy state against desired config (`enabled && transparent.enabled`).
    ///
    /// - Fast no-op when proxy or transparent proxy is disabled or shutting down.
    /// - Converges `Starting -> Running` status updates without duplicate `start()` calls.
    /// - Retries dirty unsynced rule/MITM snapshots when `Running`.
    /// - Automatically retries `start()` when desired state is enabled but the tunnel is stopped
    ///   (e.g. cold macOS boot before `nesessionmanager` was ready, or post-sleep disconnect).
    /// - Disables `transparent.enabled` cleanly without looping if macOS reports `NeedsApproval`.
    ///
    /// Returns `true` if `transparent_status` or `transparent.enabled` changed (caller should refresh UI).
    pub fn ensure_transparent_running_if_needed(&self) -> bool {
        self.reconcile_transparent_runtime(true)
    }

    /// Single shared reconciliation path used by both `ensure_transparent_running_if_needed`
    /// (`require_desired_enabled = true`) and `refresh_helper_status` (`require_desired_enabled = false`).
    pub(super) fn reconcile_transparent_runtime(&self, require_desired_enabled: bool) -> bool {
        if self.is_shutting_down() {
            return false;
        }
        let (prev_enabled, prev_status) = {
            let Ok(guard) = self.state.lock() else {
                return false;
            };
            if require_desired_enabled
                && (!guard.config.enabled || !guard.config.transparent.enabled)
            {
                return false;
            }
            (
                guard.config.transparent.enabled,
                guard.transparent_status.clone(),
            )
        };

        let Ok(tp_guard) = self.transparent_lock.try_lock() else {
            return false;
        };
        if self.is_shutting_down() {
            return false;
        }

        let live_status = self.transparent.status();
        match live_status {
            TransparentStatus::Running => {
                let retry_sync_epoch = if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = TransparentStatus::Running;
                    (guard.transparent_sync_dirty
                        && self.is_transparent_recovery_ready(&guard.config))
                    .then_some(guard.transparent_epoch)
                } else {
                    None
                };
                if let Some(epoch) = retry_sync_epoch
                    && !self.is_shutting_down()
                {
                    let _ = self.sync_transparent_best_effort(epoch);
                }
                live_status != prev_status
            }
            TransparentStatus::Starting | TransparentStatus::NotInApplications => {
                if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = live_status.clone();
                }
                live_status != prev_status
            }
            TransparentStatus::NeedsApproval => {
                let needs_clear = if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = TransparentStatus::NeedsApproval;
                    guard.config.transparent.enabled
                } else {
                    false
                };
                drop(tp_guard);
                if needs_clear
                    && let Ok(_op) = self.op_lock.try_lock()
                    && !self.is_shutting_down()
                {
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
                let (cur_enabled, cur_status) = self
                    .state
                    .lock()
                    .map(|g| (g.config.transparent.enabled, g.transparent_status.clone()))
                    .unwrap_or((prev_enabled, TransparentStatus::NeedsApproval));
                cur_enabled != prev_enabled || cur_status != prev_status
            }
            TransparentStatus::Stopped
            | TransparentStatus::NotInstalled
            | TransparentStatus::Error(_) => {
                let recover_epoch = if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = live_status;
                    self.is_transparent_recovery_ready(&guard.config)
                        .then_some(guard.transparent_epoch)
                } else {
                    None
                };
                if let Some(epoch) = recover_epoch
                    && !self.is_shutting_down()
                {
                    info!(
                        "transparent proxy is not running while enabled; attempting automatic recovery"
                    );
                    let _ = self.start_transparent_best_effort(epoch);
                }
                let cur_status = self
                    .state
                    .lock()
                    .map(|g| g.transparent_status.clone())
                    .unwrap_or(TransparentStatus::Stopped);
                cur_status != prev_status
            }
        }
    }

    pub fn open_network_extension_settings(&self) {
        self.transparent.open_extension_settings();
    }

    /// Evaluates a simulated flow against preview transparent/MITM drafts without forcing UI
    /// code to construct internal IPC `TransparentRuntimeSnapshot` DTOs directly.
    #[allow(clippy::too_many_arguments)]
    pub fn simulate_transparent_rule(
        &self,
        local_endpoint: Option<(String, u16)>,
        default_action: TransparentAction,
        default_proxy_id: Option<String>,
        default_udp: UdpPolicy,
        proxies: Vec<TransparentProxyServer>,
        rules: Vec<TransparentRule>,
        mitm: MitmConfig,
        flow: &FlowContext,
    ) -> DetailedMatchResult {
        let cfg = self.config();
        let (local_http_host, local_http_port) = local_endpoint
            .unwrap_or_else(|| (cfg.effective_http_connect_host().to_string(), cfg.http.port));
        let (ss_server_host, ss_server_port) = cfg
            .selected()
            .map(|srv| (Some(srv.host.clone()), srv.port))
            .unwrap_or((None, 0));
        let (pac_proxy_domains, pac_direct_domains) = if cfg.mode == ProxyMode::Pac {
            let cached = self.get_or_compile_pac();
            (cached.proxy_domains, cached.direct_domains)
        } else {
            (Vec::new(), Vec::new())
        };
        let snapshot = TransparentRuntimeSnapshot {
            cmd: "simulate".to_string(),
            proxy_active: true,
            mode: TransparentMode::from(cfg.mode),
            local_http_host,
            local_http_port,
            default_action,
            default_proxy_id,
            default_udp,
            proxies,
            host_pid: 0,
            ss_server_host,
            ss_server_port,
            rules,
            pac_proxy_domains,
            pac_direct_domains,
            mitm,
            mitm_internal_token: None,
        };
        evaluate_flow_detailed(&snapshot, flow)
    }

    pub fn set_transparent_enabled(
        &self,
        enabled: bool,
    ) -> Result<TransparentStatus, ControllerError> {
        if self.is_shutting_down() {
            return Ok(TransparentStatus::Stopped);
        }

        if !enabled {
            // Persist & bump epoch BEFORE waiting for `transparent_lock`, so any in-flight
            // slow `transparent.start()` sees staleness immediately and runs compensating stop.
            let mut stop_epoch = 0;
            self.save_and_commit(
                |cfg| {
                    cfg.transparent.enabled = false;
                    Ok(())
                },
                |guard, _| {
                    guard.transparent_status = TransparentStatus::Stopped;
                    stop_epoch = bump_transparent_cancel_epoch(guard);
                },
            )?;
            {
                let _tp = self
                    .transparent_lock
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                let still_should_stop = self
                    .state
                    .lock()
                    .map(|g| {
                        g.transparent_epoch == stop_epoch
                            || !g.config.enabled
                            || !g.config.transparent.enabled
                    })
                    .unwrap_or(true);
                if still_should_stop {
                    if let Err(err) = self.transparent.stop() {
                        let entry = LoggerEntry::new().with_error(&err);
                        warn!(entry = entry, "stop transparent proxy failed");
                        if let Ok(mut guard) = self.state.lock()
                            && !guard.config.transparent.enabled
                        {
                            guard.transparent_status =
                                TransparentStatus::Error(transparent_error_to_bridge(&err));
                        }
                        return Err(ControllerError::Transparent(err));
                    }
                    info!("transparent proxy disabled");
                }
            }
            return Ok(TransparentStatus::Stopped);
        }

        let status = {
            let _tp = self
                .transparent_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(TransparentStatus::Stopped);
            }

            let (mut cfg, mut start_epoch, start_cancel_epoch) = {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                (
                    guard.config.clone(),
                    guard.transparent_epoch,
                    guard.transparent_cancel_epoch,
                )
            };

            if !self.is_local_proxy_ready(&cfg) {
                // Proxy master switch is off or local engine is not yet ready: verify/install
                // extension now without starting tunnel, and arm transparent proxy to auto-start
                // once the local engine is listening.
                let status = match self.transparent.install_extension() {
                    Ok(status) => status,
                    Err(err) => {
                        let latest = self.transparent.status();
                        if let Ok(mut guard) = self.state.lock() {
                            guard.transparent_status = latest;
                        }
                        return Err(ControllerError::Transparent(err));
                    }
                };
                if self.is_shutting_down() {
                    return Ok(TransparentStatus::Stopped);
                }
                if is_transparent_approved_or_ready(&status) {
                    // Atomically commit `armed = true` ONLY if neither cancelled nor became ready
                    // while `install_extension()` was running (closes check-then-commit window).
                    let status_for_commit = status.clone();
                    if self
                        .save_and_commit_if(
                            |g| {
                                !self.is_shutting_down()
                                    && g.transparent_cancel_epoch == start_cancel_epoch
                                    && !self.is_local_proxy_ready(&g.config)
                            },
                            |cfg| {
                                cfg.transparent.enabled = true;
                                Ok(())
                            },
                            |guard, _| {
                                guard.transparent_status = status_for_commit;
                                bump_transparent_epoch(guard);
                            },
                        )?
                        .is_some()
                    {
                        info!("transparent proxy armed (waiting for local proxy engine)");
                        return Ok(status);
                    }

                    // Commit was skipped because either cancel/shutdown occurred or local engine
                    // became ready concurrently; re-read under lock to pick the right branch.
                    let (cancelled, ready_now, latest_cfg, latest_epoch) = {
                        let guard = self
                            .state
                            .lock()
                            .map_err(|_| ControllerError::LockPoisoned)?;
                        (
                            self.is_shutting_down()
                                || guard.transparent_cancel_epoch != start_cancel_epoch,
                            self.is_local_proxy_ready(&guard.config),
                            guard.config.clone(),
                            guard.transparent_epoch,
                        )
                    };
                    if cancelled || !ready_now {
                        return Ok(TransparentStatus::Stopped);
                    }
                    cfg = latest_cfg;
                    start_epoch = latest_epoch;
                } else {
                    if let Ok(mut guard) = self.state.lock() {
                        guard.transparent_status = status.clone();
                    }
                    return Ok(status);
                }
            }

            let snapshot = self.build_transparent_snapshot(&cfg);
            let status = match self.transparent.start(&snapshot) {
                Ok(status) => status,
                Err(err) => {
                    let bridge_err = transparent_error_to_bridge(&err);
                    let latest = self.transparent.status();
                    let recorded_status = match latest {
                        TransparentStatus::NeedsApproval | TransparentStatus::NotInApplications => {
                            latest
                        }
                        _ => TransparentStatus::Error(bridge_err),
                    };
                    if let Ok(mut guard) = self.state.lock() {
                        guard.transparent_status = recorded_status;
                    }
                    return Err(ControllerError::Transparent(err));
                }
            };

            if is_transparent_approved_or_ready(&status) {
                let status_for_commit = status.clone();
                let mut latest_resync: Option<(Config, u64)> = None;
                let committed = match self.save_and_commit_if(
                    |g| {
                        !self.is_shutting_down()
                            && self.is_local_proxy_ready(&g.config)
                            && g.transparent_cancel_epoch == start_cancel_epoch
                    },
                    |cfg| {
                        cfg.transparent.enabled = true;
                        Ok(())
                    },
                    |guard, _| {
                        guard.transparent_status = status_for_commit;
                        // Atomically catch any concurrent config/mode edit right up to commit before
                        // advancing `transparent_epoch`, so our post-commit resync covers it cleanly.
                        let had_concurrent_edit = guard.transparent_epoch != start_epoch;
                        let committed_epoch = bump_transparent_epoch(guard);
                        if had_concurrent_edit {
                            latest_resync = Some((guard.config.clone(), committed_epoch));
                            guard.transparent_sync_dirty = true;
                        } else {
                            guard.transparent_applied_epoch = Some(committed_epoch);
                            guard.transparent_sync_dirty = false;
                        }
                    },
                ) {
                    Ok(opt) => opt.is_some(),
                    Err(err) => {
                        // Config save failed after starting tunnel: stop tunnel so runtime matches disk.
                        let _ = self.transparent.stop();
                        if let Ok(mut guard) = self.state.lock() {
                            guard.transparent_status = TransparentStatus::Stopped;
                        }
                        return Err(err);
                    }
                };

                if !committed {
                    // Concurrent disable/shutdown raced between `start()` returning and commit;
                    // never overwrite the newer disable intent — issue compensating stop instead.
                    if matches!(
                        status,
                        TransparentStatus::Running | TransparentStatus::Starting
                    ) {
                        let _ = self.transparent.stop();
                    }
                    if let Ok(mut guard) = self.state.lock() {
                        guard.transparent_status = TransparentStatus::Stopped;
                    }
                    info!(
                        "discarded stale transparent proxy start after concurrent disable/shutdown"
                    );
                    return Ok(TransparentStatus::Stopped);
                }

                if let Some((latest_cfg, latest_epoch)) = latest_resync {
                    let resync_snap = self.build_transparent_snapshot(&latest_cfg);
                    if self.transparent.sync_config(&resync_snap).is_ok()
                        && let Ok(mut guard) = self.state.lock()
                        && guard.transparent_epoch == latest_epoch
                    {
                        guard.transparent_applied_epoch = Some(latest_epoch);
                        guard.transparent_sync_dirty = false;
                    }
                }
                info!("transparent proxy enabled");
            } else if let Ok(mut guard) = self.state.lock() {
                guard.transparent_status = status.clone();
            }
            status
        };
        Ok(status)
    }

    pub fn save_transparent_config(
        &self,
        default_action: TransparentAction,
        mut default_proxy_id: Option<String>,
        default_udp: UdpPolicy,
        proxies: Vec<TransparentProxyServer>,
        mut rules: Vec<TransparentRule>,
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

            sanitize_transparent_proxy_refs(&mut default_proxy_id, &proxies, &mut rules);

            let mut epoch = 0;
            let (next_cfg, _) = self.save_and_commit(
                |cfg| {
                    cfg.transparent.default_action = default_action;
                    cfg.transparent.default_proxy_id = default_proxy_id;
                    cfg.transparent.default_udp = default_udp;
                    cfg.transparent.proxies = proxies;
                    cfg.transparent.rules = rules;
                    Ok(())
                },
                |guard, _| {
                    epoch = bump_transparent_epoch(guard);
                    if guard.config.enabled && guard.config.transparent.enabled {
                        guard.transparent_sync_dirty = true;
                    }
                },
            )?;

            if next_cfg.enabled && next_cfg.transparent.enabled && !self.is_shutting_down() {
                TransparentFollowUp::Sync { epoch }
            } else {
                TransparentFollowUp::None
            }
        };
        self.run_transparent_follow_up_strict(tp_follow_up)
    }

    pub(super) fn stop_transparent_after_rollback(&self, epoch: u64) {
        if let Ok(_tp) = self.transparent_lock.lock() {
            let still_should_stop = self.is_shutting_down()
                || self
                    .state
                    .lock()
                    .map(|g| {
                        g.transparent_epoch == epoch
                            || !g.config.enabled
                            || !g.config.transparent.enabled
                    })
                    .unwrap_or(true);
            if still_should_stop && let Err(tp_err) = self.transparent.stop() {
                let entry = LoggerEntry::new().with_error(&tp_err);
                warn!(
                    entry = entry,
                    "failed to stop transparent proxy during engine rollback"
                );
                if let Ok(mut guard) = self.state.lock()
                    && (!guard.config.enabled || !guard.config.transparent.enabled)
                {
                    guard.transparent_status =
                        TransparentStatus::Error(transparent_error_to_bridge(&tp_err));
                }
            }
        }
    }

    pub(super) fn run_transparent_follow_up(&self, action: TransparentFollowUp) {
        let _ = self.run_transparent_follow_up_strict(action);
    }

    pub(super) fn run_transparent_follow_up_strict(
        &self,
        action: TransparentFollowUp,
    ) -> Result<(), ControllerError> {
        match action {
            TransparentFollowUp::None => Ok(()),
            TransparentFollowUp::Stop { epoch } => {
                if let Ok(_tp) = self.transparent_lock.lock() {
                    let still_should_stop = self.is_shutting_down()
                        || self
                            .state
                            .lock()
                            .map(|g| {
                                g.transparent_epoch == epoch
                                    || !g.config.enabled
                                    || !g.config.transparent.enabled
                            })
                            .unwrap_or(true);
                    if still_should_stop && let Err(err) = self.transparent.stop() {
                        let entry = LoggerEntry::new().with_error(&err);
                        warn!(entry = entry, "stop transparent proxy on disable failed");
                        if let Ok(mut guard) = self.state.lock()
                            && (!guard.config.enabled || !guard.config.transparent.enabled)
                        {
                            guard.transparent_status =
                                TransparentStatus::Error(transparent_error_to_bridge(&err));
                        }
                    }
                }
                Ok(())
            }
            TransparentFollowUp::Start { epoch } => {
                if let Ok(_tp) = self.transparent_lock.lock() {
                    return self
                        .start_transparent_best_effort(epoch)
                        .map_err(ControllerError::TransparentSyncFailed);
                }
                Ok(())
            }
            TransparentFollowUp::Sync { epoch } => {
                if let Ok(_tp) = self.transparent_lock.lock() {
                    return self
                        .sync_transparent_best_effort(epoch)
                        .map_err(ControllerError::TransparentSyncFailed);
                }
                Ok(())
            }
        }
    }

    fn is_transparent_op_stale(&self, expected_epoch: u64) -> bool {
        if self.is_shutting_down() {
            return true;
        }
        self.state
            .lock()
            .map(|g| {
                g.transparent_epoch != expected_epoch
                    || !g.config.enabled
                    || !g.config.transparent.enabled
            })
            .unwrap_or(true)
    }

    fn start_transparent_best_effort(
        &self,
        requested_epoch: u64,
    ) -> Result<(), TransparentBridgeError> {
        if self.is_transparent_op_stale(requested_epoch) {
            return Ok(());
        }
        let Some((cfg, start_epoch)) = self.state.lock().ok().and_then(|g| {
            (g.transparent_epoch == requested_epoch
                && self.is_transparent_recovery_ready(&g.config))
            .then(|| (g.config.clone(), g.transparent_epoch))
        }) else {
            return Ok(());
        };
        let snapshot = self.build_transparent_snapshot(&cfg);
        match self.transparent.start(&snapshot) {
            Ok(status) => {
                let (disabled_or_shutdown, resync_info) = if self.is_shutting_down() {
                    (true, None)
                } else {
                    self.state
                        .lock()
                        .map(|g| {
                            if !self.is_transparent_recovery_ready(&g.config) {
                                (true, None)
                            } else if g.transparent_epoch != start_epoch {
                                (false, Some((g.config.clone(), g.transparent_epoch)))
                            } else {
                                (false, None)
                            }
                        })
                        .unwrap_or((true, None))
                };
                if disabled_or_shutdown {
                    if matches!(
                        status,
                        TransparentStatus::Running | TransparentStatus::Starting
                    ) {
                        let _ = self.transparent.stop();
                    }
                    if let Ok(mut guard) = self.state.lock() {
                        guard.transparent_status = TransparentStatus::Stopped;
                        guard.transparent_applied_epoch = None;
                        guard.transparent_sync_dirty = false;
                    }
                    return Ok(());
                }
                let approved_ready = is_transparent_approved_or_ready(&status);
                if let Ok(mut guard) = self.state.lock() {
                    if approved_ready {
                        guard.transparent_applied_epoch = Some(start_epoch);
                        if resync_info.is_none() {
                            guard.transparent_sync_dirty = false;
                        }
                    } else {
                        guard.transparent_sync_dirty = true;
                    }
                    guard.transparent_status = status.clone();
                }
                if !approved_ready {
                    return Err(match status {
                        TransparentStatus::NeedsApproval => {
                            TransparentBridgeError::new(TransparentBridgeErrorCode::NeedsApproval)
                        }
                        TransparentStatus::NotInApplications => TransparentBridgeError::new(
                            TransparentBridgeErrorCode::NotInApplications,
                        ),
                        TransparentStatus::Error(err) => err,
                        _ => TransparentBridgeError::new(TransparentBridgeErrorCode::NotReady),
                    });
                }
                if let Some((latest_cfg, latest_epoch)) = resync_info {
                    let resync_snap = self.build_transparent_snapshot(&latest_cfg);
                    match self.transparent.sync_config(&resync_snap) {
                        Ok(()) => {
                            if let Ok(mut guard) = self.state.lock()
                                && guard.transparent_epoch == latest_epoch
                            {
                                guard.transparent_applied_epoch = Some(latest_epoch);
                                guard.transparent_sync_dirty = false;
                            }
                        }
                        Err(err) => {
                            if let Ok(mut guard) = self.state.lock() {
                                guard.transparent_sync_dirty = true;
                            }
                            return Err(transparent_error_to_bridge(&err));
                        }
                    }
                }
                Ok(())
            }
            Err(err) => {
                let bridge_err = transparent_error_to_bridge(&err);
                let latest = self.transparent.status();
                let recorded_status = match latest {
                    TransparentStatus::NeedsApproval | TransparentStatus::NotInApplications => {
                        latest
                    }
                    _ => TransparentStatus::Error(bridge_err.clone()),
                };
                if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = recorded_status;
                    guard.transparent_sync_dirty = true;
                }
                let entry = LoggerEntry::new().with_error(&err);
                warn!(
                    entry = entry,
                    "failed to start transparent proxy; local proxy remains active"
                );
                Err(bridge_err)
            }
        }
    }

    fn sync_transparent_best_effort(
        &self,
        expected_epoch: u64,
    ) -> Result<(), TransparentBridgeError> {
        if self.is_transparent_op_stale(expected_epoch) {
            return Ok(());
        }
        let Some((cfg, current_status)) = self.state.lock().ok().and_then(|g| {
            (g.transparent_epoch == expected_epoch && self.is_transparent_recovery_ready(&g.config))
                .then(|| (g.config.clone(), g.transparent_status.clone()))
        }) else {
            return Ok(());
        };
        // If a queued `Start(N)` was superseded by this newer `Sync(N+1)` (or the tunnel is not
        // running yet), promote directly to `start_transparent_best_effort` so desired state
        // converges to Running instead of issuing a no-op sync against a stopped extension.
        if !matches!(
            current_status,
            TransparentStatus::Running | TransparentStatus::Starting
        ) {
            return self.start_transparent_best_effort(expected_epoch);
        }
        let snapshot = self.build_transparent_snapshot(&cfg);
        if let Err(err) = self.transparent.sync_config(&snapshot) {
            let entry = LoggerEntry::new().with_error(&err);
            warn!(entry = entry, "failed to sync transparent proxy config");
            if let Ok(mut guard) = self.state.lock() {
                guard.transparent_sync_dirty = true;
            }
            let is_version_mismatch = matches!(
                err,
                TransparentError::Bridge(ref b)
                    if b.code == TransparentBridgeErrorCode::ExtensionVersionMismatch
            );
            if is_version_mismatch {
                warn!("transparent proxy extension version mismatch; restarting to upgrade");
                return self.start_transparent_best_effort(expected_epoch);
            }
            let actual = self.transparent.status();
            if !matches!(
                actual,
                TransparentStatus::Running | TransparentStatus::Starting
            ) {
                if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = actual;
                }
                return self.start_transparent_best_effort(expected_epoch);
            }
            return Err(transparent_error_to_bridge(&err));
        }
        if !self.is_transparent_op_stale(expected_epoch)
            && let Ok(mut guard) = self.state.lock()
        {
            guard.transparent_applied_epoch = Some(expected_epoch);
            guard.transparent_sync_dirty = false;
        }
        Ok(())
    }

    fn build_transparent_snapshot(&self, cfg: &Config) -> TransparentRuntimeSnapshot {
        let (ss_server_host, ss_server_port) = cfg
            .selected()
            .map(|srv| (Some(srv.host.clone()), srv.port))
            .unwrap_or((None, 0));
        let (pac_proxy_domains, pac_direct_domains) = if cfg.mode == ProxyMode::Pac {
            let cached = self.get_or_compile_pac();
            (cached.proxy_domains, cached.direct_domains)
        } else {
            (Vec::new(), Vec::new())
        };

        TransparentRuntimeSnapshot {
            cmd: "update_config".to_string(),
            proxy_active: cfg.enabled,
            mode: TransparentMode::from(cfg.mode),
            local_http_host: cfg.effective_http_connect_host().to_string(),
            local_http_port: cfg.http.port,
            default_action: cfg.transparent.default_action,
            default_proxy_id: cfg.transparent.default_proxy_id.clone(),
            default_udp: cfg.transparent.default_udp.clone(),
            proxies: cfg.transparent.proxies.clone(),
            host_pid: std::process::id(),
            ss_server_host,
            ss_server_port,
            rules: cfg.transparent.rules.clone(),
            pac_proxy_domains,
            pac_direct_domains,
            mitm: cfg.mitm.clone(),
            mitm_internal_token: Some(self.mitm_internal_token.clone()),
        }
    }
}
