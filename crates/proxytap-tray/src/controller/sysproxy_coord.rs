use proxytap_core::ProxyEngine;
use proxytap_daemon::{DaemonErrorCode, DaemonStatus, SysProxyClient, SysProxyError};
use proxytap_logger::{LoggerEntry, warn};
use proxytap_transparent::{TransparentProxyBackend, TransparentStatus};

use super::transparent_coord::transparent_needs_reconcile;
use super::{ControllerState, TrayAppController};
use crate::config::Config;

/// State used by the application to schedule the next watchdog tick.
#[derive(Debug)]
pub enum ProxyRecovery {
    Idle,
    WaitingForEngine,
    Pending,
    Monitor(TransparentStatus),
}

pub trait SysProxyBackend: Send + Sync {
    fn daemon_status(&self) -> DaemonStatus;
    fn register_daemon(&self) -> Result<DaemonStatus, SysProxyError>;
    fn open_login_items_settings(&self);
    fn set_login_item(&self, enabled: bool) -> Result<(), SysProxyError>;
    fn apply_global(&self, host: &str, port: u16) -> Result<(), SysProxyError>;
    fn clear_if_approved(&self) -> Result<(), SysProxyError>;
}

#[derive(Debug, Default)]
pub struct RealSysProxyBackend {
    client: SysProxyClient,
}

impl RealSysProxyBackend {
    pub fn new() -> Self {
        Self {
            client: SysProxyClient::new(),
        }
    }
}

impl SysProxyBackend for RealSysProxyBackend {
    fn daemon_status(&self) -> DaemonStatus {
        self.client.daemon_status()
    }

    fn register_daemon(&self) -> Result<DaemonStatus, SysProxyError> {
        self.client.register_daemon()
    }

    fn open_login_items_settings(&self) {
        self.client.open_login_items_settings();
    }

    fn set_login_item(&self, enabled: bool) -> Result<(), SysProxyError> {
        self.client.set_login_item(enabled)
    }

    fn apply_global(&self, host: &str, port: u16) -> Result<(), SysProxyError> {
        self.client.apply_global(host, port)
    }

    fn clear_if_approved(&self) -> Result<(), SysProxyError> {
        self.client.clear_if_approved()
    }
}

pub(super) fn error_indicates_helper_unapproved(err: &SysProxyError) -> bool {
    matches!(
        err,
        SysProxyError::Xpc { .. } | SysProxyError::ServiceManagement(_)
    )
}

/// All states except Idle can own system settings, even when only some
/// network services accepted the latest update.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SystemProxyState {
    Idle,
    Applied,
    ApplyPending,
    ClearPending,
}

impl ControllerState {
    fn record_sysproxy_apply(&mut self, result: &Result<(), SysProxyError>) {
        self.helper_needs_approval = false;
        self.daemon_version_mismatch = None;
        match result {
            Ok(()) => self.system_proxy = SystemProxyState::Applied,
            Err(err) if error_indicates_helper_unapproved(err) => {
                // No write was sent. Retain any previous cleanup obligation.
                self.helper_needs_approval = true;
            }
            Err(err) => {
                // Transport failures may arrive after the daemon applied the changes.
                self.system_proxy = SystemProxyState::ApplyPending;
                if let SysProxyError::SystemConfiguration {
                    code: DaemonErrorCode::DaemonVersionMismatch,
                    detail,
                } = err
                {
                    self.daemon_version_mismatch = Some(detail.clone().unwrap_or_default());
                }
            }
        }
    }

    fn recovery_pending(&self) -> bool {
        self.pending_transparent_stop
            || if self.config.enabled && self.config.uses_system_proxy() {
                self.system_proxy == SystemProxyState::ApplyPending
                    && !self.helper_needs_approval
                    && self.daemon_version_mismatch.is_none()
            } else {
                self.system_proxy == SystemProxyState::ClearPending
            }
    }

    fn needs_apply(&self) -> bool {
        self.helper_needs_approval || self.system_proxy == SystemProxyState::ApplyPending
    }
}

impl<E: ProxyEngine, B: SysProxyBackend, T: TransparentProxyBackend> TrayAppController<E, B, T> {
    pub(super) fn sysproxy_apply_pending(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|g| g.system_proxy == SystemProxyState::ApplyPending)
    }

    /// Cheap watchdog check. No daemon calls when there is nothing to repair.
    pub fn has_pending_proxy_recovery(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.recovery_pending())
    }

    /// Read one consistent local snapshot. A pending stop or clear survives a disabled switch.
    pub fn proxy_recovery(&self) -> ProxyRecovery {
        let Ok(g) = self.state.lock() else {
            return ProxyRecovery::Idle;
        };
        if self.is_shutting_down() {
            ProxyRecovery::Idle
        } else if g.recovery_pending() {
            ProxyRecovery::Pending
        } else if !g.config.enabled || !g.config.transparent.enabled {
            ProxyRecovery::Idle
        } else if !self.is_local_proxy_ready(&g.config) {
            ProxyRecovery::WaitingForEngine
        } else {
            ProxyRecovery::Monitor(g.transparent_status.clone())
        }
    }

    /// Recheck intent on the worker after the timer fires. No state lock spans daemon or NE IPC.
    pub fn recover_proxy_if_needed(&self) -> bool {
        match self.proxy_recovery() {
            ProxyRecovery::Pending => {
                self.refresh_helper_status();
                true
            }
            ProxyRecovery::Monitor(_) => self.ensure_transparent_running_if_needed(),
            ProxyRecovery::Idle | ProxyRecovery::WaitingForEngine => false,
        }
    }

    pub(super) fn clear_system_proxy_if_needed(&self, retries: usize) -> Result<(), SysProxyError> {
        let should_clear = self
            .state
            .lock()
            .map(|g| g.system_proxy != SystemProxyState::Idle)
            .unwrap_or(true);
        if !should_clear {
            return Ok(());
        }

        let mut last_err = None;
        for attempt in 0..=retries {
            if self.sysproxy.daemon_status() != DaemonStatus::Enabled {
                last_err = Some(SysProxyError::ServiceManagement(
                    "System proxy cleanup pending helper approval".into(),
                ));
                break;
            }
            match self.sysproxy.clear_if_approved() {
                Ok(()) => {
                    if let Ok(mut guard) = self.state.lock() {
                        guard.system_proxy = SystemProxyState::Idle;
                        guard.helper_needs_approval = false;
                        guard.daemon_version_mismatch = None;
                    }
                    return Ok(());
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt < retries && !self.is_shutting_down() {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
            }
        }

        if let Ok(mut guard) = self.state.lock() {
            guard.system_proxy = SystemProxyState::ClearPending;
        }
        Err(last_err.expect("at least one clear attempt executed"))
    }

    pub(super) fn apply_system_proxy(&self, cfg: &Config) -> Result<(), SysProxyError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        if !cfg.uses_system_proxy() {
            if let Ok(mut guard) = self.state.lock() {
                guard.helper_needs_approval = false;
                guard.daemon_version_mismatch = None;
            }
            return Ok(());
        }

        let mut status = self.sysproxy.daemon_status();
        if status != DaemonStatus::Enabled {
            if self.is_shutting_down() {
                return Ok(());
            }
            match self.sysproxy.register_daemon() {
                Ok(next_status) => status = next_status,
                Err(err) => {
                    let entry = LoggerEntry::new().with_error(&err);
                    warn!(
                        entry = entry,
                        "daemon registration failed; degrading to local mode"
                    );
                    if let Ok(mut guard) = self.state.lock() {
                        guard.helper_needs_approval = true;
                    }
                    return Ok(());
                }
            }
        }

        if status != DaemonStatus::Enabled || self.is_shutting_down() {
            if status != DaemonStatus::Enabled
                && let Ok(mut guard) = self.state.lock()
            {
                guard.helper_needs_approval = true;
            }
            return Ok(());
        }

        self.apply_to_enabled_daemon(cfg)
    }

    // Both modes route via the same local listener. Only the local router uses mode.
    fn apply_to_enabled_daemon(&self, cfg: &Config) -> Result<(), SysProxyError> {
        let res = self
            .sysproxy
            .apply_global(&cfg.http.listen_addr, cfg.http.port);
        if let Ok(mut guard) = self.state.lock() {
            guard.record_sysproxy_apply(&res);
        }
        if let Err(ref err) = res {
            let entry = LoggerEntry::new().with_error(err);
            warn!(entry = entry, "failed to apply system proxy via daemon");
        }
        res
    }

    /// Refreshes helper approval status (and reconciles transparent status when relevant) WITHOUT
    /// holding `op_lock`, so opening the menu never stalls a subsequent toggle or server switch.
    pub fn refresh_helper_status(&self) {
        if self.is_shutting_down() {
            return;
        }
        let (enabled, uses_sysproxy, was_pending, pending_clear, query_tp) = {
            let Ok(guard) = self.state.lock() else {
                return;
            };
            (
                guard.config.enabled,
                guard.config.uses_system_proxy(),
                guard.needs_apply(),
                guard.system_proxy == SystemProxyState::ClearPending,
                guard.pending_transparent_stop
                    || transparent_needs_reconcile(
                        guard.config.transparent.enabled,
                        &guard.transparent_status,
                    ),
            )
        };

        if query_tp && !self.is_shutting_down() {
            let _ = self.reconcile_transparent_runtime(false);
        }

        if self.is_shutting_down() {
            return;
        }

        if !enabled || !uses_sysproxy {
            if pending_clear
                && let Ok(_op) = self.op_lock.lock()
                && !self.is_shutting_down()
            {
                let still_needs_clear = self
                    .state
                    .lock()
                    .map(|g| {
                        g.system_proxy == SystemProxyState::ClearPending
                            && (!g.config.enabled || !g.config.uses_system_proxy())
                    })
                    .unwrap_or(false);
                if still_needs_clear {
                    let _ = self.clear_system_proxy_if_needed(0);
                }
            }
            if let Ok(mut guard) = self.state.lock()
                && (!guard.config.enabled || !guard.config.uses_system_proxy())
            {
                guard.helper_needs_approval = false;
                guard.daemon_version_mismatch = None;
            }
            return;
        }

        let status = self.sysproxy.daemon_status();
        if status == DaemonStatus::Enabled {
            if was_pending {
                // Only take `op_lock` when retrying a pending apply
                // so we serialize applying system proxy with concurrent user toggles & shutdown.
                let Ok(_op) = self.op_lock.lock() else {
                    return;
                };
                if self.is_shutting_down() {
                    return;
                }
                if !self.engine.status().running {
                    return;
                }
                let current_cfg = {
                    let Ok(guard) = self.state.lock() else {
                        return;
                    };
                    if !guard.config.enabled
                        || !guard.config.uses_system_proxy()
                        || !guard.needs_apply()
                    {
                        return;
                    }
                    guard.config.clone()
                };
                let _ = self.apply_to_enabled_daemon(&current_cfg);
                if self.is_shutting_down() {
                    let _ = self.sysproxy.clear_if_approved();
                }
            }
        } else if let Ok(mut guard) = self.state.lock()
            && guard.config.enabled
            && guard.config.uses_system_proxy()
        {
            guard.helper_needs_approval = true;
        }
    }

    pub fn open_approval_settings(&self) {
        self.sysproxy.open_login_items_settings();
    }
}
