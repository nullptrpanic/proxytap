use proxytap_core::ProxyEngine;
use proxytap_daemon::{DaemonErrorCode, DaemonStatus, SysProxyClient, SysProxyError};
use proxytap_logger::{LoggerEntry, warn};
use proxytap_transparent::TransparentProxyBackend;

use super::transparent_coord::transparent_needs_reconcile;
use super::{ControllerState, TrayAppController};
use crate::config::{Config, ProxyMode};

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

pub(super) fn record_sysproxy_apply_outcome(
    guard: &mut ControllerState,
    res: &Result<(), SysProxyError>,
) {
    match res {
        Ok(()) => {
            guard.helper_needs_approval = false;
            guard.daemon_version_mismatch = None;
            guard.sysproxy_applied = true;
            guard.pending_sysproxy_clear = false;
        }
        Err(err) if error_indicates_helper_unapproved(err) => {
            guard.helper_needs_approval = true;
            guard.daemon_version_mismatch = None;
        }
        Err(SysProxyError::XpcTransport { .. }) => {
            // Timeout or mid-flight XPC disconnect happens AFTER the request was transmitted to
            // a running daemon, so changes may already have taken effect. Keep cleanup obligation
            // armed so disabling/quitting always attempts an owned Clear before stopping the proxy.
            guard.daemon_version_mismatch = None;
            guard.sysproxy_applied = true;
            guard.pending_sysproxy_clear = true;
        }
        Err(SysProxyError::SystemConfiguration {
            code: DaemonErrorCode::DaemonVersionMismatch,
            detail,
        }) => {
            guard.helper_needs_approval = false;
            guard.daemon_version_mismatch = Some(detail.clone().unwrap_or_default());
            guard.sysproxy_applied = true;
        }
        Err(_) => {
            // A SystemConfiguration error (e.g. partial service update) does NOT mean the
            // SMAppService helper lacks approval, and may have updated a subset of services,
            // so keep `sysproxy_applied = true` to guarantee owned Clear runs on disable.
            guard.helper_needs_approval = false;
            guard.daemon_version_mismatch = None;
            guard.sysproxy_applied = true;
        }
    }
}

impl<E: ProxyEngine, B: SysProxyBackend, T: TransparentProxyBackend> TrayAppController<E, B, T> {
    pub(super) fn clear_system_proxy_if_needed(&self, retries: usize) -> Result<(), SysProxyError> {
        let should_clear = self
            .state
            .lock()
            .map(|g| g.sysproxy_applied || g.pending_sysproxy_clear)
            .unwrap_or(true);
        if !should_clear {
            return Ok(());
        }

        let mut last_err = None;
        for attempt in 0..=retries {
            match self.sysproxy.clear_if_approved() {
                Ok(()) => {
                    if let Ok(mut guard) = self.state.lock() {
                        guard.sysproxy_applied = false;
                        guard.pending_sysproxy_clear = false;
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
            guard.sysproxy_applied = true;
            guard.pending_sysproxy_clear = true;
        }
        Err(last_err.expect("at least one clear attempt executed"))
    }

    pub(super) fn apply_system_proxy_for_mode(&self, mode: ProxyMode, cfg: &Config) {
        if self.is_shutting_down() {
            return;
        }
        if !cfg.uses_system_proxy() {
            if let Ok(mut guard) = self.state.lock() {
                guard.helper_needs_approval = false;
                guard.daemon_version_mismatch = None;
            }
            return;
        }

        let mut status = self.sysproxy.daemon_status();
        if status != DaemonStatus::Enabled {
            if self.is_shutting_down() {
                return;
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
                    return;
                }
            }
        }

        if status != DaemonStatus::Enabled || self.is_shutting_down() {
            if status != DaemonStatus::Enabled
                && let Ok(mut guard) = self.state.lock()
            {
                guard.helper_needs_approval = true;
            }
            return;
        }

        let apply_res = self.apply_to_enabled_daemon(mode, cfg);
        if let Ok(mut guard) = self.state.lock() {
            record_sysproxy_apply_outcome(&mut guard, &apply_res);
        }
    }

    pub(super) fn apply_to_enabled_daemon(
        &self,
        mode: ProxyMode,
        cfg: &Config,
    ) -> Result<(), SysProxyError> {
        let res = match mode {
            // Both PAC (rule split) and Global modes point macOS HTTP/HTTPS system proxy
            // directly at the local ProxyTap HTTP listener; split-tunneling runs centrally in Rust.
            ProxyMode::Pac | ProxyMode::Global => self
                .sysproxy
                .apply_global(&cfg.http.listen_addr, cfg.http.port),
        };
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
                guard.helper_needs_approval || guard.daemon_version_mismatch.is_some(),
                guard.pending_sysproxy_clear,
                transparent_needs_reconcile(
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
                        g.pending_sysproxy_clear
                            && (!g.config.enabled || !g.config.uses_system_proxy())
                    })
                    .unwrap_or(false);
                if still_needs_clear {
                    let _ = self.clear_system_proxy_if_needed(0);
                }
            }
            if let Ok(mut guard) = self.state.lock() {
                guard.helper_needs_approval = false;
                guard.daemon_version_mismatch = None;
            }
            return;
        }

        let status = self.sysproxy.daemon_status();
        if status == DaemonStatus::Enabled {
            if was_pending {
                // Only take `op_lock` when transitioning from pending-approval -> enabled
                // so we serialize applying system proxy with concurrent user toggles & shutdown.
                let Ok(_op) = self.op_lock.lock() else {
                    return;
                };
                if self.is_shutting_down() {
                    return;
                }
                let current_cfg = {
                    let Ok(guard) = self.state.lock() else {
                        return;
                    };
                    if !guard.config.enabled
                        || !guard.config.uses_system_proxy()
                        || (!guard.helper_needs_approval && guard.daemon_version_mismatch.is_none())
                    {
                        return;
                    }
                    guard.config.clone()
                };
                let res = self.apply_to_enabled_daemon(current_cfg.mode, &current_cfg);
                if self.is_shutting_down() {
                    let _ = self.sysproxy.clear_if_approved();
                    return;
                }
                if let Ok(mut guard) = self.state.lock() {
                    record_sysproxy_apply_outcome(&mut guard, &res);
                }
            } else if let Ok(mut guard) = self.state.lock() {
                guard.helper_needs_approval = false;
            }
        } else if let Ok(mut guard) = self.state.lock() {
            guard.helper_needs_approval = true;
        }
    }

    pub fn open_approval_settings(&self) {
        self.sysproxy.open_login_items_settings();
    }
}
