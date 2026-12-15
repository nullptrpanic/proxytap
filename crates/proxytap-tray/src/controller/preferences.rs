use proxytap_core::ProxyEngine;
use proxytap_logger::{FileLogHandle, LoggerEntry, resolve_log_dir, warn};
use proxytap_mitm::MitmConfig;
use proxytap_transparent::{
    TransparentAction, TransparentProxyBackend, TransparentProxyServer, TransparentRule, UdpPolicy,
};

use super::transparent_coord::{TransparentFollowUp, TransparentUpdate, bump_transparent_epoch};
use super::{ControllerError, RollbackFailure, SysProxyBackend, TrayAppController};
use crate::config::{AppLanguage, Config, HttpConfig, PacConfig};

struct PreferencesUpdate {
    language: AppLanguage,
    http: HttpConfig,
    gfwlist_url: String,
    log_dir: Option<String>,
    log_max_size_mb: u64,
    launch_at_login: bool,
    transparent: Option<TransparentUpdate>,
    mitm: Option<MitmConfig>,
}

struct PreferencesChanges {
    network: bool,
    pac_source: bool,
    transparent: bool,
    mitm: bool,
}

impl PreferencesUpdate {
    fn apply_to(self, cfg: &mut Config, live_mismatch: bool) -> PreferencesChanges {
        let network = cfg.http != self.http || live_mismatch;
        let pac_source = cfg.pac.gfwlist_url != self.gfwlist_url;
        cfg.language = self.language;
        cfg.http = self.http;
        cfg.pac.gfwlist_url = self.gfwlist_url;
        cfg.log_dir = self.log_dir;
        cfg.log_max_size_mb = self.log_max_size_mb;
        cfg.launch_at_login = self.launch_at_login;
        let transparent = self.transparent.is_some_and(|tp| tp.apply(cfg));
        let mitm = if let Some(mut next) = self.mitm {
            // Only the tray toggle and CA watchdog own the live enable switch.
            next.enabled = cfg.mitm.enabled;
            let changed = cfg.mitm != next;
            cfg.mitm = next;
            changed
        } else {
            false
        };
        PreferencesChanges {
            network,
            pac_source,
            transparent,
            mitm,
        }
    }
}

impl<E: ProxyEngine, B: SysProxyBackend, T: TransparentProxyBackend> TrayAppController<E, B, T> {
    pub fn save_preferences(
        &self,
        language: AppLanguage,
        http: HttpConfig,
        pac: PacConfig,
        log_dir: Option<String>,
        log_max_size_mb: u64,
        launch_at_login: bool,
    ) -> Result<(), ControllerError> {
        self.save_preferences_inner(PreferencesUpdate {
            language,
            http,
            gfwlist_url: pac.gfwlist_url,
            log_dir,
            log_max_size_mb,
            launch_at_login,
            transparent: None,
            mitm: None,
        })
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
        self.save_preferences_inner(PreferencesUpdate {
            language,
            http,
            gfwlist_url: pac.gfwlist_url,
            log_dir,
            log_max_size_mb,
            launch_at_login,
            transparent: Some(TransparentUpdate {
                default_action,
                default_proxy_id,
                default_udp,
                proxies,
                rules,
            }),
            mitm: Some(mitm),
        })
    }

    fn save_preferences_inner(&self, mut update: PreferencesUpdate) -> Result<(), ControllerError> {
        if self.is_shutting_down() {
            return Ok(());
        }
        let mut apply_result = Ok(());
        let outcome = (|| -> Result<TransparentFollowUp, RollbackFailure> {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(TransparentFollowUp::None);
            }
            update.log_dir = update
                .log_dir
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            let live = self.engine.status();
            let live_mismatch = live.running
                && update.http.port != 0
                && live.http_addr.is_some_and(|a| a.port() != update.http.port);

            if self.log_handle.is_some() {
                let dir = resolve_log_dir(update.log_dir.as_deref());
                FileLogHandle::validate_dir(&dir).map_err(ControllerError::LogIo)?;
            }

            let prev_login_item = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?
                .config
                .launch_at_login;
            let login_item_changed = prev_login_item != update.launch_at_login;
            if login_item_changed {
                self.sysproxy
                    .set_login_item(update.launch_at_login)
                    .map_err(ControllerError::SysProxy)?;
            }

            let mut sync_epoch = None;
            let (next_cfg, changes) = match self.save_and_commit(
                |cfg| Ok(update.apply_to(cfg, live_mismatch)),
                |guard, changes| {
                    if changes.pac_source {
                        guard.gfwlist_epoch = guard.gfwlist_epoch.wrapping_add(1);
                    }
                    // Retry a failed extension sync even when the user saved identical settings.
                    let active = guard.config.enabled && guard.config.transparent.enabled;
                    if changes.network
                        || changes.transparent
                        || changes.mitm
                        || (active && guard.transparent_sync_dirty)
                    {
                        let epoch = bump_transparent_epoch(guard);
                        if active {
                            guard.transparent_sync_dirty = true;
                            sync_epoch = Some(epoch);
                        }
                    }
                },
            ) {
                Ok(res) => res,
                Err(err) => {
                    if login_item_changed {
                        let _ = self.sysproxy.set_login_item(prev_login_item);
                    }
                    return Err(err.into());
                }
            };

            if let Some(handle) = &self.log_handle {
                let dir = resolve_log_dir(next_cfg.log_dir.as_deref());
                if let Err(err) = handle.set_config(dir, next_cfg.log_max_size_bytes()) {
                    let entry = LoggerEntry::new().with_error(&err);
                    warn!(entry = entry, "failed to apply persisted log configuration");
                }
            }

            if changes.mitm {
                self.apply_mitm_config(next_cfg.mitm.clone());
            }

            if next_cfg.enabled && changes.network && !self.is_shutting_down() {
                self.start_engine_or_rollback(&next_cfg)?;
            }
            if next_cfg.enabled
                && next_cfg.uses_system_proxy()
                && (changes.network || self.sysproxy_apply_pending())
                && !self.is_shutting_down()
            {
                apply_result = self.apply_system_proxy(&next_cfg);
                if self.is_shutting_down() {
                    let _ = self.sysproxy.clear_if_approved();
                    self.engine.stop();
                    return Ok(TransparentFollowUp::None);
                }
            }

            if let Some(epoch) = sync_epoch
                && !self.is_shutting_down()
            {
                Ok(TransparentFollowUp::Sync { epoch })
            } else {
                Ok(TransparentFollowUp::None)
            }
        })();
        let tp_follow_up = self.finish_op_outcome(outcome)?;
        // Even if system settings are only partially applied, the extension needs the new port.
        self.run_transparent_follow_up(tp_follow_up)?;
        Ok(apply_result?)
    }
}
