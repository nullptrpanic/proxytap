use std::path::{Path, PathBuf};
use std::sync::Arc;

use proxytap_core::{MitmPacRoutePolicy, MitmRuntime, ProxyEngine};
use proxytap_logger::warn;
use proxytap_mitm::{CaInfo, CaTrustStatus, MitmCaManager};
use proxytap_transparent::TransparentProxyBackend;

use super::sysproxy_coord::SysProxyBackend;
use super::transparent_coord::{TransparentFollowUp, bump_transparent_epoch};
use super::{ControllerError, TrayAppController};
use crate::config::{Config, ProxyMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmToggleOutcome {
    Enabled,
    Disabled,
    /// Root CA is not installed/trusted yet; MITM stays off and UI should guide user to Root CA tab.
    RequiresCaTrust,
}

impl<E: ProxyEngine, B: SysProxyBackend, T: TransparentProxyBackend> TrayAppController<E, B, T> {
    pub(super) fn sync_node_ca_env(&self, active: bool) {
        self.node_ca_env
            .sync_for_mitm(active, &self.mitm_ca.cert_path());
    }

    pub fn mitm_ca(&self) -> Arc<MitmCaManager> {
        Arc::clone(&self.mitm_ca)
    }

    pub fn mitm_ca_cert_path(&self) -> PathBuf {
        self.mitm_ca.cert_path()
    }

    pub fn mitm_terminal_trust_env_command(&self) -> String {
        self.mitm_ca.terminal_trust_env_command()
    }

    pub fn ensure_mitm_ca(&self) -> Result<CaInfo, ControllerError> {
        Ok(self.mitm_ca.ensure_ca()?)
    }

    pub fn install_and_trust_mitm_ca(&self) -> Result<CaInfo, ControllerError> {
        let info = self.mitm_ca.install_and_trust_ca()?;
        let trusted = info.trust_status == CaTrustStatus::Trusted;
        self.sync_mitm_ca_trust(trusted);
        Ok(info)
    }

    pub fn open_mitm_ca_in_keychain(&self) -> Result<CaInfo, ControllerError> {
        Ok(self.mitm_ca.open_in_keychain_access()?)
    }

    pub fn export_mitm_ca_cert(&self, dest: &Path) -> Result<PathBuf, ControllerError> {
        Ok(self.mitm_ca.export_ca_cert(dest)?)
    }

    pub fn sync_mitm_ca_trust(&self, trusted: bool) {
        self.engine.update_mitm_ca_trusted(trusted);
        if self.is_shutting_down() {
            return;
        }
        let Ok(_op) = self.op_lock.lock() else {
            return;
        };
        if self.is_shutting_down() {
            return;
        }
        let mitm_enabled = self.config().mitm.enabled;
        self.sync_node_ca_env(mitm_enabled && trusted);
    }

    pub fn create_mitm_runtime(&self) -> Arc<MitmRuntime> {
        let cfg = self.config();
        let rt = MitmRuntime::new(
            Arc::clone(&self.mitm_ca),
            cfg.mitm.clone(),
            self.mitm_internal_token.clone(),
        );
        if cfg.mitm.enabled {
            let trusted = self.mitm_ca.check_trust_status() == CaTrustStatus::Trusted;
            rt.set_ca_trusted(trusted);
        }
        rt.update_pac_policy(self.build_mitm_pac_policy(&cfg));
        rt
    }

    fn build_mitm_pac_policy(&self, cfg: &Config) -> MitmPacRoutePolicy {
        if cfg.mode == ProxyMode::Pac && cfg.uses_system_proxy() && !cfg.transparent.enabled {
            let cached = self.get_or_compile_pac(cfg);
            MitmPacRoutePolicy::PacSplit {
                proxy_domains: cached.proxy_domains.into_iter().collect(),
                direct_domains: cached.direct_domains.into_iter().collect(),
            }
        } else {
            MitmPacRoutePolicy::AlwaysProxy
        }
    }

    pub(super) fn sync_engine_mitm_state(&self, cfg: &Config) {
        self.engine.update_mitm_config(cfg.mitm.clone());
        self.engine
            .update_mitm_pac_policy(self.build_mitm_pac_policy(cfg));
    }

    /// Coordinates Root CA regeneration under `op_lock`: disables active MITM, revokes runtime
    /// trust, and clears Node launchd env BEFORE replacing the CA files on disk so active HTTPS
    /// flows are never decrypted with an untrusted freshly generated CA.
    pub fn regenerate_mitm_ca(&self) -> Result<(CaInfo, bool), ControllerError> {
        let (info, was_enabled, tp_follow_up) = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            let was_enabled = self.config().mitm.enabled;
            self.engine.update_mitm_ca_trusted(false);
            self.sync_node_ca_env(false);

            let tp_follow_up = if was_enabled {
                let mut epoch = 0;
                let (next_cfg, _) = self.save_and_commit(
                    |cfg| {
                        cfg.mitm.enabled = false;
                        Ok(())
                    },
                    |guard, _| {
                        guard.cached_pac = None;
                        epoch = bump_transparent_epoch(guard);
                    },
                )?;
                self.engine.update_mitm_config(next_cfg.mitm.clone());
                if next_cfg.enabled && !self.is_shutting_down() {
                    self.hot_reload_pac_for_mitm_locked(&next_cfg);
                    if next_cfg.transparent.enabled {
                        TransparentFollowUp::Sync { epoch }
                    } else {
                        TransparentFollowUp::None
                    }
                } else {
                    TransparentFollowUp::None
                }
            } else {
                TransparentFollowUp::None
            };

            let info = self.mitm_ca.regenerate_ca()?;
            self.engine.update_mitm_ca_trusted(false);
            self.sync_node_ca_env(false);
            (info, was_enabled, tp_follow_up)
        };
        self.run_transparent_follow_up(tp_follow_up);
        Ok((info, was_enabled))
    }

    pub fn set_mitm_enabled(&self, enabled: bool) -> Result<(), ControllerError> {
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
            let (next_cfg, _) = self.save_and_commit(
                |cfg| {
                    cfg.mitm.enabled = enabled;
                    Ok(())
                },
                |guard, _| {
                    guard.cached_pac = None;
                    epoch = bump_transparent_epoch(guard);
                },
            )?;
            let mitm_active = if enabled {
                let trusted = self.mitm_ca.check_trust_status() == CaTrustStatus::Trusted;
                self.engine.update_mitm_ca_trusted(trusted);
                trusted
            } else {
                false
            };
            self.sync_node_ca_env(mitm_active);
            self.engine.update_mitm_config(next_cfg.mitm.clone());
            if next_cfg.enabled && !self.is_shutting_down() {
                self.hot_reload_pac_for_mitm_locked(&next_cfg);
                if next_cfg.transparent.enabled {
                    TransparentFollowUp::Sync { epoch }
                } else {
                    TransparentFollowUp::None
                }
            } else {
                TransparentFollowUp::None
            }
        };
        self.run_transparent_follow_up(tp_follow_up);
        Ok(())
    }

    /// Toggles MITM decryption from external entry points (Tray menu / Traffic Dashboard).
    /// Uses the exact same 3-way Root CA trust check before enabling; if untrusted, keeps MITM
    /// disabled and returns `MitmToggleOutcome::RequiresCaTrust`.
    pub fn toggle_mitm(&self) -> Result<MitmToggleOutcome, ControllerError> {
        if self.is_shutting_down() {
            return Ok(MitmToggleOutcome::Disabled);
        }
        if self.config().mitm.enabled {
            self.set_mitm_enabled(false)?;
            return Ok(MitmToggleOutcome::Disabled);
        }
        if self.mitm_ca.check_trust_status() != CaTrustStatus::Trusted {
            self.engine.update_mitm_ca_trusted(false);
            return Ok(MitmToggleOutcome::RequiresCaTrust);
        }
        self.engine.update_mitm_ca_trusted(true);
        self.set_mitm_enabled(true)?;
        Ok(MitmToggleOutcome::Enabled)
    }

    /// Detects the corner case where MITM is currently enabled but the Root CA was deleted
    /// from Keychain Access / disk or had its trust revoked. When detected, automatically
    /// disables MITM across config, live engine, PAC, and Transparent Proxy and returns `true`.
    pub fn verify_mitm_ca_or_disable(&self) -> bool {
        if self.is_shutting_down() || !self.config().mitm.enabled {
            return false;
        }
        if self.mitm_ca.check_trust_status() == CaTrustStatus::Trusted {
            self.engine.update_mitm_ca_trusted(true);
            return false;
        }
        self.engine.update_mitm_ca_trusted(false);
        warn!("MITM root CA was removed or untrusted; automatically disabling MITM decryption");
        if self.set_mitm_enabled(false).is_err()
            && let Ok(_op) = self.op_lock.lock()
        {
            self.sync_node_ca_env(false);
        }
        true
    }
}
