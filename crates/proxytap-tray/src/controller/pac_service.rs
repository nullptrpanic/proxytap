use chrono::Local;
use proxytap_core::pac::{
    CompiledRulesDetailed, compile_rules, compile_rules_detailed, decode_gfwlist,
};
use proxytap_core::{CoreError, ProxyEngine};
use proxytap_transparent::TransparentProxyBackend;

use super::sysproxy_coord::SysProxyBackend;
use super::transparent_coord::{TransparentFollowUp, bump_transparent_epoch};
use super::{ControllerError, TrayAppController};
use crate::config::ProxyMode;

#[derive(Clone)]
pub(super) struct CachedPac {
    pub(super) proxy_domains: Vec<String>,
    pub(super) direct_domains: Vec<String>,
    pub(super) rule_count: usize,
}

impl<E: ProxyEngine, B: SysProxyBackend, T: TransparentProxyBackend> TrayAppController<E, B, T> {
    pub fn get_user_rules(&self) -> Result<String, ControllerError> {
        Ok(self.store.read_user_rules()?)
    }

    pub fn pac_overview(&self) -> CompiledRulesDetailed {
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules_lossy();
        compile_rules_detailed(&gfwlist_text, &user_rules)
    }

    pub fn set_user_rules(&self, text: &str) -> Result<usize, ControllerError> {
        let (rule_count, tp_follow_up) = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            let prev_rules = self.store.read_user_rules_raw()?;
            self.store.write_user_rules(text)?;
            match self.apply_compiled_pac_update_locked(None) {
                Ok(res) => res,
                Err(err) => {
                    let _ = self.store.restore_user_rules_raw(prev_rules.as_deref());
                    return Err(err);
                }
            }
        };
        self.run_transparent_follow_up(tp_follow_up);
        Ok(rule_count)
    }

    pub fn update_gfwlist(&self) -> Result<(String, usize), ControllerError> {
        let (my_epoch, fetched_url, proxy_url) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            guard.gfwlist_epoch = guard.gfwlist_epoch.wrapping_add(1);
            let epoch = guard.gfwlist_epoch;
            let url = guard.config.pac.gfwlist_url.clone();
            let proxy_url = self
                .engine
                .status()
                .running
                .then(|| guard.config.http_proxy_url());
            (epoch, url, proxy_url)
        };

        // Keep the potentially slow network fetch outside `op_lock` so toggles/saves aren't blocked.
        let raw_b64 = self
            .engine
            .fetch_gfwlist(&fetched_url, proxy_url.as_deref())?;

        let timestamp = Local::now().format("%Y-%m-%d %H:%M").to_string();
        let (rule_count, tp_follow_up) = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            let still_current = !self.is_shutting_down()
                && self
                    .state
                    .lock()
                    .map(|g| g.gfwlist_epoch == my_epoch && g.config.pac.gfwlist_url == fetched_url)
                    .unwrap_or(false);
            if !still_current {
                return Err(ControllerError::Core(CoreError::Pac(
                    proxytap_core::pac::PacError::Superseded,
                )));
            }
            let prev_gfw = self.store.read_gfwlist_b64_raw()?;
            self.store.write_gfwlist_b64(&raw_b64)?;
            match self.apply_compiled_pac_update_locked(Some(timestamp.clone())) {
                Ok(res) => res,
                Err(err) => {
                    let _ = self.store.restore_gfwlist_b64_raw(prev_gfw.as_deref());
                    return Err(err);
                }
            }
        };
        self.run_transparent_follow_up(tp_follow_up);

        Ok((timestamp, rule_count))
    }

    /// Shared post-write PAC pipeline (compile -> atomic save -> live local router update ->
    /// Transparent Proxy snapshot sync). Caller must hold `op_lock`.
    fn apply_compiled_pac_update_locked(
        &self,
        updated_timestamp: Option<String>,
    ) -> Result<(usize, TransparentFollowUp), ControllerError> {
        let fresh = self.compile_pac_fresh();
        let rule_count = fresh.rule_count;

        let mut tp_epoch = 0;
        let (updated_cfg, _) = self.save_and_commit(
            |cfg| {
                if let Some(ts) = updated_timestamp {
                    cfg.pac.last_updated = Some(ts);
                }
                cfg.pac.rule_count = rule_count;
                Ok(())
            },
            |guard, _| {
                guard.cached_pac = Some(fresh);
                if guard.config.transparent.enabled {
                    tp_epoch = bump_transparent_epoch(guard);
                }
            },
        )?;

        self.sync_engine_mitm_state(&updated_cfg);

        // Sync updated PAC domain lists to Transparent Proxy when running in PAC mode.
        let tp_follow_up = if updated_cfg.enabled
            && updated_cfg.transparent.enabled
            && updated_cfg.mode == ProxyMode::Pac
            && !self.is_shutting_down()
        {
            TransparentFollowUp::Sync { epoch: tp_epoch }
        } else {
            TransparentFollowUp::None
        };
        Ok((rule_count, tp_follow_up))
    }

    pub(super) fn get_or_compile_pac(&self) -> CachedPac {
        if let Ok(guard) = self.state.lock()
            && let Some(cached) = &guard.cached_pac
        {
            return cached.clone();
        }
        let compiled = self.compile_pac_fresh();
        if let Ok(mut guard) = self.state.lock() {
            guard.cached_pac = Some(compiled.clone());
        }
        compiled
    }

    pub(super) fn compile_pac_fresh(&self) -> CachedPac {
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules_lossy();
        let compiled = compile_rules(&gfwlist_text, &user_rules);
        let rule_count = compiled.rule_count();
        CachedPac {
            proxy_domains: compiled.proxy_domains.into_iter().collect(),
            direct_domains: compiled.direct_domains.into_iter().collect(),
            rule_count,
        }
    }
}
