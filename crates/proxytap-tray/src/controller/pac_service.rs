use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Local;
use proxytap_core::pac::{
    CompiledRulesDetailed, compile_rules, compile_rules_detailed, decode_gfwlist,
    generate_pac_with_mitm,
};
use proxytap_core::{CoreError, ProxyEngine};
use proxytap_daemon::DaemonStatus;
use proxytap_mitm::{MitmConfig, MitmRuleAction};
use proxytap_transparent::TransparentProxyBackend;

use super::sysproxy_coord::{SysProxyBackend, record_sysproxy_apply_outcome};
use super::transparent_coord::{TransparentFollowUp, bump_transparent_epoch};
use super::{ControllerError, TrayAppController};
use crate::config::{Config, ProxyMode};

#[derive(Clone)]
pub(super) struct CachedPac {
    pub(super) listen_addr: String,
    pub(super) http_port: u16,
    pub(super) pac_embeds_mitm: bool,
    pub(super) mitm_hash: u64,
    pub(super) pac_script: String,
    pub(super) proxy_domains: Vec<String>,
    pub(super) direct_domains: Vec<String>,
    pub(super) rule_count: usize,
}

pub(super) fn hash_mitm_config(mitm: &MitmConfig) -> u64 {
    let mut hasher = DefaultHasher::new();
    mitm.enabled.hash(&mut hasher);
    mitm.rules.len().hash(&mut hasher);
    for r in &mitm.rules {
        r.id.hash(&mut hasher);
        r.enabled.hash(&mut hasher);
        r.apps.hash(&mut hasher);
        r.hosts.hash(&mut hasher);
        let act_tag: u8 = match r.action {
            MitmRuleAction::Decrypt => 0,
            MitmRuleAction::Bypass => 1,
        };
        act_tag.hash(&mut hasher);
        r.header_rewrites.hash(&mut hasher);
        r.url_rules.hash(&mut hasher);
    }
    hasher.finish()
}

static PAC_URL_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn pac_url_with_timestamp(pac_port: u16) -> String {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = PAC_URL_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("http://127.0.0.1:{pac_port}/proxy.pac?t={ts_ms}-{seq}")
}

impl<E: ProxyEngine, B: SysProxyBackend, T: TransparentProxyBackend> TrayAppController<E, B, T> {
    pub fn get_user_rules(&self) -> Result<String, ControllerError> {
        Ok(self.store.read_user_rules()?)
    }

    pub fn pac_overview(&self) -> (CompiledRulesDetailed, String, String) {
        let cfg = self.config();
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules_lossy();
        let detailed = compile_rules_detailed(&gfwlist_text, &user_rules);
        let mitm_for_pac = (!cfg.transparent.enabled).then_some(&cfg.mitm);
        let pac_js = generate_pac_with_mitm(
            &detailed.compiled,
            mitm_for_pac,
            &cfg.http.listen_addr,
            cfg.http.port,
        );
        (detailed, user_rules, pac_js)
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

    /// Shared post-write PAC pipeline (compile -> atomic save -> live PAC server reload ->
    /// macOS PAC URL cache-bust). Caller must hold `op_lock`.
    fn apply_compiled_pac_update_locked(
        &self,
        updated_timestamp: Option<String>,
    ) -> Result<(usize, TransparentFollowUp), ControllerError> {
        let cfg_snap = self.config();
        let mitm_for_pac = (!cfg_snap.transparent.enabled).then_some(&cfg_snap.mitm);
        let fresh =
            self.compile_pac_fresh(&cfg_snap.http.listen_addr, cfg_snap.http.port, mitm_for_pac);
        let pac_js = fresh.pac_script.clone();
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

        self.engine.update_pac_script(pac_js);
        self.sync_engine_mitm_state(&updated_cfg);
        if updated_cfg.enabled
            && updated_cfg.uses_system_proxy()
            && updated_cfg.mode == ProxyMode::Pac
            && !self.is_shutting_down()
            && self.sysproxy.daemon_status() == DaemonStatus::Enabled
        {
            let apply_res = self.apply_to_enabled_daemon(ProxyMode::Pac, &updated_cfg);
            if let Ok(mut guard) = self.state.lock() {
                record_sysproxy_apply_outcome(&mut guard, &apply_res);
            }
            if self.is_shutting_down() {
                let _ = self.sysproxy.clear_if_approved();
            }
        }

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

    pub(super) fn hot_reload_pac_for_mitm_locked(&self, cfg: &Config) {
        let mitm_for_pac = (!cfg.transparent.enabled).then_some(&cfg.mitm);
        let fresh = self.compile_pac_fresh(&cfg.http.listen_addr, cfg.http.port, mitm_for_pac);
        let pac_js = fresh.pac_script.clone();
        if let Ok(mut guard) = self.state.lock() {
            guard.cached_pac = Some(fresh);
        }
        self.engine.update_pac_script(pac_js);
        self.sync_engine_mitm_state(cfg);
        if cfg.enabled
            && cfg.uses_system_proxy()
            && cfg.mode == ProxyMode::Pac
            && !self.is_shutting_down()
            && self.sysproxy.daemon_status() == DaemonStatus::Enabled
        {
            let apply_res = self.apply_to_enabled_daemon(ProxyMode::Pac, cfg);
            if let Ok(mut guard) = self.state.lock() {
                record_sysproxy_apply_outcome(&mut guard, &apply_res);
            }
            if self.is_shutting_down() {
                let _ = self.sysproxy.clear_if_approved();
            }
        }
    }

    pub(super) fn get_or_compile_pac(&self, cfg: &Config) -> CachedPac {
        let embeds_mitm = !cfg.transparent.enabled;
        let mitm_for_pac = embeds_mitm.then_some(&cfg.mitm);
        let mitm_hash = mitm_for_pac.map_or(0, hash_mitm_config);
        if let Ok(guard) = self.state.lock()
            && let Some(cached) = &guard.cached_pac
            && cached.listen_addr == cfg.http.listen_addr
            && cached.http_port == cfg.http.port
            && cached.pac_embeds_mitm == embeds_mitm
            && cached.mitm_hash == mitm_hash
        {
            return cached.clone();
        }
        let compiled = self.compile_pac_fresh(&cfg.http.listen_addr, cfg.http.port, mitm_for_pac);
        if let Ok(mut guard) = self.state.lock() {
            guard.cached_pac = Some(compiled.clone());
        }
        compiled
    }

    pub(super) fn compile_pac_fresh(
        &self,
        listen_addr: &str,
        http_port: u16,
        mitm: Option<&MitmConfig>,
    ) -> CachedPac {
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules_lossy();
        let compiled = compile_rules(&gfwlist_text, &user_rules);
        let pac_script = generate_pac_with_mitm(&compiled, mitm, listen_addr, http_port);
        let rule_count = compiled.rule_count();
        let mitm_hash = mitm.map_or(0, hash_mitm_config);
        CachedPac {
            listen_addr: listen_addr.to_string(),
            http_port,
            pac_embeds_mitm: mitm.is_some(),
            mitm_hash,
            pac_script,
            proxy_domains: compiled.proxy_domains.into_iter().collect(),
            direct_domains: compiled.direct_domains.into_iter().collect(),
            rule_count,
        }
    }
}
