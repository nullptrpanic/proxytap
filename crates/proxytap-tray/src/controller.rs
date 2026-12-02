use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Local;
use proxytap_core::pac::{
    CompiledRules, CompiledRulesDetailed, compile_rules, compile_rules_detailed, decode_gfwlist,
    generate_pac_with_mitm,
};
use proxytap_core::{
    CoreError, EngineStartSpec, EngineStatus, MitmPacRoutePolicy, MitmRuntime, ProxyEngine,
};
use proxytap_daemon::{DaemonStatus, SysProxyClient, SysProxyError};
use proxytap_logger::{
    FileLogHandle, LOG_FILE_NAME, LoggerEntry, error, info, resolve_log_dir, warn,
};
use proxytap_mitm::{CaError, CaTrustStatus, MitmCaManager, MitmConfig, MitmRuleAction};
use proxytap_traffic::{TrafficConfig, TrafficHub, TrafficReporter};
use proxytap_transparent::{
    NoopTransparentProxyBackend, TransparentAction, TransparentError, TransparentMode,
    TransparentProxyBackend, TransparentProxyServer, TransparentRule, TransparentRuntimeSnapshot,
    TransparentStatus,
};
use thiserror::Error;

use crate::config::{
    AppLanguage, Config, ConfigError, ConfigStore, HttpConfig, PacConfig, ProxyMode, ServerConfig,
    SsUrlError, parse_ss_url,
};
use crate::node_ca_env::{LaunchEnvBackend, NodeCaEnvSync, NoopLaunchEnvBackend};
use crate::tray::{TrayServerItem, TraySnapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MitmToggleOutcome {
    Enabled,
    Disabled,
    /// Root CA is not installed/trusted yet; MITM stays off and UI should guide user to Root CA tab.
    RequiresCaTrust,
}

#[derive(Debug, Error)]
pub enum ControllerError {
    #[error("请先在「服务器设置」中添加并选择一个服务器")]
    NoServerSelected,
    #[error("未找到指定的服务器")]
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
    #[error("配置已保存到磁盘，但同步到透明代理扩展失败（扩展仍在执行旧规则），请重试保存：{0}")]
    TransparentSyncFailed(String),
    #[error("{0}")]
    MitmCa(#[from] CaError),
    #[error("读取或清理日志失败：{0}")]
    LogIo(#[from] std::io::Error),
    #[error("控制器状态锁异常")]
    LockPoisoned,
}

pub trait SysProxyBackend: Send + Sync {
    fn daemon_status(&self) -> DaemonStatus;
    fn register_daemon(&self) -> Result<DaemonStatus, SysProxyError>;
    fn open_login_items_settings(&self);
    fn set_login_item(&self, enabled: bool) -> Result<(), SysProxyError>;
    fn apply_pac(&self, pac_url: &str) -> Result<(), SysProxyError>;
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

    fn apply_pac(&self, pac_url: &str) -> Result<(), SysProxyError> {
        self.client.apply_pac(pac_url)
    }

    fn apply_global(&self, host: &str, port: u16) -> Result<(), SysProxyError> {
        self.client.apply_global(host, port)
    }

    fn clear_if_approved(&self) -> Result<(), SysProxyError> {
        self.client.clear_if_approved()
    }
}

#[derive(Clone)]
struct CachedPac {
    listen_addr: String,
    http_port: u16,
    mitm_hash: u64,
    pac_script: String,
    proxy_domains: Vec<String>,
    direct_domains: Vec<String>,
    rule_count: usize,
    pac_rev: u64,
}

enum TransparentFollowUp {
    None,
    Stop { epoch: u64 },
    Start { epoch: u64 },
    Sync { force_pac: bool, epoch: u64 },
}

struct TransparentUpdate {
    default_action: TransparentAction,
    default_proxy_id: Option<String>,
    proxies: Vec<TransparentProxyServer>,
    rules: Vec<TransparentRule>,
}

struct ControllerState {
    config: Config,
    helper_needs_approval: bool,
    sysproxy_applied: bool,
    pending_sysproxy_clear: bool,
    pac_synced_revision: Option<u64>,
    transparent_status: TransparentStatus,
    /// Monotonically incremented on every transparent-affecting state change (enable/disable,
    /// mode/server/preferences/PAC/MITM/transparent-rule edits, rollback, shutdown) so slow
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

fn error_indicates_helper_unapproved(err: &SysProxyError) -> bool {
    matches!(
        err,
        SysProxyError::Xpc(_) | SysProxyError::ServiceManagement(_)
    )
}

fn record_sysproxy_apply_outcome(guard: &mut ControllerState, res: &Result<(), SysProxyError>) {
    match res {
        Ok(()) => {
            guard.helper_needs_approval = false;
            guard.sysproxy_applied = true;
            guard.pending_sysproxy_clear = false;
        }
        Err(err) if error_indicates_helper_unapproved(err) => {
            guard.helper_needs_approval = true;
        }
        Err(SysProxyError::XpcTransport(_)) => {
            // Timeout or mid-flight XPC disconnect happens AFTER the request was transmitted to
            // a running daemon, so changes may already have taken effect. Keep cleanup obligation
            // armed so disabling/quitting always attempts an owned Clear before stopping the proxy.
            guard.sysproxy_applied = true;
            guard.pending_sysproxy_clear = true;
        }
        Err(_) => {
            // A SystemConfiguration error (e.g. partial service update) does NOT mean the
            // SMAppService helper lacks approval, and may have updated a subset of services,
            // so keep `sysproxy_applied = true` to guarantee owned Clear runs on disable.
            guard.helper_needs_approval = false;
            guard.sysproxy_applied = true;
        }
    }
}

fn sanitize_transparent_proxy_refs(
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

fn bump_transparent_epoch(guard: &mut ControllerState) -> u64 {
    guard.transparent_epoch = guard.transparent_epoch.wrapping_add(1);
    guard.transparent_epoch
}

fn bump_transparent_cancel_epoch(guard: &mut ControllerState) -> u64 {
    guard.transparent_cancel_epoch = guard.transparent_cancel_epoch.wrapping_add(1);
    guard.transparent_applied_epoch = None;
    guard.transparent_sync_dirty = false;
    bump_transparent_epoch(guard)
}

fn should_query_transparent(transparent_enabled: bool, status: &TransparentStatus) -> bool {
    transparent_enabled
        || !matches!(
            status,
            TransparentStatus::Stopped
                | TransparentStatus::NotInstalled
                | TransparentStatus::NotInApplications
        )
}

fn should_stop_transparent(transparent_enabled: bool, status: &TransparentStatus) -> bool {
    transparent_enabled
        || !matches!(
            status,
            TransparentStatus::Stopped
                | TransparentStatus::NotInstalled
                | TransparentStatus::NotInApplications
        )
}

fn is_transparent_approved_or_ready(status: &TransparentStatus) -> bool {
    !matches!(
        status,
        TransparentStatus::NeedsApproval
            | TransparentStatus::NotInApplications
            | TransparentStatus::Error(_)
    )
}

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
    /// Serializes mutating local-engine & system-proxy operations across background threads
    /// while keeping read-only queries (`config`, `tray_snapshot`, etc.) unblocked.
    op_lock: Mutex<()>,
    /// Separate lock for slow `NETransparentProxyManager` / `OSSystemExtensionRequest` IPC
    /// (up to 60s on first-time user consent) so transparent activation never stalls toggles.
    transparent_lock: Mutex<()>,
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
            let pac_script = generate_pac_with_mitm(
                &compiled,
                Some(&config.mitm),
                &config.http.listen_addr,
                config.http.port,
            );
            let rule_count = compiled.rule_count();
            let pac_rev = hash_compiled_pac(&compiled);
            let mitm_hash = hash_mitm_config(&config.mitm);
            config.pac.rule_count = rule_count;
            cached_pac = Some(CachedPac {
                listen_addr: config.http.listen_addr.clone(),
                http_port: config.http.port,
                mitm_hash,
                pac_script,
                proxy_domains: compiled.proxy_domains.into_iter().collect(),
                direct_domains: compiled.direct_domains.into_iter().collect(),
                rule_count,
                pac_rev,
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
            state: Mutex::new(ControllerState {
                config,
                helper_needs_approval: false,
                sysproxy_applied: false,
                pending_sysproxy_clear: false,
                pac_synced_revision: None,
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

    fn sync_node_ca_env(&self, active: bool) {
        self.node_ca_env
            .sync_for_mitm(active, &self.mitm_ca.cert_path());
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

    fn clear_system_proxy_if_needed(&self, retries: usize) -> Result<(), SysProxyError> {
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

    fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Persists a cloned candidate config BEFORE mutating in-memory `ControllerState`,
    /// guaranteeing UI/memory state never diverges from disk/runtime when `store.save()` fails.
    fn save_and_commit<R>(
        &self,
        mutate_cfg: impl FnOnce(&mut Config) -> Result<R, ControllerError>,
        commit_state: impl FnOnce(&mut ControllerState, &R),
    ) -> Result<(Config, R), ControllerError> {
        self.save_and_commit_if(|_| true, mutate_cfg, commit_state)?
            .ok_or(ControllerError::LockPoisoned)
    }

    /// Like [`Self::save_and_commit`], but atomically evaluates `can_commit(&guard)` under the
    /// same `state` lock before persisting so a superseded background start can never overwrite
    /// a concurrent disable or shutdown.
    fn save_and_commit_if<R>(
        &self,
        can_commit: impl FnOnce(&ControllerState) -> bool,
        mutate_cfg: impl FnOnce(&mut Config) -> Result<R, ControllerError>,
        commit_state: impl FnOnce(&mut ControllerState, &R),
    ) -> Result<Option<(Config, R)>, ControllerError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        if !can_commit(&guard) {
            return Ok(None);
        }
        let mut next_cfg = guard.config.clone();
        let meta = mutate_cfg(&mut next_cfg)?;
        self.store.save(&next_cfg)?;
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

    pub fn mitm_ca(&self) -> Arc<MitmCaManager> {
        Arc::clone(&self.mitm_ca)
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
        if cfg.mode == ProxyMode::Pac && cfg.uses_system_proxy() {
            let cached = self.get_or_compile_pac(cfg);
            MitmPacRoutePolicy::PacSplit {
                proxy_domains: cached.proxy_domains.into_iter().collect(),
                direct_domains: cached.direct_domains.into_iter().collect(),
            }
        } else {
            MitmPacRoutePolicy::AlwaysProxy
        }
    }

    fn sync_engine_mitm_state(&self, cfg: &Config) {
        self.engine.update_mitm_config(cfg.mitm.clone());
        self.engine
            .update_mitm_pac_policy(self.build_mitm_pac_policy(cfg));
    }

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
    fn is_local_proxy_ready(&self, cfg: &Config) -> bool {
        cfg.enabled && cfg.selected().is_some() && self.engine.status().running
    }

    fn is_transparent_recovery_ready(&self, cfg: &Config) -> bool {
        cfg.transparent.enabled && self.is_local_proxy_ready(cfg)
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
            let _tp = self
                .transparent_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let tp_status = self.transparent.status();
            if let Ok(mut guard) = self.state.lock() {
                if tp_status == TransparentStatus::NeedsApproval && guard.config.transparent.enabled
                {
                    let mut next = guard.config.clone();
                    next.transparent.enabled = false;
                    if self.store.save(&next).is_ok() {
                        guard.config = next;
                    }
                }
                guard.transparent_status = tp_status;
            }
        }
        if !launch_enabled || self.is_shutting_down() {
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
            let still_wanted = self
                .state
                .lock()
                .map(|g| g.config.enabled && g.enabled_intent_epoch == launch_intent_epoch)
                .unwrap_or(false);
            if !still_wanted {
                return Ok(());
            }
            self.set_enabled_locked(true, || {})?
        };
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
        let tp_follow_up = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            self.set_enabled_locked(enabled, on_local_ready)?
        };
        // Execute potentially slow transparent-proxy NE IPC outside `op_lock`.
        self.run_transparent_follow_up(tp_follow_up);
        Ok(())
    }

    fn set_enabled_locked<F: FnOnce()>(
        &self,
        enabled: bool,
        on_local_ready: F,
    ) -> Result<TransparentFollowUp, ControllerError> {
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
                return Err(ControllerError::SysProxy(err));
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
                    need_stop_tp = should_stop_transparent(
                        guard.config.transparent.enabled,
                        &guard.transparent_status,
                    );
                    guard.helper_needs_approval = false;
                    guard.sysproxy_applied = false;
                    guard.pending_sysproxy_clear = false;
                    guard.pac_synced_revision = None;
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
                return Err(err);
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
                return Err(err);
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
        let tp_follow_up = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let next = !self.config().enabled;
            self.set_enabled_locked(next, on_local_ready)?
        };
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
                    TransparentFollowUp::Sync {
                        force_pac: mode == ProxyMode::Pac,
                        epoch,
                    }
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
                    TransparentFollowUp::Sync {
                        force_pac: cfg.mode == ProxyMode::Pac,
                        epoch,
                    }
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
                    TransparentFollowUp::Sync {
                        force_pac: false,
                        epoch,
                    }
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
        let tp_follow_up = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
            }
            let mut epoch = 0;
            let (cfg, prev_enabled) = self.save_and_commit(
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
            )?;

            if prev_enabled && !self.is_shutting_down() {
                if cfg.selected().is_some() {
                    self.switch_endpoint_or_rollback(&cfg)?;
                    if cfg.transparent.enabled {
                        TransparentFollowUp::Sync {
                            force_pac: false,
                            epoch,
                        }
                    } else {
                        TransparentFollowUp::None
                    }
                } else {
                    self.set_enabled_locked(false, || {})?
                }
            } else {
                TransparentFollowUp::None
            }
        };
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
        let tp_follow_up = {
            let _op = self
                .op_lock
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if self.is_shutting_down() {
                return Ok(());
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
                FileLogHandle::validate_dir(&dir)?;
            }

            let prev_login_item = self.config().launch_at_login;
            let login_item_changed = prev_login_item != launch_at_login;
            if login_item_changed {
                self.sysproxy.set_login_item(launch_at_login)?;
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
                            cfg.transparent.proxies = tp.proxies;
                            cfg.transparent.rules = tp.rules;
                        }
                        let mitm_changed = if let Some(mut effective_mitm) = mitm_update {
                            // Preserve live `mitm.enabled` under lock so a concurrent tray MITM toggle
                            // or CA trust watchdog disable is never overwritten by a stale snapshot.
                            effective_mitm.enabled = prev.mitm.enabled;
                            let changed = prev.mitm != effective_mitm;
                            cfg.transparent.mitm_enabled = effective_mitm.enabled;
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
                        return Err(err);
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
                        return Ok(());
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
                TransparentFollowUp::Sync {
                    force_pac: false,
                    epoch,
                }
            } else {
                TransparentFollowUp::None
            }
        };
        self.run_transparent_follow_up_strict(tp_follow_up)
    }

    pub fn get_user_rules(&self) -> Result<String, ControllerError> {
        Ok(self.store.read_user_rules()?)
    }

    pub fn pac_overview(&self) -> (CompiledRulesDetailed, String, String) {
        let cfg = self.config();
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules_lossy();
        let detailed = compile_rules_detailed(&gfwlist_text, &user_rules);
        let pac_js = generate_pac_with_mitm(
            &detailed.compiled,
            Some(&cfg.mitm),
            &cfg.http.listen_addr,
            cfg.http.port,
        );
        let pac_url = format!("http://127.0.0.1:{}/proxy.pac", cfg.pac.port);
        (detailed, pac_js, pac_url)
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
                    proxytap_core::pac::PacError::Download(
                        "GFWList 更新已被更新的请求或配置取代".to_string(),
                    ),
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
    /// macOS PAC URL cache-bust -> transparent proxy sync). Caller must hold `op_lock`.
    fn apply_compiled_pac_update_locked(
        &self,
        updated_timestamp: Option<String>,
    ) -> Result<(usize, TransparentFollowUp), ControllerError> {
        let cfg_snap = self.config();
        let fresh = self.compile_pac_fresh(
            &cfg_snap.http.listen_addr,
            cfg_snap.http.port,
            &cfg_snap.mitm,
        );
        let pac_js = fresh.pac_script.clone();
        let rule_count = fresh.rule_count;

        let mut epoch = 0;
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
                epoch = bump_transparent_epoch(guard);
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

        let tp =
            if updated_cfg.enabled && updated_cfg.transparent.enabled && !self.is_shutting_down() {
                TransparentFollowUp::Sync {
                    force_pac: true,
                    epoch,
                }
            } else {
                TransparentFollowUp::None
            };
        Ok((rule_count, tp))
    }

    fn hot_reload_pac_for_mitm_locked(&self, cfg: &Config) {
        let fresh = self.compile_pac_fresh(&cfg.http.listen_addr, cfg.http.port, &cfg.mitm);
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

    /// Refreshes helper approval status (and transparent status only when relevant) WITHOUT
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
                guard.helper_needs_approval,
                guard.pending_sysproxy_clear,
                should_query_transparent(
                    guard.config.transparent.enabled,
                    &guard.transparent_status,
                ),
            )
        };

        if query_tp && !self.is_shutting_down() {
            // Non-blocking lock so opening the tray menu never stalls behind a slow start/stop
            // while still serializing `NETransparentProxyManager` access.
            if let Ok(tp_guard) = self.transparent_lock.try_lock() {
                let tp_status = self.transparent.status();
                let (needs_clear_enabled, recover_epoch) = if let Ok(mut guard) = self.state.lock()
                {
                    guard.transparent_status = tp_status.clone();
                    let clear = tp_status == TransparentStatus::NeedsApproval
                        && guard.config.transparent.enabled;
                    let recover = (self.is_transparent_recovery_ready(&guard.config)
                        && matches!(
                            tp_status,
                            TransparentStatus::Stopped
                                | TransparentStatus::NotInstalled
                                | TransparentStatus::Error(_)
                        ))
                    .then_some(guard.transparent_epoch);
                    (clear, recover)
                } else {
                    (false, None)
                };
                if let Some(epoch) = recover_epoch
                    && !self.is_shutting_down()
                {
                    info!(
                        "transparent proxy is not running while enabled; recovering on menu refresh"
                    );
                    let _ = self.start_transparent_best_effort(epoch);
                }
                drop(tp_guard);
                if needs_clear_enabled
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
            }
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
                        || !guard.helper_needs_approval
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
    /// - Automatically retries `start()` when desired state is enabled but the tunnel is stopped
    ///   (e.g. cold macOS boot before `nesessionmanager` was ready, or post-sleep disconnect).
    /// - Disables `transparent.enabled` cleanly without looping if macOS reports `NeedsApproval`.
    ///
    /// Returns `true` if `transparent_status` or `transparent.enabled` changed (caller should refresh UI).
    pub fn ensure_transparent_running_if_needed(&self) -> bool {
        if self.is_shutting_down() {
            return false;
        }
        let (prev_enabled, prev_status) = {
            let Ok(guard) = self.state.lock() else {
                return false;
            };
            if !guard.config.enabled || !guard.config.transparent.enabled {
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
                    let _ = self.sync_transparent_best_effort(false, epoch);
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
                    guard.pac_synced_revision = None;
                    guard.transparent_status = TransparentStatus::Stopped;
                    stop_epoch = bump_transparent_cancel_epoch(guard);
                },
            )?;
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
                        guard.transparent_status = TransparentStatus::Error(err.to_string());
                    }
                    return Err(ControllerError::Transparent(err));
                }
                info!("transparent proxy disabled");
            }
            return Ok(TransparentStatus::Stopped);
        }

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

        let (snapshot, pac_rev) = self.build_transparent_snapshot(&cfg, true);
        let status = match self.transparent.start(&snapshot) {
            Ok(status) => status,
            Err(err) => {
                let latest = self.transparent.status();
                if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = latest;
                }
                return Err(ControllerError::Transparent(err));
            }
        };

        if is_transparent_approved_or_ready(&status) {
            let status_for_commit = status.clone();
            let mut latest_resync_cfg: Option<Config> = None;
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
                    guard.pac_synced_revision = Some(pac_rev);
                    guard.transparent_status = status_for_commit;
                    // Atomically catch any concurrent config/mode edit right up to commit before
                    // advancing `transparent_epoch`, so our post-commit resync covers it cleanly.
                    let had_concurrent_edit = guard.transparent_epoch != start_epoch;
                    if had_concurrent_edit {
                        latest_resync_cfg = Some(guard.config.clone());
                    }
                    let committed_epoch = bump_transparent_epoch(guard);
                    if !had_concurrent_edit {
                        guard.transparent_applied_epoch = Some(committed_epoch);
                        guard.transparent_sync_dirty = false;
                    } else {
                        guard.transparent_sync_dirty = true;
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
                info!("discarded stale transparent proxy start after concurrent disable/shutdown");
                return Ok(TransparentStatus::Stopped);
            }

            if let Some(latest_cfg) = latest_resync_cfg {
                let (resync_snap, resync_rev) = self.build_transparent_snapshot(&latest_cfg, true);
                if self.transparent.sync_config(&resync_snap).is_ok()
                    && let Ok(mut guard) = self.state.lock()
                {
                    guard.pac_synced_revision = Some(resync_rev);
                    guard.transparent_applied_epoch = Some(guard.transparent_epoch);
                    guard.transparent_sync_dirty = false;
                }
            }
            info!("transparent proxy enabled");
        } else if let Ok(mut guard) = self.state.lock() {
            guard.transparent_status = status.clone();
        }
        Ok(status)
    }

    /// Coordinates Root CA regeneration under `op_lock`: disables active MITM, revokes runtime
    /// trust, and clears Node launchd env BEFORE replacing the CA files on disk so active HTTPS
    /// flows are never decrypted with an untrusted freshly generated CA.
    pub fn regenerate_mitm_ca(&self) -> Result<(proxytap_mitm::CaInfo, bool), ControllerError> {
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
                        cfg.transparent.mitm_enabled = false;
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
                        TransparentFollowUp::Sync {
                            force_pac: false,
                            epoch,
                        }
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
                    cfg.transparent.mitm_enabled = enabled;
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
                    TransparentFollowUp::Sync {
                        force_pac: false,
                        epoch,
                    }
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
        if self.mitm_ca.check_trust_status() == proxytap_mitm::CaTrustStatus::Trusted {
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

    pub fn save_transparent_config(
        &self,
        default_action: TransparentAction,
        mut default_proxy_id: Option<String>,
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
                TransparentFollowUp::Sync {
                    force_pac: false,
                    epoch,
                }
            } else {
                TransparentFollowUp::None
            }
        };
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
        // promptly) so no background toggle/apply can re-apply system proxy after we clear it.
        let _op = self.op_lock.lock();

        let engine_running = self.engine.status().running;
        let (should_clear_sysproxy, should_stop_tp) = self
            .state
            .lock()
            .map(|guard| {
                let clear_sys = guard.sysproxy_applied
                    || guard.pending_sysproxy_clear
                    || (guard.config.enabled && guard.config.uses_system_proxy())
                    || (engine_running && guard.config.uses_system_proxy());
                let stop_tp = should_stop_transparent(
                    guard.config.transparent.enabled,
                    &guard.transparent_status,
                );
                (clear_sys, stop_tp)
            })
            .unwrap_or((true, false));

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
            guard.pac_synced_revision = None;
            guard.transparent_status = TransparentStatus::Stopped;
        }
        self.engine.shutdown();
    }

    fn start_engine_or_rollback(&self, cfg: &Config) -> Result<(), ControllerError> {
        self.sync_engine_mitm_state(cfg);
        let spec = match self.build_start_spec(cfg) {
            Ok(spec) => spec,
            Err(err) => {
                self.rollback_after_startup_failure(&err)?;
                return Err(err);
            }
        };
        if let Err(err) = self.engine.start(&spec) {
            let ctrl_err = ControllerError::Core(err);
            self.rollback_after_startup_failure(&ctrl_err)?;
            return Err(ctrl_err);
        }
        Ok(())
    }

    fn switch_endpoint_or_rollback(&self, cfg: &Config) -> Result<(), ControllerError> {
        if !self.engine.status().running {
            return self.start_engine_or_rollback(cfg);
        }
        let server = match cfg.selected() {
            Some(server) => server,
            None => {
                let err = ControllerError::NoServerSelected;
                self.rollback_after_startup_failure(&err)?;
                return Err(err);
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
                self.rollback_after_startup_failure(&ctrl_err)?;
                Err(ctrl_err)
            }
        }
    }

    fn rollback_after_startup_failure(&self, err: &ControllerError) -> Result<(), ControllerError> {
        let (was_enabled, stop_tp, force_clear_sysproxy) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            let was_enabled = guard.config.enabled;
            let stop_tp = should_stop_transparent(
                guard.config.transparent.enabled,
                &guard.transparent_status,
            );
            let force_clear = was_enabled && guard.config.uses_system_proxy();
            guard.config.enabled = false;
            guard.helper_needs_approval = false;
            guard.pac_synced_revision = None;
            guard.transparent_status = TransparentStatus::Stopped;
            bump_transparent_cancel_epoch(&mut guard);
            if was_enabled {
                let _ = self.store.save(&guard.config);
            }
            (was_enabled, stop_tp, force_clear)
        };
        if !was_enabled && !stop_tp && !force_clear_sysproxy {
            return Ok(());
        }
        if stop_tp
            && let Ok(_tp) = self.transparent_lock.lock()
            && let Err(tp_err) = self.transparent.stop()
        {
            let entry = LoggerEntry::new().with_error(&tp_err);
            warn!(
                entry = entry,
                "failed to stop transparent proxy during engine rollback"
            );
            if let Ok(mut guard) = self.state.lock()
                && !guard.config.enabled
            {
                guard.transparent_status = TransparentStatus::Error(tp_err.to_string());
            }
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
        Ok(())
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

    fn get_or_compile_pac(&self, cfg: &Config) -> CachedPac {
        let mitm_hash = hash_mitm_config(&cfg.mitm);
        if let Ok(guard) = self.state.lock()
            && let Some(cached) = &guard.cached_pac
            && cached.listen_addr == cfg.http.listen_addr
            && cached.http_port == cfg.http.port
            && cached.mitm_hash == mitm_hash
        {
            return cached.clone();
        }
        let compiled = self.compile_pac_fresh(&cfg.http.listen_addr, cfg.http.port, &cfg.mitm);
        if let Ok(mut guard) = self.state.lock() {
            guard.cached_pac = Some(compiled.clone());
        }
        compiled
    }

    fn compile_pac_fresh(&self, listen_addr: &str, http_port: u16, mitm: &MitmConfig) -> CachedPac {
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules_lossy();
        let compiled = compile_rules(&gfwlist_text, &user_rules);
        let pac_script = generate_pac_with_mitm(&compiled, Some(mitm), listen_addr, http_port);
        let rule_count = compiled.rule_count();
        let pac_rev = hash_compiled_pac(&compiled);
        let mitm_hash = hash_mitm_config(mitm);
        CachedPac {
            listen_addr: listen_addr.to_string(),
            http_port,
            mitm_hash,
            pac_script,
            proxy_domains: compiled.proxy_domains.into_iter().collect(),
            direct_domains: compiled.direct_domains.into_iter().collect(),
            rule_count,
            pac_rev,
        }
    }

    fn apply_system_proxy_for_mode(&self, mode: ProxyMode, cfg: &Config) {
        if self.is_shutting_down() {
            return;
        }
        if !cfg.uses_system_proxy() || mode == ProxyMode::Manual {
            if let Ok(mut guard) = self.state.lock() {
                guard.helper_needs_approval = false;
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

    fn apply_to_enabled_daemon(&self, mode: ProxyMode, cfg: &Config) -> Result<(), SysProxyError> {
        let res = match mode {
            ProxyMode::Pac => self
                .sysproxy
                .apply_pac(&pac_url_with_timestamp(cfg.pac.port)),
            ProxyMode::Global => self
                .sysproxy
                .apply_global(&cfg.http.listen_addr, cfg.http.port),
            ProxyMode::Manual => Ok(()),
        };
        if let Err(ref err) = res {
            let entry = LoggerEntry::new().with_error(err);
            warn!(entry = entry, "failed to apply system proxy via daemon");
        }
        res
    }

    fn run_transparent_follow_up(&self, action: TransparentFollowUp) {
        let _ = self.run_transparent_follow_up_strict(action);
    }

    fn run_transparent_follow_up_strict(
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
                            guard.transparent_status = TransparentStatus::Error(err.to_string());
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
            TransparentFollowUp::Sync { force_pac, epoch } => {
                if let Ok(_tp) = self.transparent_lock.lock() {
                    return self
                        .sync_transparent_best_effort(force_pac, epoch)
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

    fn start_transparent_best_effort(&self, requested_epoch: u64) -> Result<(), String> {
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
        let (snapshot, pac_rev) = self.build_transparent_snapshot(&cfg, true);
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
                        guard.pac_synced_revision = Some(pac_rev);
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
                            "透明代理扩展需要系统设置授权".to_string()
                        }
                        TransparentStatus::NotInApplications => {
                            "请先将 ProxyTap.app 移入 /Applications".to_string()
                        }
                        TransparentStatus::Error(msg) => msg,
                        _ => "透明代理扩展尚未就绪".to_string(),
                    });
                }
                if let Some((latest_cfg, latest_epoch)) = resync_info {
                    let (resync_snap, resync_rev) =
                        self.build_transparent_snapshot(&latest_cfg, true);
                    match self.transparent.sync_config(&resync_snap) {
                        Ok(()) => {
                            if let Ok(mut guard) = self.state.lock()
                                && guard.transparent_epoch == latest_epoch
                            {
                                guard.pac_synced_revision = Some(resync_rev);
                                guard.transparent_applied_epoch = Some(latest_epoch);
                                guard.transparent_sync_dirty = false;
                            }
                        }
                        Err(err) => {
                            if let Ok(mut guard) = self.state.lock() {
                                guard.transparent_sync_dirty = true;
                            }
                            return Err(err.to_string());
                        }
                    }
                }
                Ok(())
            }
            Err(err) => {
                let latest = self.transparent.status();
                if let Ok(mut guard) = self.state.lock() {
                    guard.transparent_status = latest;
                    guard.transparent_sync_dirty = true;
                }
                let entry = LoggerEntry::new().with_error(&err);
                warn!(
                    entry = entry,
                    "failed to start transparent proxy; v1 local proxy remains active"
                );
                Err(err.to_string())
            }
        }
    }

    fn sync_transparent_best_effort(
        &self,
        force_pac: bool,
        expected_epoch: u64,
    ) -> Result<(), String> {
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
        let (snapshot, pac_rev) = self.build_transparent_snapshot(&cfg, force_pac);
        if let Err(err) = self.transparent.sync_config(&snapshot) {
            let entry = LoggerEntry::new().with_error(&err);
            warn!(entry = entry, "failed to sync transparent proxy config");
            if let Ok(mut guard) = self.state.lock() {
                guard.transparent_sync_dirty = true;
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
            return Err(err.to_string());
        }
        if !self.is_transparent_op_stale(expected_epoch)
            && let Ok(mut guard) = self.state.lock()
        {
            if snapshot.pac_proxy_domains.is_some() {
                guard.pac_synced_revision = Some(pac_rev);
            }
            guard.transparent_applied_epoch = Some(expected_epoch);
            guard.transparent_sync_dirty = false;
        }
        Ok(())
    }

    fn build_transparent_snapshot(
        &self,
        cfg: &Config,
        force_pac: bool,
    ) -> (TransparentRuntimeSnapshot, u64) {
        let cached = self.get_or_compile_pac(cfg);
        let pac_rev = cached.pac_rev;

        let last_rev = self
            .state
            .lock()
            .ok()
            .and_then(|guard| guard.pac_synced_revision);
        let include_pac = force_pac || last_rev != Some(pac_rev);

        let (ss_server_host, ss_server_port) = cfg
            .selected()
            .map(|srv| (Some(srv.host.clone()), srv.port))
            .unwrap_or((None, 0));

        let snapshot = TransparentRuntimeSnapshot {
            cmd: "update_config".to_string(),
            proxy_active: cfg.enabled,
            mode: TransparentMode::from(cfg.mode),
            local_http_host: cfg.effective_http_connect_host().to_string(),
            local_http_port: cfg.http.port,
            default_action: cfg.transparent.default_action,
            default_proxy_id: cfg.transparent.default_proxy_id.clone(),
            proxies: cfg.transparent.proxies.clone(),
            host_pid: std::process::id(),
            ss_server_host,
            ss_server_port,
            rules: cfg.transparent.rules.clone(),
            mitm: cfg.mitm.clone(),
            mitm_internal_token: Some(self.mitm_internal_token.clone()),
            pac_proxy_domains: include_pac.then_some(cached.proxy_domains),
            pac_direct_domains: include_pac.then_some(cached.direct_domains),
        };

        (snapshot, pac_rev)
    }
}

fn hash_mitm_config(mitm: &MitmConfig) -> u64 {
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
    }
    hasher.finish()
}

fn hash_compiled_pac(compiled: &CompiledRules) -> u64 {
    let mut hasher = DefaultHasher::new();
    compiled.proxy_domains.len().hash(&mut hasher);
    for d in &compiled.proxy_domains {
        d.hash(&mut hasher);
    }
    compiled.direct_domains.len().hash(&mut hasher);
    for d in &compiled.direct_domains {
        d.hash(&mut hasher);
    }
    hasher.finish()
}

static PAC_URL_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub fn pac_url_with_timestamp(pac_port: u16) -> String {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = PAC_URL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("http://127.0.0.1:{pac_port}/proxy.pac?t={ts_ms}-{seq}")
}
