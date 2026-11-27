use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Local;
use proxytap_core::pac::{
    CompiledRules, CompiledRulesDetailed, compile_rules, compile_rules_detailed, decode_gfwlist,
    generate_pac,
};
use proxytap_core::{CoreError, EngineStartSpec, EngineStatus, ProxyEngine};
use proxytap_daemon::{DaemonStatus, SysProxyClient, SysProxyError};
use proxytap_logger::{
    FileLogHandle, LOG_FILE_NAME, LoggerEntry, error, info, resolve_log_dir, warn,
};
use proxytap_transparent::{
    NoopTransparentProxyBackend, ResolvedProxyEndpoint, TransparentError, TransparentMode,
    TransparentProxyBackend, TransparentRuntimeSnapshot, TransparentStatus,
};
use thiserror::Error;

use crate::config::{
    Config, ConfigError, ConfigStore, HttpConfig, PacConfig, ProxyMode, ServerConfig, SsUrlError,
    parse_ss_url,
};
use crate::tray::{TrayServerItem, TraySnapshot};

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

struct ControllerState {
    config: Config,
    helper_needs_approval: bool,
    sysproxy_applied: bool,
    pac_synced_revision: Option<u64>,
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
    log_handle: Option<FileLogHandle>,
    /// Serializes mutating lifecycle operations across background threads while keeping
    /// read-only queries (`config`, `tray_snapshot`, etc.) unblocked.
    op_lock: Mutex<()>,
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
        if config.pac.rule_count == 0
            && let Ok(text) = decode_gfwlist(&store.read_gfwlist_b64())
        {
            let rules = compile_rules(&text, &store.read_user_rules());
            config.pac.rule_count = rules.rule_count();
        }
        Ok(Self {
            store,
            engine,
            sysproxy,
            transparent,
            log_handle,
            op_lock: Mutex::new(()),
            state: Mutex::new(ControllerState {
                config,
                helper_needs_approval: false,
                sysproxy_applied: false,
                pac_synced_revision: None,
            }),
        })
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
        TraySnapshot {
            enabled: cfg.enabled,
            mode: cfg.mode,
            helper_needs_approval: cfg.enabled
                && cfg.mode != ProxyMode::Manual
                && guard.helper_needs_approval,
            servers,
            selected_server_label,
            http_listen_addr: cfg.http.listen_addr.clone(),
            http_port: cfg.http.port,
            pac_port: cfg.pac.port,
        }
    }

    pub fn reconcile_on_launch(&self) -> Result<(), ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let cfg = self.config();
        if !cfg.enabled {
            return Ok(());
        }
        self.set_enabled_locked(true)
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<(), ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        self.set_enabled_locked(enabled)
    }

    fn set_enabled_locked(&self, enabled: bool) -> Result<(), ControllerError> {
        if !enabled {
            {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                guard.config.enabled = false;
                guard.helper_needs_approval = false;
                guard.sysproxy_applied = false;
                guard.pac_synced_revision = None;
                self.store.save(&guard.config)?;
            }
            if let Err(err) = self.transparent.stop() {
                let entry = LoggerEntry::new().with_error(&err);
                warn!(entry = entry, "stop transparent proxy on disable failed");
            }
            if let Err(err) = self.sysproxy.clear_if_approved() {
                let entry = LoggerEntry::new().with_error(&err);
                warn!(entry = entry, "clear system proxy on disable failed");
            }
            self.engine.stop();
            info!("proxytap disabled");
            return Ok(());
        }

        let cfg = self.config();
        self.start_engine_or_rollback(&cfg)?;

        let (mode, next_cfg) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            guard.config.enabled = true;
            self.store.save(&guard.config)?;
            (guard.config.mode, guard.config.clone())
        };

        self.apply_system_proxy_for_mode(mode, &next_cfg);
        if next_cfg.transparent.enabled {
            self.start_transparent_best_effort(&next_cfg);
        }
        info!("proxytap enabled");
        Ok(())
    }

    pub fn toggle_enabled(&self) -> Result<(), ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let next = !self.config().enabled;
        self.set_enabled_locked(next)
    }

    pub fn set_mode(&self, mode: ProxyMode) -> Result<(), ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let cfg = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            guard.config.mode = mode;
            if mode == ProxyMode::Manual {
                guard.helper_needs_approval = false;
            }
            self.store.save(&guard.config)?;
            guard.config.clone()
        };

        if cfg.enabled {
            if mode == ProxyMode::Manual {
                let _ = self.sysproxy.clear_if_approved();
                if let Ok(mut guard) = self.state.lock() {
                    guard.sysproxy_applied = false;
                }
            } else {
                self.apply_system_proxy_for_mode(mode, &cfg);
            }
            if cfg.transparent.enabled {
                self.sync_transparent_best_effort(&cfg, mode == ProxyMode::Pac);
            }
        }
        Ok(())
    }

    pub fn select_server(&self, server_id: &str) -> Result<(), ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let cfg = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            if !guard.config.servers.iter().any(|s| s.id == server_id) {
                return Err(ControllerError::ServerNotFound);
            }
            guard.config.selected_server = Some(server_id.to_string());
            self.store.save(&guard.config)?;
            guard.config.clone()
        };

        if cfg.enabled {
            self.start_engine_or_rollback(&cfg)?;
            if cfg.transparent.enabled {
                self.sync_transparent_best_effort(&cfg, false);
            }
        }
        Ok(())
    }

    pub fn import_ss_url(&self, raw: &str) -> Result<ServerConfig, ControllerError> {
        let server = parse_ss_url(raw)?;
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let should_select = guard.config.selected_server.is_none();
        if should_select {
            guard.config.selected_server = Some(server.id.clone());
        }
        guard.config.servers.push(server.clone());
        self.store.save(&guard.config)?;
        Ok(server)
    }

    pub fn save_servers(
        &self,
        servers: Vec<ServerConfig>,
        selected_server: Option<String>,
    ) -> Result<(), ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let (prev_enabled, cfg) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            let prev_enabled = guard.config.enabled;
            let resolved_selected = selected_server
                .filter(|id| servers.iter().any(|s| s.id == *id))
                .or_else(|| servers.first().map(|s| s.id.clone()));
            guard.config.servers = servers;
            guard.config.selected_server = resolved_selected;
            self.store.save(&guard.config)?;
            (prev_enabled, guard.config.clone())
        };

        if prev_enabled {
            if cfg.selected().is_some() {
                self.start_engine_or_rollback(&cfg)?;
                if cfg.transparent.enabled {
                    self.sync_transparent_best_effort(&cfg, false);
                }
            } else {
                self.set_enabled_locked(false)?;
            }
        }
        Ok(())
    }

    pub fn save_preferences(
        &self,
        http: HttpConfig,
        pac: PacConfig,
        log_dir: Option<String>,
        log_max_size_mb: u64,
        launch_at_login: bool,
    ) -> Result<(), ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let normalized_log_dir = log_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (prev_cfg, next_cfg) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            let prev = guard.config.clone();
            guard.config.http = http;
            guard.config.pac.port = pac.port;
            guard.config.pac.gfwlist_url = pac.gfwlist_url;
            guard.config.log_dir = normalized_log_dir;
            guard.config.log_max_size_mb = log_max_size_mb;
            guard.config.launch_at_login = launch_at_login;
            self.store.save(&guard.config)?;
            (prev, guard.config.clone())
        };

        if prev_cfg.launch_at_login != next_cfg.launch_at_login
            && let Err(err) = self.sysproxy.set_login_item(next_cfg.launch_at_login)
        {
            let entry = LoggerEntry::new().with_error(&err);
            warn!(entry = entry, "failed to update login item");
        }

        if let Some(handle) = &self.log_handle {
            let dir = resolve_log_dir(next_cfg.log_dir.as_deref());
            handle.set_config(dir, next_cfg.log_max_size_bytes())?;
        }

        let network_changed =
            prev_cfg.http != next_cfg.http || prev_cfg.pac.port != next_cfg.pac.port;
        if next_cfg.enabled && network_changed {
            self.start_engine_or_rollback(&next_cfg)?;
            if next_cfg.mode != ProxyMode::Manual {
                self.apply_system_proxy_for_mode(next_cfg.mode, &next_cfg);
            }
            if next_cfg.transparent.enabled {
                self.sync_transparent_best_effort(&next_cfg, false);
            }
        }
        Ok(())
    }

    pub fn get_user_rules(&self) -> String {
        self.store.read_user_rules()
    }

    pub fn pac_overview(&self) -> (CompiledRulesDetailed, String, String) {
        let cfg = self.config();
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules();
        let detailed = compile_rules_detailed(&gfwlist_text, &user_rules);
        let pac_js = generate_pac(&detailed.compiled, &cfg.http.listen_addr, cfg.http.port);
        let pac_url = format!("http://127.0.0.1:{}/proxy.pac", cfg.pac.port);
        (detailed, pac_js, pac_url)
    }

    pub fn set_user_rules(&self, text: &str) -> Result<usize, ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        self.store.write_user_rules(text)?;
        let (pac_js, rule_count, cfg) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            let (pac_js, rule_count) = self.compile_pac_for(&guard.config);
            guard.config.pac.rule_count = rule_count;
            self.store.save(&guard.config)?;
            (pac_js, rule_count, guard.config.clone())
        };
        self.engine.update_pac_script(pac_js);
        if cfg.enabled
            && cfg.mode == ProxyMode::Pac
            && self.sysproxy.daemon_status() == DaemonStatus::Enabled
        {
            let _ = self
                .sysproxy
                .apply_pac(&pac_url_with_timestamp(cfg.pac.port));
        }
        if cfg.enabled && cfg.transparent.enabled {
            self.sync_transparent_best_effort(&cfg, true);
        }
        Ok(rule_count)
    }

    pub fn update_gfwlist(&self) -> Result<(String, usize), ControllerError> {
        let cfg = self.config();
        let proxy_url = if self.engine.status().running {
            Some(format!(
                "http://{}:{}",
                cfg.effective_http_connect_host(),
                cfg.http.port
            ))
        } else {
            None
        };

        // Keep the potentially slow network fetch outside `op_lock` so toggles/saves aren't blocked.
        let raw_b64 = self
            .engine
            .fetch_gfwlist(&cfg.pac.gfwlist_url, proxy_url.as_deref())?;

        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        self.store.write_gfwlist_b64(&raw_b64)?;

        let timestamp = Local::now().format("%Y-%m-%d %H:%M").to_string();
        let (pac_js, rule_count, updated_cfg) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            let (pac_js, rule_count) = self.compile_pac_for(&guard.config);
            guard.config.pac.last_updated = Some(timestamp.clone());
            guard.config.pac.rule_count = rule_count;
            self.store.save(&guard.config)?;
            (pac_js, rule_count, guard.config.clone())
        };

        self.engine.update_pac_script(pac_js);
        if updated_cfg.enabled
            && updated_cfg.mode == ProxyMode::Pac
            && self.sysproxy.daemon_status() == DaemonStatus::Enabled
        {
            let _ = self
                .sysproxy
                .apply_pac(&pac_url_with_timestamp(updated_cfg.pac.port));
        }
        if updated_cfg.enabled && updated_cfg.transparent.enabled {
            self.sync_transparent_best_effort(&updated_cfg, true);
        }

        Ok((timestamp, rule_count))
    }

    pub fn refresh_helper_status(&self) {
        let Ok(_op) = self.op_lock.lock() else {
            return;
        };
        let (enabled, mode, was_pending, cfg) = {
            let Ok(guard) = self.state.lock() else {
                return;
            };
            (
                guard.config.enabled,
                guard.config.mode,
                guard.helper_needs_approval,
                guard.config.clone(),
            )
        };

        if !enabled || mode == ProxyMode::Manual {
            if let Ok(mut guard) = self.state.lock() {
                guard.helper_needs_approval = false;
            }
            return;
        }

        let status = self.sysproxy.daemon_status();
        if status == DaemonStatus::Enabled {
            if was_pending {
                let res = self.apply_to_enabled_daemon(mode, &cfg);
                if let Ok(mut guard) = self.state.lock() {
                    guard.helper_needs_approval = res.is_err();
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
        self.transparent.status()
    }

    pub fn open_network_extension_settings(&self) {
        self.transparent.open_extension_settings();
    }

    pub fn effective_default_transparent_proxy(&self) -> ResolvedProxyEndpoint {
        let cfg = self.config();
        cfg.transparent.resolve_proxy_endpoint(
            None,
            cfg.effective_http_connect_host(),
            cfg.http.port,
        )
    }

    pub fn set_transparent_enabled(
        &self,
        enabled: bool,
    ) -> Result<TransparentStatus, ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;

        if !enabled {
            {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                guard.config.transparent.enabled = false;
                guard.pac_synced_revision = None;
                self.store.save(&guard.config)?;
            }
            if let Err(err) = self.transparent.stop() {
                let entry = LoggerEntry::new().with_error(&err);
                warn!(entry = entry, "stop transparent proxy failed");
            }
            info!("transparent proxy disabled");
            return Ok(TransparentStatus::Stopped);
        }

        let cfg = self.config();
        if !cfg.enabled {
            // Proxy master switch is off: verify/install extension now without starting tunnel,
            // and arm transparent proxy to auto-start as soon as the user enables ProxyTap.
            let status = self.transparent.install_extension()?;
            {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                guard.config.transparent.enabled = true;
                self.store.save(&guard.config)?;
            }
            info!("transparent proxy armed (waiting for proxy master switch)");
            return Ok(status);
        }

        let (snapshot, pac_rev) = self.build_transparent_snapshot(&cfg, true);
        let status = self.transparent.start(&snapshot)?;
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| ControllerError::LockPoisoned)?;
            guard.config.transparent.enabled = true;
            guard.pac_synced_revision = Some(pac_rev);
            self.store.save(&guard.config)?;
        }
        info!("transparent proxy enabled");
        Ok(status)
    }

    pub fn set_mitm_enabled(&self, enabled: bool) -> Result<(), ControllerError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| ControllerError::LockPoisoned)?;
        guard.config.transparent.mitm_enabled = enabled;
        self.store.save(&guard.config)?;
        Ok(())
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
        let should_clear_sysproxy = self
            .state
            .lock()
            .map(|guard| {
                guard.sysproxy_applied
                    || (guard.config.enabled && guard.config.mode != ProxyMode::Manual)
            })
            .unwrap_or(true);

        if let Err(err) = self.transparent.stop() {
            let entry = LoggerEntry::new().with_error(&err);
            warn!(entry = entry, "stop transparent proxy on shutdown failed");
        }
        if should_clear_sysproxy {
            let _ = self.sysproxy.clear_if_approved();
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.sysproxy_applied = false;
            guard.pac_synced_revision = None;
        }
        self.engine.shutdown();
    }

    fn start_engine_or_rollback(&self, cfg: &Config) -> Result<(), ControllerError> {
        let spec = self.build_start_spec(cfg)?;
        if let Err(err) = self.engine.start(&spec) {
            {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| ControllerError::LockPoisoned)?;
                guard.config.enabled = false;
                guard.helper_needs_approval = false;
                guard.sysproxy_applied = false;
                guard.pac_synced_revision = None;
                let _ = self.store.save(&guard.config);
            }
            let _ = self.transparent.stop();
            let _ = self.sysproxy.clear_if_approved();
            let entry = LoggerEntry::new().with_error(&err);
            error!(
                entry = entry,
                "engine start failed; rolled back to off and cleared system proxy"
            );
            return Err(ControllerError::Core(err));
        }
        Ok(())
    }

    fn build_start_spec(&self, cfg: &Config) -> Result<EngineStartSpec, ControllerError> {
        let server = cfg.selected().ok_or(ControllerError::NoServerSelected)?;
        let (pac_script, _) = self.compile_pac_for(cfg);
        Ok(EngineStartSpec {
            http_listen_addr: cfg.http.listen_addr.clone(),
            http_port: cfg.http.port,
            pac_port: cfg.pac.port,
            endpoint: server.to_endpoint(),
            pac_script,
        })
    }

    fn compile_pac_for(&self, cfg: &Config) -> (String, usize) {
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules();
        let compiled = compile_rules(&gfwlist_text, &user_rules);
        let pac_js = generate_pac(&compiled, &cfg.http.listen_addr, cfg.http.port);
        (pac_js, compiled.rule_count())
    }

    fn apply_system_proxy_for_mode(&self, mode: ProxyMode, cfg: &Config) {
        if mode == ProxyMode::Manual {
            if let Ok(mut guard) = self.state.lock() {
                guard.helper_needs_approval = false;
            }
            return;
        }

        let mut status = self.sysproxy.daemon_status();
        if status != DaemonStatus::Enabled {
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

        if status != DaemonStatus::Enabled {
            if let Ok(mut guard) = self.state.lock() {
                guard.helper_needs_approval = true;
            }
            return;
        }

        let apply_res = self.apply_to_enabled_daemon(mode, cfg);
        if let Ok(mut guard) = self.state.lock() {
            guard.helper_needs_approval = apply_res.is_err();
            guard.sysproxy_applied = apply_res.is_ok();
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

    fn start_transparent_best_effort(&self, cfg: &Config) {
        let (snapshot, pac_rev) = self.build_transparent_snapshot(cfg, true);
        match self.transparent.start(&snapshot) {
            Ok(_) => {
                if let Ok(mut guard) = self.state.lock() {
                    guard.pac_synced_revision = Some(pac_rev);
                }
            }
            Err(err) => {
                let entry = LoggerEntry::new().with_error(&err);
                warn!(
                    entry = entry,
                    "failed to start transparent proxy; v1 local proxy remains active"
                );
            }
        }
    }

    fn sync_transparent_best_effort(&self, cfg: &Config, force_pac: bool) {
        let (snapshot, pac_rev) = self.build_transparent_snapshot(cfg, force_pac);
        if let Err(err) = self.transparent.sync_config(&snapshot) {
            let entry = LoggerEntry::new().with_error(&err);
            warn!(entry = entry, "failed to sync transparent proxy config");
        } else if snapshot.pac_proxy_domains.is_some()
            && let Ok(mut guard) = self.state.lock()
        {
            guard.pac_synced_revision = Some(pac_rev);
        }
    }

    fn build_transparent_snapshot(
        &self,
        cfg: &Config,
        force_pac: bool,
    ) -> (TransparentRuntimeSnapshot, u64) {
        let gfwlist_text = decode_gfwlist(&self.store.read_gfwlist_b64()).unwrap_or_default();
        let user_rules = self.store.read_user_rules();
        let compiled = compile_rules(&gfwlist_text, &user_rules);
        let pac_rev = hash_compiled_pac(&compiled);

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
            default_proxy_id: cfg.transparent.default_proxy_id.clone(),
            proxies: cfg.transparent.proxies.clone(),
            host_pid: std::process::id(),
            ss_server_host,
            ss_server_port,
            rules: cfg.transparent.rules.clone(),
            pac_proxy_domains: include_pac.then(|| compiled.proxy_domains.into_iter().collect()),
            pac_direct_domains: include_pac.then(|| compiled.direct_domains.into_iter().collect()),
        };

        (snapshot, pac_rev)
    }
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

pub fn pac_url_with_timestamp(pac_port: u16) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("http://127.0.0.1:{pac_port}/proxy.pac?t={ts}")
}
