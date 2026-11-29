use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use proxytap_core::{CoreError, EndpointConfig, EngineStartSpec, EngineStatus, ProxyEngine};
use proxytap_daemon::{DaemonStatus, SysProxyError};
use proxytap_tray::config::{
    AppLanguage, CipherMethod, Config, ConfigStore, ProxyMode, ServerConfig,
};
use proxytap_tray::controller::{SysProxyBackend, TrayAppController};
use tempfile::tempdir;

#[derive(Default)]
struct FakeEngine {
    running: Mutex<bool>,
    fail_start: Mutex<bool>,
    start_count: Mutex<usize>,
    switch_count: Mutex<usize>,
    pac_updates: Mutex<Vec<String>>,
}

impl ProxyEngine for FakeEngine {
    fn start(&self, spec: &EngineStartSpec) -> Result<EngineStatus, CoreError> {
        *self.start_count.lock().unwrap() += 1;
        if *self.fail_start.lock().unwrap() {
            return Err(CoreError::Runtime(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "port in use",
            )));
        }
        *self.running.lock().unwrap() = true;
        Ok(EngineStatus {
            running: true,
            http_addr: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                spec.http_port,
            )),
            pac_addr: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                spec.pac_port,
            )),
        })
    }

    fn switch_endpoint(
        &self,
        _http_listen_addr: &str,
        http_port: u16,
        _endpoint: &EndpointConfig,
    ) -> Result<EngineStatus, CoreError> {
        *self.switch_count.lock().unwrap() += 1;
        if !*self.running.lock().unwrap() {
            return Err(CoreError::NotRunning);
        }
        if *self.fail_start.lock().unwrap() {
            *self.running.lock().unwrap() = false;
            return Err(CoreError::Runtime(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "port in use",
            )));
        }
        Ok(EngineStatus {
            running: true,
            http_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), http_port)),
            pac_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1089)),
        })
    }

    fn stop(&self) {
        *self.running.lock().unwrap() = false;
    }

    fn status(&self) -> EngineStatus {
        let running = *self.running.lock().unwrap();
        EngineStatus {
            running,
            http_addr: running.then(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1087)),
            pac_addr: running.then(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1089)),
        }
    }

    fn update_pac_script(&self, pac_script: String) {
        self.pac_updates.lock().unwrap().push(pac_script);
    }

    fn fetch_gfwlist(&self, _url: &str, _http_proxy: Option<&str>) -> Result<String, CoreError> {
        Ok("W0F1dG9Qcm94eSAwLjIuOV0KfHxleGFtcGxlLmNvbQo=".to_string())
    }

    fn shutdown(&self) {
        self.stop();
    }
}

struct FakeSysProxy {
    status: Mutex<DaemonStatus>,
    calls: Mutex<Vec<String>>,
}

impl FakeSysProxy {
    fn with_status(status: DaemonStatus) -> Self {
        Self {
            status: Mutex::new(status),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl SysProxyBackend for FakeSysProxy {
    fn daemon_status(&self) -> DaemonStatus {
        *self.status.lock().unwrap()
    }

    fn register_daemon(&self) -> Result<DaemonStatus, SysProxyError> {
        self.calls.lock().unwrap().push("register".to_string());
        Ok(*self.status.lock().unwrap())
    }

    fn open_login_items_settings(&self) {
        self.calls.lock().unwrap().push("open_settings".to_string());
    }

    fn set_login_item(&self, enabled: bool) -> Result<(), SysProxyError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("login_item:{enabled}"));
        Ok(())
    }

    fn apply_pac(&self, pac_url: &str) -> Result<(), SysProxyError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("apply_pac:{pac_url}"));
        Ok(())
    }

    fn apply_global(&self, host: &str, port: u16) -> Result<(), SysProxyError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("apply_global:{host}:{port}"));
        Ok(())
    }

    fn clear_if_approved(&self) -> Result<(), SysProxyError> {
        if *self.status.lock().unwrap() == DaemonStatus::Enabled {
            self.calls.lock().unwrap().push("clear".to_string());
        }
        Ok(())
    }
}

fn sample_config(enabled: bool, mode: ProxyMode) -> Config {
    let srv = ServerConfig {
        id: "srv-1".to_string(),
        remark: "东京 01".to_string(),
        host: "jp1.example.com".to_string(),
        port: 8388,
        method: CipherMethod::Aes256Gcm2022,
        password: "secret".to_string(),
    };
    Config {
        enabled,
        mode,
        selected_server: Some(srv.id.clone()),
        servers: vec![srv],
        ..Default::default()
    }
}

#[test]
fn manual_mode_never_triggers_helper_registration() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store
        .save(&sample_config(false, ProxyMode::Manual))
        .unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::NotRegistered));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();

    ctrl.reconcile_on_launch().unwrap();
    ctrl.set_enabled(true).unwrap();

    assert!(engine.status().running);
    assert!(sys.calls().is_empty(), "calls were: {:?}", sys.calls());
    assert!(!ctrl.tray_snapshot().helper_needs_approval);
}

#[test]
fn unapproved_helper_keeps_core_running_and_auto_applies_on_approval() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::RequiresApproval));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();

    ctrl.set_enabled(true).unwrap();

    assert!(engine.status().running);
    assert!(ctrl.config().enabled);
    assert!(ctrl.tray_snapshot().helper_needs_approval);
    assert_eq!(sys.calls(), vec!["register".to_string()]);

    // Simulate user approving daemon in System Settings
    *sys.status.lock().unwrap() = DaemonStatus::Enabled;
    ctrl.refresh_helper_status();

    assert!(!ctrl.tray_snapshot().helper_needs_approval);
    assert!(
        sys.calls().iter().any(|c| c.starts_with("apply_pac:")),
        "expected apply_pac after approval, got: {:?}",
        sys.calls()
    );
}

#[test]
fn startup_when_disabled_does_not_touch_system_proxy() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();

    ctrl.reconcile_on_launch().unwrap();
    assert!(!engine.status().running);
    assert!(sys.calls().is_empty());
}

#[test]
fn quit_clears_system_proxy_only_when_helper_approved() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(true, ProxyMode::Global)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();

    ctrl.reconcile_on_launch().unwrap();
    assert!(engine.status().running);
    assert!(
        sys.calls()
            .iter()
            .any(|c| c == "apply_global:127.0.0.1:1087")
    );

    ctrl.shutdown();
    assert!(!engine.status().running);
    assert_eq!(sys.calls().last().map(String::as_str), Some("clear"));
}

#[test]
fn engine_start_failure_rolls_back_enabled_state_and_clears_proxy() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store
        .save(&sample_config(false, ProxyMode::Global))
        .unwrap();

    let engine = Arc::new(FakeEngine::default());
    *engine.fail_start.lock().unwrap() = true;
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();

    let err = ctrl.set_enabled(true);
    assert!(err.is_err());
    assert!(!ctrl.config().enabled);
    assert_eq!(sys.calls(), vec!["clear".to_string()]);
}

#[test]
fn restart_failures_in_select_save_servers_and_save_prefs_roll_back_and_clear_proxy() {
    // Reproduces Finding #3 across all three restart paths.
    use proxytap_tray::config::{HttpConfig, PacConfig};

    // 1. select_server failure
    {
        let dir = tempdir().unwrap();
        let store = ConfigStore::new(dir.path().to_path_buf());
        let mut cfg = sample_config(true, ProxyMode::Global);
        cfg.servers.push(ServerConfig {
            id: "srv-2".to_string(),
            remark: "新加坡 02".to_string(),
            host: "sg2.example.com".to_string(),
            port: 443,
            method: CipherMethod::Aes256Gcm,
            password: "secret".to_string(),
        });
        store.save(&cfg).unwrap();

        let engine = Arc::new(FakeEngine::default());
        let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
        let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();
        ctrl.reconcile_on_launch().unwrap();

        *engine.fail_start.lock().unwrap() = true;
        assert!(ctrl.select_server("srv-2").is_err());
        assert!(!ctrl.config().enabled);
        assert_eq!(sys.calls().last().map(String::as_str), Some("clear"));
    }

    // 2. save_servers failure
    {
        let dir = tempdir().unwrap();
        let store = ConfigStore::new(dir.path().to_path_buf());
        store.save(&sample_config(true, ProxyMode::Global)).unwrap();

        let engine = Arc::new(FakeEngine::default());
        let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
        let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();
        ctrl.reconcile_on_launch().unwrap();

        *engine.fail_start.lock().unwrap() = true;
        let servers = ctrl.config().servers;
        let sel = ctrl.config().selected_server;
        assert!(ctrl.save_servers(servers, sel).is_err());
        assert!(!ctrl.config().enabled);
        assert_eq!(sys.calls().last().map(String::as_str), Some("clear"));
    }

    // 3. save_preferences failure (port changed)
    {
        let dir = tempdir().unwrap();
        let store = ConfigStore::new(dir.path().to_path_buf());
        store.save(&sample_config(true, ProxyMode::Pac)).unwrap();

        let engine = Arc::new(FakeEngine::default());
        let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
        let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();
        ctrl.reconcile_on_launch().unwrap();

        *engine.fail_start.lock().unwrap() = true;
        let err = ctrl.save_preferences(
            AppLanguage::Zh,
            HttpConfig {
                listen_addr: "127.0.0.1".to_string(),
                port: 19999,
            },
            PacConfig::default(),
            None,
            10,
            false,
        );
        assert!(err.is_err());
        assert!(!ctrl.config().enabled);
        assert_eq!(sys.calls().last().map(String::as_str), Some("clear"));
    }
}

#[derive(Default)]
struct FakeTransparent {
    status: Mutex<Option<proxytap_transparent::TransparentStatus>>,
    events: Mutex<Vec<String>>,
    snapshots: Mutex<Vec<proxytap_transparent::TransparentRuntimeSnapshot>>,
}

impl FakeTransparent {
    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }

    fn snapshots(&self) -> Vec<proxytap_transparent::TransparentRuntimeSnapshot> {
        self.snapshots.lock().unwrap().clone()
    }
}

impl proxytap_transparent::TransparentProxyBackend for FakeTransparent {
    fn status(&self) -> proxytap_transparent::TransparentStatus {
        self.events.lock().unwrap().push("status".to_string());
        self.status
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(proxytap_transparent::TransparentStatus::Stopped)
    }

    fn install_extension(
        &self,
    ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
    {
        self.events.lock().unwrap().push("install".to_string());
        Ok(proxytap_transparent::TransparentStatus::Stopped)
    }

    fn start(
        &self,
        snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
    ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
    {
        self.events
            .lock()
            .unwrap()
            .push(format!("start:{}", snapshot.local_http_port));
        self.snapshots.lock().unwrap().push(snapshot.clone());
        *self.status.lock().unwrap() = Some(proxytap_transparent::TransparentStatus::Running);
        Ok(proxytap_transparent::TransparentStatus::Running)
    }

    fn sync_config(
        &self,
        snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
    ) -> Result<(), proxytap_transparent::TransparentError> {
        self.events.lock().unwrap().push(format!(
            "sync:{:?}:{}",
            snapshot.mode, snapshot.local_http_port
        ));
        self.snapshots.lock().unwrap().push(snapshot.clone());
        Ok(())
    }

    fn stop(&self) -> Result<(), proxytap_transparent::TransparentError> {
        self.events.lock().unwrap().push("stop".to_string());
        *self.status.lock().unwrap() = Some(proxytap_transparent::TransparentStatus::Stopped);
        Ok(())
    }

    fn open_extension_settings(&self) {
        self.events
            .lock()
            .unwrap()
            .push("open_ext_settings".to_string());
    }
}

#[test]
fn transparent_proxy_adapts_http_port_coexists_with_sysproxy_and_stops_on_disable_and_quit() {
    use proxytap_tray::config::{HttpConfig, PacConfig};

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let transparent = Arc::new(FakeTransparent::default());
    let ctrl = TrayAppController::with_transparent(
        store,
        engine.clone(),
        sys.clone(),
        transparent.clone(),
        None,
    )
    .unwrap();

    // 1. Enable master proxy -> system proxy PAC applied, transparent proxy stays off.
    ctrl.set_enabled(true).unwrap();
    assert!(sys.calls().iter().any(|c| c.starts_with("apply_pac:")));
    assert!(transparent.events().is_empty());

    // 2. Enable transparent proxy -> starts with local port 1087, does NOT clear system proxy.
    let status = ctrl.set_transparent_enabled(true).unwrap();
    assert_eq!(status, proxytap_transparent::TransparentStatus::Running);
    assert_eq!(transparent.events(), vec!["start:1087".to_string()]);
    assert!(
        !sys.calls().iter().any(|c| c == "clear"),
        "coexistence: enabling transparent proxy must not clear system proxy"
    );

    // 3. Change HTTP port in Preferences -> live sync pushes new local_http_port (2087).
    ctrl.save_preferences(
        AppLanguage::En,
        HttpConfig {
            listen_addr: "127.0.0.1".to_string(),
            port: 2087,
        },
        PacConfig::default(),
        None,
        10,
        false,
    )
    .unwrap();
    assert_eq!(ctrl.tray_snapshot().language, AppLanguage::En);
    let last_snap = transparent.snapshots().last().cloned().unwrap();
    assert_eq!(last_snap.local_http_port, 2087);
    assert_eq!(last_snap.local_http_host, "127.0.0.1");

    // 4. Switch to Manual mode -> clears system proxy, syncs Manual mode to transparent proxy.
    ctrl.set_mode(ProxyMode::Manual).unwrap();
    let manual_snap = transparent.snapshots().last().cloned().unwrap();
    assert_eq!(
        manual_snap.mode,
        proxytap_transparent::TransparentMode::Manual
    );

    // 5. Disable master proxy -> stops BOTH transparent proxy and local engine!
    ctrl.set_enabled(false).unwrap();
    assert_eq!(
        transparent.events().last().map(String::as_str),
        Some("stop")
    );
    assert!(!engine.status().running);

    // 6. Re-enable master proxy -> transparent proxy automatically restarts with port 2087!
    ctrl.set_enabled(true).unwrap();
    assert_eq!(
        transparent.events().last().map(String::as_str),
        Some("start:2087")
    );

    // 7. Quit app -> stops transparent proxy cleanly.
    ctrl.shutdown();
    assert_eq!(
        transparent.events().last().map(String::as_str),
        Some("stop")
    );
}

#[test]
fn shutdown_when_already_disabled_does_not_wake_sysproxy_daemon() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store
        .save(&sample_config(false, ProxyMode::Global))
        .unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let transparent = Arc::new(FakeTransparent::default());
    let ctrl = TrayAppController::with_transparent(
        store,
        engine.clone(),
        sys.clone(),
        transparent.clone(),
        None,
    )
    .unwrap();

    ctrl.reconcile_on_launch().unwrap();
    ctrl.shutdown();

    assert!(
        sys.calls().is_empty(),
        "shutdown while already off should not wake proxytap-daemon: {:?}",
        sys.calls()
    );
    assert!(
        transparent.events().is_empty(),
        "launch & shutdown while transparent proxy is disabled should not call NE IPC: {:?}",
        transparent.events()
    );
}

#[test]
fn select_server_hot_swaps_endpoint_and_disabled_transparent_skips_ne_ipc() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(false, ProxyMode::Pac);
    cfg.servers.push(ServerConfig {
        id: "srv-2".to_string(),
        remark: "新加坡 02".to_string(),
        host: "sg2.example.com".to_string(),
        port: 443,
        method: CipherMethod::Aes256Gcm,
        password: "secret".to_string(),
    });
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let transparent = Arc::new(FakeTransparent::default());
    let ctrl = TrayAppController::with_transparent(
        store,
        engine.clone(),
        sys.clone(),
        transparent.clone(),
        None,
    )
    .unwrap();

    ctrl.reconcile_on_launch().unwrap();
    ctrl.refresh_helper_status();
    assert!(
        transparent.events().is_empty(),
        "refresh_helper_status must skip transparent.status() when disabled"
    );

    let mut progress_called = false;
    ctrl.toggle_enabled_with_progress(|| {
        progress_called = true;
    })
    .unwrap();
    assert!(progress_called);
    assert_eq!(*engine.start_count.lock().unwrap(), 1);
    assert_eq!(*engine.switch_count.lock().unwrap(), 0);

    // Switching server while enabled uses hot-swap `switch_endpoint` instead of full `start`.
    ctrl.select_server("srv-2").unwrap();
    assert_eq!(*engine.start_count.lock().unwrap(), 1);
    assert_eq!(*engine.switch_count.lock().unwrap(), 1);

    // Turning off while transparent proxy is disabled skips `transparent.stop()`.
    ctrl.set_enabled(false).unwrap();
    assert!(
        transparent.events().is_empty(),
        "disable while transparent proxy is off must skip transparent.stop(): {:?}",
        transparent.events()
    );
}

#[test]
fn legacy_v1_config_without_transparent_field_loads_cleanly() {
    let legacy_json = r#"{
        "enabled": false,
        "mode": "pac",
        "selected_server": null,
        "servers": [],
        "http": { "listen_addr": "127.0.0.1", "port": 1087 },
        "pac": { "port": 1089, "gfwlist_url": "https://example.com/gfw.txt", "rule_count": 0 }
    }"#;
    let cfg: Config = serde_json::from_str(legacy_json).expect("legacy v1 config must parse");
    assert!(!cfg.transparent.enabled);
    assert!(!cfg.transparent.mitm_enabled);
    assert!(cfg.transparent.proxies.is_empty());
    assert!(cfg.transparent.rules.is_empty());
}

#[test]
fn save_transparent_config_persists_sanitizes_and_syncs_running_provider() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let transparent = Arc::new(FakeTransparent::default());
    let ctrl =
        TrayAppController::with_transparent(store, engine, sys, transparent.clone(), None).unwrap();

    ctrl.set_enabled(true).unwrap();
    ctrl.set_transparent_enabled(true).unwrap();

    let custom_proxy = proxytap_transparent::TransparentProxyServer {
        id: "corp".to_string(),
        name: "公司代理".to_string(),
        host: "10.0.0.8".to_string(),
        port: 8080,
        username: Some("alice".to_string()),
        password: Some("secret".to_string()),
    };
    let rule_valid = proxytap_transparent::TransparentRule {
        id: "r1".to_string(),
        name: "公司内网".to_string(),
        enabled: true,
        apps: vec!["curl".to_string()],
        hosts: vec!["*.corp.local".to_string()],
        ports: vec!["443".to_string()],
        action: proxytap_transparent::TransparentAction::Proxy,
        proxy_id: Some("corp".to_string()),
    };
    let rule_dangling = proxytap_transparent::TransparentRule {
        id: "r2".to_string(),
        name: "兜底测试".to_string(),
        enabled: true,
        apps: vec![],
        hosts: vec!["example.com".to_string()],
        ports: vec![],
        action: proxytap_transparent::TransparentAction::Proxy,
        proxy_id: Some("missing-proxy".to_string()),
    };

    ctrl.save_transparent_config(
        proxytap_transparent::TransparentAction::Proxy,
        Some("corp".to_string()),
        vec![custom_proxy.clone()],
        vec![rule_valid, rule_dangling],
    )
    .unwrap();

    let cfg = ctrl.config();
    assert_eq!(cfg.transparent.default_proxy_id.as_deref(), Some("corp"));
    assert_eq!(cfg.transparent.proxies.len(), 1);
    assert_eq!(cfg.transparent.rules.len(), 2);
    assert_eq!(cfg.transparent.rules[0].proxy_id.as_deref(), Some("corp"));
    assert_eq!(cfg.transparent.rules[1].proxy_id, None);

    let last_snap = transparent.snapshots().last().cloned().unwrap();
    assert_eq!(last_snap.default_proxy_id.as_deref(), Some("corp"));
    assert_eq!(last_snap.proxies, vec![custom_proxy]);
    assert_eq!(last_snap.rules.len(), 2);

    // Tray snapshot reflects live transparent + MITM state.
    ctrl.set_mitm_enabled(true).unwrap();
    let tray_snap = ctrl.tray_snapshot();
    assert!(tray_snap.transparent_enabled);
    assert_eq!(
        tray_snap.transparent_status,
        proxytap_transparent::TransparentStatus::Running
    );
    assert!(tray_snap.mitm_enabled);
}

#[test]
fn unapproved_transparent_extension_does_not_persist_enabled_flag() {
    struct NeedsApprovalBackend;
    impl proxytap_transparent::TransparentProxyBackend for NeedsApprovalBackend {
        fn status(&self) -> proxytap_transparent::TransparentStatus {
            proxytap_transparent::TransparentStatus::NeedsApproval
        }
        fn install_extension(
            &self,
        ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
        {
            Ok(proxytap_transparent::TransparentStatus::NeedsApproval)
        }
        fn start(
            &self,
            _snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
        ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
        {
            Ok(proxytap_transparent::TransparentStatus::NeedsApproval)
        }
        fn sync_config(
            &self,
            _snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
        ) -> Result<(), proxytap_transparent::TransparentError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), proxytap_transparent::TransparentError> {
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(true, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::with_transparent(
        store,
        engine,
        sys,
        Arc::new(NeedsApprovalBackend),
        None,
    )
    .unwrap();

    let status = ctrl.set_transparent_enabled(true).unwrap();
    assert_eq!(
        status,
        proxytap_transparent::TransparentStatus::NeedsApproval
    );
    assert!(
        !ctrl.config().transparent.enabled,
        "must not persist transparent.enabled=true before user approves extension"
    );
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        proxytap_transparent::TransparentStatus::NeedsApproval
    );
}

#[test]
fn disabling_master_switch_during_slow_transparent_start_triggers_compensating_stop() {
    use std::sync::mpsc;

    struct BlockingStartTransparent {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<mpsc::Receiver<()>>,
        events: Mutex<Vec<String>>,
    }

    impl proxytap_transparent::TransparentProxyBackend for BlockingStartTransparent {
        fn status(&self) -> proxytap_transparent::TransparentStatus {
            proxytap_transparent::TransparentStatus::Stopped
        }
        fn install_extension(
            &self,
        ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
        {
            Ok(proxytap_transparent::TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
        ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
        {
            self.events.lock().unwrap().push("start".to_string());
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_rx.lock().unwrap().recv();
            Ok(proxytap_transparent::TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            _snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
        ) -> Result<(), proxytap_transparent::TransparentError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), proxytap_transparent::TransparentError> {
            self.events.lock().unwrap().push("stop".to_string());
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let tp = Arc::new(BlockingStartTransparent {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(release_rx),
        events: Mutex::new(Vec::new()),
    });
    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = Arc::new(
        TrayAppController::with_transparent(store, engine.clone(), sys, tp.clone(), None).unwrap(),
    );
    ctrl.set_enabled(true).unwrap();

    let ctrl_bg = Arc::clone(&ctrl);
    let handle = std::thread::spawn(move || ctrl_bg.set_transparent_enabled(true));

    // Wait until slow `transparent.start()` is in flight, then disable master switch!
    entered_rx.recv().unwrap();
    ctrl.set_enabled(false).unwrap();
    let _ = release_tx.send(());

    let res = handle.join().unwrap().unwrap();
    assert_eq!(res, proxytap_transparent::TransparentStatus::Stopped);
    assert!(!ctrl.config().enabled);
    assert!(!ctrl.config().transparent.enabled);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        proxytap_transparent::TransparentStatus::Stopped
    );
    let events = tp.events.lock().unwrap().clone();
    assert_eq!(
        events.last().map(String::as_str),
        Some("stop"),
        "expected compensating stop after stale start, got: {events:?}"
    );
}

#[test]
fn shutdown_blocks_in_flight_enable_from_leaving_dangling_system_proxy() {
    use std::sync::mpsc;

    struct BlockingApplySysProxy {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<mpsc::Receiver<()>>,
        calls: Mutex<Vec<String>>,
    }

    impl SysProxyBackend for BlockingApplySysProxy {
        fn daemon_status(&self) -> DaemonStatus {
            DaemonStatus::Enabled
        }
        fn register_daemon(&self) -> Result<DaemonStatus, SysProxyError> {
            Ok(DaemonStatus::Enabled)
        }
        fn open_login_items_settings(&self) {}
        fn set_login_item(&self, _enabled: bool) -> Result<(), SysProxyError> {
            Ok(())
        }
        fn apply_pac(&self, _pac_url: &str) -> Result<(), SysProxyError> {
            Ok(())
        }
        fn apply_global(&self, _host: &str, _port: u16) -> Result<(), SysProxyError> {
            self.calls.lock().unwrap().push("apply_global".to_string());
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_rx.lock().unwrap().recv();
            Ok(())
        }
        fn clear_if_approved(&self) -> Result<(), SysProxyError> {
            self.calls.lock().unwrap().push("clear".to_string());
            Ok(())
        }
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store
        .save(&sample_config(false, ProxyMode::Global))
        .unwrap();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let sys = Arc::new(BlockingApplySysProxy {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(release_rx),
        calls: Mutex::new(Vec::new()),
    });
    let engine = Arc::new(FakeEngine::default());
    let ctrl = Arc::new(TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap());

    let ctrl_enable = Arc::clone(&ctrl);
    let enable_thread = std::thread::spawn(move || ctrl_enable.set_enabled(true));
    entered_rx.recv().unwrap();

    let ctrl_shutdown = Arc::clone(&ctrl);
    let shutdown_thread = std::thread::spawn(move || ctrl_shutdown.shutdown());

    // Give shutdown a moment to flip the shutdown gate before releasing apply_global.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let _ = release_tx.send(());

    enable_thread.join().unwrap().unwrap();
    shutdown_thread.join().unwrap();

    assert!(!engine.status().running);
    let calls = sys.calls.lock().unwrap().clone();
    assert_eq!(
        calls.last().map(String::as_str),
        Some("clear"),
        "final sysproxy call after concurrent enable+shutdown must be clear, got: {calls:?}"
    );
    // Subsequent enable calls after shutdown must be ignored.
    ctrl.set_enabled(true).unwrap();
    assert!(!engine.status().running);
}

#[test]
fn config_save_failure_preserves_consistent_memory_and_runtime_state() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store
        .save(&sample_config(false, ProxyMode::Global))
        .unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store.clone(), engine.clone(), sys.clone(), None).unwrap();

    ctrl.set_enabled(true).unwrap();
    assert!(ctrl.config().enabled);
    assert!(engine.status().running);

    // Replace config.json with a directory so `fs::rename(config.json.tmp, config.json)` fails.
    std::fs::remove_file(store.config_path()).unwrap();
    std::fs::create_dir(store.config_path()).unwrap();

    let err = ctrl.set_enabled(false);
    assert!(
        err.is_err(),
        "disabling must fail when config.json cannot be saved"
    );
    assert!(
        ctrl.config().enabled,
        "in-memory enabled flag must stay true when save fails"
    );
    assert!(
        ctrl.tray_snapshot().enabled,
        "tray snapshot must stay consistent with running engine"
    );
    assert!(
        engine.status().running,
        "engine must remain running when disable save fails"
    );
}

#[test]
fn save_all_preferences_updates_prefs_and_transparent_config_atomically() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(true, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let transparent = Arc::new(FakeTransparent::default());
    let ctrl = TrayAppController::with_transparent(
        store,
        engine.clone(),
        sys.clone(),
        transparent.clone(),
        None,
    )
    .unwrap();

    ctrl.reconcile_on_launch().unwrap();
    ctrl.set_transparent_enabled(true).unwrap();

    ctrl.save_all_preferences(
        AppLanguage::En,
        proxytap_tray::config::HttpConfig {
            listen_addr: "127.0.0.1".to_string(),
            port: 2088,
        },
        proxytap_tray::config::PacConfig::default(),
        None,
        20,
        true,
        proxytap_transparent::TransparentAction::Direct,
        Some("corp".to_string()),
        vec![proxytap_transparent::TransparentProxyServer {
            id: "corp".to_string(),
            name: "Corp HTTP".to_string(),
            host: "10.88.0.10".to_string(),
            port: 8080,
            username: Some("dev".to_string()),
            password: Some("pw".to_string()),
        }],
        vec![
            proxytap_transparent::TransparentRule {
                id: "r1".to_string(),
                name: "Baidu Direct".to_string(),
                enabled: true,
                apps: vec!["*Chrome*".to_string()],
                hosts: vec!["*.baidu.com".to_string(), "1.1.1.1-2.2.2.2".to_string()],
                ports: vec![],
                action: proxytap_transparent::TransparentAction::Direct,
                proxy_id: None,
            },
            proxytap_transparent::TransparentRule {
                id: "r2".to_string(),
                name: "Dangling Proxy Fallback".to_string(),
                enabled: true,
                apps: vec!["*".to_string()],
                hosts: vec!["*.corp.internal".to_string()],
                ports: vec![],
                action: proxytap_transparent::TransparentAction::Proxy,
                proxy_id: Some("missing-id".to_string()),
            },
        ],
        proxytap_tray::MitmConfig {
            enabled: true,
            rules: vec![proxytap_tray::MitmRule {
                id: "m1".to_string(),
                name: "Decrypt API".to_string(),
                enabled: true,
                apps: vec!["*".to_string()],
                hosts: vec!["*.api.example.com".to_string()],
                action: proxytap_tray::MitmRuleAction::Decrypt,
            }],
            ..proxytap_tray::MitmConfig::default()
        },
    )
    .unwrap();

    let saved = ctrl.config();
    assert_eq!(saved.language, AppLanguage::En);
    assert_eq!(saved.http.port, 2088);
    assert_eq!(saved.log_max_size_mb, 20);
    assert!(saved.launch_at_login);
    assert_eq!(
        saved.transparent.default_action,
        proxytap_transparent::TransparentAction::Direct
    );
    assert_eq!(saved.transparent.default_proxy_id.as_deref(), Some("corp"));
    assert_eq!(saved.transparent.proxies.len(), 1);
    assert_eq!(saved.transparent.rules.len(), 2);
    // Dangling proxy_id must be sanitized back to None (local builtin).
    assert_eq!(saved.transparent.rules[1].proxy_id, None);
    assert!(saved.mitm.enabled);
    assert_eq!(saved.mitm.rules.len(), 1);

    let last_snap = transparent.snapshots().last().cloned().unwrap();
    assert_eq!(last_snap.local_http_port, 2088);
    assert_eq!(
        last_snap.default_action,
        proxytap_transparent::TransparentAction::Direct
    );
    assert_eq!(last_snap.default_proxy_id.as_deref(), Some("corp"));
    assert_eq!(last_snap.rules.len(), 2);
    assert_eq!(last_snap.rules[0].hosts[1], "1.1.1.1-2.2.2.2");
    assert!(last_snap.mitm.enabled);
    assert_eq!(last_snap.mitm.rules.len(), 1);
}

#[test]
fn system_proxy_and_transparent_proxy_toggle_independently_and_legacy_manual_migrates() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    // Write legacy JSON with `"mode": "manual"` and `"transparent": { "mitm_enabled": true }`
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(
        store.config_path(),
        r#"{
            "enabled": false,
            "mode": "manual",
            "selected_server": "srv-1",
            "servers": [{
                "id": "srv-1",
                "remark": "JP",
                "host": "jp.example.com",
                "port": 8388,
                "method": "aes-256-gcm",
                "password": "pw"
            }],
            "transparent": { "mitm_enabled": true }
        }"#,
    )
    .unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let transparent = Arc::new(FakeTransparent::default());
    let ctrl = TrayAppController::with_transparent(
        store,
        engine.clone(),
        sys.clone(),
        transparent.clone(),
        None,
    )
    .unwrap();

    // Legacy migration: manual -> PAC + system_proxy_enabled = false; mitm_enabled -> mitm.enabled = true,
    // and starter editable MITM rules are seeded once.
    let cfg = ctrl.config();
    assert_eq!(cfg.mode, ProxyMode::Pac);
    assert!(!cfg.system_proxy_enabled);
    assert!(cfg.mitm.enabled);
    assert!(cfg.mitm.rules_initialized);
    assert_eq!(cfg.mitm.rules.len(), 2);

    // Turn on master proxy: local engine runs, neither system proxy nor transparent proxy is touched!
    ctrl.set_enabled(true).unwrap();
    assert!(engine.status().running);
    assert!(sys.calls().is_empty());
    assert!(transparent.events().is_empty());

    // Enable transparent proxy while system proxy remains off.
    ctrl.set_transparent_enabled(true).unwrap();
    assert_eq!(transparent.events(), vec!["start:1087".to_string()]);
    assert!(sys.calls().is_empty());

    // Enable system proxy -> both are now ON simultaneously!
    ctrl.set_system_proxy_enabled(true).unwrap();
    assert!(sys.calls().iter().any(|c| c.starts_with("apply_pac:")));
    assert!(ctrl.tray_snapshot().system_proxy_enabled);
    assert!(ctrl.tray_snapshot().transparent_enabled);

    // Disable system proxy -> clears system proxy WITHOUT stopping transparent proxy!
    ctrl.set_system_proxy_enabled(false).unwrap();
    assert_eq!(sys.calls().last().map(String::as_str), Some("clear"));
    assert!(!ctrl.tray_snapshot().system_proxy_enabled);
    assert!(ctrl.tray_snapshot().transparent_enabled);
    assert!(!transparent.events().iter().any(|e| e == "stop"));
}

#[test]
fn toggle_mitm_requires_trusted_ca_and_can_disable_cleanly() {
    use proxytap_tray::controller::MitmToggleOutcome;

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store.clone(), engine, sys, None).unwrap();

    // Fresh config dir has no trusted Root CA in macOS Keychain -> enabling MITM must refuse.
    assert!(!ctrl.config().mitm.enabled);
    assert!(!ctrl.tray_snapshot().mitm_enabled);
    let outcome = ctrl.toggle_mitm().unwrap();
    assert_eq!(outcome, MitmToggleOutcome::RequiresCaTrust);
    assert!(!ctrl.config().mitm.enabled);
    assert!(!ctrl.tray_snapshot().mitm_enabled);

    // If MITM was already enabled in config, toggle_mitm disables it cleanly without needing CA trust.
    let mut cfg = sample_config(false, ProxyMode::Pac);
    cfg.mitm.enabled = true;
    store.save(&cfg).unwrap();
    let ctrl_on = TrayAppController::new(
        store.clone(),
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        None,
    )
    .unwrap();
    assert!(ctrl_on.tray_snapshot().mitm_enabled);

    let off = ctrl_on.toggle_mitm().unwrap();
    assert_eq!(off, MitmToggleOutcome::Disabled);
    assert!(!ctrl_on.config().mitm.enabled);
    assert!(!ctrl_on.tray_snapshot().mitm_enabled);
    assert!(!store.load().unwrap().mitm.enabled);
}
