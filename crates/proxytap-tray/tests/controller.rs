use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use proxytap_core::{CoreError, EngineStartSpec, EngineStatus, ProxyEngine};
use proxytap_daemon::{DaemonStatus, SysProxyError};
use proxytap_tray::config::{CipherMethod, Config, ConfigStore, ProxyMode, ServerConfig};
use proxytap_tray::controller::{SysProxyBackend, TrayAppController};
use tempfile::tempdir;

#[derive(Default)]
struct FakeEngine {
    running: Mutex<bool>,
    fail_start: Mutex<bool>,
    pac_updates: Mutex<Vec<String>>,
}

impl ProxyEngine for FakeEngine {
    fn start(&self, spec: &EngineStartSpec) -> Result<EngineStatus, CoreError> {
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
    assert_eq!(transparent.events(), vec!["stop".to_string()]);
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
