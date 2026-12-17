use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, mpsc};

use proxytap_core::{CoreError, EndpointConfig, EngineStartSpec, EngineStatus, ProxyEngine};
use proxytap_daemon::{DaemonErrorCode, DaemonStatus, SysProxyError};
use proxytap_transparent::{TransparentBridgeError, TransparentBridgeErrorCode};
use proxytap_tray::config::{
    AppLanguage, CipherMethod, Config, ConfigStore, ProxyMode, ServerConfig, UpstreamProtocol,
};
use proxytap_tray::controller::{SysProxyBackend, TrayAppController};
use tempfile::tempdir;

#[derive(Default)]
struct FakeEngine {
    running: Mutex<bool>,
    fail_start: Mutex<bool>,
    subscription: Mutex<Option<String>>,
    start_count: Mutex<usize>,
    switch_count: Mutex<usize>,
    route_policy_is_split: Mutex<Vec<bool>>,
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
        }
    }

    fn update_route_policy(&self, policy: proxytap_core::LocalRoutePolicy) {
        let is_split = matches!(policy, proxytap_core::LocalRoutePolicy::PacSplit { .. });
        self.route_policy_is_split.lock().unwrap().push(is_split);
    }

    fn fetch_gfwlist(&self, _url: &str, _http_proxy: Option<&str>) -> Result<String, CoreError> {
        Ok(self
            .subscription
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "W0F1dG9Qcm94eSAwLjIuOV0KfHxleGFtcGxlLmNvbQo=".to_string()))
    }

    fn shutdown(&self) {
        self.stop();
    }
}

struct FakeSysProxy {
    status: Mutex<DaemonStatus>,
    calls: Mutex<Vec<String>>,
    fail_apply_error: Mutex<Option<SysProxyError>>,
    /// Number of upcoming `clear_if_approved()` calls that should fail with `SystemConfiguration`.
    fail_clear_remaining: Mutex<usize>,
}

impl FakeSysProxy {
    fn with_status(status: DaemonStatus) -> Self {
        Self {
            status: Mutex::new(status),
            calls: Mutex::new(Vec::new()),
            fail_apply_error: Mutex::new(None),
            fail_clear_remaining: Mutex::new(0),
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

    fn apply_global(&self, host: &str, port: u16) -> Result<(), SysProxyError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("apply_global:{host}:{port}"));
        if let Some(err) = self.fail_apply_error.lock().unwrap().take() {
            return Err(err);
        }
        Ok(())
    }

    fn clear_if_approved(&self) -> Result<(), SysProxyError> {
        if *self.status.lock().unwrap() == DaemonStatus::Enabled {
            self.calls.lock().unwrap().push("clear".to_string());
            let mut rem = self.fail_clear_remaining.lock().unwrap();
            if *rem > 0 {
                *rem -= 1;
                return Err(SysProxyError::sys_config_with_detail(
                    DaemonErrorCode::ClearSystemProxyFailed,
                    "transient clear failure",
                ));
            }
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
        protocol: UpstreamProtocol::Shadowsocks {
            method: CipherMethod::Aes256Gcm2022,
            password: "secret".to_string(),
        },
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
fn local_only_mode_never_triggers_helper_registration() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(false, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    store.save(&cfg).unwrap();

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
        sys.calls().iter().any(|c| c.starts_with("apply_global:")),
        "expected apply_global after approval, got: {:?}",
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
    // ProxyTap had not applied system proxy yet, so failing local engine start must NOT touch
    // system proxy (protecting any third-party proxy settings).
    assert!(sys.calls().is_empty());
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
            protocol: UpstreamProtocol::Shadowsocks {
                method: CipherMethod::Aes256Gcm,
                password: "secret".to_string(),
            },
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
        let mut servers = ctrl.config().servers;
        servers[0].port += 1;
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
    reject_next_sync: Mutex<bool>,
    fail_next_stop: Mutex<bool>,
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
        if std::mem::take(&mut *self.reject_next_sync.lock().unwrap()) {
            return Err(proxytap_transparent::TransparentError::Bridge(
                TransparentBridgeError::new(TransparentBridgeErrorCode::SyncRejected),
            ));
        }
        self.events.lock().unwrap().push(format!(
            "sync:{:?}:{}",
            snapshot.mode, snapshot.local_http_port
        ));
        self.snapshots.lock().unwrap().push(snapshot.clone());
        Ok(())
    }

    fn stop(&self) -> Result<(), proxytap_transparent::TransparentError> {
        self.events.lock().unwrap().push("stop".to_string());
        if std::mem::take(&mut *self.fail_next_stop.lock().unwrap()) {
            return Err(proxytap_transparent::TransparentError::Bridge(
                TransparentBridgeError::new(TransparentBridgeErrorCode::StopTimeout),
            ));
        }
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

    // 1. Enable master proxy -> system proxy applied directly to local HTTP proxy, transparent proxy stays off.
    ctrl.set_enabled(true).unwrap();
    assert!(sys.calls().iter().any(|c| c.starts_with("apply_global:")));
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

    // 4. Switch to Global mode -> syncs Global mode to transparent proxy.
    ctrl.set_mode(ProxyMode::Global).unwrap();
    let global_snap = transparent.snapshots().last().cloned().unwrap();
    assert_eq!(
        global_snap.mode,
        proxytap_transparent::TransparentMode::Global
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
        protocol: UpstreamProtocol::Shadowsocks {
            method: CipherMethod::Aes256Gcm,
            password: "secret".to_string(),
        },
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
        udp: proxytap_transparent::UdpPolicy {
            block: true,
            allow_ports: vec!["53".to_string(), "0-123".to_string()],
        },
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
        udp: Default::default(),
    };

    ctrl.save_transparent_config(
        proxytap_transparent::TransparentAction::Proxy,
        Some("corp".to_string()),
        proxytap_transparent::UdpPolicy {
            block: true,
            allow_ports: vec!["53".to_string()],
        },
        vec![custom_proxy.clone()],
        vec![rule_valid, rule_dangling],
    )
    .unwrap();

    let cfg = ctrl.config();
    assert_eq!(cfg.transparent.default_proxy_id.as_deref(), Some("corp"));
    assert!(cfg.transparent.default_udp.block);
    assert_eq!(cfg.transparent.default_udp.allow_ports, vec!["53"]);
    assert_eq!(cfg.transparent.proxies.len(), 1);
    assert_eq!(cfg.transparent.rules.len(), 2);
    assert_eq!(cfg.transparent.rules[0].proxy_id.as_deref(), Some("corp"));
    assert!(cfg.transparent.rules[0].udp.block);
    assert_eq!(
        cfg.transparent.rules[0].udp.allow_ports,
        vec!["53", "0-123"]
    );
    assert_eq!(cfg.transparent.rules[1].proxy_id, None);

    let last_snap = transparent.snapshots().last().cloned().unwrap();
    assert_eq!(last_snap.default_proxy_id.as_deref(), Some("corp"));
    assert!(last_snap.default_udp.block);
    assert_eq!(last_snap.default_udp.allow_ports, vec!["53"]);
    assert!(last_snap.rules[0].udp.block);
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
    assert_eq!(
        sys.calls().last().map(String::as_str),
        Some("apply_global:127.0.0.1:1087"),
        "failed disable save after clearing sysproxy must compensate by re-applying sysproxy: {:?}",
        sys.calls()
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
        proxytap_transparent::UdpPolicy::default(),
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
                udp: Default::default(),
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
                udp: Default::default(),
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
                url_rules: Vec::new(),
                header_rewrites: Vec::new(),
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
    // `save_all_preferences` preserves live `mitm.enabled` (controlled only by `toggle_mitm`) while
    // persisting edited MITM rules atomically.
    assert!(!saved.mitm.enabled);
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
    assert!(!last_snap.mitm.enabled);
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
    assert!(sys.calls().iter().any(|c| c.starts_with("apply_global:")));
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

#[test]
fn enabling_master_switch_during_install_extension_starts_transparent_tunnel() {
    struct BlockingInstallTransparent {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<mpsc::Receiver<()>>,
        events: Mutex<Vec<String>>,
    }

    impl proxytap_transparent::TransparentProxyBackend for BlockingInstallTransparent {
        fn status(&self) -> proxytap_transparent::TransparentStatus {
            proxytap_transparent::TransparentStatus::Stopped
        }
        fn install_extension(
            &self,
        ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
        {
            self.events.lock().unwrap().push("install".to_string());
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_rx.lock().unwrap().recv();
            Ok(proxytap_transparent::TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
        ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
        {
            self.events.lock().unwrap().push("start".to_string());
            Ok(proxytap_transparent::TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            _snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
        ) -> Result<(), proxytap_transparent::TransparentError> {
            self.events.lock().unwrap().push("sync".to_string());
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
    let tp = Arc::new(BlockingInstallTransparent {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(release_rx),
        events: Mutex::new(Vec::new()),
    });
    let ctrl = Arc::new(
        TrayAppController::with_transparent(
            store,
            Arc::new(FakeEngine::default()),
            Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
            tp.clone(),
            None,
        )
        .unwrap(),
    );

    // Master switch is OFF -> `set_transparent_enabled(true)` calls `install_extension()`.
    let bg_ctrl = Arc::clone(&ctrl);
    let handle = std::thread::spawn(move || bg_ctrl.set_transparent_enabled(true));

    entered_rx.recv().unwrap();
    // Concurrently flip master switch ON while `install_extension()` is running!
    ctrl.set_enabled(true).unwrap();
    let _ = release_tx.send(());

    let status = handle.join().unwrap().unwrap();
    assert_eq!(status, proxytap_transparent::TransparentStatus::Running);
    assert!(ctrl.config().enabled);
    assert!(ctrl.config().transparent.enabled);
    assert!(
        tp.events.lock().unwrap().iter().any(|e| e == "start"),
        "expected transparent tunnel to start after concurrent master enable, got {:?}",
        tp.events.lock().unwrap()
    );
}

#[test]
fn set_user_rules_rolls_back_rules_file_when_config_save_fails() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();
    store.write_user_rules("||old.example\n").unwrap();

    let ctrl = TrayAppController::new(
        store.clone(),
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        None,
    )
    .unwrap();

    // Replace `config.json` with a directory so atomic `rename(..., config.json)` fails with
    // EISDIR while `write_user_rules` succeeds — simulating a partial persistence failure.
    std::fs::remove_file(store.config_path()).unwrap();
    std::fs::create_dir(store.config_path()).unwrap();

    let err = ctrl
        .set_user_rules("||new-should-rollback.example\n")
        .expect_err("set_user_rules must fail when config.json cannot be saved");
    assert!(!err.to_string().is_empty());

    // `user-rule.txt` on disk MUST be rolled back to the previous content.
    assert_eq!(
        store.read_user_rules().unwrap(),
        "||old.example\n",
        "user-rule.txt must be rolled back when config.json persistence fails"
    );
}

#[test]
fn save_preferences_with_invalid_log_dir_keeps_config_intact_and_retry_applies_new_port() {
    use proxytap_logger::SingleFileWriter;
    use proxytap_tray::config::{HttpConfig, PacConfig};

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(true, ProxyMode::Global)).unwrap();

    let good_log_dir = dir.path().join("logs");
    let writer = SingleFileWriter::new(good_log_dir.clone(), 1024 * 1024).unwrap();
    let log_handle = writer.handle();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store.clone(), engine.clone(), sys.clone(), Some(log_handle))
        .unwrap();
    ctrl.reconcile_on_launch().unwrap();
    assert_eq!(*engine.start_count.lock().unwrap(), 1);
    assert_eq!(ctrl.config().http.port, 1087);

    // Create a regular file at `bad_log_path` so `reconfigure_dir(bad_log_path)` fails with EEXIST/ENOTDIR.
    let bad_log_path = dir.path().join("not-a-directory");
    std::fs::write(&bad_log_path, b"file-blocking-dir").unwrap();

    // 1. Attempt to change HTTP port to 24001 alongside the invalid log directory.
    let err = ctrl
        .save_preferences(
            AppLanguage::Zh,
            HttpConfig {
                listen_addr: "127.0.0.1".to_string(),
                port: 24001,
            },
            PacConfig::default(),
            Some(bad_log_path.display().to_string()),
            10,
            false,
        )
        .expect_err("invalid log_dir must fail before committing network config");
    assert!(!err.to_string().is_empty());

    // Neither in-memory config, on-disk config, nor running engine should have drifted.
    assert_eq!(ctrl.config().http.port, 1087);
    assert_eq!(store.load().unwrap().http.port, 1087);
    assert_eq!(*engine.start_count.lock().unwrap(), 1);

    // 2. Fix `log_dir` back to `good_log_dir` and save port 24001 again -> MUST commit and restart engine.
    ctrl.save_preferences(
        AppLanguage::Zh,
        HttpConfig {
            listen_addr: "127.0.0.1".to_string(),
            port: 24001,
        },
        PacConfig::default(),
        Some(good_log_dir.display().to_string()),
        10,
        false,
    )
    .expect("retry with valid log_dir must succeed");
    assert_eq!(ctrl.config().http.port, 24001);
    assert_eq!(store.load().unwrap().http.port, 24001);
    assert_eq!(
        *engine.start_count.lock().unwrap(),
        2,
        "retry with new port must actually restart the engine on 24001"
    );
}

struct BlockingFirstSyncTransparent {
    sync_count: Mutex<usize>,
    first_entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_first_rx: Mutex<mpsc::Receiver<()>>,
    synced_modes: Mutex<Vec<proxytap_transparent::TransparentMode>>,
}

impl proxytap_transparent::TransparentProxyBackend for BlockingFirstSyncTransparent {
    fn status(&self) -> proxytap_transparent::TransparentStatus {
        proxytap_transparent::TransparentStatus::Running
    }
    fn install_extension(
        &self,
    ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
    {
        Ok(proxytap_transparent::TransparentStatus::Running)
    }
    fn start(
        &self,
        _snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
    ) -> Result<proxytap_transparent::TransparentStatus, proxytap_transparent::TransparentError>
    {
        Ok(proxytap_transparent::TransparentStatus::Running)
    }
    fn sync_config(
        &self,
        snapshot: &proxytap_transparent::TransparentRuntimeSnapshot,
    ) -> Result<(), proxytap_transparent::TransparentError> {
        let idx = {
            let mut c = self.sync_count.lock().unwrap();
            *c += 1;
            *c
        };
        if idx == 1 {
            if let Some(tx) = self.first_entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_first_rx.lock().unwrap().recv();
        }
        self.synced_modes.lock().unwrap().push(snapshot.mode);
        Ok(())
    }
    fn stop(&self) -> Result<(), proxytap_transparent::TransparentError> {
        Ok(())
    }
    fn open_extension_settings(&self) {}
}

struct BlockingSyncFixture {
    _dir: tempfile::TempDir,
    ctrl: Arc<TrayAppController<FakeEngine, FakeSysProxy, BlockingFirstSyncTransparent>>,
    tp: Arc<BlockingFirstSyncTransparent>,
    entered_rx: mpsc::Receiver<()>,
    release_tx: mpsc::Sender<()>,
}

fn blocking_sync_fixture() -> BlockingSyncFixture {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let tp = Arc::new(BlockingFirstSyncTransparent {
        sync_count: Mutex::new(0),
        first_entered_tx: Mutex::new(Some(entered_tx)),
        release_first_rx: Mutex::new(release_rx),
        synced_modes: Mutex::new(Vec::new()),
    });
    let ctrl = Arc::new(
        TrayAppController::with_transparent(
            store,
            Arc::new(FakeEngine::default()),
            Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
            tp.clone(),
            None,
        )
        .unwrap(),
    );
    ctrl.reconcile_on_launch().unwrap();

    BlockingSyncFixture {
        _dir: dir,
        ctrl,
        tp,
        entered_rx,
        release_tx,
    }
}

#[test]
fn stale_transparent_sync_follow_up_never_overwrites_newer_config_snapshot() {
    let BlockingSyncFixture {
        _dir,
        ctrl,
        tp,
        entered_rx,
        release_tx,
    } = blocking_sync_fixture();

    // Thread 1 updates mode to Global and blocks inside `sync_config` holding `transparent_lock`.
    let c1 = Arc::clone(&ctrl);
    let t1 = std::thread::spawn(move || c1.set_mode(ProxyMode::Global).unwrap());
    entered_rx.recv().unwrap();

    // Thread 2 updates mode to Pac (commits epoch N+1, waits on `transparent_lock`).
    let c2 = Arc::clone(&ctrl);
    let t2 = std::thread::spawn(move || c2.set_mode(ProxyMode::Pac).unwrap());
    // Wait until Thread 2 commits its config state before Thread 3 commits the final mode (Global).
    for _ in 0..50 {
        if ctrl.config().mode == ProxyMode::Pac {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(ctrl.config().mode, ProxyMode::Pac);

    // Thread 3 updates mode to Global (commits epoch N+2, waits on `transparent_lock`).
    let c3 = Arc::clone(&ctrl);
    let t3 = std::thread::spawn(move || c3.set_mode(ProxyMode::Global).unwrap());
    for _ in 0..50 {
        if ctrl.config().mode == ProxyMode::Global {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(ctrl.config().mode, ProxyMode::Global);

    // Release Thread 1: Thread 2's stale `Pac` follow-up MUST be skipped by epoch check so
    // the final synced mode is ALWAYS `Global` regardless of lock wakeup order!
    let _ = release_tx.send(());
    t1.join().unwrap();
    t2.join().unwrap();
    t3.join().unwrap();

    let modes = tp.synced_modes.lock().unwrap().clone();
    assert_eq!(
        modes.last().copied(),
        Some(proxytap_transparent::TransparentMode::Global),
        "final synced transparent mode must be the latest epoch (Global), got {modes:?}"
    );
    assert!(
        !modes.contains(&proxytap_transparent::TransparentMode::Pac),
        "superseded stale Pac follow-up must be skipped, got {modes:?}"
    );
}

#[test]
fn unrelated_preferences_and_save_all_saves_do_not_cancel_pending_mode_sync() {
    for use_save_all in [false, true] {
        let BlockingSyncFixture {
            _dir,
            ctrl,
            tp,
            entered_rx,
            release_tx,
        } = blocking_sync_fixture();

        // Thread 1 sets mode=Pac and holds `transparent_lock` inside a slow `sync_config`.
        let c1 = Arc::clone(&ctrl);
        let t1 = std::thread::spawn(move || c1.set_mode(ProxyMode::Pac).unwrap());
        entered_rx.recv().unwrap();

        // Thread 2 sets mode=Global; its sync follow-up waits on `transparent_lock`.
        let c2 = Arc::clone(&ctrl);
        let t2 = std::thread::spawn(move || c2.set_mode(ProxyMode::Global).unwrap());
        for _ in 0..50 {
            if ctrl.config().mode == ProxyMode::Global {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(ctrl.config().mode, ProxyMode::Global);

        // Thread 3 saves an UNRELATED setting (log max size / language) while Thread 2's sync is
        // still pending behind `transparent_lock`. This MUST NOT cancel Thread 2's Global sync!
        // The extension is still waiting for Global. Editing inactive PAC lists
        // must not supersede that update or schedule another blocking sync.
        ctrl.set_user_rules("||local.example.org").unwrap();
        ctrl.update_gfwlist().unwrap();
        let cur = ctrl.config();
        if use_save_all {
            ctrl.save_all_preferences(
                AppLanguage::En,
                cur.http.clone(),
                cur.pac.clone(),
                cur.log_dir.clone(),
                cur.log_max_size_mb + 5,
                cur.launch_at_login,
                cur.transparent.default_action,
                cur.transparent.default_proxy_id.clone(),
                cur.transparent.default_udp.clone(),
                cur.transparent.proxies.clone(),
                cur.transparent.rules.clone(),
                cur.mitm.clone(),
            )
            .unwrap();
        } else {
            ctrl.save_preferences(
                AppLanguage::En,
                cur.http.clone(),
                cur.pac.clone(),
                cur.log_dir.clone(),
                cur.log_max_size_mb + 5,
                cur.launch_at_login,
            )
            .unwrap();
        }

        // Release Thread 1 -> Thread 2's Global sync MUST execute so backend converges to Global!
        let _ = release_tx.send(());
        t1.join().unwrap();
        t2.join().unwrap();

        let modes = tp.synced_modes.lock().unwrap().clone();
        assert_eq!(
            modes.last().copied(),
            Some(proxytap_transparent::TransparentMode::Global),
            "use_save_all={use_save_all}: unrelated preference save canceled pending Global sync; synced={modes:?}"
        );
    }
}

#[test]
fn disable_retries_transient_clear_and_preserves_engine_on_persistent_clear_failure() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(true, ProxyMode::Global)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();
    ctrl.reconcile_on_launch().unwrap();
    assert!(engine.status().running);

    // Case 1: Clear fails persistently (more than immediate retry budget) -> disable MUST return
    // Err, keep local engine alive so macOS doesn't lose connectivity, and mark pending clear.
    *sys.fail_clear_remaining.lock().unwrap() = 5;
    let res = ctrl.set_enabled(false);
    assert!(res.is_err(), "persistent clear failure must not return Ok");
    assert!(ctrl.config().enabled);
    assert!(engine.status().running);
    assert!(ctrl.has_pending_sysproxy_clear());

    // Case 2: Clear fails once transiently then succeeds on immediate retry -> disable succeeds.
    *sys.fail_clear_remaining.lock().unwrap() = 1;
    ctrl.set_enabled(false).unwrap();
    assert!(!ctrl.config().enabled);
    assert!(!engine.status().running);
    assert!(!ctrl.has_pending_sysproxy_clear());
}

#[test]
fn manual_mode_clear_failure_sets_pending_and_refresh_helper_status_converges() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(true, ProxyMode::Global)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();
    ctrl.reconcile_on_launch().unwrap();

    *sys.fail_clear_remaining.lock().unwrap() = 3;
    let err = ctrl.set_system_proxy_enabled(false);
    assert!(err.is_err());
    assert!(!ctrl.config().system_proxy_enabled);
    assert!(ctrl.has_pending_sysproxy_clear());

    // Pending cleanup takes priority even with both proxy switches off.
    *sys.fail_clear_remaining.lock().unwrap() = 0;
    assert!(ctrl.recover_proxy_if_needed());
    let calls = sys.calls();
    assert!(!ctrl.recover_proxy_if_needed());
    assert_eq!(calls, sys.calls());
    ctrl.refresh_helper_status();
    assert!(!ctrl.has_pending_sysproxy_clear());

    // Disabling with system proxy off after cleanup MUST NOT call clear again (protects third-party proxy).
    let clears_before = sys.calls().iter().filter(|c| *c == "clear").count();
    ctrl.set_enabled(false).unwrap();
    let clears_after = sys.calls().iter().filter(|c| *c == "clear").count();
    assert_eq!(clears_before, clears_after);
}

#[test]
fn sc_partial_apply_error_does_not_mark_helper_unapproved_and_still_clears_on_disable() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store
        .save(&sample_config(false, ProxyMode::Global))
        .unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    *sys.fail_apply_error.lock().unwrap() = Some(SysProxyError::sys_config_with_detail(
        DaemonErrorCode::PartialServiceUpdateFailed,
        "ok=1 failed=1",
    ));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();
    ctrl.set_enabled(true).unwrap();

    // Daemon was already approved; SC error must NOT flip `helper_needs_approval` to true.
    assert!(!ctrl.tray_snapshot().helper_needs_approval);
    // Disabling must still invoke Clear so the partially updated network service is restored.
    ctrl.set_enabled(false).unwrap();
    assert!(sys.calls().iter().any(|c| c == "clear"));
}

#[test]
fn transparent_stop_failure_surfaces_error_instead_of_reporting_stopped() {
    use proxytap_transparent::{
        TransparentError, TransparentProxyBackend, TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct FailStopTp;
    impl TransparentProxyBackend for FailStopTp {
        fn status(&self) -> TransparentStatus {
            TransparentStatus::Running
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Running)
        }
        fn stop(&self) -> Result<(), TransparentError> {
            Err(TransparentError::Bridge(TransparentBridgeError::new(
                TransparentBridgeErrorCode::StopTimeout,
            )))
        }
        fn sync_config(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::with_transparent(store, engine, sys, Arc::new(FailStopTp), None)
        .unwrap();
    ctrl.reconcile_on_launch().unwrap();

    let res = ctrl.set_transparent_enabled(false);
    assert!(res.is_err(), "transparent stop error must be surfaced");
    assert!(matches!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Error(_)
    ));
}

#[test]
fn pending_start_superseded_by_sync_still_starts_stopped_transparent_backend() {
    use proxytap_transparent::{
        TransparentError, TransparentMode, TransparentProxyBackend, TransparentRuntimeSnapshot,
        TransparentStatus,
    };

    struct BlockingStopThenStartTp {
        stop_entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_stop_rx: Mutex<mpsc::Receiver<()>>,
        started_modes: Mutex<Vec<TransparentMode>>,
        synced_modes: Mutex<Vec<TransparentMode>>,
        running: Mutex<bool>,
    }

    impl TransparentProxyBackend for BlockingStopThenStartTp {
        fn status(&self) -> TransparentStatus {
            if *self.running.lock().unwrap() {
                TransparentStatus::Running
            } else {
                TransparentStatus::Stopped
            }
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            *self.running.lock().unwrap() = true;
            self.started_modes.lock().unwrap().push(snapshot.mode);
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            self.synced_modes.lock().unwrap().push(snapshot.mode);
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            *self.running.lock().unwrap() = false;
            if let Some(tx) = self.stop_entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_stop_rx.lock().unwrap().recv();
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let tp = Arc::new(BlockingStopThenStartTp {
        stop_entered_tx: Mutex::new(Some(entered_tx)),
        release_stop_rx: Mutex::new(release_rx),
        started_modes: Mutex::new(Vec::new()),
        synced_modes: Mutex::new(Vec::new()),
        running: Mutex::new(false),
    });

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = Arc::new(
        TrayAppController::with_transparent(store, engine, sys, tp.clone(), None).unwrap(),
    );
    ctrl.reconcile_on_launch().unwrap();
    assert_eq!(tp.started_modes.lock().unwrap().len(), 1);

    // Thread 1 disables master switch and blocks inside slow `transparent.stop()` holding
    // `transparent_lock`.
    let c1 = Arc::clone(&ctrl);
    let t1 = std::thread::spawn(move || c1.set_enabled(false).unwrap());
    entered_rx.recv().unwrap();

    // Thread 2 re-enables master switch (queues `Start(N)` waiting on `transparent_lock`).
    let c2 = Arc::clone(&ctrl);
    let t2 = std::thread::spawn(move || c2.set_enabled(true).unwrap());
    for _ in 0..50 {
        if ctrl.config().enabled {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(ctrl.config().enabled);

    // Thread 3 switches mode to Global BEFORE `transparent_lock` is released (queues `Sync(N+1)`
    // superseding `Start(N)`).
    let c3 = Arc::clone(&ctrl);
    let t3 = std::thread::spawn(move || c3.set_mode(ProxyMode::Global).unwrap());
    for _ in 0..50 {
        if ctrl.config().mode == ProxyMode::Global {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(ctrl.config().mode, ProxyMode::Global);

    // Release slow `stop()`: `Sync(N+1)` must promote to `start` with Global mode so the stopped
    // backend actually starts instead of executing a no-op `sync_config`.
    let _ = release_tx.send(());
    t1.join().unwrap();
    t2.join().unwrap();
    t3.join().unwrap();

    assert!(
        *tp.running.lock().unwrap(),
        "transparent proxy backend must be running after Start superseded by Sync"
    );
    assert_eq!(
        tp.started_modes.lock().unwrap().last().copied(),
        Some(TransparentMode::Global)
    );
}

#[test]
fn concurrent_transparent_disable_during_install_never_gets_overwritten_by_stale_arm() {
    use proxytap_transparent::{
        TransparentError, TransparentProxyBackend, TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct BlockingInstallTp {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<mpsc::Receiver<()>>,
    }

    impl TransparentProxyBackend for BlockingInstallTp {
        fn status(&self) -> TransparentStatus {
            TransparentStatus::Stopped
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_rx.lock().unwrap().recv();
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let tp = Arc::new(BlockingInstallTp {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(release_rx),
    });

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let cfg = sample_config(false, ProxyMode::Pac);
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = Arc::new(TrayAppController::with_transparent(store, engine, sys, tp, None).unwrap());

    // Thread 1 enables transparent while master switch is off -> blocks in `install_extension()`.
    let c1 = Arc::clone(&ctrl);
    let t1 = std::thread::spawn(move || c1.set_transparent_enabled(true).unwrap());
    entered_rx.recv().unwrap();

    // Thread 2 concurrently disables transparent proxy (bumps cancel epoch before waiting on lock).
    let c2 = Arc::clone(&ctrl);
    let t2 = std::thread::spawn(move || c2.set_transparent_enabled(false).unwrap());
    std::thread::sleep(std::time::Duration::from_millis(20));

    let _ = release_tx.send(());
    t1.join().unwrap();
    t2.join().unwrap();

    assert!(
        !ctrl.config().transparent.enabled,
        "stale install arming must not overwrite concurrent disable"
    );
}

#[test]
fn save_all_preferences_preserves_live_mitm_enabled_and_config_save_failure_keeps_log_dir() {
    let dir = tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let old_log_dir = dir.path().join("old-logs");
    let new_log_dir = dir.path().join("new-logs");
    std::fs::create_dir_all(&old_log_dir).unwrap();

    let writer =
        proxytap_logger::SingleFileWriter::new(old_log_dir.clone(), 10 * 1024 * 1024).unwrap();
    let log_handle = writer.handle();

    let store = ConfigStore::new(cfg_dir);
    let mut cfg = sample_config(false, ProxyMode::Pac);
    cfg.mitm.enabled = false;
    cfg.log_dir = Some(old_log_dir.to_string_lossy().to_string());
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl =
        TrayAppController::new(store.clone(), engine, sys, Some(log_handle.clone())).unwrap();

    // 1. Stale `mitm.enabled = true` passed to `save_all_preferences` MUST NOT overwrite live
    //    `mitm.enabled = false` (prevents TOCTOU race with tray toggle / CA watchdog).
    let mut stale_mitm = ctrl.config().mitm;
    stale_mitm.enabled = true;
    let cur = ctrl.config();
    ctrl.save_all_preferences(
        AppLanguage::En,
        cur.http.clone(),
        cur.pac.clone(),
        cur.log_dir.clone(),
        cur.log_max_size_mb,
        cur.launch_at_login,
        cur.transparent.default_action,
        cur.transparent.default_proxy_id.clone(),
        cur.transparent.default_udp.clone(),
        cur.transparent.proxies.clone(),
        cur.transparent.rules.clone(),
        stale_mitm,
    )
    .unwrap();
    assert!(!ctrl.config().mitm.enabled);

    // 2. Replace config.json with a directory so `store.save()` fails -> runtime `FileLogHandle`
    //    MUST stay on `old_log_dir` instead of switching to `new_log_dir`.
    std::fs::remove_file(store.config_path()).unwrap();
    std::fs::create_dir(store.config_path()).unwrap();
    let cur = ctrl.config();
    let res = ctrl.save_preferences(
        AppLanguage::Zh,
        cur.http,
        cur.pac,
        Some(new_log_dir.to_string_lossy().to_string()),
        5,
        cur.launch_at_login,
    );
    assert!(res.is_err(), "unwritable config.json must fail save");
    assert_eq!(log_handle.current_dir(), old_log_dir);
}

#[test]
fn xpc_transport_timeout_keeps_sysproxy_clear_obligation_on_disable() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store
        .save(&sample_config(false, ProxyMode::Global))
        .unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    *sys.fail_apply_error.lock().unwrap() =
        Some(SysProxyError::xpc_transport(DaemonErrorCode::HelperTimeout));

    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();
    ctrl.set_enabled(true).unwrap();

    // Even though Apply timed out on XPC reply, the daemon may have committed/applied; disabling
    // MUST still invoke `clear_if_approved()` before stopping the local engine.
    ctrl.set_enabled(false).unwrap();
    let calls = sys.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| c == "clear"),
        "disable after XPC timeout must still run clear_if_approved (calls={calls:?})"
    );
}

#[test]
fn pac_rule_edits_hot_reload_local_route_policy_without_mutating_system_proxy() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store, engine.clone(), sys.clone(), None).unwrap();
    ctrl.set_enabled(true).unwrap();
    let calls_before = sys.calls().len();

    // Editing user PAC rules updates the live Rust route policy in-memory without touching macOS sysproxy.
    ctrl.set_user_rules("||example.com\n").unwrap();
    ctrl.set_user_rules("||example.com\n||openai.com\n")
        .unwrap();
    assert_eq!(
        sys.calls().len(),
        calls_before,
        "editing PAC rules must NOT mutate macOS system proxy when using unified local HTTP proxy"
    );
    assert_eq!(
        engine.route_policy_is_split.lock().unwrap().last().copied(),
        Some(true),
        "editing PAC rules in PAC mode must push LocalRoutePolicy::PacSplit to engine"
    );

    // Switching to Global switches local route policy to AlwaysProxy while keeping sysproxy active.
    ctrl.set_mode(ProxyMode::Global).unwrap();
    assert_eq!(
        engine.route_policy_is_split.lock().unwrap().last().copied(),
        Some(false),
        "switching to Global must switch local route policy to AlwaysProxy"
    );

    // Turning off system proxy clears the HTTP/HTTPS system proxy applied on enable.
    ctrl.set_system_proxy_enabled(false).unwrap();
    let calls = sys.calls();
    assert!(
        calls.iter().any(|c| c == "clear"),
        "disabling system proxy must clear system proxy (calls={calls:?})"
    );
}

#[test]
fn legacy_manual_mode_config_migrates_to_pac_with_system_proxy_disabled() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    std::fs::write(
        store.config_path(),
        r#"{"enabled": true, "mode": "manual", "servers": []}"#,
    )
    .unwrap();

    let loaded = store.load().expect("legacy manual config must load");
    assert_eq!(loaded.mode, ProxyMode::Pac);
    assert!(!loaded.system_proxy_enabled);
}

#[test]
fn daemon_version_mismatch_surfaces_in_snapshot_and_clears_on_recovery() {
    use proxytap_daemon::{DaemonErrorCode, SysProxyError};

    struct MismatchSysProxy {
        mismatch: Mutex<bool>,
    }

    impl SysProxyBackend for MismatchSysProxy {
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
        fn apply_global(&self, _host: &str, _port: u16) -> Result<(), SysProxyError> {
            if *self.mismatch.lock().unwrap() {
                Err(SysProxyError::sys_config_with_detail(
                    DaemonErrorCode::DaemonVersionMismatch,
                    "running=0.1.0-old, expected=0.1.0-new",
                ))
            } else {
                Ok(())
            }
        }
        fn clear_if_approved(&self) -> Result<(), SysProxyError> {
            Ok(())
        }
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(MismatchSysProxy {
        mismatch: Mutex::new(true),
    });
    let ctrl = TrayAppController::new(store, engine, sys.clone(), None).unwrap();

    ctrl.set_enabled(true).unwrap();
    let snap = ctrl.tray_snapshot();
    assert!(!snap.helper_needs_approval);
    assert_eq!(
        snap.daemon_version_mismatch.as_deref(),
        Some("running=0.1.0-old, expected=0.1.0-new")
    );

    // Once daemon updates/recycles, opening the tray menu (`refresh_helper_status`) re-applies and clears the mismatch.
    *sys.mismatch.lock().unwrap() = false;
    ctrl.refresh_helper_status();
    assert_eq!(ctrl.tray_snapshot().daemon_version_mismatch, None);
}

#[test]
fn save_all_preferences_during_first_transparent_start_resyncs_latest_rules() {
    use proxytap_transparent::{
        TransparentAction, TransparentError, TransparentProxyBackend, TransparentRule,
        TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct BlockingFirstStartTp {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<mpsc::Receiver<()>>,
        started_rules: Mutex<Vec<Vec<String>>>,
        synced_rules: Mutex<Vec<Vec<String>>>,
    }

    impl TransparentProxyBackend for BlockingFirstStartTp {
        fn status(&self) -> TransparentStatus {
            TransparentStatus::Running
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            self.started_rules
                .lock()
                .unwrap()
                .push(snapshot.rules.iter().map(|r| r.name.clone()).collect());
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_rx.lock().unwrap().recv();
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            self.synced_rules
                .lock()
                .unwrap()
                .push(snapshot.rules.iter().map(|r| r.name.clone()).collect());
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let tp = Arc::new(BlockingFirstStartTp {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(release_rx),
        started_rules: Mutex::new(Vec::new()),
        synced_rules: Mutex::new(Vec::new()),
    });

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = false;
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = Arc::new(
        TrayAppController::with_transparent(store, engine, sys, tp.clone(), None).unwrap(),
    );
    ctrl.reconcile_on_launch().unwrap();

    // Thread 1 enables transparent proxy for the first time and blocks inside `transparent.start()`.
    let c1 = Arc::clone(&ctrl);
    let t1 = std::thread::spawn(move || c1.set_transparent_enabled(true).unwrap());
    entered_rx.recv().unwrap();

    // While `transparent.enabled` is STILL false, user saves a new transparent rule via
    // `save_all_preferences()`. This must advance `transparent_epoch` so Thread 1 resyncs on return.
    let cur = ctrl.config();
    let new_rule = TransparentRule {
        id: "r-new".to_string(),
        name: "BypassCorp".to_string(),
        enabled: true,
        apps: Vec::new(),
        hosts: vec!["*.corp.example".to_string()],
        ports: Vec::new(),
        action: TransparentAction::Direct,
        proxy_id: None,
        udp: Default::default(),
    };
    ctrl.save_all_preferences(
        cur.language,
        cur.http,
        cur.pac,
        cur.log_dir,
        cur.log_max_size_mb,
        cur.launch_at_login,
        cur.transparent.default_action,
        cur.transparent.default_proxy_id,
        cur.transparent.default_udp,
        cur.transparent.proxies,
        vec![new_rule],
        cur.mitm,
    )
    .unwrap();

    let _ = release_tx.send(());
    t1.join().unwrap();

    assert_eq!(
        tp.synced_rules.lock().unwrap().last(),
        Some(&vec!["BypassCorp".to_string()]),
        "first transparent start must detect concurrent save_all_preferences and resync new rules"
    );
}

#[test]
fn shutdown_still_stops_transparent_proxy_after_prior_stop_failed_with_error() {
    use proxytap_transparent::{
        TransparentError, TransparentProxyBackend, TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct FailFirstStopTp {
        stop_calls: Mutex<usize>,
    }

    impl TransparentProxyBackend for FailFirstStopTp {
        fn status(&self) -> TransparentStatus {
            TransparentStatus::Running
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            let mut n = self.stop_calls.lock().unwrap();
            *n += 1;
            if *n == 1 {
                Err(TransparentError::Bridge(TransparentBridgeError::new(
                    TransparentBridgeErrorCode::StopTimeout,
                )))
            } else {
                Ok(())
            }
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let tp = Arc::new(FailFirstStopTp {
        stop_calls: Mutex::new(0),
    });
    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::with_transparent(store, engine, sys, tp.clone(), None).unwrap();

    // Disabling transparent proxy fails on `stop()` -> persists `enabled = false` and sets Error status.
    assert!(ctrl.set_transparent_enabled(false).is_err());
    assert!(matches!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Error(_)
    ));

    // App shutdown MUST still attempt `transparent.stop()` despite `enabled == false` and Error status.
    ctrl.shutdown();
    assert_eq!(
        *tp.stop_calls.lock().unwrap(),
        2,
        "shutdown must retry transparent.stop() when status is Error(_)"
    );
}

#[test]
fn mitm_lifecycle_syncs_node_ca_launch_env_safely() {
    use proxytap_tray::{ENV_NODE_EXTRA_CA_CERTS, ENV_NODE_USE_SYSTEM_CA, LaunchEnvBackend};
    use std::collections::HashMap;

    #[derive(Default)]
    struct TestLaunchEnv {
        vars: Mutex<HashMap<String, String>>,
    }

    impl TestLaunchEnv {
        fn with_initial(pairs: &[(&str, &str)]) -> Arc<Self> {
            let mut vars = HashMap::new();
            for (k, v) in pairs {
                vars.insert((*k).to_string(), (*v).to_string());
            }
            Arc::new(Self {
                vars: Mutex::new(vars),
            })
        }

        fn snapshot(&self) -> HashMap<String, String> {
            self.vars.lock().unwrap().clone()
        }
    }

    impl LaunchEnvBackend for TestLaunchEnv {
        fn getenv(&self, key: &str) -> Result<Option<String>, String> {
            Ok(self.vars.lock().unwrap().get(key).cloned())
        }

        fn setenv(&self, key: &str, value: &str) -> Result<(), String> {
            self.vars
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }

        fn unsetenv(&self, key: &str) -> Result<(), String> {
            self.vars.lock().unwrap().remove(key);
            Ok(())
        }
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let cert_path = dir.path().join("mitm-ca.crt");
    std::fs::write(&cert_path, b"DUMMY CERT").unwrap();
    let cert_str = cert_path.to_string_lossy().into_owned();

    // 1. Stale ProxyTap NODE_EXTRA_CA_CERTS from a prior crash is cleaned up on launch when MITM is off.
    let stale_env = TestLaunchEnv::with_initial(&[(ENV_NODE_EXTRA_CA_CERTS, &cert_str)]);
    let ctrl_stale = TrayAppController::new(
        store.clone(),
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        None,
    )
    .unwrap()
    .with_launch_env(stale_env.clone());
    ctrl_stale.reconcile_on_launch().unwrap();
    assert!(stale_env.snapshot().is_empty());

    // 2. Active MITM + trusted CA applies both vars; disabling MITM and shutdown clean up owned vars.
    let clean_env = TestLaunchEnv::with_initial(&[]);
    let ctrl = TrayAppController::new(
        store.clone(),
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        None,
    )
    .unwrap()
    .with_launch_env(clean_env.clone());

    ctrl.set_mitm_enabled(true).unwrap();
    ctrl.sync_mitm_ca_trust(true);
    let active_snap = clean_env.snapshot();
    assert_eq!(
        active_snap.get(ENV_NODE_USE_SYSTEM_CA).map(String::as_str),
        Some("1")
    );
    assert_eq!(
        active_snap.get(ENV_NODE_EXTRA_CA_CERTS).map(String::as_str),
        Some(cert_str.as_str())
    );

    ctrl.set_mitm_enabled(false).unwrap();
    assert!(clean_env.snapshot().is_empty());

    // Re-apply and verify `shutdown()` clears both owned vars.
    ctrl.set_mitm_enabled(true).unwrap();
    ctrl.sync_mitm_ca_trust(true);
    assert_eq!(clean_env.snapshot().len(), 2);
    ctrl.shutdown();
    assert!(clean_env.snapshot().is_empty());

    // 3. Pre-existing corporate NODE_EXTRA_CA_CERTS is preserved while NODE_USE_SYSTEM_CA=1 is applied & cleaned.
    let corp_env = TestLaunchEnv::with_initial(&[(ENV_NODE_EXTRA_CA_CERTS, "/etc/ssl/corp.pem")]);
    let ctrl_corp = TrayAppController::new(
        store,
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        None,
    )
    .unwrap()
    .with_launch_env(corp_env.clone());
    ctrl_corp.set_mitm_enabled(true).unwrap();
    ctrl_corp.sync_mitm_ca_trust(true);
    let during = corp_env.snapshot();
    assert_eq!(
        during.get(ENV_NODE_USE_SYSTEM_CA).map(String::as_str),
        Some("1")
    );
    assert_eq!(
        during.get(ENV_NODE_EXTRA_CA_CERTS).map(String::as_str),
        Some("/etc/ssl/corp.pem")
    );
    ctrl_corp.shutdown();
    let after = corp_env.snapshot();
    assert!(!after.contains_key(ENV_NODE_USE_SYSTEM_CA));
    assert_eq!(
        after.get(ENV_NODE_EXTRA_CA_CERTS).map(String::as_str),
        Some("/etc/ssl/corp.pem")
    );
}

#[test]
fn cold_boot_transparent_start_failure_recovers_via_watchdog_and_menu_refresh() {
    use proxytap_transparent::{
        TransparentError, TransparentProxyBackend, TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct FlakyBootTransparent {
        status: Mutex<TransparentStatus>,
        fail_remaining: Mutex<usize>,
        start_calls: Mutex<usize>,
    }

    impl TransparentProxyBackend for FlakyBootTransparent {
        fn status(&self) -> TransparentStatus {
            self.status.lock().unwrap().clone()
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            *self.start_calls.lock().unwrap() += 1;
            let mut rem = self.fail_remaining.lock().unwrap();
            if *rem > 0 {
                *rem -= 1;
                *self.status.lock().unwrap() = TransparentStatus::Stopped;
                return Err(TransparentError::Bridge(
                    TransparentBridgeError::with_detail(
                        TransparentBridgeErrorCode::StartTunnelFailed,
                        "nesessionmanager not ready on cold boot",
                    ),
                ));
            }
            *self.status.lock().unwrap() = TransparentStatus::Running;
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            *self.status.lock().unwrap() = TransparentStatus::Stopped;
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    // 1. Cold boot: first `start()` fails transiently while macOS NE subsystem warms up.
    let tp = Arc::new(FlakyBootTransparent {
        status: Mutex::new(TransparentStatus::Stopped),
        fail_remaining: Mutex::new(1),
        start_calls: Mutex::new(0),
    });
    let ctrl = TrayAppController::with_transparent(
        store.clone(),
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp.clone(),
        None,
    )
    .unwrap();

    ctrl.reconcile_on_launch().unwrap();
    assert_eq!(*tp.start_calls.lock().unwrap(), 1);
    assert!(ctrl.tray_snapshot().transparent_enabled);
    assert!(
        matches!(
            ctrl.tray_snapshot().transparent_status,
            TransparentStatus::Error(ref e)
                if e.code == TransparentBridgeErrorCode::StartTunnelFailed
        ),
        "cold-boot start failure must preserve Error status for observability, got {:?}",
        ctrl.tray_snapshot().transparent_status
    );

    // Watchdog tick retries once NE is ready and converges to Running.
    assert!(ctrl.recover_proxy_if_needed());
    assert_eq!(*tp.start_calls.lock().unwrap(), 2);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Running
    );

    // Steady-state healthy tick must NOT issue redundant `start()` calls.
    assert!(!ctrl.ensure_transparent_running_if_needed());
    assert_eq!(*tp.start_calls.lock().unwrap(), 2);

    // 2. If the tunnel drops (e.g. after sleep/wake), opening tray menu (`refresh_helper_status`)
    // also auto-recovers instead of leaving the toggle stuck at Stopped.
    *tp.status.lock().unwrap() = TransparentStatus::Stopped;
    ctrl.refresh_helper_status();
    assert_eq!(*tp.start_calls.lock().unwrap(), 3);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Running
    );
}

#[test]
fn transparent_watchdog_handles_starting_convergence_and_needs_approval() {
    use proxytap_transparent::{
        TransparentError, TransparentProxyBackend, TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct ScriptedTransparent {
        status: Mutex<TransparentStatus>,
        start_calls: Mutex<usize>,
    }

    impl TransparentProxyBackend for ScriptedTransparent {
        fn status(&self) -> TransparentStatus {
            self.status.lock().unwrap().clone()
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            *self.start_calls.lock().unwrap() += 1;
            *self.status.lock().unwrap() = TransparentStatus::Running;
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            *self.status.lock().unwrap() = TransparentStatus::Stopped;
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let tp = Arc::new(ScriptedTransparent {
        status: Mutex::new(TransparentStatus::Starting),
        start_calls: Mutex::new(0),
    });
    let ctrl = TrayAppController::with_transparent(
        store.clone(),
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp.clone(),
        None,
    )
    .unwrap();

    // While tunnel is already Starting, watchdog updates status without issuing a duplicate `start()`.
    assert!(ctrl.ensure_transparent_running_if_needed());
    assert_eq!(*tp.start_calls.lock().unwrap(), 0);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Starting
    );

    // Once tunnel finishes connecting, watchdog observes Running without calling `start()`.
    *tp.status.lock().unwrap() = TransparentStatus::Running;
    assert!(ctrl.ensure_transparent_running_if_needed());
    assert_eq!(*tp.start_calls.lock().unwrap(), 0);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Running
    );

    // If user disables the extension in System Settings (NeedsApproval), watchdog persists
    // `transparent.enabled = false` and never attempts a restart loop.
    *tp.status.lock().unwrap() = TransparentStatus::NeedsApproval;
    assert!(ctrl.ensure_transparent_running_if_needed());
    assert_eq!(*tp.start_calls.lock().unwrap(), 0);
    assert!(!ctrl.tray_snapshot().transparent_enabled);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::NeedsApproval
    );
    assert!(!store.load().unwrap().transparent.enabled);
}

#[test]
fn transparent_recovery_waits_for_local_engine_and_rolls_back_missing_server() {
    use proxytap_transparent::{
        TransparentError, TransparentProxyBackend, TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct CountingTransparent {
        status: Mutex<TransparentStatus>,
        start_calls: Mutex<usize>,
        stop_fail: Mutex<bool>,
    }

    impl TransparentProxyBackend for CountingTransparent {
        fn status(&self) -> TransparentStatus {
            self.status.lock().unwrap().clone()
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            *self.start_calls.lock().unwrap() += 1;
            *self.status.lock().unwrap() = TransparentStatus::Running;
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            if *self.stop_fail.lock().unwrap() {
                return Err(TransparentError::Bridge(TransparentBridgeError::new(
                    TransparentBridgeErrorCode::StopTimeout,
                )));
            }
            *self.status.lock().unwrap() = TransparentStatus::Stopped;
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    // 1. Slow engine startup: persisted `enabled = true` + `transparent.enabled = true`,
    // but `reconcile_on_launch()` has not yet started the local engine.
    // Neither watchdog nor menu refresh may start the transparent extension yet.
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let tp = Arc::new(CountingTransparent {
        status: Mutex::new(TransparentStatus::Stopped),
        start_calls: Mutex::new(0),
        stop_fail: Mutex::new(false),
    });
    let ctrl = TrayAppController::with_transparent(
        store.clone(),
        engine.clone(),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp.clone(),
        None,
    )
    .unwrap();

    assert!(!ctrl.transparent_watchdog_state().2);
    assert!(!ctrl.recover_proxy_if_needed());
    ctrl.refresh_helper_status();
    assert!(!ctrl.ensure_transparent_running_if_needed());
    assert_eq!(
        *tp.start_calls.lock().unwrap(),
        0,
        "transparent extension must not start while local engine is not listening"
    );

    // Once reconcile starts the local engine, readiness becomes true and transparent starts.
    ctrl.reconcile_on_launch().unwrap();
    assert!(ctrl.transparent_watchdog_state().2);
    assert_eq!(*tp.start_calls.lock().unwrap(), 1);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Running
    );

    // #15: If `stop()` times out / fails, status must surface Error instead of claiming Stopped.
    *tp.stop_fail.lock().unwrap() = true;
    let stop_err = ctrl.set_transparent_enabled(false).unwrap_err();
    assert!(
        matches!(
            stop_err,
            proxytap_tray::ControllerError::Transparent(TransparentError::Bridge(ref e))
                if e.code == TransparentBridgeErrorCode::StopTimeout
        ),
        "unexpected stop_err: {stop_err}"
    );
    assert!(matches!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Error(_)
    ));

    // 2. Missing selected server with persisted `enabled = true` + `transparent.enabled = true`:
    // `reconcile_on_launch()` must roll back `enabled = false` instead of leaving `enabled = true`
    // with a dead engine.
    let dir2 = tempdir().unwrap();
    let store2 = ConfigStore::new(dir2.path().to_path_buf());
    let mut broken = sample_config(true, ProxyMode::Pac);
    broken.selected_server = Some("nonexistent-server".to_string());
    broken.transparent.enabled = true;
    store2.save(&broken).unwrap();

    let tp2 = Arc::new(CountingTransparent {
        status: Mutex::new(TransparentStatus::Stopped),
        start_calls: Mutex::new(0),
        stop_fail: Mutex::new(false),
    });
    let ctrl2 = TrayAppController::with_transparent(
        store2.clone(),
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp2.clone(),
        None,
    )
    .unwrap();

    let err = ctrl2.reconcile_on_launch().unwrap_err();
    assert!(matches!(
        err,
        proxytap_tray::controller::ControllerError::NoServerSelected
    ));
    assert!(!ctrl2.config().enabled);
    assert!(!store2.load().unwrap().enabled);
    assert!(!ctrl2.transparent_watchdog_state().2);
    ctrl2.refresh_helper_status();
    assert!(!ctrl2.ensure_transparent_running_if_needed());
    assert_eq!(
        *tp2.start_calls.lock().unwrap(),
        0,
        "missing server must never trigger transparent extension start"
    );
}

#[test]
fn transparent_sync_rejection_surfaces_error_and_identical_resave_retries() {
    use proxytap_transparent::{
        TransparentAction, TransparentError, TransparentProxyBackend, TransparentRule,
        TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct RejectOnceSyncTransparent {
        status: Mutex<TransparentStatus>,
        reject_sync_remaining: Mutex<usize>,
        sync_calls: Mutex<usize>,
        last_applied_rules: Mutex<Vec<String>>,
    }

    impl TransparentProxyBackend for RejectOnceSyncTransparent {
        fn status(&self) -> TransparentStatus {
            self.status.lock().unwrap().clone()
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            *self.status.lock().unwrap() = TransparentStatus::Running;
            *self.last_applied_rules.lock().unwrap() =
                snapshot.rules.iter().map(|r| r.name.clone()).collect();
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            *self.sync_calls.lock().unwrap() += 1;
            let mut rem = self.reject_sync_remaining.lock().unwrap();
            if *rem > 0 {
                *rem -= 1;
                return Err(TransparentError::Bridge(
                    TransparentBridgeError::with_detail(
                        TransparentBridgeErrorCode::SyncRejected,
                        "set_tunnel_settings_failed",
                    ),
                ));
            }
            *self.last_applied_rules.lock().unwrap() =
                snapshot.rules.iter().map(|r| r.name.clone()).collect();
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            *self.status.lock().unwrap() = TransparentStatus::Stopped;
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let tp = Arc::new(RejectOnceSyncTransparent {
        status: Mutex::new(TransparentStatus::Stopped),
        reject_sync_remaining: Mutex::new(1),
        sync_calls: Mutex::new(0),
        last_applied_rules: Mutex::new(Vec::new()),
    });
    let ctrl = TrayAppController::with_transparent(
        store,
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp.clone(),
        None,
    )
    .unwrap();
    ctrl.reconcile_on_launch().unwrap();
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Running
    );
    assert!(!ctrl.has_unsynced_transparent_config());

    let cur = ctrl.config();
    let block_rule = TransparentRule {
        id: "block-bad".to_string(),
        name: "BlockBad".to_string(),
        enabled: true,
        apps: Vec::new(),
        hosts: vec!["bad.example".to_string()],
        ports: Vec::new(),
        action: TransparentAction::Block,
        proxy_id: None,
        udp: Default::default(),
    };

    // 1. First save: extension rejects sync while still Running -> MUST return TransparentSyncFailed
    //    and mark unsynced dirty state instead of silently claiming success!
    let err = ctrl
        .save_all_preferences(
            cur.language,
            cur.http.clone(),
            cur.pac.clone(),
            cur.log_dir.clone(),
            cur.log_max_size_mb,
            cur.launch_at_login,
            cur.transparent.default_action,
            cur.transparent.default_proxy_id.clone(),
            cur.transparent.default_udp.clone(),
            cur.transparent.proxies.clone(),
            vec![block_rule.clone()],
            cur.mitm.clone(),
        )
        .expect_err("extension rejection must surface as TransparentSyncFailed");
    assert!(matches!(
        err,
        proxytap_tray::controller::ControllerError::TransparentSyncFailed(_)
    ));
    assert!(ctrl.has_unsynced_transparent_config());
    assert_eq!(*tp.sync_calls.lock().unwrap(), 1);
    assert!(
        tp.last_applied_rules.lock().unwrap().is_empty(),
        "extension is still running old rules"
    );

    // 2. Second save with IDENTICAL config (zero diff!) MUST retry sync and clear dirty flag!
    ctrl.save_all_preferences(
        cur.language,
        cur.http,
        cur.pac,
        cur.log_dir,
        cur.log_max_size_mb,
        cur.launch_at_login,
        cur.transparent.default_action,
        cur.transparent.default_proxy_id,
        cur.transparent.default_udp,
        cur.transparent.proxies,
        vec![block_rule],
        cur.mitm,
    )
    .expect("re-saving identical config must retry sync and succeed");
    assert!(!ctrl.has_unsynced_transparent_config());
    assert_eq!(*tp.sync_calls.lock().unwrap(), 2);
    assert_eq!(
        *tp.last_applied_rules.lock().unwrap(),
        vec!["BlockBad".to_string()]
    );
}

#[test]
fn reconcile_on_launch_does_not_re_enable_after_concurrent_user_disable() {
    use proxytap_transparent::{
        TransparentError, TransparentProxyBackend, TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct BlockingStatusTp {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl TransparentProxyBackend for BlockingStatusTp {
        fn status(&self) -> TransparentStatus {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                let _ = rx.recv();
            }
            TransparentStatus::Stopped
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn open_extension_settings(&self) {}
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Running)
        }
        fn stop(&self) -> Result<(), TransparentError> {
            Ok(())
        }
        fn sync_config(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            Ok(())
        }
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let tp = Arc::new(BlockingStatusTp {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(Some(release_rx)),
    });
    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = Arc::new(
        TrayAppController::with_transparent(store, engine.clone(), sys.clone(), tp, None).unwrap(),
    );

    let c1 = Arc::clone(&ctrl);
    let t_launch = std::thread::spawn(move || c1.reconcile_on_launch());
    entered_rx.recv().unwrap();

    // User explicitly disables while reconcile_on_launch is blocked inside transparent.status().
    // `set_enabled(false)` updates `enabled = false` under `op_lock` before awaiting `transparent_lock`.
    let c2 = Arc::clone(&ctrl);
    let t_disable = std::thread::spawn(move || c2.set_enabled(false));
    for _ in 0..200 {
        if !ctrl.config().enabled {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(!ctrl.config().enabled);
    assert!(!engine.status().running);

    release_tx.send(()).unwrap();
    t_launch.join().unwrap().unwrap();
    t_disable.join().unwrap().unwrap();

    assert!(
        !ctrl.config().enabled,
        "reconcile_on_launch must not override concurrent user disable"
    );
    assert!(
        !engine.status().running,
        "engine must stay stopped after user disabled during reconcile_on_launch"
    );
}

#[test]
fn save_preferences_surfaces_login_item_failure_and_allows_retry() {
    struct FailOnceLoginSysProxy {
        fail_remaining: Mutex<usize>,
        calls: Mutex<Vec<bool>>,
    }

    impl SysProxyBackend for FailOnceLoginSysProxy {
        fn daemon_status(&self) -> DaemonStatus {
            DaemonStatus::Enabled
        }
        fn register_daemon(&self) -> Result<DaemonStatus, SysProxyError> {
            Ok(DaemonStatus::Enabled)
        }
        fn open_login_items_settings(&self) {}
        fn set_login_item(&self, enabled: bool) -> Result<(), SysProxyError> {
            self.calls.lock().unwrap().push(enabled);
            let mut rem = self.fail_remaining.lock().unwrap();
            if *rem > 0 {
                *rem -= 1;
                return Err(SysProxyError::ServiceManagement(
                    "login item registration denied".to_string(),
                ));
            }
            Ok(())
        }
        fn apply_global(&self, _host: &str, _port: u16) -> Result<(), SysProxyError> {
            Ok(())
        }
        fn clear_if_approved(&self) -> Result<(), SysProxyError> {
            Ok(())
        }
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FailOnceLoginSysProxy {
        fail_remaining: Mutex::new(1),
        calls: Mutex::new(Vec::new()),
    });
    let ctrl = TrayAppController::new(store.clone(), engine, sys.clone(), None).unwrap();
    let cur = ctrl.config();
    assert!(!cur.launch_at_login);

    // First attempt fails -> error surfaced and launch_at_login stays false on disk & in memory.
    let err = ctrl
        .save_preferences(
            cur.language,
            cur.http.clone(),
            cur.pac.clone(),
            cur.log_dir.clone(),
            cur.log_max_size_mb,
            true,
        )
        .expect_err("login item failure must be returned");
    assert!(matches!(
        err,
        proxytap_tray::controller::ControllerError::SysProxy(_)
    ));
    assert!(!ctrl.config().launch_at_login);
    assert!(!store.load().unwrap().launch_at_login);

    // Retry with identical desired value -> calls set_login_item again and commits!
    ctrl.save_preferences(
        cur.language,
        cur.http,
        cur.pac,
        cur.log_dir,
        cur.log_max_size_mb,
        true,
    )
    .expect("retry save_preferences must succeed");
    assert!(ctrl.config().launch_at_login);
    assert!(store.load().unwrap().launch_at_login);
    assert_eq!(*sys.calls.lock().unwrap(), vec![true, true]);
}

#[test]
fn stale_gfwlist_fetch_after_url_change_is_discarded() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    struct BlockingGfwEngine {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<Option<mpsc::Receiver<()>>>,
        stale_b64: String,
    }

    impl ProxyEngine for BlockingGfwEngine {
        fn start(&self, _spec: &EngineStartSpec) -> Result<EngineStatus, CoreError> {
            Ok(EngineStatus::default())
        }
        fn switch_endpoint(
            &self,
            _host: &str,
            _port: u16,
            _endpoint: &EndpointConfig,
        ) -> Result<EngineStatus, CoreError> {
            Ok(EngineStatus::default())
        }
        fn stop(&self) {}
        fn status(&self) -> EngineStatus {
            EngineStatus::default()
        }
        fn fetch_gfwlist(
            &self,
            _url: &str,
            _http_proxy: Option<&str>,
        ) -> Result<String, CoreError> {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                let _ = rx.recv();
            }
            Ok(self.stale_b64.clone())
        }
        fn shutdown(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();
    let initial_b64 = STANDARD.encode("[AutoProxy 0.2.9]\n||initial.example\n");
    let stale_b64 = STANDARD.encode("[AutoProxy 0.2.9]\n||stale-old-url.example\n");
    store.write_gfwlist_b64(&initial_b64).unwrap();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let engine = Arc::new(BlockingGfwEngine {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(Some(release_rx)),
        stale_b64,
    });
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = Arc::new(TrayAppController::new(store.clone(), engine, sys, None).unwrap());

    let c1 = Arc::clone(&ctrl);
    let t_fetch = std::thread::spawn(move || c1.update_gfwlist());
    entered_rx.recv().unwrap();

    // User edits gfwlist_url while the old fetch is still in flight.
    let mut cur = ctrl.config();
    cur.pac.gfwlist_url = "https://mirror.example/new-gfwlist.txt".to_string();
    ctrl.save_preferences(
        cur.language,
        cur.http,
        cur.pac,
        cur.log_dir,
        cur.log_max_size_mb,
        cur.launch_at_login,
    )
    .unwrap();

    release_tx.send(()).unwrap();
    let res = t_fetch.join().unwrap();
    assert!(res.is_err(), "stale GFWList fetch must be discarded");
    assert_eq!(
        store.read_gfwlist_b64(),
        initial_b64,
        "stale GFWList fetch must not overwrite gfwlist.txt"
    );
}

#[test]
fn regenerate_mitm_ca_disables_mitm_and_revokes_trust_before_replacing_ca() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(false, ProxyMode::Pac);
    cfg.mitm.enabled = true;
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl = TrayAppController::new(store.clone(), engine, sys, None).unwrap();

    let initial_ca = ctrl.mitm_ca().ensure_ca().unwrap();
    let (regen_ca, was_enabled) = ctrl.regenerate_mitm_ca().unwrap();

    assert!(was_enabled);
    assert!(!ctrl.config().mitm.enabled);
    assert!(!store.load().unwrap().mitm.enabled);
    assert_ne!(
        regen_ca.metadata.sha256_fingerprint,
        initial_ca.metadata.sha256_fingerprint
    );
}

#[test]
fn refresh_helper_status_retries_dirty_transparent_config_when_running() {
    use proxytap_transparent::{
        TransparentAction, TransparentError, TransparentProxyBackend, TransparentRule,
        TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct RejectOnceTransparent {
        status: Mutex<TransparentStatus>,
        reject_remaining: Mutex<usize>,
        sync_calls: Mutex<usize>,
        applied_rules: Mutex<Vec<String>>,
    }

    impl TransparentProxyBackend for RejectOnceTransparent {
        fn status(&self) -> TransparentStatus {
            self.status.lock().unwrap().clone()
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            *self.status.lock().unwrap() = TransparentStatus::Running;
            *self.applied_rules.lock().unwrap() =
                snapshot.rules.iter().map(|r| r.name.clone()).collect();
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            *self.sync_calls.lock().unwrap() += 1;
            let mut rem = self.reject_remaining.lock().unwrap();
            if *rem > 0 {
                *rem -= 1;
                return Err(TransparentError::Bridge(
                    TransparentBridgeError::with_detail(
                        TransparentBridgeErrorCode::SyncRejected,
                        "transient_rejection",
                    ),
                ));
            }
            *self.applied_rules.lock().unwrap() =
                snapshot.rules.iter().map(|r| r.name.clone()).collect();
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            *self.status.lock().unwrap() = TransparentStatus::Stopped;
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let tp = Arc::new(RejectOnceTransparent {
        status: Mutex::new(TransparentStatus::Stopped),
        reject_remaining: Mutex::new(1),
        sync_calls: Mutex::new(0),
        applied_rules: Mutex::new(Vec::new()),
    });
    let ctrl = TrayAppController::with_transparent(
        store,
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp.clone(),
        None,
    )
    .unwrap();
    ctrl.reconcile_on_launch().unwrap();

    let rule = TransparentRule {
        id: "r1".to_string(),
        name: "BlockDirty".to_string(),
        enabled: true,
        apps: Vec::new(),
        hosts: vec!["dirty.example".to_string()],
        ports: Vec::new(),
        action: TransparentAction::Block,
        proxy_id: None,
        udp: Default::default(),
    };
    let cur = ctrl.config();
    let err = ctrl
        .save_transparent_config(
            cur.transparent.default_action,
            cur.transparent.default_proxy_id,
            cur.transparent.default_udp,
            cur.transparent.proxies,
            vec![rule],
        )
        .expect_err("first sync should fail and leave dirty flag set");
    assert!(matches!(
        err,
        proxytap_tray::controller::ControllerError::TransparentSyncFailed(_)
    ));
    assert!(ctrl.has_unsynced_transparent_config());
    assert_eq!(*tp.sync_calls.lock().unwrap(), 1);

    // Menu refresh uses the unified reconciliation path and retries the dirty snapshot.
    ctrl.refresh_helper_status();
    assert!(!ctrl.has_unsynced_transparent_config());
    assert_eq!(*tp.sync_calls.lock().unwrap(), 2);
    assert_eq!(
        *tp.applied_rules.lock().unwrap(),
        vec!["BlockDirty".to_string()]
    );
}

#[test]
fn set_transparent_enabled_resync_preserves_dirty_flag_on_concurrent_edit() {
    use proxytap_transparent::{
        TransparentAction, TransparentError, TransparentProxyBackend, TransparentRule,
        TransparentRuntimeSnapshot, TransparentStatus,
    };

    struct BarrierTransparent {
        status: Mutex<TransparentStatus>,
        start_entered: Mutex<Option<mpsc::Sender<()>>>,
        start_release: Mutex<Option<mpsc::Receiver<()>>>,
        sync_entered: Mutex<Option<mpsc::Sender<()>>>,
        sync_release: Mutex<Option<mpsc::Receiver<()>>>,
        synced_rule_names: Mutex<Vec<Vec<String>>>,
    }

    impl TransparentProxyBackend for BarrierTransparent {
        fn status(&self) -> TransparentStatus {
            self.status.lock().unwrap().clone()
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            if let Some(tx) = self.start_entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.start_release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            *self.status.lock().unwrap() = TransparentStatus::Running;
            Ok(TransparentStatus::Running)
        }
        fn sync_config(
            &self,
            snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            self.synced_rule_names
                .lock()
                .unwrap()
                .push(snapshot.rules.iter().map(|r| r.name.clone()).collect());
            if let Some(tx) = self.sync_entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.sync_release.lock().unwrap().take() {
                let _ = rx.recv();
            }
            Ok(())
        }
        fn stop(&self) -> Result<(), TransparentError> {
            *self.status.lock().unwrap() = TransparentStatus::Stopped;
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = false;
    store.save(&cfg).unwrap();

    let (start_enter_tx, start_enter_rx) = mpsc::channel();
    let (start_rel_tx, start_rel_rx) = mpsc::channel();
    let (sync_enter_tx, sync_enter_rx) = mpsc::channel();
    let (sync_rel_tx, sync_rel_rx) = mpsc::channel();
    let tp = Arc::new(BarrierTransparent {
        status: Mutex::new(TransparentStatus::Stopped),
        start_entered: Mutex::new(Some(start_enter_tx)),
        start_release: Mutex::new(Some(start_rel_rx)),
        sync_entered: Mutex::new(Some(sync_enter_tx)),
        sync_release: Mutex::new(Some(sync_rel_rx)),
        synced_rule_names: Mutex::new(Vec::new()),
    });
    let ctrl = Arc::new(
        TrayAppController::with_transparent(
            store,
            Arc::new(FakeEngine::default()),
            Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
            tp.clone(),
            None,
        )
        .unwrap(),
    );
    ctrl.reconcile_on_launch().unwrap();

    // Thread 1 starts enabling transparent proxy and blocks inside `transparent.start()`.
    let c1 = Arc::clone(&ctrl);
    let t_enable = std::thread::spawn(move || c1.set_transparent_enabled(true));
    start_enter_rx.recv().unwrap();

    // Edit #1 lands while `start()` is in flight, forcing `set_transparent_enabled(true)` to run
    // its post-commit `latest_resync` IPC.
    let rule_v1 = TransparentRule {
        id: "r1".to_string(),
        name: "RuleV1".to_string(),
        enabled: true,
        apps: Vec::new(),
        hosts: vec!["v1.example".to_string()],
        ports: Vec::new(),
        action: TransparentAction::Block,
        proxy_id: None,
        udp: Default::default(),
    };
    let cur = ctrl.config();
    ctrl.save_transparent_config(
        cur.transparent.default_action,
        cur.transparent.default_proxy_id.clone(),
        cur.transparent.default_udp.clone(),
        cur.transparent.proxies.clone(),
        vec![rule_v1],
    )
    .unwrap();

    // Release `start()` -> thread 1 commits and enters post-commit `sync_config(RuleV1)`.
    start_rel_tx.send(()).unwrap();
    sync_enter_rx.recv().unwrap();

    // Edit #2 commits under `op_lock` while thread 1 holds `transparent_lock` inside `sync_config(RuleV1)`.
    // Thread 2 persists RuleV2, advances `transparent_epoch`, sets `transparent_sync_dirty = true`,
    // then blocks waiting for `transparent_lock`.
    let rule_v2 = TransparentRule {
        id: "r2".to_string(),
        name: "RuleV2".to_string(),
        enabled: true,
        apps: Vec::new(),
        hosts: vec!["v2.example".to_string()],
        ports: Vec::new(),
        action: TransparentAction::Block,
        proxy_id: None,
        udp: Default::default(),
    };
    let c2 = Arc::clone(&ctrl);
    let t_edit2 = std::thread::spawn(move || {
        let cur2 = c2.config();
        c2.save_transparent_config(
            cur2.transparent.default_action,
            cur2.transparent.default_proxy_id,
            cur2.transparent.default_udp,
            cur2.transparent.proxies,
            vec![rule_v2],
        )
    });

    // Wait until Edit #2 has committed to memory before releasing Thread 1's stale resync.
    for _ in 0..200 {
        if ctrl
            .config()
            .transparent
            .rules
            .iter()
            .any(|r| r.name == "RuleV2")
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(ctrl.has_unsynced_transparent_config());

    // Release Thread 1's resync (which carried RuleV1). It must NOT clear dirty for RuleV2,
    // and Thread 2's follow-up sync must then deliver RuleV2.
    sync_rel_tx.send(()).unwrap();
    assert_eq!(
        t_enable.join().unwrap().unwrap(),
        TransparentStatus::Running
    );
    t_edit2.join().unwrap().unwrap();

    assert!(!ctrl.has_unsynced_transparent_config());
    let synced = tp.synced_rule_names.lock().unwrap().clone();
    assert_eq!(
        synced.last().cloned(),
        Some(vec!["RuleV2".to_string()]),
        "final synced snapshot must be RuleV2, got {synced:?}"
    );
}

#[test]
fn pac_mode_keeps_local_pac_split_consistent_across_transparent_and_sysproxy_toggles() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = Config {
        enabled: false,
        mode: ProxyMode::Pac,
        system_proxy_enabled: true,
        selected_server: Some("s1".to_string()),
        servers: vec![ServerConfig {
            id: "s1".to_string(),
            remark: "s1".to_string(),
            host: "127.0.0.1".to_string(),
            port: 8388,
            protocol: UpstreamProtocol::Shadowsocks {
                method: CipherMethod::Aes256Gcm,
                password: "secret".to_string(),
            },
        }],
        ..Config::default()
    };
    cfg.mitm.enabled = true;
    store.save(&cfg).unwrap();

    let engine = Arc::new(FakeEngine::default());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let tp = Arc::new(FakeTransparent::default());
    let ctrl = TrayAppController::with_transparent(
        store,
        Arc::clone(&engine),
        Arc::clone(&sys),
        Arc::clone(&tp),
        None,
    )
    .unwrap();

    // 1. PAC mode pushes LocalRoutePolicy::PacSplit and applies direct HTTP system proxy.
    ctrl.set_enabled(true).unwrap();
    assert_eq!(
        engine.route_policy_is_split.lock().unwrap().last().copied(),
        Some(true),
        "PAC mode must use PacSplit on the unified local HTTP proxy"
    );
    assert!(
        sys.calls()
            .iter()
            .any(|c| c == "apply_global:127.0.0.1:1087"),
        "System Proxy in PAC mode must point directly to local HTTP proxy, got {:?}",
        sys.calls()
    );

    // 2. Enabling Transparent Proxy or disabling System Proxy keeps PacSplit active on local proxy
    //    so manually copied `http_proxy=http://127.0.0.1:1087` always honors PAC rules!
    ctrl.set_transparent_enabled(true).unwrap();
    ctrl.set_system_proxy_enabled(false).unwrap();
    assert_eq!(
        engine.route_policy_is_split.lock().unwrap().last().copied(),
        Some(true),
        "Local proxy must stay in PacSplit while mode == ProxyMode::Pac even with Transparent ON / SysProxy OFF"
    );

    // 3. Switching to Global mode switches local proxy to AlwaysProxy.
    ctrl.set_mode(ProxyMode::Global).unwrap();
    assert_eq!(
        engine.route_policy_is_split.lock().unwrap().last().copied(),
        Some(false),
        "Global mode must switch local proxy route policy to AlwaysProxy"
    );
}

#[test]
fn extension_version_mismatch_escalates_to_restart_and_preserves_error_if_still_stale() {
    use proxytap_transparent::{
        TransparentAction, TransparentError, TransparentProxyBackend, TransparentRuntimeSnapshot,
        TransparentStatus, UdpPolicy,
    };

    struct StaleExtensionTp {
        start_calls: Mutex<usize>,
        sync_calls: Mutex<usize>,
        still_stale_after_restart: Mutex<bool>,
    }

    impl TransparentProxyBackend for StaleExtensionTp {
        fn status(&self) -> TransparentStatus {
            TransparentStatus::Running
        }
        fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
            Ok(TransparentStatus::Stopped)
        }
        fn start(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<TransparentStatus, TransparentError> {
            *self.start_calls.lock().unwrap() += 1;
            if *self.still_stale_after_restart.lock().unwrap() {
                Err(TransparentError::Bridge(
                    TransparentBridgeError::with_detail(
                        TransparentBridgeErrorCode::ExtensionVersionMismatch,
                        "running=9, expected=10.704.40000",
                    ),
                ))
            } else {
                Ok(TransparentStatus::Running)
            }
        }
        fn sync_config(
            &self,
            _snapshot: &TransparentRuntimeSnapshot,
        ) -> Result<(), TransparentError> {
            *self.sync_calls.lock().unwrap() += 1;
            Err(TransparentError::Bridge(
                TransparentBridgeError::with_detail(
                    TransparentBridgeErrorCode::ExtensionVersionMismatch,
                    "running=9, expected=10.704.40000",
                ),
            ))
        }
        fn stop(&self) -> Result<(), TransparentError> {
            Ok(())
        }
        fn open_extension_settings(&self) {}
    }

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    let mut cfg = sample_config(true, ProxyMode::Pac);
    cfg.system_proxy_enabled = false;
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();

    let tp = Arc::new(StaleExtensionTp {
        start_calls: Mutex::new(0),
        sync_calls: Mutex::new(0),
        still_stale_after_restart: Mutex::new(false),
    });
    let ctrl = TrayAppController::with_transparent(
        store,
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp.clone(),
        None,
    )
    .unwrap();

    // Launch succeeds on initial start.
    ctrl.reconcile_on_launch().unwrap();
    assert_eq!(*tp.start_calls.lock().unwrap(), 1);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Running
    );

    // Next save hits ExtensionVersionMismatch on sync -> MUST escalate to start() to upgrade!
    *tp.still_stale_after_restart.lock().unwrap() = true;
    let err = ctrl
        .save_transparent_config(
            TransparentAction::Direct,
            None,
            UdpPolicy {
                block: true,
                allow_ports: vec!["53".to_string()],
            },
            Vec::new(),
            Vec::new(),
        )
        .expect_err("persistent version mismatch after restart must surface error");
    assert_eq!(*tp.sync_calls.lock().unwrap(), 1);
    assert_eq!(*tp.start_calls.lock().unwrap(), 2);
    assert!(matches!(
        err,
        proxytap_tray::controller::ControllerError::TransparentSyncFailed(ref b)
            if b.code == TransparentBridgeErrorCode::ExtensionVersionMismatch
    ));
    assert!(
        matches!(
            ctrl.tray_snapshot().transparent_status,
            TransparentStatus::Error(ref b)
                if b.code == TransparentBridgeErrorCode::ExtensionVersionMismatch
        ),
        "persistent version mismatch must stay visible in transparent_status instead of being overwritten by status(), got {:?}",
        ctrl.tray_snapshot().transparent_status
    );
}

#[test]
fn master_stop_timeout_is_visible_and_retried_without_stopping_a_new_session() {
    for reenable in [false, true] {
        let dir = tempdir().unwrap();
        let store = ConfigStore::new(dir.path().into());
        let mut cfg = sample_config(true, ProxyMode::Pac);
        cfg.transparent.enabled = true;
        cfg.system_proxy_enabled = false;
        store.save(&cfg).unwrap();
        let engine = Arc::new(FakeEngine::default());
        let tp = Arc::new(FakeTransparent::default());
        let ctrl = TrayAppController::with_transparent(
            store,
            engine.clone(),
            Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
            tp.clone(),
            None,
        )
        .unwrap();
        ctrl.reconcile_on_launch().unwrap();
        *tp.fail_next_stop.lock().unwrap() = true;
        assert!(ctrl.set_enabled(false).is_err());
        assert!(matches!(
            ctrl.tray_snapshot().transparent_status,
            proxytap_transparent::TransparentStatus::Error(_)
        ));
        assert!(engine.status().running);
        if reenable {
            ctrl.set_enabled(true).unwrap();
        }
        ctrl.ensure_transparent_running_if_needed();
        assert_eq!(engine.status().running, reenable);
        assert_eq!(
            tp.events().iter().filter(|e| *e == "stop").count(),
            if reenable { 1 } else { 2 }
        );
    }
}

#[test]
fn user_actions_surface_extension_rejection_and_retry_latest_snapshot() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    let mut cfg = sample_config(true, ProxyMode::Global);
    cfg.transparent.enabled = true;
    cfg.system_proxy_enabled = false;
    store.save(&cfg).unwrap();
    let tp = Arc::new(FakeTransparent::default());
    let ctrl = TrayAppController::with_transparent(
        store,
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp.clone(),
        None,
    )
    .unwrap();
    ctrl.reconcile_on_launch().unwrap();
    *tp.reject_next_sync.lock().unwrap() = true;
    assert!(ctrl.set_mode(ProxyMode::Pac).is_err());
    assert!(ctrl.has_unsynced_transparent_config());
    *tp.reject_next_sync.lock().unwrap() = true;
    assert!(ctrl.set_user_rules("||user.example.org").is_err());
    ctrl.refresh_helper_status();
    assert!(!ctrl.has_unsynced_transparent_config());
    let snapshots = tp.snapshots();
    let latest = snapshots.last().unwrap();
    assert_eq!(latest.mode, proxytap_transparent::TransparentMode::Pac);
    assert!(
        latest
            .pac_proxy_domains
            .iter()
            .any(|d| d == "user.example.org")
    );
}

#[test]
fn system_proxy_port_migration_retries_partial_apply_and_keeps_cleanup() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    let cfg = sample_config(true, ProxyMode::Global);
    store.save(&cfg).unwrap();
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl =
        TrayAppController::new(store, Arc::new(FakeEngine::default()), sys.clone(), None).unwrap();
    ctrl.reconcile_on_launch().unwrap();
    let mut http = cfg.http;
    http.port = 11888;
    *sys.fail_apply_error.lock().unwrap() = Some(SysProxyError::sys_config_with_detail(
        DaemonErrorCode::PartialServiceUpdateFailed,
        "partial",
    ));
    assert!(
        ctrl.save_preferences(cfg.language, http, cfg.pac, None, 10, false)
            .is_err()
    );
    ctrl.refresh_helper_status();
    ctrl.refresh_helper_status();
    ctrl.set_mode(ProxyMode::Pac).unwrap();
    assert_eq!(
        sys.calls(),
        vec![
            "apply_global:127.0.0.1:1087",
            "apply_global:127.0.0.1:11888",
            "apply_global:127.0.0.1:11888"
        ]
    );
    ctrl.set_enabled(false).unwrap();
    assert_eq!(sys.calls().last().unwrap(), "clear");
}

#[test]
fn lost_approval_does_not_acknowledge_owned_clear() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    store.save(&sample_config(true, ProxyMode::Global)).unwrap();
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let ctrl =
        TrayAppController::new(store, Arc::new(FakeEngine::default()), sys.clone(), None).unwrap();
    ctrl.reconcile_on_launch().unwrap();
    *sys.status.lock().unwrap() = DaemonStatus::RequiresApproval;
    assert!(ctrl.set_system_proxy_enabled(false).is_err());
    assert!(ctrl.has_pending_sysproxy_clear());
    *sys.status.lock().unwrap() = DaemonStatus::Enabled;
    ctrl.refresh_helper_status();
    assert!(!ctrl.has_pending_sysproxy_clear());
    assert_eq!(sys.calls().last().unwrap(), "clear");
}

#[test]
fn server_metadata_edits_skip_rebind_and_failed_last_removal_keeps_selection() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    let mut cfg = sample_config(true, ProxyMode::Global);
    store.save(&cfg).unwrap();
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let engine = Arc::new(FakeEngine::default());
    let ctrl = TrayAppController::new(store.clone(), engine.clone(), sys.clone(), None).unwrap();
    ctrl.reconcile_on_launch().unwrap();
    cfg.servers[0].remark = "renamed".into();
    ctrl.save_servers(cfg.servers.clone(), cfg.selected_server.clone())
        .unwrap();
    assert_eq!(*engine.switch_count.lock().unwrap(), 0);
    *sys.fail_clear_remaining.lock().unwrap() = 2;
    assert!(ctrl.save_servers(vec![], None).is_err());
    assert_eq!(ctrl.config().selected(), cfg.selected());
    assert_eq!(store.load().unwrap().selected(), cfg.selected());
    assert!(engine.status().running);
    ctrl.save_servers(vec![], None).unwrap();
    assert!(!engine.status().running);
    assert!(!store.load().unwrap().enabled);
    assert!(ctrl.config().servers.is_empty());
}

#[test]
fn restoring_saved_enabled_state_needs_no_second_write() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    let mut cfg = sample_config(true, ProxyMode::Global);
    cfg.system_proxy_enabled = false;
    store.save(&cfg).unwrap();
    let ctrl = TrayAppController::new(
        store.clone(),
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        None,
    )
    .unwrap();
    std::fs::remove_file(store.config_path()).unwrap();
    std::fs::create_dir(store.config_path()).unwrap();
    ctrl.reconcile_on_launch().unwrap();
    assert!(ctrl.engine_status().running);
}

#[test]
fn subscription_update_requires_remote_rules_and_readable_user_overrides() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    store.save(&sample_config(false, ProxyMode::Pac)).unwrap();
    let previous = STANDARD.encode("||old.example.org");
    store.write_gfwlist_b64(&previous).unwrap();
    store.write_user_rules("||user.example.org").unwrap();
    let engine = Arc::new(FakeEngine::default());
    let ctrl = TrayAppController::new(
        store.clone(),
        engine.clone(),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        None,
    )
    .unwrap();
    *engine.subscription.lock().unwrap() =
        Some(STANDARD.encode("[AutoProxy 0.2.9]\n! header only"));
    assert!(ctrl.update_gfwlist().is_err());
    assert_eq!(store.read_gfwlist_b64(), previous);
    *engine.subscription.lock().unwrap() = None;
    std::fs::write(store.user_rules_path(), [0xff]).unwrap();
    assert!(ctrl.update_gfwlist().is_err());
    assert_eq!(store.read_gfwlist_b64(), previous);
    assert!(ctrl.config().pac.last_updated.is_none());
}

#[test]
fn launch_with_master_off_stops_leftover_extension_and_preserves_armed_setting() {
    use proxytap_transparent::TransparentStatus;
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    let mut cfg = sample_config(false, ProxyMode::Global);
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();
    let tp = Arc::new(FakeTransparent::default());
    *tp.status.lock().unwrap() = Some(TransparentStatus::Running);
    let ctrl = TrayAppController::with_transparent(
        store,
        Arc::new(FakeEngine::default()),
        Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled)),
        tp.clone(),
        None,
    )
    .unwrap();
    ctrl.reconcile_on_launch().unwrap();
    assert_eq!(tp.events(), ["status", "stop"]);
    assert_eq!(
        ctrl.tray_snapshot().transparent_status,
        TransparentStatus::Stopped
    );
    assert!(ctrl.config().transparent.enabled);
    assert!(!ctrl.engine_status().running);
}

#[test]
fn failed_port_apply_does_not_skip_extension_or_reapply_after_disable() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    let mut cfg = sample_config(true, ProxyMode::Global);
    cfg.transparent.enabled = true;
    store.save(&cfg).unwrap();
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::Enabled));
    let tp = Arc::new(FakeTransparent::default());
    let ctrl = TrayAppController::with_transparent(
        store,
        Arc::new(FakeEngine::default()),
        sys.clone(),
        tp.clone(),
        None,
    )
    .unwrap();
    ctrl.reconcile_on_launch().unwrap();
    cfg.http.port = 11888;
    *sys.fail_apply_error.lock().unwrap() =
        Some(SysProxyError::xpc_transport(DaemonErrorCode::HelperTimeout));
    assert!(
        ctrl.save_preferences(cfg.language, cfg.http, cfg.pac, None, 10, false)
            .is_err()
    );
    assert_eq!(tp.snapshots().last().unwrap().local_http_port, 11888);
    assert!(ctrl.has_pending_proxy_recovery());
    ctrl.set_enabled(false).unwrap();
    // Re-read after the delay. A disabled controller must discard the stale retry.
    assert!(!ctrl.recover_proxy_if_needed());
    ctrl.refresh_helper_status();
    assert!(!ctrl.has_pending_proxy_recovery());
    assert_eq!(sys.calls().last().unwrap(), "clear");
}

#[test]
fn http_only_server_handles_plain_and_connect_without_ss_and_switches_cleanly() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    fn read_head(stream: &mut TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
            assert!(head.len() < 8192);
        }
        String::from_utf8(head).unwrap()
    }

    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().into());
    let mut cfg = sample_config(false, ProxyMode::Global);
    let mut ss = cfg.servers.pop().unwrap();
    ss.protocol = UpstreamProtocol::Shadowsocks {
        method: CipherMethod::Aes256Gcm,
        password: "test".into(),
    };
    ss.host = "127.0.0.1".into();
    cfg.http.port = 0;
    cfg.system_proxy_enabled = false;
    let http: ServerConfig = serde_json::from_value(serde_json::json!({
        "id":"primary", "host":"127.0.0.1", "port":upstream.local_addr().unwrap().port(),
        "remark":"HTTP", "protocol":"http", "username":"user", "password":"pass"
    }))
    .unwrap();
    cfg.servers = vec![http.clone()];
    cfg.selected_server = Some(http.id.clone());
    store.save(&cfg).unwrap();
    let engine = Arc::new(proxytap_core::LocalProxyEngine::new().unwrap());
    let sys = Arc::new(FakeSysProxy::with_status(DaemonStatus::NotRegistered));
    let ctrl = TrayAppController::new(store.clone(), engine.clone(), sys, None).unwrap();
    engine.attach_mitm_runtime(ctrl.create_mitm_runtime());
    engine.attach_traffic_reporter(ctrl.traffic_reporter());
    ctrl.set_enabled(true).unwrap();
    let local = || engine.status().http_addr.unwrap();
    let mock = std::thread::spawn(move || {
        for target in ["plain.example:80", "tls.example:443", "reject.example:443"] {
            let (mut socket, _) = upstream.accept().unwrap();
            let head = read_head(&mut socket);
            assert!(head.starts_with(&format!("CONNECT {target} HTTP/1.1\r\n")));
            if target == "reject.example:443" {
                assert!(!head.contains("Proxy-Authorization"));
                socket.write_all(b"HTTP/1.1 407 Rejected\r\n\r\n").unwrap();
                return;
            }
            assert!(head.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            if target == "plain.example:80" {
                let req = read_head(&mut socket);
                assert!(req.starts_with("GET /test HTTP/1.1"));
                assert!(!req.to_ascii_lowercase().contains("proxy-authorization"));
                socket
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
            } else {
                let mut buf = [0; 4];
                socket.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"\x00req");
                socket.write_all(b"pong").unwrap();
            }
        }
    });
    let mut plain = TcpStream::connect(local()).unwrap();
    plain.write_all(b"GET http://plain.example/test HTTP/1.1\r\nHost: plain.example\r\nProxy-Authorization: Basic untrusted\r\n\r\n").unwrap();
    assert!(read_head(&mut plain).starts_with("HTTP/1.1 204"));
    let mut tunnel = TcpStream::connect(local()).unwrap();
    tunnel
        .write_all(b"CONNECT tls.example:443 HTTP/1.1\r\nHost: tls.example\r\n\r\n")
        .unwrap();
    assert!(read_head(&mut tunnel).starts_with("HTTP/1.1 200"));

    ctrl.save_servers(vec![http.clone(), ss.clone()], Some(ss.id.clone()))
        .unwrap();
    assert!(engine.status().running);
    // Binary prefix makes the tunnel distinguishable from a partial HTTP method.
    tunnel.write_all(b"\x00req").unwrap();
    let mut reply = [0; 4];
    tunnel.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");

    ctrl.select_server(&http.id).unwrap();
    let mut open = serde_json::to_value(&http).unwrap();
    open.as_object_mut().unwrap().remove("username");
    open.as_object_mut().unwrap().remove("password");
    ctrl.save_servers(vec![serde_json::from_value(open).unwrap()], Some(http.id))
        .unwrap();
    let mut rejected = TcpStream::connect(local()).unwrap();
    rejected
        .write_all(b"CONNECT reject.example:443 HTTP/1.1\r\nHost: reject.example\r\n\r\n")
        .unwrap();
    assert!(read_head(&mut rejected).starts_with("HTTP/1.1 502"));
    mock.join().unwrap();
    assert_eq!(ctrl.config().selected(), store.load().unwrap().selected());
    ctrl.set_enabled(false).unwrap();
}
