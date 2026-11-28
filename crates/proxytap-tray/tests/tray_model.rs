use proxytap_transparent::TransparentStatus;
use proxytap_tray::config::{AppLanguage, ProxyMode};
use proxytap_tray::tray::{
    TraySnapshot, format_mitm_badge, format_mode_tooltip, format_server_menu_title,
    format_status_title, format_toggle_button, format_transparent_badge,
};

#[test]
fn format_status_title_matches_mode_language_and_approval_alert() {
    let mut snap = TraySnapshot {
        enabled: true,
        mode: ProxyMode::Pac,
        language: AppLanguage::Zh,
        helper_needs_approval: false,
        ..TraySnapshot::default()
    };
    assert_eq!(format_status_title(&snap), "PAC");

    snap.mode = ProxyMode::Global;
    snap.helper_needs_approval = true;
    assert_eq!(format_status_title(&snap), "全局 !");

    snap.language = AppLanguage::En;
    assert_eq!(format_status_title(&snap), "Global !");

    snap.mode = ProxyMode::Manual;
    snap.helper_needs_approval = false;
    assert_eq!(format_status_title(&snap), "Manual");

    snap.language = AppLanguage::Zh;
    assert_eq!(format_status_title(&snap), "手动");

    snap.enabled = false;
    snap.mode = ProxyMode::Pac;
    snap.helper_needs_approval = true;
    assert_eq!(format_status_title(&snap), "");
}

#[test]
fn format_server_menu_title_handles_selected_empty_and_language() {
    let mut snap = TraySnapshot {
        enabled: true,
        mode: ProxyMode::Pac,
        language: AppLanguage::Zh,
        selected_server_label: Some("东京 01".to_string()),
        ..TraySnapshot::default()
    };
    assert_eq!(format_server_menu_title(&snap), "服务器 — 东京 01");

    snap.selected_server_label = None;
    assert_eq!(format_server_menu_title(&snap), "服务器 — 未选择");

    snap.language = AppLanguage::En;
    assert_eq!(format_server_menu_title(&snap), "Servers — None");

    snap.selected_server_label = Some("Tokyo 01".to_string());
    assert_eq!(format_server_menu_title(&snap), "Servers — Tokyo 01");
}

#[test]
fn format_toggle_button_and_mode_tooltips_reflect_runtime_ports_and_language() {
    let mut snap = TraySnapshot {
        enabled: false,
        language: AppLanguage::Zh,
        http_listen_addr: "0.0.0.0".to_string(),
        http_port: 2087,
        pac_port: 2089,
        ..TraySnapshot::default()
    };
    assert_eq!(format_toggle_button(&snap), ("开启 ProxyTap", "已关闭"));
    snap.enabled = true;
    assert_eq!(format_toggle_button(&snap), ("关闭 ProxyTap", "运行中"));

    assert!(format_mode_tooltip(ProxyMode::Pac, &snap).contains("http://127.0.0.1:2089/proxy.pac"));
    assert!(format_mode_tooltip(ProxyMode::Global, &snap).contains("127.0.0.1:2087"));
    assert!(format_mode_tooltip(ProxyMode::Manual, &snap).contains("0.0.0.0:2087"));

    snap.language = AppLanguage::En;
    assert_eq!(
        format_toggle_button(&snap),
        ("Turn ProxyTap Off", "Running")
    );
    snap.enabled = false;
    assert_eq!(format_toggle_button(&snap), ("Turn ProxyTap On", "Off"));
    assert!(format_mode_tooltip(ProxyMode::Pac, &snap).contains("http://127.0.0.1:2089/proxy.pac"));
    assert!(format_mode_tooltip(ProxyMode::Global, &snap).contains("127.0.0.1:2087"));
    assert!(format_mode_tooltip(ProxyMode::Manual, &snap).contains("0.0.0.0:2087"));
}

#[test]
fn format_transparent_and_mitm_badges_reflect_runtime_state_and_language() {
    let mut snap = TraySnapshot::default();
    assert_eq!(format_transparent_badge(&snap), "已关闭");
    assert_eq!(format_mitm_badge(&snap), "预留");

    snap.transparent_enabled = true;
    snap.enabled = false;
    snap.transparent_status = TransparentStatus::Stopped;
    assert_eq!(format_transparent_badge(&snap), "待开启代理");

    snap.enabled = true;
    snap.transparent_status = TransparentStatus::Running;
    assert_eq!(format_transparent_badge(&snap), "运行中");

    snap.transparent_status = TransparentStatus::NeedsApproval;
    assert_eq!(format_transparent_badge(&snap), "待批准");

    snap.transparent_status = TransparentStatus::NotInApplications;
    assert_eq!(format_transparent_badge(&snap), "需移至 /Applications");

    snap.mitm_enabled = true;
    assert_eq!(format_mitm_badge(&snap), "已开启 · 预留");

    snap.language = AppLanguage::En;
    assert_eq!(format_transparent_badge(&snap), "Move to /Applications");
    assert_eq!(format_mitm_badge(&snap), "On · Reserved");

    snap.transparent_status = TransparentStatus::Running;
    assert_eq!(format_transparent_badge(&snap), "Running");
    snap.transparent_enabled = false;
    snap.transparent_status = TransparentStatus::Stopped;
    assert_eq!(format_transparent_badge(&snap), "Off");
}
