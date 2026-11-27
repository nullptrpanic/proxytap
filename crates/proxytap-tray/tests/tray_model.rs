use proxytap_tray::config::ProxyMode;
use proxytap_tray::tray::{
    TraySnapshot, format_mode_tooltip, format_server_menu_title, format_status_title,
    format_toggle_button,
};

#[test]
fn format_status_title_matches_mode_and_approval_alert() {
    let mut snap = TraySnapshot {
        enabled: true,
        mode: ProxyMode::Pac,
        helper_needs_approval: false,
        ..TraySnapshot::default()
    };
    assert_eq!(format_status_title(&snap), "PAC");

    snap.mode = ProxyMode::Global;
    snap.helper_needs_approval = true;
    assert_eq!(format_status_title(&snap), "全局 !");

    snap.mode = ProxyMode::Manual;
    snap.helper_needs_approval = false;
    assert_eq!(format_status_title(&snap), "手动");

    snap.enabled = false;
    snap.mode = ProxyMode::Pac;
    snap.helper_needs_approval = true;
    assert_eq!(format_status_title(&snap), "");
}

#[test]
fn format_server_menu_title_handles_selected_and_empty() {
    let mut snap = TraySnapshot {
        enabled: true,
        mode: ProxyMode::Pac,
        selected_server_label: Some("东京 01".to_string()),
        ..TraySnapshot::default()
    };
    assert_eq!(format_server_menu_title(&snap), "服务器 — 东京 01");

    snap.selected_server_label = None;
    assert_eq!(format_server_menu_title(&snap), "服务器 — 未选择");
}

#[test]
fn format_toggle_button_and_mode_tooltips_reflect_runtime_ports() {
    let mut snap = TraySnapshot {
        enabled: false,
        http_listen_addr: "0.0.0.0".to_string(),
        http_port: 2087,
        pac_port: 2089,
        ..TraySnapshot::default()
    };
    assert_eq!(format_toggle_button(&snap), ("开启 ProxyTap", "已关闭"));
    snap.enabled = true;
    assert_eq!(format_toggle_button(&snap), ("关闭 ProxyTap", "已开启"));

    assert!(format_mode_tooltip(ProxyMode::Pac, &snap).contains("http://127.0.0.1:2089/proxy.pac"));
    assert!(format_mode_tooltip(ProxyMode::Global, &snap).contains("127.0.0.1:2087"));
    assert!(format_mode_tooltip(ProxyMode::Manual, &snap).contains("0.0.0.0:2087"));
}
