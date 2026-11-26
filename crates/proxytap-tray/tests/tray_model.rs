use proxytap_tray::config::ProxyMode;
use proxytap_tray::tray::{TraySnapshot, format_server_menu_title, format_status_title};

#[test]
fn format_status_title_matches_mode_and_approval_alert() {
    let mut snap = TraySnapshot {
        enabled: true,
        mode: ProxyMode::Pac,
        helper_needs_approval: false,
        servers: vec![],
        selected_server_label: None,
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
        helper_needs_approval: false,
        servers: vec![],
        selected_server_label: Some("东京 01".to_string()),
    };
    assert_eq!(format_server_menu_title(&snap), "服务器 — 东京 01");

    snap.selected_server_label = None;
    assert_eq!(format_server_menu_title(&snap), "服务器 — 未选择");
}
