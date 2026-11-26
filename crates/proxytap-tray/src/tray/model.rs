use crate::config::ProxyMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayServerItem {
    pub id: String,
    pub label: String,
    pub selected: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraySnapshot {
    pub enabled: bool,
    pub mode: ProxyMode,
    pub helper_needs_approval: bool,
    pub servers: Vec<TrayServerItem>,
    pub selected_server_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayEvent {
    OpenApprovalSettings,
    ToggleEnabled,
    SetMode(ProxyMode),
    SelectServer(String),
    OpenServers,
    ImportFromClipboard,
    UpdateGfwlist,
    OpenPacRules,
    OpenTrafficPanel,
    CopyShellCommand,
    OpenPreferences,
    OpenLogs,
    OpenAbout,
    Quit,
}

pub fn format_status_title(snapshot: &TraySnapshot) -> String {
    if !snapshot.enabled {
        return String::new();
    }
    let mode_text = match snapshot.mode {
        ProxyMode::Pac => "PAC",
        ProxyMode::Global => "全局",
        ProxyMode::Manual => "手动",
    };
    if snapshot.helper_needs_approval {
        format!("{mode_text} !")
    } else {
        mode_text.to_string()
    }
}

pub fn format_server_menu_title(snapshot: &TraySnapshot) -> String {
    match snapshot.selected_server_label.as_deref() {
        Some(name) if !name.trim().is_empty() => format!("服务器 — {}", name.trim()),
        _ => "服务器 — 未选择".to_string(),
    }
}
