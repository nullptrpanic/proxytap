use proxytap_core::pac::effective_connect_host;

use crate::config::ProxyMode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayServerItem {
    pub id: String,
    pub label: String,
    pub selected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraySnapshot {
    pub enabled: bool,
    pub mode: ProxyMode,
    pub helper_needs_approval: bool,
    pub servers: Vec<TrayServerItem>,
    pub selected_server_label: Option<String>,
    pub http_listen_addr: String,
    pub http_port: u16,
    pub pac_port: u16,
}

impl Default for TraySnapshot {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ProxyMode::Pac,
            helper_needs_approval: false,
            servers: Vec::new(),
            selected_server_label: None,
            http_listen_addr: "127.0.0.1".to_string(),
            http_port: 1087,
            pac_port: 1089,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayEvent {
    MenuOpened,
    OpenApprovalSettings,
    ToggleEnabled,
    SetMode(ProxyMode),
    SelectServer(String),
    OpenServers,
    ImportFromClipboard,
    UpdateGfwlist,
    OpenPacOverview,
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

pub fn format_toggle_button(snapshot: &TraySnapshot) -> (&'static str, &'static str) {
    if snapshot.enabled {
        ("关闭 ProxyTap", "已开启")
    } else {
        ("开启 ProxyTap", "已关闭")
    }
}

pub fn format_mode_tooltip(mode: ProxyMode, snapshot: &TraySnapshot) -> String {
    match mode {
        ProxyMode::Pac => format!(
            "按 GFWList 与用户规则分流；系统「自动代理配置」指向 http://127.0.0.1:{}/proxy.pac",
            snapshot.pac_port
        ),
        ProxyMode::Global => format!(
            "所有 HTTP/HTTPS 流量均走代理；系统网页代理指向 {}:{}",
            effective_connect_host(&snapshot.http_listen_addr),
            snapshot.http_port
        ),
        ProxyMode::Manual => format!(
            "不修改系统代理，仅开启本地 HTTP 代理端口 {}:{}",
            snapshot.http_listen_addr, snapshot.http_port
        ),
    }
}

pub fn format_server_menu_title(snapshot: &TraySnapshot) -> String {
    match snapshot.selected_server_label.as_deref() {
        Some(name) if !name.trim().is_empty() => format!("服务器 — {}", name.trim()),
        _ => "服务器 — 未选择".to_string(),
    }
}
