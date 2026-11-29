use proxytap_core::pac::effective_connect_host;
use proxytap_transparent::TransparentStatus;

use crate::config::model::format_host_port;
use crate::config::{AppLanguage, ProxyMode};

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
    pub system_proxy_enabled: bool,
    pub language: AppLanguage,
    pub helper_needs_approval: bool,
    pub transparent_enabled: bool,
    pub transparent_status: TransparentStatus,
    pub mitm_enabled: bool,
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
            system_proxy_enabled: true,
            language: AppLanguage::Zh,
            helper_needs_approval: false,
            transparent_enabled: false,
            transparent_status: TransparentStatus::Stopped,
            mitm_enabled: false,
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
    ToggleSystemProxy,
    ToggleTransparentProxy,
    ToggleMitm,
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
    let mode_text = match (snapshot.language, snapshot.mode) {
        (_, ProxyMode::Pac | ProxyMode::Manual) => "PAC",
        (AppLanguage::Zh, ProxyMode::Global) => "全局",
        (AppLanguage::En, ProxyMode::Global) => "Global",
    };
    let uses_sysproxy = snapshot.system_proxy_enabled && snapshot.mode != ProxyMode::Manual;
    if uses_sysproxy && snapshot.helper_needs_approval {
        format!("{mode_text} !")
    } else {
        mode_text.to_string()
    }
}

pub fn format_toggle_button(snapshot: &TraySnapshot) -> (&'static str, &'static str) {
    match (snapshot.language, snapshot.enabled) {
        (AppLanguage::Zh, true) => ("关闭 ProxyTap", "运行中"),
        (AppLanguage::Zh, false) => ("开启 ProxyTap", "已关闭"),
        (AppLanguage::En, true) => ("Turn ProxyTap Off", "Running"),
        (AppLanguage::En, false) => ("Turn ProxyTap On", "Off"),
    }
}

pub fn format_mode_tooltip(mode: ProxyMode, snapshot: &TraySnapshot) -> String {
    match (snapshot.language, mode) {
        (AppLanguage::Zh, ProxyMode::Pac) => format!(
            "按 GFWList 与用户规则分流；系统「自动代理配置」指向 http://127.0.0.1:{}/proxy.pac",
            snapshot.pac_port
        ),
        (AppLanguage::En, ProxyMode::Pac) => format!(
            "Route by GFWList & user rules; macOS Auto Proxy points to http://127.0.0.1:{}/proxy.pac",
            snapshot.pac_port
        ),
        (AppLanguage::Zh, ProxyMode::Global) => format!(
            "所有 HTTP/HTTPS 流量均走代理；系统网页代理指向 {}",
            format_host_port(
                effective_connect_host(&snapshot.http_listen_addr),
                snapshot.http_port
            )
        ),
        (AppLanguage::En, ProxyMode::Global) => format!(
            "Route all HTTP/HTTPS traffic via proxy; macOS Web Proxy points to {}",
            format_host_port(
                effective_connect_host(&snapshot.http_listen_addr),
                snapshot.http_port
            )
        ),
        (AppLanguage::Zh, ProxyMode::Manual) => format!(
            "不修改系统代理，仅开启本地 HTTP 代理端口 {}",
            format_host_port(&snapshot.http_listen_addr, snapshot.http_port)
        ),
        (AppLanguage::En, ProxyMode::Manual) => format!(
            "Do not change macOS system proxy; only listen on {}",
            format_host_port(&snapshot.http_listen_addr, snapshot.http_port)
        ),
    }
}

pub fn format_server_menu_title(snapshot: &TraySnapshot) -> String {
    let prefix = match snapshot.language {
        AppLanguage::Zh => "服务器",
        AppLanguage::En => "Servers",
    };
    let none_label = match snapshot.language {
        AppLanguage::Zh => "未选择",
        AppLanguage::En => "None",
    };
    match snapshot.selected_server_label.as_deref() {
        Some(name) if !name.trim().is_empty() => format!("{prefix} — {}", name.trim()),
        _ => format!("{prefix} — {none_label}"),
    }
}

pub fn format_transparent_badge(snapshot: &TraySnapshot) -> &'static str {
    match snapshot.language {
        AppLanguage::Zh => {
            if !snapshot.transparent_enabled {
                return match snapshot.transparent_status {
                    TransparentStatus::NeedsApproval => "待批准",
                    _ => "已关闭",
                };
            }
            match snapshot.transparent_status {
                TransparentStatus::Running => "运行中",
                TransparentStatus::Starting => "启动中",
                TransparentStatus::NeedsApproval => "待批准",
                TransparentStatus::NotInApplications => "需移至 /Applications",
                TransparentStatus::Error(_) => "异常",
                TransparentStatus::Stopped | TransparentStatus::NotInstalled => {
                    if snapshot.enabled {
                        "未运行"
                    } else {
                        "待开启代理"
                    }
                }
            }
        }
        AppLanguage::En => {
            if !snapshot.transparent_enabled {
                return match snapshot.transparent_status {
                    TransparentStatus::NeedsApproval => "Needs Approval",
                    _ => "Off",
                };
            }
            match snapshot.transparent_status {
                TransparentStatus::Running => "Running",
                TransparentStatus::Starting => "Starting",
                TransparentStatus::NeedsApproval => "Needs Approval",
                TransparentStatus::NotInApplications => "Move to /Applications",
                TransparentStatus::Error(_) => "Error",
                TransparentStatus::Stopped | TransparentStatus::NotInstalled => {
                    if snapshot.enabled {
                        "Stopped"
                    } else {
                        "Waiting for Proxy"
                    }
                }
            }
        }
    }
}

pub fn format_proxy_mode_badge(snapshot: &TraySnapshot) -> &'static str {
    let sys = snapshot.system_proxy_enabled && snapshot.mode != ProxyMode::Manual;
    let tp = snapshot.transparent_enabled;
    match (snapshot.language, sys, tp) {
        (AppLanguage::Zh, true, true) => "双开",
        (AppLanguage::Zh, true, false) => "系统代理",
        (AppLanguage::Zh, false, true) => "透明代理",
        (AppLanguage::Zh, false, false) => "仅本地",
        (AppLanguage::En, true, true) => "Both",
        (AppLanguage::En, true, false) => "System",
        (AppLanguage::En, false, true) => "Transparent",
        (AppLanguage::En, false, false) => "Local",
    }
}

pub fn format_system_proxy_badge(snapshot: &TraySnapshot) -> &'static str {
    let active = snapshot.system_proxy_enabled && snapshot.mode != ProxyMode::Manual;
    match snapshot.language {
        AppLanguage::Zh => {
            if !active {
                return "已关闭";
            }
            if !snapshot.enabled {
                return "待开启代理";
            }
            if snapshot.helper_needs_approval {
                return "待批准";
            }
            match snapshot.mode {
                ProxyMode::Pac => "PAC 已应用",
                ProxyMode::Global => "全局已应用",
                ProxyMode::Manual => "已关闭",
            }
        }
        AppLanguage::En => {
            if !active {
                return "Off";
            }
            if !snapshot.enabled {
                return "Waiting for Proxy";
            }
            if snapshot.helper_needs_approval {
                return "Needs Approval";
            }
            match snapshot.mode {
                ProxyMode::Pac => "PAC Active",
                ProxyMode::Global => "Global Active",
                ProxyMode::Manual => "Off",
            }
        }
    }
}
