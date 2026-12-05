use proxytap_core::pac::effective_connect_host;
use proxytap_i18n::{t, tf};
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
    let mode_text = match snapshot.mode {
        ProxyMode::Pac | ProxyMode::Manual => "PAC",
        ProxyMode::Global => t!(snapshot.language, "tray.status.global"),
    };
    let uses_sysproxy = snapshot.system_proxy_enabled && snapshot.mode != ProxyMode::Manual;
    if uses_sysproxy && snapshot.helper_needs_approval {
        format!("{mode_text} !")
    } else {
        mode_text.to_string()
    }
}

pub fn format_toggle_button(snapshot: &TraySnapshot) -> (&'static str, &'static str) {
    let lang = snapshot.language;
    if snapshot.enabled {
        (t!(lang, "tray.toggle.turn_off"), t!(lang, "common.running"))
    } else {
        (t!(lang, "tray.toggle.turn_on"), t!(lang, "common.off"))
    }
}

pub fn format_mode_tooltip(mode: ProxyMode, snapshot: &TraySnapshot) -> String {
    let lang = snapshot.language;
    match mode {
        ProxyMode::Pac => tf!(
            lang,
            "tray.mode.tooltip_pac",
            addr = format_host_port(
                effective_connect_host(&snapshot.http_listen_addr),
                snapshot.http_port
            )
        ),
        ProxyMode::Global => tf!(
            lang,
            "tray.mode.tooltip_global",
            addr = format_host_port(
                effective_connect_host(&snapshot.http_listen_addr),
                snapshot.http_port
            )
        ),
        ProxyMode::Manual => tf!(
            lang,
            "tray.mode.tooltip_manual",
            addr = format_host_port(&snapshot.http_listen_addr, snapshot.http_port)
        ),
    }
}

pub fn format_server_menu_title(snapshot: &TraySnapshot) -> String {
    let lang = snapshot.language;
    let name = match snapshot.selected_server_label.as_deref() {
        Some(name) if !name.trim().is_empty() => name.trim(),
        _ => t!(lang, "common.none"),
    };
    tf!(lang, "tray.servers.menu_title", name = name)
}

pub fn format_transparent_badge(snapshot: &TraySnapshot) -> &'static str {
    let lang = snapshot.language;
    if !snapshot.transparent_enabled {
        return match snapshot.transparent_status {
            TransparentStatus::NeedsApproval => t!(lang, "tray.badge.needs_approval"),
            _ => t!(lang, "common.off"),
        };
    }
    match snapshot.transparent_status {
        TransparentStatus::Running => t!(lang, "common.running"),
        TransparentStatus::Starting => t!(lang, "common.starting"),
        TransparentStatus::NeedsApproval => t!(lang, "tray.badge.needs_approval"),
        TransparentStatus::NotInApplications => t!(lang, "tray.badge.move_to_applications"),
        TransparentStatus::Error(_) => t!(lang, "common.error"),
        TransparentStatus::Stopped | TransparentStatus::NotInstalled => {
            if snapshot.enabled {
                t!(lang, "common.stopped")
            } else {
                t!(lang, "tray.badge.waiting_for_proxy")
            }
        }
    }
}

pub fn format_proxy_mode_badge(snapshot: &TraySnapshot) -> &'static str {
    let lang = snapshot.language;
    let sys = snapshot.system_proxy_enabled && snapshot.mode != ProxyMode::Manual;
    let tp = snapshot.transparent_enabled;
    match (sys, tp) {
        (true, true) => t!(lang, "tray.proxy_mode.badge_both"),
        (true, false) => t!(lang, "tray.proxy_mode.badge_system"),
        (false, true) => t!(lang, "tray.proxy_mode.badge_transparent"),
        (false, false) => t!(lang, "tray.proxy_mode.badge_local"),
    }
}

pub fn format_system_proxy_badge(snapshot: &TraySnapshot) -> &'static str {
    let lang = snapshot.language;
    let active = snapshot.system_proxy_enabled && snapshot.mode != ProxyMode::Manual;
    if !active {
        return t!(lang, "common.off");
    }
    if !snapshot.enabled {
        return t!(lang, "tray.badge.waiting_for_proxy");
    }
    if snapshot.helper_needs_approval {
        return t!(lang, "tray.badge.needs_approval");
    }
    match snapshot.mode {
        ProxyMode::Pac => t!(lang, "tray.system_proxy.badge_pac_active"),
        ProxyMode::Global => t!(lang, "tray.system_proxy.badge_global_active"),
        ProxyMode::Manual => t!(lang, "common.off"),
    }
}
