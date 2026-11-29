pub mod about_view;
pub mod alert_view;
pub mod i18n;
pub mod logs_view;
pub mod pac_rules_view;
pub mod prefs_mitm;
pub mod prefs_transparent;
pub mod prefs_view;
mod selectable_text;
pub mod servers_view;
pub mod tag_input;
pub mod theme;
mod traffic_tables;
pub mod traffic_view;
pub mod window_shell;

use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::{App, Pixels, Size, px, size};
use proxytap_core::LocalProxyEngine;
use proxytap_transparent::RealTransparentProxyBackend;
use proxytap_tray::{AppLanguage, RealSysProxyBackend, TrayAppController};

use self::i18n::tr;

pub type SharedController =
    Arc<TrayAppController<LocalProxyEngine, RealSysProxyBackend, RealTransparentProxyBackend>>;
pub type NoticeCallback = Rc<dyn Fn(Option<String>, bool, &mut App)>;
pub type ToggleMitmCallback = Rc<dyn Fn(&mut App)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowId {
    Servers,
    Preferences,
    Pac,
    Logs,
    Traffic,
    About,
    Alert,
}

impl WindowId {
    pub const fn title(self, lang: AppLanguage) -> &'static str {
        match self {
            WindowId::Servers => tr(lang, "服务器设置", "Server Settings"),
            WindowId::Preferences => tr(lang, "偏好设置", "Preferences"),
            WindowId::Pac => tr(lang, "PAC 规则", "PAC Rules"),
            WindowId::Logs => tr(lang, "日志", "Logs"),
            WindowId::Traffic => tr(lang, "流量看板", "Traffic Dashboard"),
            WindowId::About => tr(lang, "关于 ProxyTap", "About ProxyTap"),
            WindowId::Alert => tr(lang, "提示", "Notice"),
        }
    }

    pub fn default_size(self) -> Size<Pixels> {
        match self {
            WindowId::Servers => size(px(740.), px(450.)),
            WindowId::Preferences => size(px(1000.), px(680.)),
            WindowId::Pac => size(px(860.), px(560.)),
            WindowId::Logs => size(px(980.), px(540.)),
            WindowId::Traffic => size(px(1200.), px(760.)),
            WindowId::About => size(px(440.), px(310.)),
            WindowId::Alert => size(px(530.), px(380.)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Banner {
    pub text: String,
    pub is_error: bool,
}
