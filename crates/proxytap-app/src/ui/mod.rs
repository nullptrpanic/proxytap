pub mod about_view;
pub mod logs_view;
pub mod pac_rules_view;
pub mod prefs_view;
pub mod servers_view;
pub mod theme;
pub mod traffic_view;
pub mod window_shell;

use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::{App, Pixels, Size, px, size};
use proxytap_core::LocalProxyEngine;
use proxytap_transparent::RealTransparentProxyBackend;
use proxytap_tray::{RealSysProxyBackend, TrayAppController};

pub type SharedController =
    Arc<TrayAppController<LocalProxyEngine, RealSysProxyBackend, RealTransparentProxyBackend>>;
pub type NoticeCallback = Rc<dyn Fn(Option<String>, bool, &mut App)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowId {
    Servers,
    Preferences,
    Pac,
    Logs,
    Traffic,
    About,
}

impl WindowId {
    pub const fn title(self) -> &'static str {
        match self {
            WindowId::Servers => "服务器设置",
            WindowId::Preferences => "偏好设置",
            WindowId::Pac => "PAC 规则",
            WindowId::Logs => "日志",
            WindowId::Traffic => "流量面板",
            WindowId::About => "关于 ProxyTap",
        }
    }

    pub fn default_size(self) -> Size<Pixels> {
        match self {
            WindowId::Servers => size(px(740.), px(450.)),
            WindowId::Preferences => size(px(620.), px(380.)),
            WindowId::Pac => size(px(860.), px(560.)),
            WindowId::Logs => size(px(980.), px(540.)),
            WindowId::Traffic => size(px(840.), px(460.)),
            WindowId::About => size(px(440.), px(310.)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Banner {
    pub text: String,
    pub is_error: bool,
}
