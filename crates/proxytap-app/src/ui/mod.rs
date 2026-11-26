pub mod about_view;
pub mod logs_view;
pub mod main_window;
pub mod pac_rules_view;
pub mod prefs_view;
pub mod servers_view;
pub mod traffic_view;

use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::App;
use proxytap_core::LocalProxyEngine;
use proxytap_tray::{RealSysProxyBackend, TrayAppController};

pub type SharedController = Arc<TrayAppController<LocalProxyEngine, RealSysProxyBackend>>;
pub type NoticeCallback = Rc<dyn Fn(Option<String>, bool, &mut App)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Traffic,
    Servers,
    PacRules,
    Logs,
    Preferences,
    About,
}

impl Page {
    pub const SIDEBAR_PAGES: &'static [Page] = &[
        Page::Traffic,
        Page::Servers,
        Page::PacRules,
        Page::Logs,
        Page::Preferences,
    ];

    pub const fn title(&self) -> &'static str {
        match self {
            Page::Traffic => "流量面板",
            Page::Servers => "服务器设置",
            Page::PacRules => "PAC 用户规则",
            Page::Logs => "日志",
            Page::Preferences => "偏好设置",
            Page::About => "关于 ProxyTap",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Banner {
    pub text: String,
    pub is_error: bool,
}
