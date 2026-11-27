use std::cell::RefCell;

use async_channel::Sender;
use objc2::rc::Retained;
use objc2::{
    AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSColor, NSControlStateValueOff, NSControlStateValueOn, NSFont, NSFontAttributeName,
    NSForegroundColorAttributeName, NSImage, NSMenu, NSMenuDelegate, NSMenuItem, NSMenuItemBadge,
    NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{
    NSAttributedString, NSAttributedStringKey, NSDictionary, NSObject, NSObjectProtocol, NSString,
};

use crate::config::ProxyMode;
use crate::tray::icon::{paper_plane_icon, power_symbol, traffic_panel_symbol};
use crate::tray::model::{
    TrayEvent, TraySnapshot, format_mode_tooltip, format_server_menu_title, format_status_title,
    format_toggle_button,
};

pub type WillOpenSnapshotFn = Box<dyn Fn() -> TraySnapshot>;

struct DelegateIvars {
    mtm: MainThreadMarker,
    sender: Sender<TrayEvent>,
    on_will_open: WillOpenSnapshotFn,
    status_item: Retained<NSStatusItem>,
    icon_enabled: Retained<NSImage>,
    icon_disabled: Retained<NSImage>,
    actions: RefCell<Vec<TrayEvent>>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = DelegateIvars]
    struct TrayMenuDelegate;

    unsafe impl NSObjectProtocol for TrayMenuDelegate {}

    unsafe impl NSMenuDelegate for TrayMenuDelegate {
        #[unsafe(method(menuWillOpen:))]
        fn menu_will_open(&self, menu: &NSMenu) {
            // Rebuild synchronously from in-memory snapshot (zero I/O or IPC on main thread),
            // then trigger an asynchronous helper status check.
            let snapshot = (self.ivars().on_will_open)();
            self.rebuild_ui(menu, &snapshot);
            let _ = self.ivars().sender.try_send(TrayEvent::MenuOpened);
        }
    }

    impl TrayMenuDelegate {
        #[unsafe(method(handleMenuItem:))]
        fn handle_menu_item(&self, sender: &NSMenuItem) {
            let tag = sender.tag();
            if tag < 0 {
                return;
            }
            let idx = tag as usize;
            if let Some(event) = self.ivars().actions.borrow().get(idx).cloned() {
                let _ = self.ivars().sender.try_send(event);
            }
        }
    }
);

impl TrayMenuDelegate {
    fn new(
        mtm: MainThreadMarker,
        sender: Sender<TrayEvent>,
        on_will_open: WillOpenSnapshotFn,
        status_item: Retained<NSStatusItem>,
    ) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(DelegateIvars {
            mtm,
            sender,
            on_will_open,
            status_item,
            icon_enabled: paper_plane_icon(true),
            icon_disabled: paper_plane_icon(false),
            actions: RefCell::new(Vec::new()),
        });
        unsafe { msg_send![super(this), init] }
    }

    fn reset_actions(&self) {
        self.ivars().actions.borrow_mut().clear();
    }

    fn register_action(&self, event: TrayEvent) -> isize {
        let mut actions = self.ivars().actions.borrow_mut();
        let idx = actions.len();
        actions.push(event);
        idx as isize
    }

    fn rebuild_ui(&self, menu: &NSMenu, snapshot: &TraySnapshot) {
        let mtm = self.ivars().mtm;
        if let Some(button) = self.ivars().status_item.button(mtm) {
            let icon = if snapshot.enabled {
                &self.ivars().icon_enabled
            } else {
                &self.ivars().icon_disabled
            };
            button.setImage(Some(icon));
            let title = format_status_title(snapshot);
            let padded = if title.is_empty() {
                String::new()
            } else {
                format!(" {title}")
            };
            let ns_title = NSString::from_str(&padded);
            button.setTitle(&ns_title);
        }

        menu.removeAllItems();
        self.reset_actions();

        if snapshot.helper_needs_approval {
            let item = self.action_item(
                "⚠ 系统代理未生效，点此批准",
                TrayEvent::OpenApprovalSettings,
                false,
            );
            let attr = build_warning_title("⚠ 系统代理未生效，点此批准");
            item.setAttributedTitle(Some(&attr));
            menu.addItem(&item);
            menu.addItem(&NSMenuItem::separatorItem(mtm));
        }

        // Single merged status + toggle button with native state badge (macOS 14+, fallback on 13).
        let (toggle_title, state_badge) = format_toggle_button(snapshot);
        let toggle = self.action_item(toggle_title, TrayEvent::ToggleEnabled, false);
        apply_badge_or_suffix(&toggle, toggle_title, state_badge, false);
        if let Some(sym) = power_symbol(snapshot.enabled) {
            toggle.setImage(Some(&sym));
        }
        let toggle_tip = if snapshot.enabled {
            "ProxyTap 正在运行，点击关闭并恢复系统代理"
        } else {
            "当前已关闭，点击开启 ProxyTap 本地代理服务"
        };
        toggle.setToolTip(Some(&NSString::from_str(toggle_tip)));
        menu.addItem(&toggle);

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        for (mode, label) in [
            (ProxyMode::Pac, "PAC 自动模式"),
            (ProxyMode::Global, "全局模式"),
            (ProxyMode::Manual, "手动模式"),
        ] {
            let item = self.action_item(label, TrayEvent::SetMode(mode), snapshot.mode == mode);
            let tip = format_mode_tooltip(mode, snapshot);
            item.setToolTip(Some(&NSString::from_str(&tip)));
            menu.addItem(&item);
        }

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        let servers_menu = NSMenu::new(mtm);
        servers_menu.setAutoenablesItems(false);
        if snapshot.servers.is_empty() {
            servers_menu.addItem(&self.disabled_item("暂无服务器"));
        } else {
            for srv in &snapshot.servers {
                servers_menu.addItem(&self.action_item(
                    &srv.label,
                    TrayEvent::SelectServer(srv.id.clone()),
                    srv.selected,
                ));
            }
        }
        servers_menu.addItem(&NSMenuItem::separatorItem(mtm));
        servers_menu.addItem(&self.action_item("服务器设置…", TrayEvent::OpenServers, false));
        servers_menu.addItem(&self.action_item(
            "从剪贴板导入 ss:// 链接",
            TrayEvent::ImportFromClipboard,
            false,
        ));
        menu.addItem(&self.submenu_item(&format_server_menu_title(snapshot), &servers_menu));

        let pac_menu = NSMenu::new(mtm);
        pac_menu.setAutoenablesItems(false);
        let pac_overview =
            self.action_item("查看完整 PAC 规则…", TrayEvent::OpenPacOverview, false);
        pac_overview.setToolTip(Some(&NSString::from_str(
            "查看 GFWList 与用户规则合并后的整体生效规则及生成的 proxy.pac",
        )));
        pac_menu.addItem(&pac_overview);
        pac_menu.addItem(&self.action_item("编辑 PAC 用户规则…", TrayEvent::OpenPacRules, false));
        pac_menu.addItem(&NSMenuItem::separatorItem(mtm));
        pac_menu.addItem(&self.action_item("从 GFWList 更新 PAC", TrayEvent::UpdateGfwlist, false));
        menu.addItem(&self.submenu_item("PAC", &pac_menu));

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        let traffic = self.action_item("流量面板…", TrayEvent::OpenTrafficPanel, false);
        apply_badge_or_suffix(&traffic, "流量面板…", "即将推出", true);
        if let Some(symbol) = traffic_panel_symbol() {
            traffic.setImage(Some(&symbol));
        }
        menu.addItem(&traffic);

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        menu.addItem(&self.action_item("复制终端代理命令", TrayEvent::CopyShellCommand, false));

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        menu.addItem(&self.action_item("偏好设置…", TrayEvent::OpenPreferences, false));
        menu.addItem(&self.action_item("显示日志…", TrayEvent::OpenLogs, false));

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        menu.addItem(&self.action_item("关于 ProxyTap", TrayEvent::OpenAbout, false));
        menu.addItem(&self.action_item("退出", TrayEvent::Quit, false));
    }

    fn action_item(&self, title: &str, event: TrayEvent, checked: bool) -> Retained<NSMenuItem> {
        let mtm = self.ivars().mtm;
        let tag = self.register_action(event);
        let ns_title = NSString::from_str(title);
        let empty = NSString::from_str("");
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc::<NSMenuItem>(),
                &ns_title,
                Some(sel!(handleMenuItem:)),
                &empty,
            )
        };
        unsafe {
            item.setTarget(Some(self));
        }
        item.setTag(tag);
        item.setEnabled(true);
        item.setState(if checked {
            NSControlStateValueOn
        } else {
            NSControlStateValueOff
        });
        item
    }

    fn disabled_item(&self, title: &str) -> Retained<NSMenuItem> {
        let mtm = self.ivars().mtm;
        let ns_title = NSString::from_str(title);
        let empty = NSString::from_str("");
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc::<NSMenuItem>(),
                &ns_title,
                None,
                &empty,
            )
        };
        item.setEnabled(false);
        item
    }

    fn submenu_item(&self, title: &str, submenu: &NSMenu) -> Retained<NSMenuItem> {
        let mtm = self.ivars().mtm;
        let ns_title = NSString::from_str(title);
        let empty = NSString::from_str("");
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc::<NSMenuItem>(),
                &ns_title,
                None,
                &empty,
            )
        };
        item.setEnabled(true);
        item.setSubmenu(Some(submenu));
        item
    }
}

pub struct TrayController {
    menu: Retained<NSMenu>,
    delegate: Retained<TrayMenuDelegate>,
}

impl TrayController {
    pub fn new(
        initial: &TraySnapshot,
        sender: Sender<TrayEvent>,
        on_will_open: WillOpenSnapshotFn,
    ) -> Self {
        let mtm = MainThreadMarker::new().expect("TrayController must be created on main thread");
        let status_bar = NSStatusBar::systemStatusBar();
        let status_item = status_bar.statusItemWithLength(NSVariableStatusItemLength);
        let menu = NSMenu::new(mtm);
        menu.setAutoenablesItems(false);
        let delegate = TrayMenuDelegate::new(mtm, sender, on_will_open, status_item.clone());
        menu.setDelegate(Some(objc2::runtime::ProtocolObject::from_ref(&*delegate)));
        status_item.setMenu(Some(&menu));

        let mut controller = Self { menu, delegate };
        controller.update(initial);
        controller
    }

    pub fn update(&mut self, snapshot: &TraySnapshot) {
        self.delegate.rebuild_ui(&self.menu, snapshot);
    }
}

fn apply_badge_or_suffix(item: &NSMenuItem, title: &str, badge_text: &str, bold_title: bool) {
    let supports_badge = item.respondsToSelector(sel!(setBadge:));
    if supports_badge {
        if bold_title {
            let attr = build_bold_title(title);
            item.setAttributedTitle(Some(&attr));
        }
        let ns_text = NSString::from_str(badge_text);
        let badge = NSMenuItemBadge::initWithString(NSMenuItemBadge::alloc(), &ns_text);
        item.setBadge(Some(&badge));
    } else {
        let fallback = format!("{title}   {badge_text}");
        if bold_title {
            let attr = build_bold_title(&fallback);
            item.setAttributedTitle(Some(&attr));
        } else {
            item.setTitle(&NSString::from_str(&fallback));
        }
    }
}

fn build_bold_title(text: &str) -> Retained<NSAttributedString> {
    let bold_font = NSFont::boldSystemFontOfSize(13.0);
    let attrs: Retained<NSDictionary<NSAttributedStringKey, objc2::runtime::AnyObject>> =
        unsafe { NSDictionary::from_slices(&[NSFontAttributeName], &[bold_font.as_ref()]) };
    unsafe {
        NSAttributedString::initWithString_attributes(
            NSAttributedString::alloc(),
            &NSString::from_str(text),
            Some(&attrs),
        )
    }
}

fn build_warning_title(text: &str) -> Retained<NSAttributedString> {
    let font = NSFont::boldSystemFontOfSize(13.0);
    let color = NSColor::systemOrangeColor();
    let attrs: Retained<NSDictionary<NSAttributedStringKey, objc2::runtime::AnyObject>> = unsafe {
        NSDictionary::from_slices(
            &[NSFontAttributeName, NSForegroundColorAttributeName],
            &[font.as_ref(), color.as_ref()],
        )
    };
    unsafe {
        NSAttributedString::initWithString_attributes(
            NSAttributedString::alloc(),
            &NSString::from_str(text),
            Some(&attrs),
        )
    }
}
