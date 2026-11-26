use std::cell::RefCell;

use async_channel::Sender;
use objc2::rc::Retained;
use objc2::{
    AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSColor, NSControlStateValueOff, NSControlStateValueOn, NSFont, NSFontAttributeName,
    NSForegroundColorAttributeName, NSMenu, NSMenuDelegate, NSMenuItem, NSStatusBar, NSStatusItem,
    NSVariableStatusItemLength,
};
use objc2_foundation::{
    NSAttributedString, NSAttributedStringKey, NSDictionary, NSMutableAttributedString, NSObject,
    NSObjectProtocol, NSString,
};

use crate::config::ProxyMode;
use crate::tray::icon::{paper_plane_icon, traffic_panel_symbol};
use crate::tray::model::{TrayEvent, TraySnapshot, format_server_menu_title, format_status_title};

pub type WillOpenSnapshotFn = Box<dyn Fn() -> TraySnapshot>;

struct DelegateIvars {
    mtm: MainThreadMarker,
    sender: Sender<TrayEvent>,
    on_will_open: WillOpenSnapshotFn,
    status_item: Retained<NSStatusItem>,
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
            // Rebuild synchronously on the main thread before macOS displays the menu.
            let snapshot = (self.ivars().on_will_open)();
            self.rebuild_ui(menu, &snapshot);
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
            let icon = paper_plane_icon(snapshot.enabled);
            button.setImage(Some(&icon));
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

        let status_label = if snapshot.enabled {
            "ProxyTap: 已开启"
        } else {
            "ProxyTap: 已关闭"
        };
        menu.addItem(&self.disabled_item(status_label));

        let toggle_label = if snapshot.enabled {
            "关闭 ProxyTap"
        } else {
            "开启 ProxyTap"
        };
        menu.addItem(&self.action_item(toggle_label, TrayEvent::ToggleEnabled, false));

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        menu.addItem(&self.action_item(
            "PAC 自动模式",
            TrayEvent::SetMode(ProxyMode::Pac),
            snapshot.mode == ProxyMode::Pac,
        ));
        menu.addItem(&self.action_item(
            "全局模式",
            TrayEvent::SetMode(ProxyMode::Global),
            snapshot.mode == ProxyMode::Global,
        ));
        menu.addItem(&self.action_item(
            "手动模式",
            TrayEvent::SetMode(ProxyMode::Manual),
            snapshot.mode == ProxyMode::Manual,
        ));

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
        pac_menu.addItem(&self.action_item("从 GFWList 更新 PAC", TrayEvent::UpdateGfwlist, false));
        pac_menu.addItem(&self.action_item("编辑 PAC 用户规则…", TrayEvent::OpenPacRules, false));
        menu.addItem(&self.submenu_item("PAC", &pac_menu));

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        let traffic = self.action_item("流量面板…", TrayEvent::OpenTrafficPanel, false);
        let traffic_attr = build_traffic_panel_title();
        traffic.setAttributedTitle(Some(&traffic_attr));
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

fn build_traffic_panel_title() -> Retained<NSAttributedString> {
    let result = NSMutableAttributedString::new();

    let bold_font = NSFont::boldSystemFontOfSize(13.0);
    let main_attrs: Retained<NSDictionary<NSAttributedStringKey, objc2::runtime::AnyObject>> =
        unsafe { NSDictionary::from_slices(&[NSFontAttributeName], &[bold_font.as_ref()]) };
    let main_part = unsafe {
        NSAttributedString::initWithString_attributes(
            NSAttributedString::alloc(),
            &NSString::from_str("流量面板…"),
            Some(&main_attrs),
        )
    };
    result.appendAttributedString(&main_part);

    let badge_font = NSFont::systemFontOfSize(11.0);
    let muted_color = NSColor::secondaryLabelColor();
    let badge_attrs: Retained<NSDictionary<NSAttributedStringKey, objc2::runtime::AnyObject>> = unsafe {
        NSDictionary::from_slices(
            &[NSFontAttributeName, NSForegroundColorAttributeName],
            &[badge_font.as_ref(), muted_color.as_ref()],
        )
    };
    let badge_part = unsafe {
        NSAttributedString::initWithString_attributes(
            NSAttributedString::alloc(),
            &NSString::from_str("   即将推出"),
            Some(&badge_attrs),
        )
    };
    result.appendAttributedString(&badge_part);

    result.into_super()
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
