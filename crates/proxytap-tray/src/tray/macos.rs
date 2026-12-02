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

use crate::config::{AppLanguage, ProxyMode};
use crate::tray::icon::{
    mitm_symbol, paper_plane_icon, power_symbol, proxy_mode_symbol, system_proxy_symbol,
    traffic_panel_symbol, transparent_proxy_symbol,
};
use crate::tray::model::{
    TrayEvent, TraySnapshot, format_mode_tooltip, format_proxy_mode_badge,
    format_server_menu_title, format_status_title, format_system_proxy_badge, format_toggle_button,
    format_transparent_badge,
};

pub type WillOpenSnapshotFn = Box<dyn Fn() -> TraySnapshot>;

#[inline]
fn tr(lang: AppLanguage, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        AppLanguage::Zh => zh,
        AppLanguage::En => en,
    }
}

struct DelegateIvars {
    mtm: MainThreadMarker,
    sender: Sender<TrayEvent>,
    on_will_open: WillOpenSnapshotFn,
    status_item: Retained<NSStatusItem>,
    icon_enabled: Retained<NSImage>,
    icon_disabled: Retained<NSImage>,
    actions: RefCell<Vec<TrayEvent>>,
    last_snapshot: RefCell<Option<TraySnapshot>>,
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
            last_snapshot: RefCell::new(None),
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
        if self.ivars().last_snapshot.borrow().as_ref() == Some(snapshot)
            && menu.numberOfItems() > 0
        {
            return;
        }
        *self.ivars().last_snapshot.borrow_mut() = Some(snapshot.clone());

        let mtm = self.ivars().mtm;
        let lang = snapshot.language;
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
            let warning_label = tr(
                lang,
                "⚠ 系统代理未生效，点此批准",
                "⚠ System Proxy Inactive — Click to Approve",
            );
            let item = self.action_item(warning_label, TrayEvent::OpenApprovalSettings, false);
            let attr = build_warning_title(warning_label);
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
            tr(
                lang,
                "ProxyTap 正在运行，点击关闭并恢复系统代理",
                "ProxyTap is running. Click to turn off and restore system proxy.",
            )
        } else {
            tr(
                lang,
                "当前已关闭，点击开启 ProxyTap 本地代理服务",
                "ProxyTap is off. Click to start the local proxy service.",
            )
        };
        toggle.setToolTip(Some(&NSString::from_str(toggle_tip)));
        menu.addItem(&toggle);

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        for (mode, label) in [
            (ProxyMode::Pac, tr(lang, "PAC 自动模式", "PAC Auto Mode")),
            (ProxyMode::Global, tr(lang, "全局模式", "Global Mode")),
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
            servers_menu.addItem(&self.disabled_item(tr(lang, "暂无服务器", "No Servers")));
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
        servers_menu.addItem(&self.action_item(
            tr(lang, "服务器设置…", "Server Settings…"),
            TrayEvent::OpenServers,
            false,
        ));
        servers_menu.addItem(&self.action_item(
            tr(
                lang,
                "从剪贴板导入 ss:// 链接",
                "Import ss:// URL from Clipboard",
            ),
            TrayEvent::ImportFromClipboard,
            false,
        ));
        menu.addItem(&self.submenu_item(&format_server_menu_title(snapshot), &servers_menu));

        let pac_menu = NSMenu::new(mtm);
        pac_menu.setAutoenablesItems(false);
        let pac_overview = self.action_item(
            tr(lang, "查看完整 PAC 规则…", "View Effective PAC Rules…"),
            TrayEvent::OpenPacOverview,
            false,
        );
        pac_overview.setToolTip(Some(&NSString::from_str(tr(
            lang,
            "查看 GFWList 与用户规则合并后的整体生效规则及生成的 proxy.pac",
            "Inspect merged GFWList + user rules and the generated proxy.pac script",
        ))));
        pac_menu.addItem(&pac_overview);
        pac_menu.addItem(&self.action_item(
            tr(lang, "编辑 PAC 用户规则…", "Edit PAC User Rules…"),
            TrayEvent::OpenPacRules,
            false,
        ));
        pac_menu.addItem(&NSMenuItem::separatorItem(mtm));
        pac_menu.addItem(&self.action_item(
            tr(lang, "从 GFWList 更新 PAC", "Update PAC from GFWList"),
            TrayEvent::UpdateGfwlist,
            false,
        ));
        menu.addItem(&self.submenu_item("PAC", &pac_menu));

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        // Proxy Mode submenu: two independent, non-mutually-exclusive toggles (System Proxy & Transparent Proxy).
        let proxy_mode_menu = NSMenu::new(mtm);
        proxy_mode_menu.setAutoenablesItems(false);

        let sys_title = tr(lang, "系统代理", "System Proxy");
        let sys_checked = snapshot.system_proxy_enabled && snapshot.mode != ProxyMode::Manual;
        let sys_item = self.action_item(sys_title, TrayEvent::ToggleSystemProxy, sys_checked);
        apply_badge_or_suffix(
            &sys_item,
            sys_title,
            format_system_proxy_badge(snapshot),
            false,
        );
        sys_item.setToolTip(Some(&NSString::from_str(tr(
            lang,
            "将当前分流模式（PAC / 全局）写入 macOS 系统代理；关闭后不修改系统代理，仅运行本地端口",
            "Apply current routing mode (PAC / Global) to macOS System Proxy; turn off to keep only the local port",
        ))));
        if let Some(symbol) = system_proxy_symbol() {
            sys_item.setImage(Some(&symbol));
        }
        proxy_mode_menu.addItem(&sys_item);

        let tp_title = tr(lang, "透明代理", "Transparent Proxy");
        let tp_checked = snapshot.transparent_enabled
            && !matches!(
                snapshot.transparent_status,
                proxytap_transparent::TransparentStatus::NeedsApproval
                    | proxytap_transparent::TransparentStatus::NotInApplications
                    | proxytap_transparent::TransparentStatus::NotInstalled
                    | proxytap_transparent::TransparentStatus::Error(_)
            );
        let transparent = self.action_item(tp_title, TrayEvent::ToggleTransparentProxy, tp_checked);
        apply_badge_or_suffix(
            &transparent,
            tp_title,
            format_transparent_badge(snapshot),
            false,
        );
        transparent.setToolTip(Some(&NSString::from_str(tr(
            lang,
            "基于 macOS NETransparentProxyProvider 拦截出站 TCP 并按规则转发；可与系统代理同时开启",
            "Intercept outbound TCP via macOS NETransparentProxyProvider; can coexist with System Proxy",
        ))));
        if let Some(symbol) = transparent_proxy_symbol() {
            transparent.setImage(Some(&symbol));
        }
        proxy_mode_menu.addItem(&transparent);

        let proxy_mode_title = tr(lang, "代理模式", "Proxy Mode");
        let proxy_mode_item = self.submenu_item(proxy_mode_title, &proxy_mode_menu);
        apply_badge_or_suffix(
            &proxy_mode_item,
            proxy_mode_title,
            format_proxy_mode_badge(snapshot),
            false,
        );
        proxy_mode_item.setToolTip(Some(&NSString::from_str(tr(
            lang,
            "独立控制系统代理与透明代理（可双开、单开，或全关仅运行本地代理端口）",
            "Independently toggle System Proxy and Transparent Proxy (both, either, or local-only)",
        ))));
        if let Some(symbol) = proxy_mode_symbol() {
            proxy_mode_item.setImage(Some(&symbol));
        }
        menu.addItem(&proxy_mode_item);

        let mitm_title = tr(lang, "中间人解密", "MITM Decryption");
        let mitm_item = self.action_item(mitm_title, TrayEvent::ToggleMitm, snapshot.mitm_enabled);
        let mitm_badge = if snapshot.mitm_enabled {
            tr(lang, "已开启", "On")
        } else {
            tr(lang, "已关闭", "Off")
        };
        apply_badge_or_suffix(&mitm_item, mitm_title, mitm_badge, false);
        mitm_item.setToolTip(Some(&NSString::from_str(tr(
            lang,
            "开启或关闭 HTTPS 中间人解密（需先在偏好设置中安装并信任根证书）",
            "Toggle HTTPS MITM decryption (requires installing & trusting the Root CA in Preferences)",
        ))));
        if let Some(symbol) = mitm_symbol() {
            mitm_item.setImage(Some(&symbol));
        }
        menu.addItem(&mitm_item);

        let traffic_title = tr(lang, "流量看板…", "Traffic Dashboard…");
        let traffic = self.action_item(traffic_title, TrayEvent::OpenTrafficPanel, false);
        traffic.setToolTip(Some(&NSString::from_str(tr(
            lang,
            "实时 TCP 连接分组与 HTTP / SSE / WebSocket 流量看板",
            "Live TCP connection groups and HTTP / SSE / WebSocket traffic inspector",
        ))));
        if let Some(symbol) = traffic_panel_symbol() {
            traffic.setImage(Some(&symbol));
        }
        menu.addItem(&traffic);

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        menu.addItem(&self.action_item(
            tr(lang, "复制终端代理命令", "Copy Terminal Proxy Command"),
            TrayEvent::CopyShellCommand,
            false,
        ));

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        menu.addItem(&self.action_item(
            tr(lang, "偏好设置…", "Preferences…"),
            TrayEvent::OpenPreferences,
            false,
        ));
        menu.addItem(&self.action_item(
            tr(lang, "显示日志…", "Show Logs…"),
            TrayEvent::OpenLogs,
            false,
        ));

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        menu.addItem(&self.action_item(
            tr(lang, "关于 ProxyTap", "About ProxyTap"),
            TrayEvent::OpenAbout,
            false,
        ));
        menu.addItem(&self.action_item(tr(lang, "退出", "Quit"), TrayEvent::Quit, false));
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
