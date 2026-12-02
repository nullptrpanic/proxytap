use std::rc::Rc;
use std::time::Duration;

use gpui_kit::component::ActiveTheme;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use crate::platform::{show_hud_toast, write_clipboard};

use super::about_view::render_about_view;
use super::alert_view::{AlertKind, AlertView};
use super::i18n::tr;
use super::logs_view::LogsView;
use super::pac_rules_view::{PacRulesView, PacTab};
use super::prefs_view::{PrefsTab, PrefsView};
use super::servers_view::ServersView;
use super::theme::sync_macos_theme;
use super::traffic_view::TrafficView;
use super::{Banner, NoticeCallback, SharedController, ToggleMitmCallback, WindowId};

/// Brings a GPUI window back to the foreground after an external macOS modal dialog
/// (`SecurityAgent` admin password prompt, `NSOpenPanel`, etc.) closes. Because ProxyTap
/// runs as `ActivationPolicy::Accessory` (no Dock icon), macOS otherwise activates the
/// previous Regular app and buries the Preferences window behind it.
pub fn restore_window_focus(window: &mut Window, cx: &mut App) {
    let handle = window.window_handle();
    bring_window_front_now(window, cx);
    cx.spawn(async move |cx| {
        cx.background_executor()
            .timer(Duration::from_millis(90))
            .await;
        cx.update(|cx| {
            let _ = handle.update(cx, |_, window, cx| {
                bring_window_front_now(window, cx);
            });
        });
    })
    .detach();
}

fn bring_window_front_now(window: &mut Window, cx: &mut App) {
    cx.activate(true);
    window.activate_window();
    #[cfg(target_os = "macos")]
    {
        if let Ok(rwh) = raw_window_handle::HasWindowHandle::window_handle(window)
            && let raw_window_handle::RawWindowHandle::AppKit(appkit) = rwh.as_raw()
        {
            unsafe {
                let ns_view: *mut objc2::runtime::AnyObject = appkit.ns_view.as_ptr().cast();
                if !ns_view.is_null() {
                    let ns_window: *mut objc2::runtime::AnyObject =
                        objc2::msg_send![ns_view, window];
                    if !ns_window.is_null() {
                        let _: () = objc2::msg_send![
                            ns_window,
                            makeKeyAndOrderFront: std::ptr::null_mut::<objc2::runtime::AnyObject>()
                        ];
                    }
                }
            }
        }
    }
}

/// Closes a GPUI window safely outside the synchronous `mouseUp:` / `performClose:` stack:
/// 1. Next runloop tick: calls `-[NSWindow orderOut:]` so the window hides instantaneously
///    and AppKit delivers `windowDidResignKey:` while GPUI still owns the window handle
///    (preventing `"handling active status change: window not found"` errors).
/// 2. 120ms later (invisible to the user): verifies the GPUI window handle is still alive and
///    invokes `-[NSWindow close]` to tear down `MacWindow` cleanly.
pub fn close_window_deferred(window: &mut Window, cx: &mut App) {
    // End any active text input / IME composition cleanly before closing.
    window.blur(cx);

    let handle = window.window_handle();
    cx.spawn(async move |cx| {
        #[cfg(target_os = "macos")]
        {
            let ns_window_addr: Option<usize> = cx.update(|cx| {
                let mut addr = None;
                let _ = handle.update(cx, |_, window, _| {
                    if let Ok(rwh) = raw_window_handle::HasWindowHandle::window_handle(window)
                        && let raw_window_handle::RawWindowHandle::AppKit(appkit) = rwh.as_raw()
                    {
                        unsafe {
                            let ns_view: *mut objc2::runtime::AnyObject =
                                appkit.ns_view.as_ptr().cast();
                            if !ns_view.is_null() {
                                let ns_window: *mut objc2::runtime::AnyObject =
                                    objc2::msg_send![ns_view, window];
                                if !ns_window.is_null() {
                                    let is_visible: bool = objc2::msg_send![ns_window, isVisible];
                                    if is_visible {
                                        let _: () = objc2::msg_send![
                                            ns_window,
                                            orderOut: std::ptr::null_mut::<objc2::runtime::AnyObject>()
                                        ];
                                        addr = Some(ns_window as usize);
                                    }
                                }
                            }
                        }
                    }
                });
                addr
            });

            if let Some(addr) = ns_window_addr {
                cx.background_executor()
                    .timer(Duration::from_millis(120))
                    .await;
                cx.update(|cx| {
                    let _ = handle.update(cx, |_, _window, _| unsafe {
                        let ns_window = addr as *mut objc2::runtime::AnyObject;
                        // Skip closing if the user re-opened and re-showed this window during the delay.
                        let is_visible: bool = objc2::msg_send![ns_window, isVisible];
                        if !is_visible {
                            let _: () = objc2::msg_send![ns_window, close];
                        }
                    });
                });
                return;
            }
        }

        cx.update(|cx| {
            let _ = handle.update(cx, |_, window, _| {
                window.remove_window();
            });
        });
    })
    .detach();
}

enum WindowContent {
    Servers(Entity<ServersView>),
    Preferences(Entity<PrefsView>),
    Pac(Entity<PacRulesView>),
    Logs(Entity<LogsView>),
    Traffic(Entity<TrafficView>),
    Alert(Entity<AlertView>),
    About,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowTarget {
    Servers,
    Preferences(PrefsTab),
    PreferencesMitmCa,
    Pac(PacTab),
    Logs,
    Traffic,
    Alert(AlertKind),
    About,
}

impl WindowTarget {
    pub const fn window_id(&self) -> WindowId {
        match self {
            WindowTarget::Servers => WindowId::Servers,
            WindowTarget::Preferences(_) | WindowTarget::PreferencesMitmCa => WindowId::Preferences,
            WindowTarget::Pac(_) => WindowId::Pac,
            WindowTarget::Logs => WindowId::Logs,
            WindowTarget::Traffic => WindowId::Traffic,
            WindowTarget::Alert(_) => WindowId::Alert,
            WindowTarget::About => WindowId::About,
        }
    }
}

pub type OpenLogsCallback = Rc<dyn Fn(&mut App)>;

pub struct WindowShell {
    win_id: WindowId,
    controller: SharedController,
    content: WindowContent,
    banner: Option<Banner>,
    _appearance_sub: Subscription,
}

impl WindowShell {
    pub fn new(
        controller: SharedController,
        target: WindowTarget,
        on_tray_sync: Rc<dyn Fn(&mut App)>,
        on_open_logs: OpenLogsCallback,
        on_toggle_mitm: ToggleMitmCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let win_id = target.window_id();
        // Intercept native macOS red-button close and Cmd+W so they go through `orderOut:`
        // before `-[NSWindow close]` tears down GPUI's window handle (avoids `window not found`).
        window.on_window_should_close(cx, |window, cx| {
            close_window_deferred(window, cx);
            false
        });
        // Sync appearance once on window open (fast atomic no-op if already matched)
        // and observe subsequent Light/Dark transitions without re-entrant refreshes.
        let init_handle = window.window_handle();
        cx.defer(move |cx| {
            let _ = init_handle.update(cx, |_, window, cx| {
                sync_macos_theme(Some(window), cx);
            });
        });
        let appearance_sub = window.observe_window_appearance(|window, cx| {
            let handle = window.window_handle();
            cx.defer(move |cx| {
                let _ = handle.update(cx, |_, window, cx| {
                    sync_macos_theme(Some(window), cx);
                });
            });
        });

        let weak_self = cx.entity().downgrade();
        let tray_sync_for_notice = Rc::clone(&on_tray_sync);
        let notice_cb: NoticeCallback = Rc::new(move |msg: Option<String>, is_error: bool, cx| {
            tray_sync_for_notice(cx);
            let _ = weak_self.update(cx, |this, cx| {
                this.banner = msg.map(|text| Banner { text, is_error });
                cx.notify();
            });
        });

        let content = match target {
            WindowTarget::Servers => WindowContent::Servers(
                cx.new(|cx| ServersView::new(controller.clone(), notice_cb, window, cx)),
            ),
            WindowTarget::Preferences(tab) => WindowContent::Preferences(
                cx.new(|cx| PrefsView::new(controller.clone(), notice_cb, tab, window, cx)),
            ),
            WindowTarget::PreferencesMitmCa => WindowContent::Preferences(cx.new(|cx| {
                let mut v =
                    PrefsView::new(controller.clone(), notice_cb, PrefsTab::Mitm, window, cx);
                v.focus_mitm_ca(window, cx);
                v
            })),
            WindowTarget::Pac(tab) => WindowContent::Pac(
                cx.new(|cx| PacRulesView::new(controller.clone(), notice_cb, tab, window, cx)),
            ),
            WindowTarget::Logs => WindowContent::Logs(
                cx.new(|cx| LogsView::new(controller.clone(), notice_cb, window, cx)),
            ),
            WindowTarget::Traffic => WindowContent::Traffic(
                cx.new(|cx| TrafficView::new(controller.clone(), on_toggle_mitm, window, cx)),
            ),
            WindowTarget::Alert(kind) => WindowContent::Alert(cx.new(|cx| {
                AlertView::new(
                    controller.clone(),
                    kind,
                    on_tray_sync,
                    on_open_logs,
                    window,
                    cx,
                )
            })),
            WindowTarget::About => WindowContent::About,
        };

        Self {
            win_id,
            controller,
            content,
            banner: None,
            _appearance_sub: appearance_sub,
        }
    }

    pub fn focus_target(
        &mut self,
        target: WindowTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.controller.config().language;
        if !matches!(target, WindowTarget::Alert(_)) {
            window.set_window_title(self.win_id.title(lang));
        }
        match (&self.content, target) {
            (WindowContent::Servers(view), _) => {
                view.update(cx, |v, cx| {
                    v.sync_from_controller_preserving_drafts(window, cx)
                });
            }
            (WindowContent::Preferences(view), WindowTarget::Preferences(tab)) => {
                view.update(cx, |v, cx| {
                    v.select_tab(tab, window, cx);
                    v.refresh_status_preserving_drafts(window, cx);
                });
            }
            (WindowContent::Preferences(view), WindowTarget::PreferencesMitmCa) => {
                view.update(cx, |v, cx| {
                    v.refresh_status_preserving_drafts(window, cx);
                    v.focus_mitm_ca(window, cx);
                });
            }
            (WindowContent::Preferences(view), _) => {
                view.update(cx, |v, cx| v.refresh_status_preserving_drafts(window, cx));
            }
            (WindowContent::Pac(view), WindowTarget::Pac(tab)) => {
                view.update(cx, |v, cx| {
                    v.sync_language(lang, cx);
                    v.select_tab(tab, cx);
                    v.reload_preserving_drafts(window, cx);
                });
            }
            (WindowContent::Pac(view), _) => {
                view.update(cx, |v, cx| {
                    v.sync_language(lang, cx);
                    v.reload_preserving_drafts(window, cx);
                });
            }
            (WindowContent::Logs(view), _) => {
                view.update(cx, |v, cx| {
                    v.sync_language(lang, cx);
                    v.refresh_if_changed_with_scroll(true, window, cx);
                });
            }
            (WindowContent::Traffic(view), _) => {
                view.update(cx, |_v, cx| cx.notify());
            }
            (WindowContent::Alert(view), WindowTarget::Alert(kind)) => {
                view.update(cx, |v, cx| v.set_kind(kind, window, cx));
            }
            (WindowContent::Alert(view), _) => {
                view.update(cx, |v, cx| v.sync_language(window, cx));
            }
            (WindowContent::About, _) => {}
        }
        cx.notify();
    }

    /// Refreshes an already-open PAC window in place (e.g. after background GFWList update)
    /// without switching the active tab or discarding unsaved User Rules edits.
    pub fn refresh_pac_in_place(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let WindowContent::Pac(view) = &self.content {
            let lang = self.controller.config().language;
            view.update(cx, |v, cx| {
                v.sync_language(lang, cx);
                v.reload_preserving_drafts(window, cx);
            });
            cx.notify();
        }
    }

    pub fn sync_language(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let lang = self.controller.config().language;
        if !matches!(self.content, WindowContent::Alert(_)) {
            window.set_window_title(self.win_id.title(lang));
        }
        match &self.content {
            WindowContent::Servers(view) => view.update(cx, |_v, cx| cx.notify()),
            WindowContent::Preferences(view) => {
                view.update(cx, |v, cx| v.sync_language(window, cx))
            }
            WindowContent::Pac(view) => view.update(cx, |v, cx| v.sync_language(lang, cx)),
            WindowContent::Logs(view) => view.update(cx, |v, cx| v.sync_language(lang, cx)),
            WindowContent::Traffic(view) => {
                view.update(cx, |v, cx| v.sync_language(lang, cx));
            }
            WindowContent::Alert(view) => view.update(cx, |v, cx| v.sync_language(window, cx)),
            WindowContent::About => {}
        }
        cx.notify();
    }

    pub fn set_banner(&mut self, banner: Option<Banner>, cx: &mut Context<Self>) {
        self.banner = banner;
        cx.notify();
    }
}

impl Render for WindowShell {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let lang = self.controller.config().language;
        let body: AnyElement = match &self.content {
            WindowContent::Servers(v) => v.clone().into_any_element(),
            WindowContent::Preferences(v) => v.clone().into_any_element(),
            WindowContent::Pac(v) => v.clone().into_any_element(),
            WindowContent::Logs(v) => v.clone().into_any_element(),
            WindowContent::Traffic(v) => v.clone().into_any_element(),
            WindowContent::Alert(v) => v.clone().into_any_element(),
            WindowContent::About => render_about_view(&self.controller, cx),
        };

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .when_some(self.banner.clone(), |el, banner| {
                let accent = if banner.is_error {
                    theme.danger
                } else {
                    theme.primary
                };
                let bg = accent.opacity(0.14);
                let copy_text = banner.text.clone();
                el.child(
                    div()
                        .px_4()
                        .py_2p5()
                        .border_b_1()
                        .border_color(accent.opacity(0.35))
                        .bg(bg)
                        .text_color(theme.foreground)
                        .text_xs()
                        .flex()
                        .items_start()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .flex()
                                .items_start()
                                .gap_2()
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(accent)
                                        .child(if banner.is_error { "!" } else { "i" }),
                                )
                                .child(div().flex_1().min_w(px(0.)).child(banner.text)),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .flex_shrink_0()
                                .child(
                                    div()
                                        .id("copy-banner")
                                        .cursor_pointer()
                                        .px_2()
                                        .py_0p5()
                                        .rounded(px(4.))
                                        .border_1()
                                        .border_color(theme.border)
                                        .bg(theme.background)
                                        .text_color(theme.foreground)
                                        .on_click(move |_, _window, cx| {
                                            write_clipboard(&copy_text);
                                            show_hud_toast(
                                                tr(lang, "已复制提示信息", "Copied message"),
                                                cx,
                                            );
                                        })
                                        .child(tr(lang, "复制", "Copy")),
                                )
                                .child(
                                    div()
                                        .id("dismiss-banner")
                                        .cursor_pointer()
                                        .px_1p5()
                                        .py_0p5()
                                        .text_color(theme.muted_foreground)
                                        .hover(|s| s.text_color(theme.foreground))
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.banner = None;
                                            cx.notify();
                                        }))
                                        .child("✕"),
                                ),
                        ),
                )
            })
            .child(div().flex_1().min_h(px(0.)).child(body))
    }
}
