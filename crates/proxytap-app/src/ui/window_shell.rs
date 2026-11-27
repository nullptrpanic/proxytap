use std::rc::Rc;

use gpui_kit::component::ActiveTheme;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::about_view::render_about_view;
use super::logs_view::LogsView;
use super::pac_rules_view::{PacRulesView, PacTab};
use super::prefs_view::{PrefsTab, PrefsView};
use super::servers_view::ServersView;
use super::theme::sync_macos_theme;
use super::traffic_view::TrafficView;
use super::{Banner, NoticeCallback, SharedController, WindowId};

/// Closes a GPUI window on the next main-loop turn so `MacWindow::drop()`
/// never runs re-entrantly inside AppKit's `mouseUp:` / `handle_view_event` stack.
pub fn close_window_deferred(window: &mut Window, cx: &mut App) {
    let handle = window.window_handle();
    cx.spawn(async move |cx| {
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
    About,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowTarget {
    Servers,
    Preferences(PrefsTab),
    Pac(PacTab),
    Logs,
    Traffic,
    About,
}

impl WindowTarget {
    pub const fn window_id(self) -> WindowId {
        match self {
            WindowTarget::Servers => WindowId::Servers,
            WindowTarget::Preferences(_) => WindowId::Preferences,
            WindowTarget::Pac(_) => WindowId::Pac,
            WindowTarget::Logs => WindowId::Logs,
            WindowTarget::Traffic => WindowId::Traffic,
            WindowTarget::About => WindowId::About,
        }
    }
}

pub struct WindowShell {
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
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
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
        let notice_cb: NoticeCallback = Rc::new(move |msg: Option<String>, is_error: bool, cx| {
            on_tray_sync(cx);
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
            WindowTarget::Pac(tab) => WindowContent::Pac(
                cx.new(|cx| PacRulesView::new(controller.clone(), notice_cb, tab, window, cx)),
            ),
            WindowTarget::Logs => WindowContent::Logs(
                cx.new(|cx| LogsView::new(controller.clone(), notice_cb, window, cx)),
            ),
            WindowTarget::Traffic => WindowContent::Traffic(
                cx.new(|cx| TrafficView::new(controller.clone(), notice_cb, window, cx)),
            ),
            WindowTarget::About => WindowContent::About,
        };

        Self {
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
        match (&self.content, target) {
            (WindowContent::Servers(view), _) => {
                view.update(cx, |v, cx| v.reload_from_controller(window, cx));
            }
            (WindowContent::Preferences(view), WindowTarget::Preferences(tab)) => {
                view.update(cx, |v, cx| {
                    v.select_tab(tab, cx);
                    v.reload_from_controller(window, cx);
                });
            }
            (WindowContent::Preferences(view), _) => {
                view.update(cx, |v, cx| v.reload_from_controller(window, cx));
            }
            (WindowContent::Pac(view), WindowTarget::Pac(tab)) => {
                view.update(cx, |v, cx| {
                    v.select_tab(tab, cx);
                    v.reload(window, cx);
                });
            }
            (WindowContent::Pac(view), _) => {
                view.update(cx, |v, cx| v.reload(window, cx));
            }
            (WindowContent::Logs(view), _) => {
                view.update(cx, |v, cx| v.refresh_if_changed(window, cx));
            }
            (WindowContent::Traffic(view), _) => {
                view.update(cx, |v, cx| v.refresh_status(window, cx));
            }
            (WindowContent::About, _) => {}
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
        let body: AnyElement = match &self.content {
            WindowContent::Servers(v) => v.clone().into_any_element(),
            WindowContent::Preferences(v) => v.clone().into_any_element(),
            WindowContent::Pac(v) => v.clone().into_any_element(),
            WindowContent::Logs(v) => v.clone().into_any_element(),
            WindowContent::Traffic(v) => v.clone().into_any_element(),
            WindowContent::About => render_about_view(&self.controller, cx),
        };

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .when_some(self.banner.clone(), |el, banner| {
                let bg = if banner.is_error {
                    theme.danger
                } else {
                    theme.primary
                };
                let fg = if banner.is_error {
                    theme.danger_foreground
                } else {
                    theme.primary_foreground
                };
                el.child(
                    div()
                        .px_4()
                        .py_2()
                        .bg(bg)
                        .text_color(fg)
                        .text_sm()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(banner.text)
                        .child(
                            div()
                                .id("dismiss-banner")
                                .cursor_pointer()
                                .px_2()
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.banner = None;
                                    cx.notify();
                                }))
                                .child("✕"),
                        ),
                )
            })
            .child(div().flex_1().min_h(px(0.)).child(body))
    }
}
