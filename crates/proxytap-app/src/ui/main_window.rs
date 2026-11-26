use std::rc::Rc;

use gpui_kit::component::ActiveTheme;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::about_view::render_about_view;
use super::logs_view::LogsView;
use super::pac_rules_view::PacRulesView;
use super::prefs_view::PrefsView;
use super::servers_view::ServersView;
use super::traffic_view::render_traffic_view;
use super::{Banner, NoticeCallback, Page, SharedController};

pub struct MainWindow {
    controller: SharedController,
    page: Page,
    banner: Option<Banner>,
    servers_view: Entity<ServersView>,
    prefs_view: Entity<PrefsView>,
    pac_rules_view: Entity<PacRulesView>,
    logs_view: Entity<LogsView>,
}

impl MainWindow {
    pub fn new(
        controller: SharedController,
        initial_page: Page,
        on_tray_sync: Rc<dyn Fn(&mut App)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let weak_self = cx.entity().downgrade();
        let make_notice = move |sync: Rc<dyn Fn(&mut App)>| -> NoticeCallback {
            let weak = weak_self.clone();
            Rc::new(move |msg: Option<String>, is_error: bool, cx: &mut App| {
                sync(cx);
                let _ = weak.update(cx, |this, cx| {
                    this.banner = msg.map(|text| Banner { text, is_error });
                    cx.notify();
                });
            })
        };

        let notice_cb = make_notice(on_tray_sync);

        let servers_view =
            cx.new(|cx| ServersView::new(controller.clone(), notice_cb.clone(), window, cx));
        let prefs_view =
            cx.new(|cx| PrefsView::new(controller.clone(), notice_cb.clone(), window, cx));
        let pac_rules_view =
            cx.new(|cx| PacRulesView::new(controller.clone(), notice_cb.clone(), window, cx));
        let logs_view = cx.new(|cx| LogsView::new(controller.clone(), notice_cb, window, cx));

        Self {
            controller,
            page: initial_page,
            banner: None,
            servers_view,
            prefs_view,
            pac_rules_view,
            logs_view,
        }
    }

    pub fn navigate_to(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        self.page = page;
        self.refresh_active_page(window, cx);
        cx.notify();
    }

    pub fn show_banner(&mut self, text: String, is_error: bool, cx: &mut Context<Self>) {
        self.banner = Some(Banner { text, is_error });
        cx.notify();
    }

    pub fn refresh_active_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.page {
            Page::Servers => {
                self.servers_view
                    .update(cx, |v, cx| v.reload_from_controller(window, cx));
            }
            Page::Preferences => {
                self.prefs_view
                    .update(cx, |v, cx| v.reload_from_controller(window, cx));
            }
            Page::PacRules => {
                self.pac_rules_view.update(cx, |v, cx| v.reload(window, cx));
            }
            Page::Logs => {
                self.logs_view
                    .update(cx, |v, cx| v.refresh_if_changed(window, cx));
            }
            Page::Traffic | Page::About => {}
        }
    }
}

impl Render for MainWindow {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();

        let body: AnyElement = match self.page {
            Page::Traffic => render_traffic_view(cx),
            Page::Servers => self.servers_view.clone().into_any_element(),
            Page::Preferences => self.prefs_view.clone().into_any_element(),
            Page::PacRules => self.pac_rules_view.clone().into_any_element(),
            Page::Logs => self.logs_view.clone().into_any_element(),
            Page::About => render_about_view(&self.controller, cx),
        };

        div()
            .flex()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(
                // Left primary navigation sidebar
                div()
                    .w(px(156.))
                    .h_full()
                    .border_r_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .p_3()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .px_2p5()
                            .pb_2()
                            .text_sm()
                            .font_weight(FontWeight::BOLD)
                            .text_color(theme.foreground)
                            .child("ProxyTap"),
                    )
                    .children(Page::SIDEBAR_PAGES.iter().enumerate().map(|(i, p)| {
                        let active = self.page == *p;
                        let target = *p;
                        div()
                            .id(("nav-page", i))
                            .px_2p5()
                            .py_1p5()
                            .rounded(px(6.))
                            .text_sm()
                            .cursor_pointer()
                            .bg(if active {
                                theme.primary
                            } else {
                                gpui_kit::transparent_black()
                            })
                            .text_color(if active {
                                theme.primary_foreground
                            } else {
                                theme.foreground
                            })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.banner = None;
                                this.navigate_to(target, window, cx);
                            }))
                            .child(p.title())
                    }))
                    .child(div().flex_1())
                    .child(
                        div()
                            .id("nav-about")
                            .px_2p5()
                            .py_1p5()
                            .rounded(px(6.))
                            .text_xs()
                            .cursor_pointer()
                            .bg(if self.page == Page::About {
                                theme.accent
                            } else {
                                gpui_kit::transparent_black()
                            })
                            .text_color(theme.muted_foreground)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.banner = None;
                                this.navigate_to(Page::About, window, cx);
                            }))
                            .child("关于 ProxyTap"),
                    ),
            )
            .child(
                // Main content column
                div()
                    .flex_1()
                    .h_full()
                    .flex()
                    .flex_col()
                    .min_w(px(0.))
                    .when_some(self.banner.clone(), |el, banner| {
                        let bg = if banner.is_error {
                            theme.danger
                        } else {
                            theme.accent
                        };
                        let fg = if banner.is_error {
                            theme.danger_foreground
                        } else {
                            theme.accent_foreground
                        };
                        el.child(
                            div()
                                .px_4()
                                .py_2()
                                .bg(bg)
                                .text_color(fg)
                                .text_xs()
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
                    .child(div().flex_1().min_h(px(0.)).child(body)),
            )
    }
}
