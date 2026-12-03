use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::button::Button;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_tray::config::AppLanguage;

use super::super::super::theme::{elevated_card_bg, section_card_bg, soft_border};
use super::super::super::tooltip::HoverTooltipExt;
use super::super::widgets::{field_label, neutral_tag, summary_card, toolbar_icon_btn};
use super::super::{PrefsTab, PrefsView};
use super::ServerSelection;

impl PrefsView {
    pub(super) fn render_servers_view(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let can_del = matches!(self.tp.selected_server, ServerSelection::Custom(_));
        let builtin_ep = self.live_builtin_endpoint_display(cx);
        let builtin_refs = self.server_ref_count(None);
        let builtin_selected = self.tp.selected_server == ServerSelection::BuiltinLocal;
        let total_servers = 1 + self.tp.servers.len();
        let footer_count = tf!(
            lang,
            "prefs.transparent.proxies.footer_count",
            count = total_servers
        );

        let mut list_items: Vec<AnyElement> = Vec::with_capacity(total_servers);

        // Built-in undeletable ProxyTap Local Proxy
        let builtin_ref_label = tf!(
            lang,
            "prefs.transparent.proxies.ref_badge",
            count = builtin_refs
        );
        list_items.push(
            div()
                .id("tp-srv-builtin")
                .cursor_pointer()
                .px_3()
                .py_2p5()
                .rounded(px(9.))
                .border_1()
                .border_color(if builtin_selected {
                    theme.primary
                } else {
                    soft_border(is_dark)
                })
                .bg(elevated_card_bg(is_dark))
                .when(builtin_selected, |el| el.shadow_xs())
                .when(!builtin_selected, |el| {
                    el.hover(|s| s.border_color(theme.muted_foreground.opacity(0.35)))
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.select_server(ServerSelection::BuiltinLocal, window, cx);
                }))
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    Icon::new(LucideIcon::Lock)
                                        .size(px(12.))
                                        .text_color(theme.muted_foreground),
                                )
                                .child(
                                    div()
                                        .id("tp-srv-builtin-name-tip")
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.foreground)
                                        .truncate()
                                        .full_text_tooltip(
                                            t!(lang, "prefs.transparent.builtin_name"),
                                            false,
                                        )
                                        .child(t!(lang, "prefs.transparent.builtin_name")),
                                ),
                        )
                        .child(neutral_tag(
                            t!(lang, "prefs.transparent.proxies.builtin_badge"),
                            is_dark,
                            theme,
                        )),
                )
                .child(
                    div()
                        .pl(px(18.))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .text_size(px(11.))
                        .text_color(theme.muted_foreground)
                        .child(
                            div()
                                .id("tp-srv-builtin-ep-tip")
                                .font_family("Menlo")
                                .truncate()
                                .full_text_tooltip(builtin_ep.clone(), true)
                                .child(builtin_ep),
                        )
                        .child(div().flex_shrink_0().child(builtin_ref_label)),
                )
                .into_any_element(),
        );

        // Custom HTTP Proxy servers
        for (idx, srv) in self.tp.servers.iter().enumerate() {
            let srv_id = srv.id.clone();
            let selected = self.tp.selected_server == ServerSelection::Custom(srv.id.clone());
            let refs = self.server_ref_count(Some(srv.id.as_str()));
            let ref_label = tf!(lang, "prefs.transparent.proxies.ref_badge", count = refs);
            list_items.push(
                div()
                    .id(("tp-srv-row", idx))
                    .cursor_pointer()
                    .px_3()
                    .py_2p5()
                    .rounded(px(9.))
                    .border_1()
                    .border_color(if selected {
                        theme.primary
                    } else {
                        soft_border(is_dark)
                    })
                    .bg(elevated_card_bg(is_dark))
                    .when(selected, |el| el.shadow_xs())
                    .when(!selected, |el| {
                        el.hover(|s| s.border_color(theme.muted_foreground.opacity(0.35)))
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_server(ServerSelection::Custom(srv_id.clone()), window, cx);
                    }))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .w(px(6.5))
                                            .h(px(6.5))
                                            .rounded_full()
                                            .flex_shrink_0()
                                            .bg(theme.primary),
                                    )
                                    .child({
                                        let srv_name = srv.display_name(lang);
                                        div()
                                            .id(("tp-srv-name-tip", idx))
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .full_text_tooltip(srv_name.clone(), false)
                                            .child(srv_name)
                                    }),
                            )
                            .child(neutral_tag("HTTP", is_dark, theme)),
                    )
                    .child(
                        div()
                            .pl_4()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .child({
                                let ep = srv.endpoint_summary(lang);
                                div()
                                    .id(("tp-srv-ep-tip", idx))
                                    .font_family("Menlo")
                                    .truncate()
                                    .full_text_tooltip(ep.clone(), true)
                                    .child(ep)
                            })
                            .child(div().flex_shrink_0().child(ref_label)),
                    )
                    .into_any_element(),
            );
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .overflow_hidden()
            // Left Server List
            .child(
                div()
                    .w(px(296.))
                    .flex_shrink_0()
                    .min_h(px(0.))
                    .border_r_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.sidebar)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_3()
                            .py_2p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.muted_foreground)
                                    .child(t!(lang, "prefs.transparent.proxies.section_title")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(t!(lang, "prefs.transparent.proxies.builtin_locked")),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-servers-list-scroll")
                            .child(
                                div()
                                    .w_full()
                                    .px_3()
                                    .py_2p5()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .children(list_items),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .h(px(40.))
                            .px_3()
                            .border_t_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-srv-add",
                                            LucideIcon::Plus,
                                            true,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                this.add_server(window, cx);
                                            }),
                                        ),
                                    )
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-srv-del",
                                            LucideIcon::Minus,
                                            can_del,
                                            is_dark,
                                            theme,
                                        )
                                        .when(
                                            can_del,
                                            |el| {
                                                el.on_click(cx.listener(|this, _, window, cx| {
                                                    this.delete_selected_server(window, cx);
                                                }))
                                            },
                                        ),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(footer_count),
                            ),
                    ),
            )
            // Right Server Detail
            .child(self.render_server_detail(lang, theme, cx))
            .into_any_element()
    }

    fn render_server_detail(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();

        match &self.tp.selected_server {
            ServerSelection::BuiltinLocal => {
                let endpoint = self.live_builtin_endpoint_display(cx);
                let refs = self.server_ref_count(None);
                let ref_text = tf!(lang, "prefs.transparent.proxies.ref_detail", count = refs);
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .bg(theme.background)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_6()
                            .py_3p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                Icon::new(LucideIcon::Lock)
                                                    .size(px(14.))
                                                    .text_color(theme.muted_foreground),
                                            )
                                            .child(
                                                div()
                                                    .id("tp-srv-builtin-detail-title-tip")
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .truncate()
                                                    .full_text_tooltip(
                                                        t!(lang, "prefs.transparent.builtin_name"),
                                                        false,
                                                    )
                                                    .child(t!(lang, "prefs.transparent.builtin_name")),
                                            )
                                            .child(neutral_tag(
                                                t!(lang, "prefs.transparent.proxies.builtin_badge"),
                                                is_dark,
                                                theme,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .id("tp-srv-builtin-detail-ep-tip")
                                            .font_family("Menlo")
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .truncate()
                                            .full_text_tooltip(endpoint.clone(), true)
                                            .child(format!("HTTP Proxy · {endpoint}")),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(ref_text),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-srv-detail-builtin")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_4()
                                    .child(
                                        div()
                                            .p_4()
                                            .rounded(px(10.))
                                            .border_1()
                                            .border_color(soft_border(is_dark))
                                            .bg(section_card_bg(is_dark))
                                            .flex()
                                            .flex_col()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .child(t!(lang, "prefs.transparent.proxies.builtin_heading")),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .child(t!(lang, "prefs.transparent.proxies.builtin_desc")),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .gap_3()
                                                    .child(summary_card(
                                                        t!(lang, "prefs.transparent.proxies.protocol_type"),
                                                        "HTTP / HTTPS (CONNECT)",
                                                        is_dark,
                                                        theme,
                                                    ))
                                                    .child(summary_card(
                                                        t!(lang, "prefs.transparent.proxies.endpoint_readonly"),
                                                        endpoint,
                                                        is_dark,
                                                        theme,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .pt_1()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w(px(0.))
                                                            .text_size(px(11.5))
                                                            .text_color(theme.muted_foreground)
                                                            .child(t!(lang, "prefs.transparent.proxies.change_port_hint")),
                                                    )
                                                    .child(
                                                        div().flex_shrink_0().child(
                                                            Button::new("tp-goto-http-tab")
                                                                .small()
                                                                .label(t!(lang, "prefs.transparent.proxies.open_http_tab"))
                                                                .on_click(cx.listener(
                                                                    |this, _, window, cx| {
                                                                        this.select_tab(
                                                                            PrefsTab::Http,
                                                                            window,
                                                                            cx,
                                                                        );
                                                                    },
                                                                )),
                                                        ),
                                                    ),
                                            ),
                                    ),
                            ),
                    )
            }
            ServerSelection::Custom(sel_id) => {
                let Some(srv) = self.tp.servers.iter().find(|s| s.id == *sel_id) else {
                    return div()
                        .flex_1()
                        .min_w(px(0.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(t!(lang, "prefs.transparent.proxies.select_prompt"));
                };
                let refs = self.server_ref_count(Some(srv.id.as_str()));
                let ref_text = tf!(lang, "prefs.transparent.proxies.ref_detail", count = refs);
                let fallback_notice = tf!(
                    lang,
                    "prefs.transparent.proxies.delete_fallback_notice",
                    count = refs
                );
                let auth_enabled = srv.auth_enabled;

                div()
                    .flex_1()
                    .min_w(px(0.))
                    .min_h(px(0.))
                    .bg(theme.background)
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_shrink_0()
                            .px_6()
                            .py_3p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .gap_0p5()
                                    .child({
                                        let srv_title = srv.display_name(lang);
                                        div()
                                            .id("tp-srv-custom-detail-title-tip")
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .full_text_tooltip(srv_title.clone(), false)
                                            .child(srv_title)
                                    })
                                    .child({
                                        let srv_ep = srv.endpoint_summary(lang);
                                        div()
                                            .id("tp-srv-custom-detail-ep-tip")
                                            .font_family("Menlo")
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .truncate()
                                            .full_text_tooltip(srv_ep.clone(), true)
                                            .child(format!("HTTP Proxy · {srv_ep}"))
                                    }),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(ref_text),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-srv-detail-custom")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_4()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1p5()
                                            .child(field_label(
                                                t!(lang, "prefs.transparent.proxies.field_name"),
                                                theme,
                                            ))
                                            .child(
                                                div()
                                                    .id("tp-srv-name-input-tip")
                                                    .w_full()
                                                    .input_value_tooltip(
                                                        &self.tp.srv_name_input,
                                                        false,
                                                    )
                                                    .child(
                                                        Input::new(&self.tp.srv_name_input).small(),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .w(px(118.))
                                                    .flex_shrink_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1p5()
                                                    .child(field_label(
                                                        t!(lang, "prefs.transparent.proxies.field_protocol"),
                                                        theme,
                                                    ))
                                                    .child(
                                                        div()
                                                            .h(px(28.))
                                                            .px_3()
                                                            .rounded(px(6.))
                                                            .border_1()
                                                            .border_color(soft_border(is_dark))
                                                            .bg(section_card_bg(is_dark))
                                                            .flex()
                                                            .items_center()
                                                            .font_family("Menlo")
                                                            .text_xs()
                                                            .text_color(theme.muted_foreground)
                                                            .child("HTTP Proxy"),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(0.))
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1p5()
                                                    .child(field_label(
                                                        t!(lang, "prefs.transparent.proxies.field_host"),
                                                        theme,
                                                    ))
                                                    .child(
                                                        div()
                                                            .id("tp-srv-host-input-tip")
                                                            .w_full()
                                                            .input_value_tooltip(
                                                                &self.tp.srv_host_input,
                                                                true,
                                                            )
                                                            .child(
                                                                Input::new(&self.tp.srv_host_input)
                                                                    .small(),
                                                            ),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w(px(90.))
                                                    .flex_shrink_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1p5()
                                                    .child(field_label(
                                                        t!(lang, "common.port"),
                                                        theme,
                                                    ))
                                                    .child(
                                                        div()
                                                            .id("tp-srv-port-input-tip")
                                                            .w_full()
                                                            .input_value_tooltip(
                                                                &self.tp.srv_port_input,
                                                                true,
                                                            )
                                                            .child(
                                                                Input::new(&self.tp.srv_port_input)
                                                                    .small(),
                                                            ),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .p_3p5()
                                            .rounded(px(10.))
                                            .border_1()
                                            .border_color(soft_border(is_dark))
                                            .bg(section_card_bg(is_dark))
                                            .flex()
                                            .flex_col()
                                            .gap_3()
                                            .child(
                                                Checkbox::new("tp-srv-auth-cb")
                                                    .small()
                                                    .checked(auth_enabled)
                                                    .label(t!(lang, "prefs.transparent.proxies.enable_basic_auth"))
                                                    .on_click(cx.listener(
                                                        |this, checked: &bool, _window, cx| {
                                                            if let Some(s) =
                                                                this.selected_custom_server_mut()
                                                            {
                                                                s.auth_enabled = *checked;
                                                                cx.notify();
                                                            }
                                                        },
                                                    )),
                                            )
                                            .when(auth_enabled, |el| {
                                                el.child(
                                                    div()
                                                        .flex()
                                                        .gap_3()
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w(px(0.))
                                                                .flex()
                                                                .flex_col()
                                                                .gap_1p5()
                                                                .child(field_label(
                                                                    t!(lang, "prefs.transparent.proxies.field_username"),
                                                                    theme,
                                                                ))
                                                                .child(
                                                                    div()
                                                                        .id("tp-srv-user-input-tip")
                                                                        .w_full()
                                                                        .input_value_tooltip(
                                                                            &self.tp.srv_user_input,
                                                                            true,
                                                                        )
                                                                        .child(
                                                                            Input::new(
                                                                                &self.tp.srv_user_input,
                                                                            )
                                                                            .small(),
                                                                        ),
                                                                ),
                                                        )
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w(px(0.))
                                                                .flex()
                                                                .flex_col()
                                                                .gap_1p5()
                                                                .child(field_label(
                                                                    t!(lang, "common.password"),
                                                                    theme,
                                                                ))
                                                                .child(
                                                                    Input::new(
                                                                        &self.tp.srv_pass_input,
                                                                    )
                                                                    .small()
                                                                    .mask_toggle(),
                                                                ),
                                                        ),
                                                )
                                            }),
                                    )
                                    .when(refs > 0, |el| {
                                        el.child(
                                            div()
                                                .p_3()
                                                .rounded(px(8.))
                                                .bg(section_card_bg(is_dark))
                                                .text_size(px(11.5))
                                                .text_color(theme.muted_foreground)
                                                .child(fallback_notice),
                                        )
                                    }),
                            ),
                    )
            }
        }
    }
}
