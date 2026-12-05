use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::button::Button;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::select::Select;
use gpui_kit::component::{Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_transparent::{DetailedMatchResult, RuleMatchOrigin, TransparentAction};
use proxytap_tray::config::AppLanguage;

use super::super::super::tag_input::{
    TagKind, commit_tag_tokens, render_tag_input_box, summarize_chips,
};
use super::super::super::theme::{
    elevated_card_bg, section_card_bg, segmented_active_bg, segmented_track_bg, soft_border,
    soft_pill_bg, success_color,
};
use super::super::super::tooltip::HoverTooltipExt;
use super::super::super::window_shell::restore_window_focus;
use super::super::PrefsView;
use super::super::widgets::{
    field_label, hit_badge, mono_chip, render_help_hover_icon, soft_badge, summary_card,
    toolbar_icon_btn,
};
use super::{BUILTIN_SERVER_ID, RuleSelection, ServerSelection};

impl PrefsView {
    pub(super) fn render_rules_view(
        &self,
        sim_result: Option<&DetailedMatchResult>,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let q = self
            .tp
            .search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();

        let matched_loopback = matches!(
            sim_result.map(|r| &r.origin),
            Some(RuleMatchOrigin::BuiltinLoopback)
        );
        let matched_default = matches!(
            sim_result.map(|r| &r.origin),
            Some(RuleMatchOrigin::DefaultFallback)
        );
        let matched_custom_id = sim_result.and_then(|r| match &r.origin {
            RuleMatchOrigin::CustomRule { id, .. } => Some(id.as_str()),
            _ => None,
        });

        let show_loopback = q.is_empty()
            || "localhost 防回环 127.0.0.1 内置 direct 局域网 anti-loop builtin"
                .contains(q.as_str());
        let show_default =
            q.is_empty() || "default 默认 兜底 代理 direct fallback proxy".contains(q.as_str());

        let sel_idx = self.selected_custom_rule_index();
        let can_del = sel_idx.is_some();
        let can_up = sel_idx.is_some_and(|i| i > 0);
        let can_down = sel_idx.is_some_and(|i| i + 1 < self.tp.rules.len());

        let footer_count = tf!(
            lang,
            "prefs.transparent.rules.custom_count",
            count = self.tp.rules.len()
        );

        let def_is_direct = self.tp.default_action == TransparentAction::Direct;
        let (def_badge_text, def_badge_color) = if def_is_direct {
            (
                t!(lang, "prefs.transparent.action.direct").to_string(),
                green,
            )
        } else {
            (
                self.server_display_name(self.tp.default_proxy_id.as_deref(), lang),
                theme.primary,
            )
        };

        let mut list_items: Vec<AnyElement> = Vec::new();

        // 1. Pinned Top Preset: Localhost & Anti-Loop (clean vector Lock icon, zero truncation!)
        if show_loopback {
            let selected = self.tp.selected_rule == RuleSelection::BuiltinLoopback;
            list_items.push(
                div()
                    .id("tp-rule-preset-loopback")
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
                    .bg(if selected {
                        elevated_card_bg(is_dark)
                    } else {
                        elevated_card_bg(is_dark).opacity(0.72)
                    })
                    .when(selected, |el| el.shadow_xs())
                    .when(!selected, |el| {
                        el.hover(|s| s.bg(elevated_card_bg(is_dark)))
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.select_rule(RuleSelection::BuiltinLoopback, window, cx);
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
                                            .id("tp-builtin-rule-title-tip")
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .full_text_tooltip(
                                                t!(lang, "prefs.transparent.builtin_rule_title"),
                                                false,
                                            )
                                            .child(t!(
                                                lang,
                                                "prefs.transparent.builtin_rule_title"
                                            )),
                                    )
                                    .when(matched_loopback, |el| {
                                        el.child(hit_badge(t!(lang, "common.hit"), green))
                                    }),
                            )
                            .child(soft_badge(
                                t!(lang, "prefs.transparent.action.direct").to_string(),
                                green,
                            )),
                    )
                    .child(
                        div()
                            .id("tp-builtin-rule-summary-tip")
                            .pl(px(18.))
                            .font_family("Menlo")
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .truncate()
                            .full_text_tooltip("ProxyTap.app · 127.0.0.1 · localhost · LAN", true)
                            .child("ProxyTap.app · 127.0.0.1 · localhost · LAN"),
                    )
                    .into_any_element(),
            );
        }

        // Section divider
        let custom_count_text = tf!(
            lang,
            "prefs.transparent.rules.count_badge",
            count = self.tp.rules.len()
        );
        list_items.push(
            div()
                .px_1()
                .pt_1p5()
                .pb_0p5()
                .flex()
                .items_center()
                .justify_between()
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.muted_foreground)
                .child(t!(lang, "prefs.transparent.rules.section_custom"))
                .child(custom_count_text)
                .into_any_element(),
        );

        // 2. Ordered Custom User Rules
        for (idx, rule) in self.tp.rules.iter().enumerate() {
            if !q.is_empty() {
                let hay = format!(
                    "{} {} {}",
                    rule.name,
                    rule.apps.join(" "),
                    rule.hosts.join(" ")
                )
                .to_ascii_lowercase();
                if !hay.contains(q.as_str()) {
                    continue;
                }
            }
            let rule_id = rule.id.clone();
            let toggle_id = rule.id.clone();
            let selected = self.tp.selected_rule == RuleSelection::Custom(rule.id.clone());
            let hit = matched_custom_id == Some(rule.id.as_str());
            let (badge_label, badge_color) = match rule.action {
                TransparentAction::Direct => (
                    t!(lang, "prefs.transparent.action.direct").to_string(),
                    green,
                ),
                TransparentAction::Block => (
                    t!(lang, "prefs.transparent.action.block_long").to_string(),
                    theme.danger,
                ),
                TransparentAction::Proxy => (
                    self.server_display_name(rule.proxy_id.as_deref(), lang),
                    theme.primary,
                ),
            };
            let app_summary = summarize_chips(&rule.apps);
            let host_summary = summarize_chips(&rule.hosts);
            let summary_line = tf!(
                lang,
                "prefs.transparent.rules.summary_line",
                apps = app_summary,
                hosts = host_summary
            );

            list_items.push(
                div()
                    .id(("tp-rule-row", idx))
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
                    .when(!rule.enabled, |el| el.opacity(0.5))
                    .when(!selected, |el| {
                        el.hover(|s| s.border_color(theme.muted_foreground.opacity(0.35)))
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_rule(RuleSelection::Custom(rule_id.clone()), window, cx);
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
                                            .flex_shrink_0()
                                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation();
                                            })
                                            .child(
                                                Checkbox::new(("tp-rule-cb", idx))
                                                    .small()
                                                    .checked(rule.enabled)
                                                    .on_click(cx.listener(
                                                        move |this, checked: &bool, _window, cx| {
                                                            if let Some(r) = this
                                                                .tp
                                                                .rules
                                                                .iter_mut()
                                                                .find(|r| r.id == toggle_id)
                                                            {
                                                                r.enabled = *checked;
                                                                cx.notify();
                                                            }
                                                        },
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_family("Menlo")
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .child(format!("#{}", idx + 1)),
                                    )
                                    .child({
                                        let rule_title = rule.display_name(lang);
                                        div()
                                            .id(("tp-rule-name-tip", idx))
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .full_text_tooltip(rule_title.clone(), false)
                                            .child(rule_title)
                                    })
                                    .when(hit, |el| {
                                        el.child(hit_badge(t!(lang, "common.hit"), theme.primary))
                                    }),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .when(rule.udp_block, |el| {
                                        el.child(soft_badge(
                                            t!(lang, "prefs.transparent.rules.udp_block_badge")
                                                .to_string(),
                                            theme.danger,
                                        ))
                                    })
                                    .child(
                                        soft_badge(badge_label.clone(), badge_color)
                                            .id(("tp-rule-badge-tip", idx))
                                            .full_text_tooltip(badge_label, false),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id(("tp-rule-summary-tip", idx))
                            .pl_6()
                            .font_family("Menlo")
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .truncate()
                            .full_text_tooltip(summary_line.clone(), true)
                            .child(summary_line),
                    )
                    .into_any_element(),
            );
        }

        if self.tp.rules.is_empty() {
            list_items.push(
                div()
                    .px_3p5()
                    .py_4()
                    .rounded(px(9.))
                    .border_1()
                    .border_color(soft_border(is_dark))
                    .bg(elevated_card_bg(is_dark).opacity(0.45))
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(t!(lang, "prefs.transparent.rules.empty_hint"))
                    .into_any_element(),
            );
        }

        // 3. Pinned Bottom Preset: Default Fallback (supports BOTH Direct & Proxy!)
        if show_default {
            let selected = self.tp.selected_rule == RuleSelection::DefaultFallback;
            let def_sub = if def_is_direct {
                t!(lang, "prefs.transparent.rules.default_direct_summary")
            } else {
                t!(lang, "prefs.transparent.rules.default_proxy_summary")
            };
            list_items.push(
                div()
                    .pt_1()
                    .child(
                        div()
                            .id("tp-rule-preset-default")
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
                            .bg(if selected {
                                elevated_card_bg(is_dark)
                            } else {
                                elevated_card_bg(is_dark).opacity(0.72)
                            })
                            .when(selected, |el| el.shadow_xs())
                            .when(!selected, |el| {
                                el.hover(|s| s.bg(elevated_card_bg(is_dark)))
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.select_rule(RuleSelection::DefaultFallback, window, cx);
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
                                                    .id("tp-default-rule-title-tip")
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .truncate()
                                                    .full_text_tooltip(
                                                        t!(
                                                            lang,
                                                            "prefs.transparent.default_rule_label"
                                                        ),
                                                        false,
                                                    )
                                                    .child(t!(
                                                        lang,
                                                        "prefs.transparent.default_rule_label"
                                                    )),
                                            )
                                            .when(matched_default, |el| {
                                                el.child(hit_badge(
                                                    t!(lang, "common.hit"),
                                                    def_badge_color,
                                                ))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .when(self.tp.default_udp_block, |el| {
                                                el.child(soft_badge(
                                                    t!(
                                                        lang,
                                                        "prefs.transparent.rules.udp_block_badge"
                                                    )
                                                    .to_string(),
                                                    theme.danger,
                                                ))
                                            })
                                            .child(
                                                soft_badge(def_badge_text.clone(), def_badge_color)
                                                    .id("tp-default-badge-tip")
                                                    .full_text_tooltip(def_badge_text, false),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .id("tp-default-rule-sub-tip")
                                    .pl(px(18.))
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .truncate()
                                    .full_text_tooltip(def_sub, false)
                                    .child(def_sub),
                            ),
                    )
                    .into_any_element(),
            );
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .overflow_hidden()
            // Left Master List
            .child(
                div()
                    .w(px(380.))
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
                            .py_2()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .id("tp-search-input-tip")
                                    .flex_1()
                                    .min_w(px(0.))
                                    .input_value_tooltip(&self.tp.search_input, false)
                                    .child(Input::new(&self.tp.search_input).small()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(t!(lang, "common.first_match")),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-rules-list-scroll")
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
                                            "tp-rule-add",
                                            LucideIcon::Plus,
                                            true,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(|this, _, window, cx| {
                                                this.add_rule(window, cx);
                                            }),
                                        ),
                                    )
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-rule-del",
                                            LucideIcon::Minus,
                                            can_del,
                                            is_dark,
                                            theme,
                                        )
                                        .when(
                                            can_del,
                                            |el| {
                                                el.on_click(cx.listener(|this, _, window, cx| {
                                                    this.delete_selected_rule(window, cx);
                                                }))
                                            },
                                        ),
                                    )
                                    .child(
                                        div().w(px(1.)).h(px(14.)).mx_1().bg(soft_border(is_dark)),
                                    )
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-rule-up",
                                            LucideIcon::ChevronUp,
                                            can_up,
                                            is_dark,
                                            theme,
                                        )
                                        .when(
                                            can_up,
                                            |el| {
                                                el.on_click(cx.listener(|this, _, window, cx| {
                                                    this.move_selected_rule(-1, window, cx);
                                                }))
                                            },
                                        ),
                                    )
                                    .child(
                                        toolbar_icon_btn(
                                            "tp-rule-down",
                                            LucideIcon::ChevronDown,
                                            can_down,
                                            is_dark,
                                            theme,
                                        )
                                        .when(
                                            can_down,
                                            |el| {
                                                el.on_click(cx.listener(|this, _, window, cx| {
                                                    this.move_selected_rule(1, window, cx);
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
            // Right Detail Editor
            .child(self.render_rule_detail(lang, theme, window, cx))
            .into_any_element()
    }

    fn render_rule_detail(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);

        match &self.tp.selected_rule {
            RuleSelection::BuiltinLoopback => {
                // Concrete, plain-language real processes and live concrete addresses (zero jargon!)
                let excluded_processes = [
                    "ProxyTap.app",
                    "proxytap-app",
                    "proxytap-daemon",
                    "com.nullptrpanic.proxytap",
                    "com.nullptrpanic.proxytap.extension",
                ];

                let mut direct_addresses: Vec<String> = vec![
                    "localhost".to_string(),
                    "*.local".to_string(),
                    "127.0.0.0/8".to_string(),
                    "::1/128".to_string(),
                    "169.254.0.0/16".to_string(),
                    "fe80::/10".to_string(),
                    "10.0.0.0/8".to_string(),
                    "172.16.0.0/12".to_string(),
                    "192.168.0.0/16".to_string(),
                    "fc00::/7".to_string(),
                ];

                // Append live selected Shadowsocks server address
                if let Some(ss) = self.controller.config().selected() {
                    let ep = proxytap_mitm::net_match::format_host_port(&ss.host, ss.port);
                    if !direct_addresses.contains(&ep) {
                        direct_addresses.push(ep);
                    }
                }
                // Append any non-loopback custom HTTP proxy addresses
                for srv in &self.tp.servers {
                    let h = srv.host.trim();
                    if !h.is_empty()
                        && !h.eq_ignore_ascii_case("localhost")
                        && h != "127.0.0.1"
                        && h != "::1"
                    {
                        let ep = srv.endpoint_summary(lang);
                        if !direct_addresses.contains(&ep) {
                            direct_addresses.push(ep);
                        }
                    }
                }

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
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .child(t!(
                                                        lang,
                                                        "prefs.transparent.builtin_rule_title"
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div().text_xs().text_color(theme.muted_foreground).child(
                                            t!(lang, "prefs.transparent.rules.builtin_desc"),
                                        ),
                                    ),
                            )
                            .child(soft_badge(
                                t!(lang, "prefs.transparent.action.direct").to_string(),
                                green,
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-detail-loopback")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_5()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .child(field_label(
                                                t!(lang, "prefs.transparent.rules.excluded_procs"),
                                                theme,
                                            ))
                                            .child(
                                                div().flex().flex_wrap().gap_1p5().children(
                                                    excluded_processes.into_iter().map(|chip| {
                                                        mono_chip(chip, is_dark, theme)
                                                    }),
                                                ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .child(field_label(
                                                t!(
                                                    lang,
                                                    "prefs.transparent.rules.always_direct_addrs"
                                                ),
                                                theme,
                                            ))
                                            .child(
                                                div().flex().flex_wrap().gap_1p5().children(
                                                    direct_addresses.into_iter().map(|chip| {
                                                        mono_chip(chip, is_dark, theme)
                                                    }),
                                                ),
                                            ),
                                    ),
                            ),
                    )
            }
            RuleSelection::DefaultFallback => {
                let is_direct = self.tp.default_action == TransparentAction::Direct;
                let def_srv_name =
                    self.server_display_name(self.tp.default_proxy_id.as_deref(), lang);
                let def_endpoint = if let Some(id) = self.tp.default_proxy_id.as_deref()
                    && id != BUILTIN_SERVER_ID
                    && let Some(srv) = self.tp.servers.iter().find(|s| s.id == id)
                {
                    srv.endpoint_summary(lang)
                } else {
                    self.live_builtin_endpoint_display(cx)
                };
                let target_server_sel = self
                    .tp
                    .default_proxy_id
                    .as_deref()
                    .filter(|id| {
                        *id != BUILTIN_SERVER_ID && self.tp.servers.iter().any(|s| s.id == *id)
                    })
                    .map(|id| ServerSelection::Custom(id.to_string()))
                    .unwrap_or(ServerSelection::BuiltinLocal);
                let proxy_explain = tf!(
                    lang,
                    "prefs.transparent.rules.default_proxy_explain",
                    name = def_srv_name,
                    endpoint = def_endpoint
                );

                let default_action_help = if !is_direct {
                    proxy_explain
                } else {
                    t!(lang, "prefs.transparent.rules.default_direct_explain").to_string()
                };
                let default_udp_block = self.tp.default_udp_block;
                let default_udp_ports = self.tp.default_udp_allow_ports.clone();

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
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .child(t!(lang, "prefs.transparent.default_rule_heading")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "prefs.transparent.rules.default_desc")),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .when(default_udp_block, |el| {
                                        el.child(soft_badge(
                                            t!(lang, "prefs.transparent.rules.udp_block_badge")
                                                .to_string(),
                                            theme.danger,
                                        ))
                                    })
                                    .child(soft_badge(
                                        if is_direct {
                                            t!(lang, "prefs.transparent.action.direct").to_string()
                                        } else {
                                            def_srv_name
                                        },
                                        if is_direct { green } else { theme.primary },
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-detail-default")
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
                                            .gap_3()
                                            .child(summary_card(
                                                t!(lang, "prefs.transparent.rules.match_apps"),
                                                t!(lang, "prefs.transparent.rules.all_apps"),
                                                is_dark,
                                                theme,
                                            ))
                                            .child(summary_card(
                                                t!(lang, "prefs.transparent.rules.match_hosts"),
                                                t!(lang, "prefs.transparent.rules.all_hosts"),
                                                is_dark,
                                                theme,
                                            )),
                                    )
                                    // Independent UDP Policy Card (above Default Action)
                                    .child(
                                        div()
                                            .p_4()
                                            .rounded(px(10.))
                                            .border_1()
                                            .border_color(if default_udp_block {
                                                theme.danger.opacity(0.28)
                                            } else {
                                                soft_border(is_dark)
                                            })
                                            .bg(section_card_bg(is_dark))
                                            .flex()
                                            .flex_col()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(field_label(
                                                                t!(lang, "prefs.transparent.rules.udp_policy"),
                                                                theme,
                                                            ))
                                                            .child(render_help_hover_icon(
                                                                "tp-default-udp-help",
                                                                Anchor::TopLeft,
                                                                None,
                                                                t!(lang, "prefs.transparent.rules.udp_default_hint"),
                                                                None,
                                                                is_dark,
                                                                theme,
                                                            )),
                                                    )
                                                    .child(
                                                        Checkbox::new("tp-default-udp-block")
                                                            .small()
                                                            .checked(default_udp_block)
                                                            .label(t!(lang, "prefs.transparent.rules.udp_block_option"))
                                                            .on_click(cx.listener(
                                                                |this, checked: &bool, _window, cx| {
                                                                    this.tp.default_udp_block = *checked;
                                                                    if *checked && this.tp.default_udp_allow_ports.is_empty() {
                                                                        this.tp.default_udp_allow_ports.push("53".to_string());
                                                                    }
                                                                    cx.notify();
                                                                },
                                                            )),
                                                    ),
                                            )
                                            .when(default_udp_block, |el| {
                                                el.child(
                                                    div()
                                                        .pt_3()
                                                        .border_t_1()
                                                        .border_color(soft_border(is_dark))
                                                        .flex()
                                                        .flex_col()
                                                        .gap_1p5()
                                                        .child(
                                                            div()
                                                                .flex()
                                                                .items_center()
                                                                .gap_1p5()
                                                                .child(field_label(
                                                                    t!(lang, "prefs.transparent.rules.udp_allow_ports"),
                                                                    theme,
                                                                ))
                                                                .child(render_help_hover_icon(
                                                                    "tp-default-udp-ports-help",
                                                                    Anchor::TopLeft,
                                                                    None,
                                                                    t!(lang, "prefs.transparent.rules.udp_allow_ports_hint"),
                                                                    None,
                                                                    is_dark,
                                                                    theme,
                                                                )),
                                                        )
                                                        .child(render_tag_input_box(
                                                            "tp-default-udp-ports-tagbox",
                                                            TagKind::Port,
                                                            &default_udp_ports,
                                                            &self.tp.default_udp_ports_input,
                                                            lang,
                                                            theme,
                                                            window,
                                                            cx,
                                                            |this, idx, _window, cx| {
                                                                if idx < this.tp.default_udp_allow_ports.len() {
                                                                    this.tp.default_udp_allow_ports.remove(idx);
                                                                    cx.notify();
                                                                }
                                                            },
                                                        )),
                                                )
                                            }),
                                    )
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
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(field_label(
                                                                t!(lang, "prefs.transparent.rules.default_action"),
                                                                theme,
                                                            ))
                                                            .child(render_help_hover_icon(
                                                                "tp-default-action-help",
                                                                Anchor::TopLeft,
                                                                None,
                                                                default_action_help,
                                                                None,
                                                                is_dark,
                                                                theme,
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_0p5()
                                                            .p_0p5()
                                                            .rounded(px(8.))
                                                            .bg(segmented_track_bg(is_dark))
                                                            .child(
                                                                div()
                                                                    .id("tp-default-act-direct")
                                                                    .cursor_pointer()
                                                                    .px_3()
                                                                    .py_1()
                                                                    .rounded(px(6.))
                                                                    .bg(if is_direct {
                                                                        segmented_active_bg(is_dark)
                                                                    } else {
                                                                        gpui_kit::transparent_black()
                                                                    })
                                                                    .when(is_direct, |el| el.shadow_xs())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(if is_direct {
                                                                        green
                                                                    } else {
                                                                        theme.muted_foreground
                                                                    })
                                                                    .on_click(cx.listener(
                                                                        |this, _, _window, cx| {
                                                                            this.tp.default_action =
                                                                                TransparentAction::Direct;
                                                                            cx.notify();
                                                                        },
                                                                    ))
                                                                    .child(t!(lang, "prefs.transparent.action.direct_option")),
                                                            )
                                                            .child(
                                                                div()
                                                                    .id("tp-default-act-proxy")
                                                                    .cursor_pointer()
                                                                    .px_3()
                                                                    .py_1()
                                                                    .rounded(px(6.))
                                                                    .bg(if !is_direct {
                                                                        segmented_active_bg(is_dark)
                                                                    } else {
                                                                        gpui_kit::transparent_black()
                                                                    })
                                                                    .when(!is_direct, |el| el.shadow_xs())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(if !is_direct {
                                                                        theme.primary
                                                                    } else {
                                                                        theme.muted_foreground
                                                                    })
                                                                    .on_click(cx.listener(
                                                                        |this, _, window, cx| {
                                                                            this.tp.default_action =
                                                                                TransparentAction::Proxy;
                                                                            this.sync_proxy_select_items(
                                                                                window, cx,
                                                                            );
                                                                            cx.notify();
                                                                        },
                                                                    ))
                                                                    .child(t!(lang, "prefs.transparent.action.proxy_option")),
                                                            ),
                                                    ),
                                            )
                                            .when(!is_direct, |el| {
                                                el.child(
                                                    div()
                                                        .flex()
                                                        .flex_col()
                                                        .gap_2()
                                                        .child(field_label(
                                                            t!(lang, "prefs.transparent.rules.default_proxy_server"),
                                                            theme,
                                                        ))
                                                        .child(
                                                            div()
                                                                .flex()
                                                                .items_center()
                                                                .gap_2()
                                                                .child(
                                                                    div().flex_1().min_w(px(0.)).child(
                                                                        Select::new(
                                                                            &self.tp.default_proxy_select,
                                                                        )
                                                                        .small(),
                                                                    ),
                                                                )
                                                                .child(
                                                                    Button::new("tp-default-manage-proxy")
                                                                        .small()
                                                                        .label(t!(lang, "prefs.transparent.rules.manage_proxies"))
                                                                        .on_click(cx.listener(
                                                                            move |this, _, window, cx| {
                                                                                this.jump_to_transparent_server(
                                                                                    target_server_sel
                                                                                        .clone(),
                                                                                    window,
                                                                                    cx,
                                                                                );
                                                                            },
                                                                        )),
                                                                ),
                                                        ),
                                                )
                                            }),
                                    ),
                            ),
                    )
            }
            RuleSelection::Custom(sel_id) => {
                let Some((rule_idx, rule)) = self
                    .tp
                    .rules
                    .iter()
                    .enumerate()
                    .find(|(_, r)| r.id == *sel_id)
                else {
                    return div()
                        .flex_1()
                        .min_w(px(0.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(t!(lang, "prefs.transparent.rules.select_prompt"));
                };

                let rule_enabled = rule.enabled;
                let is_direct = rule.action == TransparentAction::Direct;
                let rule_name_title = rule.display_name(lang);
                let app_chips = rule.apps.clone();
                let host_chips = rule.hosts.clone();
                let rule_udp_block = rule.udp_block;
                let rule_udp_ports = rule.udp_allow_ports.clone();
                let target_srv_sel = rule
                    .proxy_id
                    .as_deref()
                    .filter(|id| {
                        *id != BUILTIN_SERVER_ID && self.tp.servers.iter().any(|s| s.id == *id)
                    })
                    .map(|id| ServerSelection::Custom(id.to_string()))
                    .unwrap_or(ServerSelection::BuiltinLocal);
                let pick_prompt = t!(lang, "common.choose_application");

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
                                            .gap_2()
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .font_family("Menlo")
                                                    .text_size(px(11.))
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(px(5.))
                                                    .bg(soft_pill_bg(is_dark))
                                                    .text_color(theme.muted_foreground)
                                                    .child(format!("#{}", rule_idx + 1)),
                                            )
                                            .child(
                                                div()
                                                    .id("tp-detail-rule-title-tip")
                                                    .text_sm()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme.foreground)
                                                    .truncate()
                                                    .full_text_tooltip(
                                                        rule_name_title.clone(),
                                                        false,
                                                    )
                                                    .child(rule_name_title),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "prefs.transparent.rules.and_hint")),
                                    ),
                            )
                            .child(
                                div().flex_shrink_0().child(
                                    Checkbox::new("tp-edit-rule-enabled")
                                        .small()
                                        .checked(rule_enabled)
                                        .label(t!(lang, "common.enabled"))
                                        .on_click(cx.listener(|this, checked: &bool, _window, cx| {
                                            if let Some(r) = this.selected_custom_rule_mut() {
                                                r.enabled = *checked;
                                                cx.notify();
                                            }
                                        })),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_h(px(0.))
                            .overflow_y_scrollbar()
                            .id("prefs-tp-detail-custom")
                            .child(
                                div()
                                    .w_full()
                                    .px_6()
                                    .py_5()
                                    .flex()
                                    .flex_col()
                                    .gap_4()
                                    // Rule Name
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1p5()
                                            .child(field_label(t!(lang, "common.rule_name"), theme))
                                            .child(
                                                div()
                                                    .id("tp-rule-name-input-tip")
                                                    .w_full()
                                                    .input_value_tooltip(
                                                        &self.tp.rule_name_input,
                                                        false,
                                                    )
                                                    .child(
                                                        Input::new(&self.tp.rule_name_input)
                                                            .small(),
                                                    ),
                                            ),
                                    )
                                    // Independent UDP Policy Card (above Action)
                                    .child(
                                        div()
                                            .p_3p5()
                                            .rounded(px(10.))
                                            .border_1()
                                            .border_color(if rule_udp_block {
                                                theme.danger.opacity(0.28)
                                            } else {
                                                soft_border(is_dark)
                                            })
                                            .bg(section_card_bg(is_dark))
                                            .flex()
                                            .flex_col()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(field_label(
                                                                t!(lang, "prefs.transparent.rules.udp_policy"),
                                                                theme,
                                                            ))
                                                            .child(render_help_hover_icon(
                                                                "tp-rule-udp-help",
                                                                Anchor::TopLeft,
                                                                None,
                                                                t!(lang, "prefs.transparent.rules.udp_rule_hint"),
                                                                None,
                                                                is_dark,
                                                                theme,
                                                            )),
                                                    )
                                                    .child(
                                                        Checkbox::new("tp-rule-udp-block")
                                                            .small()
                                                            .checked(rule_udp_block)
                                                            .label(t!(lang, "prefs.transparent.rules.udp_block_option"))
                                                            .on_click(cx.listener(
                                                                |this, checked: &bool, _window, cx| {
                                                                    if let Some(r) = this.selected_custom_rule_mut() {
                                                                        r.udp_block = *checked;
                                                                        if *checked && r.udp_allow_ports.is_empty() {
                                                                            r.udp_allow_ports.push("53".to_string());
                                                                        }
                                                                        cx.notify();
                                                                    }
                                                                },
                                                            )),
                                                    ),
                                            )
                                            .when(rule_udp_block, |el| {
                                                el.child(
                                                    div()
                                                        .pt_3()
                                                        .border_t_1()
                                                        .border_color(soft_border(is_dark))
                                                        .flex()
                                                        .flex_col()
                                                        .gap_1p5()
                                                        .child(
                                                            div()
                                                                .flex()
                                                                .items_center()
                                                                .gap_1p5()
                                                                .child(field_label(
                                                                    t!(lang, "prefs.transparent.rules.udp_allow_ports"),
                                                                    theme,
                                                                ))
                                                                .child(render_help_hover_icon(
                                                                    "tp-rule-udp-ports-help",
                                                                    Anchor::TopLeft,
                                                                    None,
                                                                    t!(lang, "prefs.transparent.rules.udp_allow_ports_hint"),
                                                                    None,
                                                                    is_dark,
                                                                    theme,
                                                                )),
                                                        )
                                                        .child(render_tag_input_box(
                                                            "tp-rule-udp-ports-tagbox",
                                                            TagKind::Port,
                                                            &rule_udp_ports,
                                                            &self.tp.rule_udp_ports_input,
                                                            lang,
                                                            theme,
                                                            window,
                                                            cx,
                                                            |this, idx, _window, cx| {
                                                                if let Some(r) = this.selected_custom_rule_mut()
                                                                    && idx < r.udp_allow_ports.len()
                                                                {
                                                                    r.udp_allow_ports.remove(idx);
                                                                    cx.notify();
                                                                }
                                                            },
                                                        )),
                                                )
                                            }),
                                    )
                                    // Action + Proxy Server Selection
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
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_3()
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(field_label(
                                                                t!(lang, "prefs.transparent.rules.exec_action"),
                                                                theme,
                                                            ))
                                                            .child(render_help_hover_icon(
                                                                "tp-rule-action-help",
                                                                Anchor::TopLeft,
                                                                None,
                                                                t!(lang, "prefs.transparent.rules.direct_explain"),
                                                                None,
                                                                is_dark,
                                                                theme,
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_0p5()
                                                            .p_0p5()
                                                            .rounded(px(8.))
                                                            .bg(segmented_track_bg(is_dark))
                                                            .child(
                                                                div()
                                                                    .id("tp-act-direct")
                                                                    .cursor_pointer()
                                                                    .px_3()
                                                                    .py_1()
                                                                    .rounded(px(6.))
                                                                    .bg(if is_direct {
                                                                        segmented_active_bg(is_dark)
                                                                    } else {
                                                                        gpui_kit::transparent_black()
                                                                    })
                                                                    .when(is_direct, |el| el.shadow_xs())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(if is_direct {
                                                                        green
                                                                    } else {
                                                                        theme.muted_foreground
                                                                    })
                                                                    .on_click(cx.listener(
                                                                        |this, _, _window, cx| {
                                                                            if let Some(r) = this
                                                                                .selected_custom_rule_mut()
                                                                            {
                                                                                r.action =
                                                                                    TransparentAction::Direct;
                                                                                cx.notify();
                                                                            }
                                                                        },
                                                                    ))
                                                                    .child(t!(lang, "prefs.transparent.action.direct_option")),
                                                            )
                                                            .child(
                                                                div()
                                                                    .id("tp-act-proxy")
                                                                    .cursor_pointer()
                                                                    .px_3()
                                                                    .py_1()
                                                                    .rounded(px(6.))
                                                                    .bg(if !is_direct {
                                                                        segmented_active_bg(is_dark)
                                                                    } else {
                                                                        gpui_kit::transparent_black()
                                                                    })
                                                                    .when(!is_direct, |el| el.shadow_xs())
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(if !is_direct {
                                                                        theme.primary
                                                                    } else {
                                                                        theme.muted_foreground
                                                                    })
                                                                    .on_click(cx.listener(
                                                                        |this, _, window, cx| {
                                                                            if let Some(r) = this
                                                                                .selected_custom_rule_mut()
                                                                            {
                                                                                r.action =
                                                                                    TransparentAction::Proxy;
                                                                            }
                                                                            this.sync_proxy_select_items(
                                                                                window, cx,
                                                                            );
                                                                            cx.notify();
                                                                        },
                                                                    ))
                                                                    .child(t!(lang, "prefs.transparent.action.proxy_option")),
                                                            ),
                                                    ),
                                            )
                                            .when(!is_direct, |el| {
                                                el.child(
                                                    div()
                                                        .flex()
                                                        .flex_col()
                                                        .gap_1p5()
                                                        .child(field_label(
                                                            t!(lang, "prefs.transparent.rules.select_proxy"),
                                                            theme,
                                                        ))
                                                        .child(
                                                            div()
                                                                .flex()
                                                                .items_center()
                                                                .gap_2()
                                                                .child(
                                                                    div().flex_1().min_w(px(0.)).child(
                                                                        Select::new(
                                                                            &self.tp.rule_proxy_select,
                                                                        )
                                                                        .small(),
                                                                    ),
                                                                )
                                                                .child(
                                                                    Button::new("tp-rule-manage-proxy")
                                                                        .small()
                                                                        .label(t!(lang, "prefs.transparent.rules.manage_proxies"))
                                                                        .on_click(cx.listener(
                                                                            move |this, _, window, cx| {
                                                                                this.jump_to_transparent_server(
                                                                                    target_srv_sel
                                                                                        .clone(),
                                                                                    window,
                                                                                    cx,
                                                                                );
                                                                            },
                                                                        )),
                                                                ),
                                                        ),
                                                )
                                            }),
                                    )
                                    // Applications (In-Box Removable Tag Cards + native macOS .app picker)
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1p5()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(field_label(
                                                                t!(lang, "prefs.transparent.rules.apps_label"),
                                                                theme,
                                                            ))
                                                            .child(render_help_hover_icon(
                                                                "tp-rule-apps-help",
                                                                Anchor::TopLeft,
                                                                None,
                                                                t!(lang, "prefs.transparent.rules.apps_hint"),
                                                                None,
                                                                is_dark,
                                                                theme,
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .id("tp-pick-app")
                                                            .cursor_pointer()
                                                            .px_2p5()
                                                            .py_1()
                                                            .rounded(px(6.))
                                                            .bg(soft_pill_bg(is_dark))
                                                            .hover(|s| {
                                                                s.bg(theme.primary.opacity(0.14))
                                                                    .text_color(theme.primary)
                                                            })
                                                            .flex()
                                                            .items_center()
                                                            .gap_1()
                                                            .text_size(px(11.5))
                                                            .text_color(theme.foreground)
                                                            .on_click(cx.listener(
                                                                move |_this, _, window, cx| {
                                                                    let receiver = cx
                                                                        .prompt_for_paths(
                                                                            PathPromptOptions {
                                                                                files: true,
                                                                                directories: true,
                                                                                multiple: true,
                                                                                prompt: Some(
                                                                                    pick_prompt
                                                                                        .into(),
                                                                                ),
                                                                            },
                                                                        );
                                                                    cx.spawn_in(
                                                                        window,
                                                                        async move |weak, cx| {
                                                                            let res = receiver.await;
                                                                            let _ = weak.update_in(
                                                                                cx,
                                                                                |this, window, cx| {
                                                                                    if let Ok(Ok(Some(
                                                                                        paths,
                                                                                    ))) = res
                                                                                    {
                                                                                        let picked: Vec<
                                                                                            String,
                                                                                        > = paths
                                                                                            .into_iter()
                                                                                            .filter_map(
                                                                                                |p| {
                                                                                                    p.file_name()
                                                                                                        .map(
                                                                                                            |n| {
                                                                                                                n.to_string_lossy()
                                                                                                                    .to_string()
                                                                                                            },
                                                                                                        )
                                                                                                },
                                                                                            )
                                                                                            .filter(|s| {
                                                                                                !s.is_empty()
                                                                                            })
                                                                                            .collect();
                                                                                        if !picked
                                                                                            .is_empty()
                                                                                        {
                                                                                            this.append_picked_tp_apps(picked, cx);
                                                                                        }
                                                                                    }
                                                                                    restore_window_focus(window, cx);
                                                                                },
                                                                            );
                                                                        },
                                                                    )
                                                                    .detach();
                                                                },
                                                            ))
                                                            .child(
                                                                Icon::new(LucideIcon::FolderOpen)
                                                                    .size(px(11.5)),
                                                            )
                                                            .child(t!(lang, "common.choose_app")),
                                                    ),
                                            )
                                            .child(render_tag_input_box(
                                                "tp-apps-tagbox",
                                                TagKind::App,
                                                &app_chips,
                                                &self.tp.rule_apps_input,
                                                lang,
                                                theme,
                                                window,
                                                cx,
                                                |this, idx, _window, cx| {
                                                    if let Some(r) = this.selected_custom_rule_mut()
                                                        && idx < r.apps.len()
                                                    {
                                                        r.apps.remove(idx);
                                                        cx.notify();
                                                    }
                                                },
                                            )),
                                    )
                                    // Target Hosts (In-Box Removable Tag Cards — NO Target Ports!)
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1p5()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(field_label(
                                                        t!(lang, "common.target_hosts"),
                                                        theme,
                                                    ))
                                                    .child(render_help_hover_icon(
                                                        "tp-rule-hosts-help",
                                                        Anchor::TopLeft,
                                                        None,
                                                        t!(lang, "prefs.transparent.rules.hosts_hint"),
                                                        None,
                                                        is_dark,
                                                        theme,
                                                    )),
                                            )
                                            .child(render_tag_input_box(
                                                "tp-hosts-tagbox",
                                                TagKind::Host,
                                                &host_chips,
                                                &self.tp.rule_hosts_input,
                                                lang,
                                                theme,
                                                window,
                                                cx,
                                                |this, idx, _window, cx| {
                                                    if let Some(r) = this.selected_custom_rule_mut()
                                                        && idx < r.hosts.len()
                                                    {
                                                        r.hosts.remove(idx);
                                                        cx.notify();
                                                    }
                                                },
                                            )),
                                    ),
                            ),
                    )
            }
        }
    }

    fn append_picked_tp_apps(&mut self, picked: Vec<String>, cx: &mut Context<Self>) {
        if let Some(rule) = self.selected_custom_rule_mut() {
            for app in picked {
                commit_tag_tokens(&mut rule.apps, &app);
            }
            cx.notify();
        }
    }
}
