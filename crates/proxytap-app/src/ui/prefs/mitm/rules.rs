use std::time::Duration;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::button::Button;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::hover_card::HoverCard;
use gpui_kit::component::input::Input;
use gpui_kit::component::popover::Popover;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_mitm::{
    HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget, HeaderValidationError,
    JsonBodyRewriteAction, JsonPathError, JsonRewriteOp, MitmMatchOrigin, MitmRuleAction,
    UrlRuleAction, UrlScheme, validate_header_action, validate_json_action,
};
use proxytap_transparent::classify_host_token;
use proxytap_tray::config::AppLanguage;

use super::super::super::tag_input::{
    TagKind, host_token_error_detail, render_tag_input_box, summarize_chips,
};
use super::super::super::theme::{
    danger_color, elevated_card_bg, section_card_bg, segmented_active_bg, segmented_track_bg,
    soft_border, soft_pill_bg, success_color, warning_color,
};
use super::super::super::tooltip::HoverTooltipExt;
use super::super::super::window_shell::restore_window_focus;
use super::super::PrefsView;
use super::super::widgets::{count_chip, field_label, hit_badge, soft_badge, toolbar_icon_btn};
use super::{
    MitmRuleSimulation, MitmSubTab, UrlRewriteSubTab, UrlRuleDraft, format_inline_header_error,
    format_inline_json_error, json_value_placeholder, rewrite_value_placeholder,
};

fn render_help_hover_icon(
    id: impl Into<ElementId>,
    anchor: Anchor,
    title: Option<&'static str>,
    body: &'static str,
    examples: Option<(&'static str, &'static [(&'static str, &'static str)])>,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> AnyElement {
    let fg = theme.foreground;
    let muted = theme.muted_foreground;
    let primary = theme.primary;
    let border = soft_border(is_dark);
    let pill = soft_pill_bg(is_dark);

    HoverCard::new(id)
        .anchor(anchor)
        .open_delay(Duration::from_millis(110))
        .close_delay(Duration::from_millis(280))
        .trigger(
            div()
                .w(px(16.))
                .h(px(16.))
                .rounded_full()
                .border_1()
                .border_color(border)
                .bg(pill)
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .text_size(px(10.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(muted)
                .hover(move |s| s.border_color(primary).text_color(primary))
                .child("?"),
        )
        .content(move |_, _, _| {
            let mut card = div()
                .w(px(330.))
                .p_3()
                .flex()
                .flex_col()
                .gap_1p5()
                .text_xs()
                .text_color(fg);
            if let Some(t_str) = title {
                card = card.child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(fg)
                        .child(t_str),
                );
            }
            for line in body.lines() {
                card = card.child(div().text_color(muted).child(line.to_string()));
            }
            if let Some((ex_title, pairs)) = examples {
                card = card.child(
                    div()
                        .pt_1()
                        .border_t_1()
                        .border_color(border)
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(fg)
                                .child(ex_title),
                        )
                        .children(pairs.iter().map(|(code, desc)| {
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .text_size(px(11.))
                                .child(
                                    div()
                                        .px_1p5()
                                        .py_0p5()
                                        .rounded(px(4.))
                                        .bg(pill)
                                        .font_family("Menlo")
                                        .text_color(primary)
                                        .child(*code),
                                )
                                .child(div().text_color(muted).child(*desc))
                        })),
                );
            }
            card
        })
        .into_any_element()
}

fn wrap_with_hover_hint(
    id: impl Into<ElementId>,
    anchor: Anchor,
    hint: &'static str,
    trigger: impl IntoElement + 'static,
    theme: &gpui_kit::component::Theme,
) -> AnyElement {
    let fg = theme.foreground;
    HoverCard::new(id)
        .anchor(anchor)
        .open_delay(Duration::from_millis(160))
        .close_delay(Duration::from_millis(240))
        .trigger(trigger)
        .content(move |_, _, _| {
            div()
                .w(px(280.))
                .p_2p5()
                .text_xs()
                .text_color(fg)
                .child(hint)
        })
        .into_any_element()
}

impl PrefsView {
    pub(super) fn render_mitm_rules_view(
        &self,
        sim_result: Option<&MitmRuleSimulation>,
        ca_trusted: bool,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let amber = warning_color(is_dark);
        let red = danger_color(is_dark);

        let q = self
            .mitm
            .search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();

        let matched_custom_id = sim_result.and_then(|s| {
            if s.is_plain_http {
                s.policy.matched_rule_id.as_deref()
            } else {
                s.policy
                    .matched_rule_id
                    .as_deref()
                    .or(match &s.mitm.origin {
                        MitmMatchOrigin::CustomRule { id, .. } => Some(id.as_str()),
                        _ => None,
                    })
            }
        });

        let sel_idx = self.selected_mitm_rule_index();
        let can_del = sel_idx.is_some();
        let can_up = sel_idx.is_some_and(|i| i > 0);
        let can_down = sel_idx.is_some_and(|i| i + 1 < self.mitm.rules.len());
        let footer_count = tf!(
            lang,
            "prefs.mitm.rules.count",
            count = self.mitm.rules.len()
        );

        let mut list_items: Vec<AnyElement> = Vec::new();

        for (idx, rule) in self.mitm.rules.iter().enumerate() {
            if !q.is_empty() {
                let url_hay: String = rule
                    .url_rules
                    .iter()
                    .map(|u| {
                        let hdrs: String = u
                            .header_rewrites
                            .iter()
                            .map(|a| format!("{} {}", a.name, a.value))
                            .collect::<Vec<_>>()
                            .join(" ");
                        let jsons: String = u
                            .json_rewrites
                            .iter()
                            .map(|a| format!("{} {}", a.path, a.value))
                            .collect::<Vec<_>>()
                            .join(" ");
                        format!("{} {} {}", u.formatted_url(), hdrs, jsons)
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let hay = format!("{} {} {}", rule.name, rule.apps.join(" "), url_hay)
                    .to_ascii_lowercase();
                if !hay.contains(q.as_str()) {
                    continue;
                }
            }
            let rule_id = rule.id.clone();
            let toggle_id = rule.id.clone();
            let selected = self.mitm.selected_rule_id.as_deref() == Some(rule.id.as_str());
            let hit = matched_custom_id == Some(rule.id.as_str());
            let is_decrypt = rule.action == MitmRuleAction::Decrypt;
            let rw_count = rule.active_rewrite_count();
            let blk_count = rule.active_block_count();
            let (badge_text, badge_color) = if is_decrypt {
                (t!(lang, "prefs.mitm.action.decrypt").to_string(), amber)
            } else {
                (
                    t!(lang, "prefs.mitm.action.bypass").to_string(),
                    theme.muted_foreground,
                )
            };
            let url_summary = rule.url_summary();
            let app_summary = summarize_chips(&rule.apps);
            let summary_line = tf!(
                lang,
                "prefs.mitm.rules.summary_line",
                hosts = url_summary,
                apps = app_summary
            );

            list_items.push(
                div()
                    .id(("mitm-rule-row", idx))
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
                        this.select_mitm_rule(rule_id.clone(), window, cx);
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
                                                Checkbox::new(("mitm-rule-cb", idx))
                                                    .small()
                                                    .checked(rule.enabled)
                                                    .on_click(cx.listener(
                                                        move |this, checked: &bool, _window, cx| {
                                                            if let Some(r) = this
                                                                .mitm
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
                                            .id(("mitm-rule-name-tip", idx))
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .full_text_tooltip(rule_title.clone(), false)
                                            .child(rule_title)
                                    })
                                    .when(hit, |el| {
                                        el.child(hit_badge(t!(lang, "common.hit"), amber))
                                    }),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .when(blk_count > 0, |el| {
                                        let blk_label = tf!(
                                            lang,
                                            "prefs.mitm.rules.block_count_badge",
                                            count = blk_count
                                        );
                                        el.child(soft_badge(blk_label, red))
                                    })
                                    .when(rw_count > 0, |el| {
                                        let rw_label = tf!(
                                            lang,
                                            "prefs.mitm.rules.rw_badge",
                                            count = rw_count
                                        );
                                        el.child(soft_badge(rw_label, theme.primary))
                                    })
                                    .child(soft_badge(badge_text, badge_color)),
                            ),
                    )
                    .child(
                        div()
                            .id(("mitm-rule-summary-tip", idx))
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

        if self.mitm.rules.is_empty() {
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
                    .child(t!(lang, "prefs.mitm.rules.empty_hint"))
                    .into_any_element(),
            );
        }

        div()
            .flex_1()
            .min_h(px(0.))
            .flex()
            .flex_col()
            .overflow_hidden()
            // Actionable CA Trust Reminder ONLY when MITM is enabled and CA is untrusted
            .when(self.mitm.enabled && !ca_trusted, |el| {
                el.child(
                    div()
                        .flex_shrink_0()
                        .px_4()
                        .py_2()
                        .border_b_1()
                        .border_color(amber.opacity(0.35))
                        .bg(amber.opacity(0.10))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    Icon::new(LucideIcon::TriangleAlert)
                                        .size(px(14.))
                                        .text_color(amber),
                                )
                                .child(
                                    div()
                                        .id("mitm-ca-untrusted-banner-tip")
                                        .flex_1()
                                        .min_w(px(0.))
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .truncate()
                                        .full_text_tooltip(
                                            t!(lang, "prefs.mitm.banner.ca_untrusted"),
                                            false,
                                        )
                                        .child(t!(lang, "prefs.mitm.banner.ca_untrusted")),
                                ),
                        )
                        .child(
                            div()
                                .id("mitm-jump-to-ca")
                                .flex_shrink_0()
                                .cursor_pointer()
                                .px_2p5()
                                .py_1()
                                .rounded(px(6.))
                                .bg(amber.opacity(0.18))
                                .hover(|s| s.bg(amber.opacity(0.28)))
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(amber)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.flush_selected_mitm_rule_inputs(window, cx);
                                    this.mitm.sub_tab = MitmSubTab::Ca;
                                    this.refresh_mitm_ca_info_async(window, cx);
                                    cx.notify();
                                }))
                                .child(t!(lang, "prefs.mitm.banner.trust_ca_link")),
                        ),
                )
            })
            // Split Master-Detail
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .flex()
                    .overflow_hidden()
                    // Left Rule List
                    .child(
                        div()
                            .w(px(340.))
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
                                            .id("mitm-search-input-tip")
                                            .flex_1()
                                            .min_w(px(0.))
                                            .input_value_tooltip(&self.mitm.search_input, false)
                                            .child(Input::new(&self.mitm.search_input).small()),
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
                                    .id("prefs-mitm-rules-list-scroll")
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
                                                    "mitm-rule-add",
                                                    LucideIcon::Plus,
                                                    true,
                                                    is_dark,
                                                    theme,
                                                )
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.add_mitm_rule(window, cx);
                                                })),
                                            )
                                            .child(
                                                toolbar_icon_btn(
                                                    "mitm-rule-del",
                                                    LucideIcon::Minus,
                                                    can_del,
                                                    is_dark,
                                                    theme,
                                                )
                                                .when(can_del, |el| {
                                                    el.on_click(cx.listener(
                                                        |this, _, window, cx| {
                                                            this.delete_selected_mitm_rule(
                                                                window, cx,
                                                            );
                                                        },
                                                    ))
                                                }),
                                            )
                                            .child(
                                                div()
                                                    .w(px(1.))
                                                    .h(px(14.))
                                                    .mx_1()
                                                    .bg(soft_border(is_dark)),
                                            )
                                            .child(
                                                toolbar_icon_btn(
                                                    "mitm-rule-up",
                                                    LucideIcon::ChevronUp,
                                                    can_up,
                                                    is_dark,
                                                    theme,
                                                )
                                                .when(can_up, |el| {
                                                    el.on_click(cx.listener(
                                                        |this, _, window, cx| {
                                                            this.move_selected_mitm_rule(
                                                                -1, window, cx,
                                                            );
                                                        },
                                                    ))
                                                }),
                                            )
                                            .child(
                                                toolbar_icon_btn(
                                                    "mitm-rule-down",
                                                    LucideIcon::ChevronDown,
                                                    can_down,
                                                    is_dark,
                                                    theme,
                                                )
                                                .when(can_down, |el| {
                                                    el.on_click(cx.listener(
                                                        |this, _, window, cx| {
                                                            this.move_selected_mitm_rule(
                                                                1, window, cx,
                                                            );
                                                        },
                                                    ))
                                                }),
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
                    // Right Rule Detail
                    .child(self.render_mitm_rule_detail(lang, theme, window, cx)),
            )
            .into_any_element()
    }

    fn render_mitm_rule_detail(
        &self,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);

        let Some((rule_idx, rule)) = self.mitm.selected_rule_id.as_deref().and_then(|sel_id| {
            self.mitm
                .rules
                .iter()
                .enumerate()
                .find(|(_, r)| r.id == sel_id)
        }) else {
            return div()
                .flex_1()
                .min_w(px(0.))
                .bg(theme.background)
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap_2()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(t!(lang, "prefs.mitm.rules.select_prompt"));
        };

        let rule_enabled = rule.enabled;
        let is_decrypt = rule.action == MitmRuleAction::Decrypt;
        let https_disabled = !is_decrypt || !self.mitm.enabled;
        let https_disabled_reason = if !is_decrypt {
            t!(lang, "prefs.mitm.rules.scheme_https_disabled_bypass")
        } else {
            t!(lang, "prefs.mitm.rules.scheme_https_disabled_mitm_off")
        };
        let app_chips = rule.apps.clone();
        let url_rules = rule.url_rules.clone();
        let url_rule_count = url_rules.len();
        let pick_prompt = t!(lang, "common.choose_application");

        div()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .bg(theme.background)
            .flex()
            .flex_col()
            .overflow_hidden()
            // Compact Card Header: #N + inline Name Input + Decrypt/Bypass Switch (with HoverCards) + Enabled Checkbox
            .child(
                div()
                    .flex_shrink_0()
                    .px_5()
                    .py_3()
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
                                    .id("mitm-rule-name-input-tip")
                                    .flex_1()
                                    .min_w(px(120.))
                                    .input_value_tooltip(&self.mitm.rule_name_input, false)
                                    .child(Input::new(&self.mitm.rule_name_input).small()),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_0p5()
                                    .p_0p5()
                                    .rounded(px(8.))
                                    .bg(segmented_track_bg(is_dark))
                                    .child(wrap_with_hover_hint(
                                        "mitm-act-decrypt-hover",
                                        Anchor::TopRight,
                                        t!(lang, "prefs.mitm.action.decrypt_hover"),
                                        div()
                                            .id("mitm-act-decrypt")
                                            .cursor_pointer()
                                            .px_2p5()
                                            .py_1()
                                            .rounded(px(6.))
                                            .bg(if is_decrypt {
                                                segmented_active_bg(is_dark)
                                            } else {
                                                gpui_kit::transparent_black()
                                            })
                                            .when(is_decrypt, |el| el.shadow_xs())
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(if is_decrypt {
                                                amber
                                            } else {
                                                theme.muted_foreground
                                            })
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                if let Some(r) = this.selected_mitm_rule_mut() {
                                                    r.action = MitmRuleAction::Decrypt;
                                                    cx.notify();
                                                }
                                            }))
                                            .child(Icon::new(LucideIcon::LockOpen).size(px(11.5)))
                                            .child(t!(lang, "prefs.mitm.tester.https_decrypt")),
                                        theme,
                                    ))
                                    .child(wrap_with_hover_hint(
                                        "mitm-act-bypass-hover",
                                        Anchor::TopRight,
                                        t!(lang, "prefs.mitm.action.bypass_hover"),
                                        div()
                                            .id("mitm-act-bypass")
                                            .cursor_pointer()
                                            .px_2p5()
                                            .py_1()
                                            .rounded(px(6.))
                                            .bg(if !is_decrypt {
                                                segmented_active_bg(is_dark)
                                            } else {
                                                gpui_kit::transparent_black()
                                            })
                                            .when(!is_decrypt, |el| el.shadow_xs())
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(if !is_decrypt {
                                                green
                                            } else {
                                                theme.muted_foreground
                                            })
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                if let Some(r) = this.selected_mitm_rule_mut() {
                                                    r.action = MitmRuleAction::Bypass;
                                                    cx.notify();
                                                }
                                            }))
                                            .child(Icon::new(LucideIcon::Lock).size(px(11.5)))
                                            .child(t!(lang, "prefs.mitm.action.bypass_long")),
                                        theme,
                                    )),
                            )
                            .child(
                                Checkbox::new("mitm-edit-rule-enabled")
                                    .small()
                                    .checked(rule_enabled)
                                    .label(t!(lang, "common.enabled"))
                                    .on_click(cx.listener(|this, checked: &bool, _window, cx| {
                                        if let Some(r) = this.selected_mitm_rule_mut() {
                                            r.enabled = *checked;
                                            cx.notify();
                                        }
                                    })),
                            ),
                    ),
            )
            // Scrollable Card Body
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scrollbar()
                    .id("prefs-mitm-rule-detail-scroll")
                    .child(
                        div()
                            .w_full()
                            .px_5()
                            .py_4()
                            .flex()
                            .flex_col()
                            .gap_4()
                            // Compact Applications Row (with `?` HoverCard instead of standalone block)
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
                                                        t!(lang, "prefs.mitm.rules.apps_optional"),
                                                        theme,
                                                    ))
                                                    .child(render_help_hover_icon(
                                                        "mitm-apps-help",
                                                        Anchor::TopLeft,
                                                        None,
                                                        t!(lang, "prefs.mitm.rules.apps_hover"),
                                                        None,
                                                        is_dark,
                                                        theme,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .id("mitm-pick-app")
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
                                                            let receiver = cx.prompt_for_paths(
                                                                PathPromptOptions {
                                                                    files: true,
                                                                    directories: true,
                                                                    multiple: true,
                                                                    prompt: Some(
                                                                        pick_prompt.into(),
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
                                                                                    this.append_picked_mitm_apps(picked, cx);
                                                                                }
                                                                            }
                                                                            restore_window_focus(
                                                                                window, cx,
                                                                            );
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
                                        "mitm-apps-tagbox",
                                        TagKind::App,
                                        &app_chips,
                                        &self.mitm.rule_apps_input,
                                        lang,
                                        theme,
                                        window,
                                        cx,
                                        |this, idx, _window, cx| {
                                            if let Some(r) = this.selected_mitm_rule_mut()
                                                && idx < r.apps.len()
                                            {
                                                r.apps.remove(idx);
                                                cx.notify();
                                            }
                                        },
                                    )),
                            )
                            // Unified URL Rules Section (NO legacy bypass chip editor!)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_2p5()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(field_label(
                                                t!(lang, "prefs.mitm.rules.url_section_title"),
                                                theme,
                                            ))
                                            .child(count_chip(url_rule_count, is_dark, theme)),
                                    )
                                    .children(url_rules.iter().enumerate().map(|(u_idx, ur)| {
                                        self.render_url_rule_card(
                                            u_idx,
                                            url_rule_count,
                                            ur,
                                            is_decrypt,
                                            https_disabled,
                                            https_disabled_reason,
                                            lang,
                                            theme,
                                            cx,
                                        )
                                    }))
                                    .child(
                                        div()
                                            .id("mitm-add-url-rule")
                                            .w_full()
                                            .cursor_pointer()
                                            .px_3()
                                            .py_2()
                                            .rounded(px(8.))
                                            .border_1()
                                            .border_color(theme.primary.opacity(0.28))
                                            .bg(theme.primary.opacity(0.08))
                                            .hover(|s| s.bg(theme.primary.opacity(0.16)))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .gap_1p5()
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.primary)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.add_url_rule_to_selected(window, cx);
                                            }))
                                            .child(Icon::new(LucideIcon::Plus).size(px(12.)))
                                            .child(t!(lang, "prefs.mitm.rules.add_url_rule")),
                                    ),
                            ),
                    ),
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn render_url_rule_card(
        &self,
        u_idx: usize,
        total_urls: usize,
        ur: &UrlRuleDraft,
        card_is_decrypt: bool,
        https_disabled: bool,
        https_disabled_reason: &'static str,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_dark = theme.is_dark();
        let red = danger_color(is_dark);
        let amber = warning_color(is_dark);

        let uid_cb = ur.id.clone();
        let uid_toggle = ur.id.clone();
        let uid_up = ur.id.clone();
        let uid_down = ur.id.clone();
        let uid_del = ur.id.clone();
        let uid_act_rw = ur.id.clone();
        let uid_act_ret = ur.id.clone();
        let uid_act_blk = ur.id.clone();

        let is_block = ur.action == UrlRuleAction::Block;
        let is_return = !is_block && ur.stop_after_match;
        let is_rewrite_continue = !is_block && !ur.stop_after_match;
        let can_up = u_idx > 0;
        let can_down = u_idx + 1 < total_urls;
        let can_del = total_urls > 1;
        let rw_count = ur.active_rewrite_count();

        let status_pill = if is_block {
            soft_badge(t!(lang, "prefs.mitm.rules.block_badge").to_string(), red)
        } else if is_return {
            if rw_count > 0 {
                soft_badge(
                    tf!(lang, "prefs.mitm.rules.rw_return_badge", count = rw_count),
                    amber,
                )
            } else {
                soft_badge(t!(lang, "prefs.mitm.rules.return_badge").to_string(), amber)
            }
        } else if rw_count > 0 {
            soft_badge(
                tf!(lang, "prefs.mitm.rules.rw_badge", count = rw_count),
                theme.primary,
            )
        } else if !card_is_decrypt {
            soft_badge(
                t!(lang, "prefs.mitm.action.bypass").to_string(),
                theme.muted_foreground,
            )
        } else if ur.scheme == UrlScheme::Http {
            soft_badge("HTTP".to_string(), theme.muted_foreground)
        } else {
            soft_badge(
                t!(lang, "prefs.mitm.action.decrypt").to_string(),
                theme.muted_foreground,
            )
        };

        let scheme_effectively_inactive = https_disabled && ur.scheme == UrlScheme::Https;

        let host_err = {
            let trimmed = ur.host.trim();
            if trimmed.is_empty() {
                None
            } else {
                classify_host_token(trimmed)
                    .filter(|k| !k.is_valid())
                    .map(|k| host_token_error_detail(k, lang))
            }
        };

        let prefs_handle = cx.entity();
        let uid_scheme = ur.id.clone();
        let current_scheme = ur.scheme;

        div()
            .rounded(px(10.))
            .border_1()
            .border_color(if is_block && ur.enabled {
                red.opacity(0.35)
            } else if is_return && ur.enabled {
                amber.opacity(0.35)
            } else {
                soft_border(is_dark)
            })
            .bg(elevated_card_bg(is_dark))
            .when(!ur.enabled, |el| el.opacity(0.55))
            .overflow_hidden()
            .flex()
            .flex_col()
            // URL Rule Header (NO `Part 1` tag! Shows URL directly)
            .child(
                div()
                    .px_3()
                    .py_2()
                    .bg(section_card_bg(is_dark))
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
                            .gap_2()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .child(
                                        Checkbox::new(("mitm-url-cb", u_idx))
                                            .small()
                                            .checked(ur.enabled)
                                            .on_click(cx.listener(
                                                move |this, checked: &bool, _window, cx| {
                                                    if let Some(r) = this.selected_mitm_rule_mut()
                                                        && let Some(u) = r
                                                            .url_rules
                                                            .iter_mut()
                                                            .find(|x| x.id == uid_cb)
                                                    {
                                                        u.enabled = *checked;
                                                        cx.notify();
                                                    }
                                                },
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .id(("mitm-url-toggle", u_idx))
                                    .flex_1()
                                    .min_w(px(0.))
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .on_click(cx.listener(move |this, _, _window, cx| {
                                        if let Some(r) = this.selected_mitm_rule_mut()
                                            && let Some(u) =
                                                r.url_rules.iter_mut().find(|x| x.id == uid_toggle)
                                        {
                                            u.expanded = !u.expanded;
                                            cx.notify();
                                        }
                                    }))
                                    .child(
                                        Icon::new(if ur.expanded {
                                            LucideIcon::ChevronDown
                                        } else {
                                            LucideIcon::ChevronRight
                                        })
                                        .size(px(13.))
                                        .text_color(theme.muted_foreground),
                                    )
                                    .child({
                                        let formatted_url = ur.formatted_url();
                                        div()
                                            .id(("mitm-url-title-tip", u_idx))
                                            .flex_1()
                                            .min_w(px(0.))
                                            .font_family("Menlo")
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(
                                                if scheme_effectively_inactive
                                                    || ur.host.trim().is_empty()
                                                {
                                                    theme.muted_foreground
                                                } else {
                                                    theme.foreground
                                                },
                                            )
                                            .truncate()
                                            .full_text_tooltip(formatted_url.clone(), true)
                                            .child(formatted_url)
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_1()
                            .child(status_pill)
                            .child(
                                toolbar_icon_btn(
                                    SharedString::from(format!("mitm-url-up-{u_idx}")),
                                    LucideIcon::ChevronUp,
                                    can_up,
                                    is_dark,
                                    theme,
                                )
                                .when(can_up, |el| {
                                    el.on_click(cx.listener(move |this, _, _window, cx| {
                                        this.move_url_rule_in_selected(&uid_up, -1, cx);
                                    }))
                                }),
                            )
                            .child(
                                toolbar_icon_btn(
                                    SharedString::from(format!("mitm-url-down-{u_idx}")),
                                    LucideIcon::ChevronDown,
                                    can_down,
                                    is_dark,
                                    theme,
                                )
                                .when(can_down, |el| {
                                    el.on_click(cx.listener(move |this, _, _window, cx| {
                                        this.move_url_rule_in_selected(&uid_down, 1, cx);
                                    }))
                                }),
                            )
                            .child(
                                div()
                                    .id(("mitm-url-del", u_idx))
                                    .w(px(24.))
                                    .h(px(24.))
                                    .rounded(px(6.))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_color(if can_del {
                                        theme.muted_foreground
                                    } else {
                                        theme.muted_foreground.opacity(0.3)
                                    })
                                    .when(can_del, |el| {
                                        el.cursor_pointer()
                                            .hover(move |s| s.bg(red.opacity(0.12)).text_color(red))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.remove_url_rule_from_selected(
                                                    &uid_del, window, cx,
                                                );
                                            }))
                                    })
                                    .child(Icon::new(LucideIcon::X).size(px(12.))),
                            ),
                    ),
            )
            // Expanded URL Rule Body
            .when(ur.expanded, |card| {
                let Some(url_inputs) = self.mitm.url_inputs.get(&ur.id) else {
                    return card;
                };
                let scheme_label = format!("{} ▾", current_scheme.as_str());
                let fg_col = theme.foreground;
                let muted_col = theme.muted_foreground;
                let primary_col = theme.primary;
                let pill_col = soft_pill_bg(is_dark);

                let scheme_dropdown = Popover::new(("mitm-url-scheme-pop", u_idx))
                    .anchor(Anchor::TopLeft)
                    .trigger(
                        Button::new(("mitm-url-scheme-btn", u_idx))
                            .small()
                            .outline()
                            .label(scheme_label)
                            .font_family("Menlo")
                            .w(px(74.))
                            .when(scheme_effectively_inactive, |b| b.opacity(0.55)),
                    )
                    .content(move |state, _window, cx| {
                        let pop_entity = cx.entity();
                        let opts = [
                            (
                                UrlScheme::Any,
                                "*",
                                if https_disabled {
                                    t!(lang, "prefs.mitm.rules.scheme_any_plain_only")
                                } else {
                                    t!(lang, "prefs.mitm.rules.scheme_any_hint")
                                },
                                false,
                            ),
                            (
                                UrlScheme::Http,
                                "http",
                                t!(lang, "prefs.mitm.rules.scheme_http_hint"),
                                false,
                            ),
                            (
                                UrlScheme::Https,
                                "https",
                                if https_disabled {
                                    https_disabled_reason
                                } else {
                                    t!(lang, "prefs.mitm.rules.scheme_https_hint")
                                },
                                https_disabled,
                            ),
                        ];
                        let _ = state;
                        div()
                            .w(px(230.))
                            .p_1()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .children(opts.into_iter().enumerate().map(
                                |(oi, (sch, lbl, desc, disabled))| {
                                    let selected = current_scheme == sch;
                                    let prefs_h = prefs_handle.clone();
                                    let pop_h = pop_entity.clone();
                                    let uid_s = uid_scheme.clone();
                                    div()
                                        .id((
                                            SharedString::from(format!("mitm-sch-opt-{u_idx}")),
                                            oi,
                                        ))
                                        .px_2p5()
                                        .py_1p5()
                                        .rounded(px(6.))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .when(selected && !disabled, |el| {
                                            el.bg(primary_col.opacity(0.14))
                                        })
                                        .when(disabled, |el| el.opacity(0.45).cursor_not_allowed())
                                        .when(!disabled, |el| {
                                            el.cursor_pointer()
                                                .hover(move |s| s.bg(pill_col))
                                                .on_click(move |_, window, cx| {
                                                    prefs_h.update(cx, |this, cx| {
                                                        if let Some(r) =
                                                            this.selected_mitm_rule_mut()
                                                            && let Some(u) = r
                                                                .url_rules
                                                                .iter_mut()
                                                                .find(|x| x.id == uid_s)
                                                        {
                                                            u.scheme = sch;
                                                            cx.notify();
                                                        }
                                                    });
                                                    pop_h.update(cx, |p, cx| {
                                                        p.dismiss(window, cx);
                                                    });
                                                })
                                        })
                                        .child(
                                            div()
                                                .font_family("Menlo")
                                                .text_xs()
                                                .font_weight(if selected {
                                                    FontWeight::SEMIBOLD
                                                } else {
                                                    FontWeight::MEDIUM
                                                })
                                                .text_color(if disabled {
                                                    muted_col
                                                } else if selected {
                                                    primary_col
                                                } else {
                                                    fg_col
                                                })
                                                .child(lbl),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(muted_col)
                                                .truncate()
                                                .child(desc),
                                        )
                                },
                            ))
                    });

                card.child(
                    div()
                        .p_3()
                        .border_t_1()
                        .border_color(soft_border(is_dark))
                        .flex()
                        .flex_col()
                        .gap_3()
                        // URL Matcher Row (with horizontal scroll support so narrow panes never clip!)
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
                                            t!(lang, "prefs.mitm.rules.url_match_label"),
                                            theme,
                                        ))
                                        .child(render_help_hover_icon(
                                            ("mitm-url-match-help", u_idx),
                                            Anchor::TopLeft,
                                            Some(t!(lang, "prefs.mitm.rules.url_match_label")),
                                            t!(lang, "prefs.mitm.rules.url_match_hover"),
                                            None,
                                            is_dark,
                                            theme,
                                        )),
                                )
                                .child(
                                    div()
                                        .id(("mitm-url-bar-scroll", u_idx))
                                        .w_full()
                                        .overflow_x_scrollbar()
                                        .child(
                                            div()
                                                .w_full()
                                                .min_w(px(420.))
                                                .flex()
                                                .items_center()
                                                .gap_1p5()
                                                .child(scheme_dropdown)
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .font_family("Menlo")
                                                        .text_xs()
                                                        .text_color(theme.muted_foreground)
                                                        .child("://"),
                                                )
                                                .child(
                                                    div()
                                                        .id(("mitm-url-host-tip", u_idx))
                                                        .flex_1()
                                                        .min_w(px(150.))
                                                        .font_family("Menlo")
                                                        .input_value_tooltip(&url_inputs.host, true)
                                                        .child(
                                                            Input::new(&url_inputs.host).small(),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .id(("mitm-url-path-tip", u_idx))
                                                        .flex_1()
                                                        .min_w(px(150.))
                                                        .font_family("Menlo")
                                                        .input_value_tooltip(&url_inputs.path, true)
                                                        .child(
                                                            Input::new(&url_inputs.path).small(),
                                                        ),
                                                ),
                                        ),
                                )
                                .when_some(host_err, |el, msg| {
                                    el.child(div().text_size(px(11.)).text_color(red).child(msg))
                                }),
                        )
                        // Hit Action Row (Rewrite & Continue | Rewrite & RETURN | Block)
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(field_label(
                                    t!(lang, "prefs.mitm.rules.hit_action_label"),
                                    theme,
                                ))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_0p5()
                                        .p_0p5()
                                        .rounded(px(8.))
                                        .bg(segmented_track_bg(is_dark))
                                        .child(wrap_with_hover_hint(
                                            ("mitm-uact-rw-hover", u_idx),
                                            Anchor::TopRight,
                                            t!(lang, "prefs.mitm.rules.hit_action_rewrite_hover"),
                                            div()
                                                .id(("mitm-uact-rw", u_idx))
                                                .cursor_pointer()
                                                .px_2p5()
                                                .py_1()
                                                .rounded(px(6.))
                                                .bg(if is_rewrite_continue {
                                                    segmented_active_bg(is_dark)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .when(is_rewrite_continue, |el| el.shadow_xs())
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(if is_rewrite_continue {
                                                    theme.primary
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        if let Some(r) =
                                                            this.selected_mitm_rule_mut()
                                                            && let Some(u) = r
                                                                .url_rules
                                                                .iter_mut()
                                                                .find(|x| x.id == uid_act_rw)
                                                        {
                                                            u.action = UrlRuleAction::Rewrite;
                                                            u.stop_after_match = false;
                                                            cx.notify();
                                                        }
                                                    },
                                                ))
                                                .child(t!(
                                                    lang,
                                                    "prefs.mitm.rules.hit_action_rewrite"
                                                )),
                                            theme,
                                        ))
                                        .child(wrap_with_hover_hint(
                                            ("mitm-uact-ret-hover", u_idx),
                                            Anchor::TopRight,
                                            t!(lang, "prefs.mitm.rules.hit_action_return_hover"),
                                            div()
                                                .id(("mitm-uact-ret", u_idx))
                                                .cursor_pointer()
                                                .px_2p5()
                                                .py_1()
                                                .rounded(px(6.))
                                                .bg(if is_return {
                                                    amber.opacity(0.18)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .when(is_return, |el| el.shadow_xs())
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(if is_return {
                                                    amber
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        if let Some(r) =
                                                            this.selected_mitm_rule_mut()
                                                            && let Some(u) = r
                                                                .url_rules
                                                                .iter_mut()
                                                                .find(|x| x.id == uid_act_ret)
                                                        {
                                                            u.action = UrlRuleAction::Rewrite;
                                                            u.stop_after_match = true;
                                                            cx.notify();
                                                        }
                                                    },
                                                ))
                                                .child(t!(
                                                    lang,
                                                    "prefs.mitm.rules.hit_action_return"
                                                )),
                                            theme,
                                        ))
                                        .child(wrap_with_hover_hint(
                                            ("mitm-uact-blk-hover", u_idx),
                                            Anchor::TopRight,
                                            t!(lang, "prefs.mitm.rules.hit_action_block_hover"),
                                            div()
                                                .id(("mitm-uact-blk", u_idx))
                                                .cursor_pointer()
                                                .px_2p5()
                                                .py_1()
                                                .rounded(px(6.))
                                                .bg(if is_block {
                                                    red.opacity(0.18)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .when(is_block, |el| el.shadow_xs())
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(if is_block {
                                                    red
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, _window, cx| {
                                                        if let Some(r) =
                                                            this.selected_mitm_rule_mut()
                                                            && let Some(u) = r
                                                                .url_rules
                                                                .iter_mut()
                                                                .find(|x| x.id == uid_act_blk)
                                                        {
                                                            u.action = UrlRuleAction::Block;
                                                            u.stop_after_match = false;
                                                            cx.notify();
                                                        }
                                                    },
                                                ))
                                                .child(t!(
                                                    lang,
                                                    "prefs.mitm.rules.hit_action_block"
                                                )),
                                            theme,
                                        )),
                                ),
                        )
                        // 4-Tab Rewrite Editor (hidden completely when Block is selected!)
                        .when(!is_block, |body| {
                            body.child(
                                self.render_url_rule_rewrite_tabs(u_idx, ur, lang, theme, cx),
                            )
                        }),
                )
            })
            .into_any_element()
    }

    fn render_url_rule_rewrite_tabs(
        &self,
        u_idx: usize,
        ur: &UrlRuleDraft,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();

        let req_h_cnt = ur
            .header_rewrites
            .iter()
            .filter(|a| a.target == HeaderRewriteTarget::Request)
            .count();
        let resp_h_cnt = ur
            .header_rewrites
            .iter()
            .filter(|a| a.target == HeaderRewriteTarget::Response)
            .count();
        let req_j_cnt = ur
            .json_rewrites
            .iter()
            .filter(|a| a.target == HeaderRewriteTarget::Request)
            .count();
        let resp_j_cnt = ur
            .json_rewrites
            .iter()
            .filter(|a| a.target == HeaderRewriteTarget::Response)
            .count();

        let tabs = [
            (
                UrlRewriteSubTab::ReqHeader,
                t!(lang, "prefs.mitm.rules.subtab_req_header"),
                req_h_cnt,
            ),
            (
                UrlRewriteSubTab::RespHeader,
                t!(lang, "prefs.mitm.rules.subtab_resp_header"),
                resp_h_cnt,
            ),
            (
                UrlRewriteSubTab::ReqJson,
                t!(lang, "prefs.mitm.rules.subtab_req_json"),
                req_j_cnt,
            ),
            (
                UrlRewriteSubTab::RespJson,
                t!(lang, "prefs.mitm.rules.subtab_resp_json"),
                resp_j_cnt,
            ),
        ];

        let tab_strip = div()
            .id(("mitm-rw-tabs-scroll", u_idx))
            .w_full()
            .overflow_x_scrollbar()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .p_1()
                    .border_b_1()
                    .border_color(soft_border(is_dark))
                    .bg(section_card_bg(is_dark))
                    .children(tabs.into_iter().enumerate().map(|(ti, (tab, lbl, cnt))| {
                        let active = ur.active_tab == tab;
                        let uid = ur.id.clone();
                        div()
                            .id((SharedString::from(format!("mitm-rw-tab-{u_idx}")), ti))
                            .flex_shrink_0()
                            .cursor_pointer()
                            .px_2p5()
                            .py_1()
                            .rounded(px(6.))
                            .bg(if active {
                                segmented_active_bg(is_dark)
                            } else {
                                gpui_kit::transparent_black()
                            })
                            .when(active, |el| el.shadow_xs())
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .text_size(px(11.5))
                            .font_weight(if active {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(if active {
                                theme.foreground
                            } else {
                                theme.muted_foreground
                            })
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                if let Some(r) = this.selected_mitm_rule_mut()
                                    && let Some(u) = r.url_rules.iter_mut().find(|x| x.id == uid)
                                {
                                    u.active_tab = tab;
                                    cx.notify();
                                }
                            }))
                            .child(lbl)
                            .when(cnt > 0, |el| el.child(count_chip(cnt, is_dark, theme)))
                    })),
            );

        let tab_body = match ur.active_tab {
            UrlRewriteSubTab::ReqHeader => {
                let actions: Vec<&HeaderRewriteAction> = ur
                    .header_rewrites
                    .iter()
                    .filter(|a| a.target == HeaderRewriteTarget::Request)
                    .collect();
                self.render_header_rewrite_panel(
                    u_idx,
                    &ur.id,
                    HeaderRewriteTarget::Request,
                    &actions,
                    lang,
                    theme,
                    cx,
                )
            }
            UrlRewriteSubTab::RespHeader => {
                let actions: Vec<&HeaderRewriteAction> = ur
                    .header_rewrites
                    .iter()
                    .filter(|a| a.target == HeaderRewriteTarget::Response)
                    .collect();
                self.render_header_rewrite_panel(
                    u_idx,
                    &ur.id,
                    HeaderRewriteTarget::Response,
                    &actions,
                    lang,
                    theme,
                    cx,
                )
            }
            UrlRewriteSubTab::ReqJson => {
                let actions: Vec<&JsonBodyRewriteAction> = ur
                    .json_rewrites
                    .iter()
                    .filter(|a| a.target == HeaderRewriteTarget::Request)
                    .collect();
                self.render_json_rewrite_panel(
                    u_idx,
                    &ur.id,
                    HeaderRewriteTarget::Request,
                    &actions,
                    lang,
                    theme,
                    cx,
                )
            }
            UrlRewriteSubTab::RespJson => {
                let actions: Vec<&JsonBodyRewriteAction> = ur
                    .json_rewrites
                    .iter()
                    .filter(|a| a.target == HeaderRewriteTarget::Response)
                    .collect();
                self.render_json_rewrite_panel(
                    u_idx,
                    &ur.id,
                    HeaderRewriteTarget::Response,
                    &actions,
                    lang,
                    theme,
                    cx,
                )
            }
        };

        div()
            .rounded(px(9.))
            .border_1()
            .border_color(soft_border(is_dark))
            .bg(theme.background)
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(tab_strip)
            .child(tab_body)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_header_rewrite_panel(
        &self,
        u_idx: usize,
        url_rule_id: &str,
        target: HeaderRewriteTarget,
        actions: &[&HeaderRewriteAction],
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);
        let red = danger_color(is_dark);
        let target_tag = match target {
            HeaderRewriteTarget::Request => "req",
            HeaderRewriteTarget::Response => "resp",
        };
        let uid_add = url_rule_id.to_string();

        let mut rows: Vec<AnyElement> = Vec::new();
        if actions.is_empty() {
            rows.push(
                div()
                    .px_3()
                    .py_3()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(match target {
                        HeaderRewriteTarget::Request => {
                            t!(lang, "prefs.mitm.rewrite.empty_request")
                        }
                        HeaderRewriteTarget::Response => {
                            t!(lang, "prefs.mitm.rewrite.empty_response")
                        }
                    })
                    .into_any_element(),
            );
        } else {
            for (row_idx, act) in actions.iter().enumerate() {
                let Some(inputs) = self
                    .mitm
                    .rewrite_inputs
                    .get(&(url_rule_id.to_string(), act.id.clone()))
                else {
                    continue;
                };
                let uid_cb = url_rule_id.to_string();
                let aid_cb = act.id.clone();
                let uid_op = url_rule_id.to_string();
                let aid_set = act.id.clone();
                let aid_replace = act.id.clone();
                let aid_append = act.id.clone();
                let aid_rm = act.id.clone();
                let uid_del = url_rule_id.to_string();
                let aid_del = act.id.clone();

                let is_set = act.op == HeaderRewriteOp::Set;
                let is_replace = act.op == HeaderRewriteOp::Replace;
                let is_append = act.op == HeaderRewriteOp::Append;
                let is_del = act.op == HeaderRewriteOp::Remove;

                let inline_err = if !act.name.trim().is_empty() || !act.value.is_empty() {
                    validate_header_action(act)
                        .err()
                        .filter(|e| !matches!(e, HeaderValidationError::EmptyName))
                        .map(|e| format_inline_header_error(e, lang))
                } else {
                    None
                };

                rows.push(
                    div()
                        .px_3()
                        .py_2()
                        .border_t_1()
                        .border_color(soft_border(is_dark))
                        .when(!act.enabled, |el| el.opacity(0.5))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .id((
                                    SharedString::from(format!(
                                        "mitm-hdr-row-scroll-{u_idx}-{target_tag}"
                                    )),
                                    row_idx,
                                ))
                                .w_full()
                                .overflow_x_scrollbar()
                                .child(
                                    div()
                                        .w_full()
                                        .min_w(px(500.))
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            Checkbox::new((
                                                SharedString::from(format!(
                                                    "mitm-rw-cb-{u_idx}-{target_tag}"
                                                )),
                                                row_idx,
                                            ))
                                            .small()
                                            .checked(act.enabled)
                                            .on_click(cx.listener(
                                                move |this, checked: &bool, _window, cx| {
                                                    if let Some(r) = this.selected_mitm_rule_mut()
                                                        && let Some(u) = r
                                                            .url_rules
                                                            .iter_mut()
                                                            .find(|x| x.id == uid_cb)
                                                        && let Some(a) = u
                                                            .header_rewrites
                                                            .iter_mut()
                                                            .find(|a| a.id == aid_cb)
                                                    {
                                                        a.enabled = *checked;
                                                        cx.notify();
                                                    }
                                                },
                                            )),
                                        )
                                        // 4-Way Operation Switcher: Set | Edit | Append | Remove
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .flex()
                                                .items_center()
                                                .gap_0p5()
                                                .p_0p5()
                                                .rounded(px(6.))
                                                .bg(segmented_track_bg(is_dark))
                                                .text_size(px(11.))
                                                .child(self.render_hdr_op_chip(
                                                    format!("set-{u_idx}-{target_tag}"),
                                                    row_idx,
                                                    is_set,
                                                    theme.primary,
                                                    t!(lang, "prefs.mitm.rewrite.op_set"),
                                                    uid_op.clone(),
                                                    aid_set,
                                                    HeaderRewriteOp::Set,
                                                    theme,
                                                    cx,
                                                ))
                                                .child(self.render_hdr_op_chip(
                                                    format!("rep-{u_idx}-{target_tag}"),
                                                    row_idx,
                                                    is_replace,
                                                    amber,
                                                    t!(lang, "prefs.mitm.rewrite.op_replace"),
                                                    uid_op.clone(),
                                                    aid_replace,
                                                    HeaderRewriteOp::Replace,
                                                    theme,
                                                    cx,
                                                ))
                                                .child(self.render_hdr_op_chip(
                                                    format!("app-{u_idx}-{target_tag}"),
                                                    row_idx,
                                                    is_append,
                                                    green,
                                                    t!(lang, "prefs.mitm.rewrite.op_append"),
                                                    uid_op.clone(),
                                                    aid_append,
                                                    HeaderRewriteOp::Append,
                                                    theme,
                                                    cx,
                                                ))
                                                .child(self.render_hdr_op_chip(
                                                    format!("rm-{u_idx}-{target_tag}"),
                                                    row_idx,
                                                    is_del,
                                                    red,
                                                    t!(lang, "common.delete"),
                                                    uid_op,
                                                    aid_rm,
                                                    HeaderRewriteOp::Remove,
                                                    theme,
                                                    cx,
                                                )),
                                        )
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-hdr-name-tip-{u_idx}-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .w(px(148.))
                                                .flex_shrink_0()
                                                .font_family("Menlo")
                                                .input_value_tooltip(&inputs.name, true)
                                                .child(Input::new(&inputs.name).small()),
                                        )
                                        .child(if is_del {
                                            div()
                                                .flex_1()
                                                .min_w(px(120.))
                                                .h(px(26.))
                                                .px_2p5()
                                                .rounded(px(6.))
                                                .border_1()
                                                .border_color(soft_border(is_dark))
                                                .bg(section_card_bg(is_dark))
                                                .flex()
                                                .items_center()
                                                .text_size(px(11.))
                                                .text_color(theme.muted_foreground)
                                                .truncate()
                                                .child(t!(lang, "prefs.mitm.rewrite.remove_hint"))
                                                .into_any_element()
                                        } else {
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-hdr-val-tip-{u_idx}-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .flex_1()
                                                .min_w(px(140.))
                                                .font_family("Menlo")
                                                .input_value_tooltip(&inputs.value, true)
                                                .child(Input::new(&inputs.value).small())
                                                .into_any_element()
                                        })
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-del-{u_idx}-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .w(px(24.))
                                                .h(px(24.))
                                                .flex_shrink_0()
                                                .rounded(px(6.))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_color(theme.muted_foreground)
                                                .hover(move |s| {
                                                    s.bg(red.opacity(0.12)).text_color(red)
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.remove_header_rewrite_action(
                                                            &uid_del, &aid_del, window, cx,
                                                        );
                                                    },
                                                ))
                                                .child(Icon::new(LucideIcon::X).size(px(12.))),
                                        ),
                                ),
                        )
                        .when_some(inline_err, |el, msg| {
                            el.child(div().pl_6().text_size(px(11.)).text_color(red).child(msg))
                        })
                        .into_any_element(),
                );
            }
        }

        div()
            .flex()
            .flex_col()
            .child(
                div()
                    .px_3()
                    .py_2()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .child(
                        div()
                            .id(SharedString::from(format!(
                                "mitm-hdr-add-{u_idx}-{target_tag}"
                            )))
                            .cursor_pointer()
                            .px_2p5()
                            .py_0p5()
                            .rounded(px(6.))
                            .bg(theme.primary.opacity(0.13))
                            .hover(|s| s.bg(theme.primary.opacity(0.22)))
                            .flex()
                            .items_center()
                            .gap_1()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.primary)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.add_header_rewrite_to_url_rule(&uid_add, target, window, cx);
                            }))
                            .child(Icon::new(LucideIcon::Plus).size(px(11.)))
                            .child(t!(lang, "common.add")),
                    ),
            )
            .children(rows)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_json_rewrite_panel(
        &self,
        u_idx: usize,
        url_rule_id: &str,
        target: HeaderRewriteTarget,
        actions: &[&JsonBodyRewriteAction],
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);
        let red = danger_color(is_dark);
        let target_tag = match target {
            HeaderRewriteTarget::Request => "req",
            HeaderRewriteTarget::Response => "resp",
        };
        let uid_add = url_rule_id.to_string();

        static JSON_EXAMPLES_ZH: &[(&str, &str)] = &[
            ("location", "顶层字段"),
            ("test.name", "嵌套对象字段"),
            ("location.[0]", "数组下标元素"),
            ("location.[2].test", "数组元素内字段"),
            ("[0] / [2].\"test\"", "顶层数组下标"),
        ];
        static JSON_EXAMPLES_EN: &[(&str, &str)] = &[
            ("location", "Top-level key"),
            ("test.name", "Nested object key"),
            ("location.[0]", "Array element"),
            ("location.[2].test", "Field inside array"),
            ("[0] / [2].\"test\"", "Root array index"),
        ];
        let examples = match lang {
            AppLanguage::Zh => JSON_EXAMPLES_ZH,
            AppLanguage::En => JSON_EXAMPLES_EN,
        };

        let mut rows: Vec<AnyElement> = Vec::new();
        if actions.is_empty() {
            rows.push(
                div()
                    .px_3()
                    .py_3()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(match target {
                        HeaderRewriteTarget::Request => t!(lang, "prefs.mitm.json.empty_request"),
                        HeaderRewriteTarget::Response => t!(lang, "prefs.mitm.json.empty_response"),
                    })
                    .into_any_element(),
            );
        } else {
            for (row_idx, act) in actions.iter().enumerate() {
                let Some(inputs) = self
                    .mitm
                    .json_inputs
                    .get(&(url_rule_id.to_string(), act.id.clone()))
                else {
                    continue;
                };
                let uid_cb = url_rule_id.to_string();
                let jid_cb = act.id.clone();
                let uid_op = url_rule_id.to_string();
                let jid_edit = act.id.clone();
                let jid_add = act.id.clone();
                let jid_del_op = act.id.clone();
                let uid_del = url_rule_id.to_string();
                let jid_del = act.id.clone();

                let is_edit = act.op == JsonRewriteOp::Edit;
                let is_add = act.op == JsonRewriteOp::Add;
                let is_del = act.op == JsonRewriteOp::Delete;

                let inline_err = if !act.path.trim().is_empty() || !act.value.is_empty() {
                    validate_json_action(act)
                        .err()
                        .filter(|e| !matches!(e, JsonPathError::EmptyPath))
                        .map(|e| format_inline_json_error(e, lang))
                } else {
                    None
                };

                rows.push(
                    div()
                        .px_3()
                        .py_2()
                        .border_t_1()
                        .border_color(soft_border(is_dark))
                        .when(!act.enabled, |el| el.opacity(0.5))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .id((
                                    SharedString::from(format!(
                                        "mitm-json-row-scroll-{u_idx}-{target_tag}"
                                    )),
                                    row_idx,
                                ))
                                .w_full()
                                .overflow_x_scrollbar()
                                .child(
                                    div()
                                        .w_full()
                                        .min_w(px(480.))
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            Checkbox::new((
                                                SharedString::from(format!(
                                                    "mitm-jr-cb-{u_idx}-{target_tag}"
                                                )),
                                                row_idx,
                                            ))
                                            .small()
                                            .checked(act.enabled)
                                            .on_click(cx.listener(
                                                move |this, checked: &bool, _window, cx| {
                                                    if let Some(r) = this.selected_mitm_rule_mut()
                                                        && let Some(u) = r
                                                            .url_rules
                                                            .iter_mut()
                                                            .find(|x| x.id == uid_cb)
                                                        && let Some(a) = u
                                                            .json_rewrites
                                                            .iter_mut()
                                                            .find(|a| a.id == jid_cb)
                                                    {
                                                        a.enabled = *checked;
                                                        cx.notify();
                                                    }
                                                },
                                            )),
                                        )
                                        // 3-Way JSON Op Switcher: Edit | Add | Delete
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .flex()
                                                .items_center()
                                                .gap_0p5()
                                                .p_0p5()
                                                .rounded(px(6.))
                                                .bg(segmented_track_bg(is_dark))
                                                .text_size(px(11.))
                                                .child(self.render_json_op_chip(
                                                    format!("jedit-{u_idx}-{target_tag}"),
                                                    row_idx,
                                                    is_edit,
                                                    amber,
                                                    t!(lang, "prefs.mitm.json.op_edit"),
                                                    uid_op.clone(),
                                                    jid_edit,
                                                    JsonRewriteOp::Edit,
                                                    theme,
                                                    cx,
                                                ))
                                                .child(self.render_json_op_chip(
                                                    format!("jadd-{u_idx}-{target_tag}"),
                                                    row_idx,
                                                    is_add,
                                                    green,
                                                    t!(lang, "prefs.mitm.json.op_add"),
                                                    uid_op.clone(),
                                                    jid_add,
                                                    JsonRewriteOp::Add,
                                                    theme,
                                                    cx,
                                                ))
                                                .child(self.render_json_op_chip(
                                                    format!("jdel-{u_idx}-{target_tag}"),
                                                    row_idx,
                                                    is_del,
                                                    red,
                                                    t!(lang, "prefs.mitm.json.op_delete"),
                                                    uid_op,
                                                    jid_del_op,
                                                    JsonRewriteOp::Delete,
                                                    theme,
                                                    cx,
                                                )),
                                        )
                                        // JSON Path Input
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-json-path-tip-{u_idx}-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .flex_1()
                                                .min_w(px(150.))
                                                .font_family("Menlo")
                                                .input_value_tooltip(&inputs.path, true)
                                                .child(Input::new(&inputs.path).small()),
                                        )
                                        // Raw Value Input (NO type-guess badge — coerced at runtime!)
                                        .child(if is_del {
                                            div()
                                                .flex_1()
                                                .min_w(px(150.))
                                                .h(px(26.))
                                                .px_2p5()
                                                .rounded(px(6.))
                                                .border_1()
                                                .border_color(soft_border(is_dark))
                                                .bg(section_card_bg(is_dark))
                                                .flex()
                                                .items_center()
                                                .text_size(px(11.))
                                                .text_color(theme.muted_foreground)
                                                .truncate()
                                                .child(t!(lang, "prefs.mitm.json.delete_hint"))
                                                .into_any_element()
                                        } else {
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-json-val-tip-{u_idx}-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .flex_1()
                                                .min_w(px(150.))
                                                .font_family("Menlo")
                                                .input_value_tooltip(&inputs.value, true)
                                                .child(Input::new(&inputs.value).small())
                                                .into_any_element()
                                        })
                                        // Delete Row Button
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-jr-del-{u_idx}-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .w(px(24.))
                                                .h(px(24.))
                                                .flex_shrink_0()
                                                .rounded(px(6.))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_color(theme.muted_foreground)
                                                .hover(move |s| {
                                                    s.bg(red.opacity(0.12)).text_color(red)
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.remove_json_rewrite_action(
                                                            &uid_del, &jid_del, window, cx,
                                                        );
                                                    },
                                                ))
                                                .child(Icon::new(LucideIcon::X).size(px(12.))),
                                        ),
                                ),
                        )
                        .when_some(inline_err, |el, msg| {
                            el.child(div().pl_6().text_size(px(11.)).text_color(red).child(msg))
                        })
                        .into_any_element(),
                );
            }
        }

        div()
            .flex()
            .flex_col()
            .child(
                div()
                    .px_3()
                    .py_2()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .child(
                        div()
                            .id(SharedString::from(format!(
                                "mitm-json-add-{u_idx}-{target_tag}"
                            )))
                            .cursor_pointer()
                            .px_2p5()
                            .py_0p5()
                            .rounded(px(6.))
                            .bg(theme.primary.opacity(0.13))
                            .hover(|s| s.bg(theme.primary.opacity(0.22)))
                            .flex()
                            .items_center()
                            .gap_1()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.primary)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.add_json_rewrite_to_url_rule(&uid_add, target, window, cx);
                            }))
                            .child(Icon::new(LucideIcon::Plus).size(px(11.)))
                            .child(t!(lang, "prefs.mitm.json.add_btn")),
                    )
                    // `?` HoverCard for JSON Body rewrite rules & path syntax examples
                    .child(render_help_hover_icon(
                        SharedString::from(format!("mitm-json-help-{u_idx}-{target_tag}")),
                        Anchor::TopRight,
                        Some(t!(lang, "prefs.mitm.json.help_title")),
                        t!(lang, "prefs.mitm.json.help_body"),
                        Some((t!(lang, "prefs.mitm.json.help_examples_title"), examples)),
                        is_dark,
                        theme,
                    )),
            )
            .children(rows)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_hdr_op_chip(
        &self,
        id_prefix: String,
        row_idx: usize,
        active: bool,
        accent: Hsla,
        label: &'static str,
        url_rule_id: String,
        action_id: String,
        op: HeaderRewriteOp,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id((SharedString::from(id_prefix), row_idx))
            .cursor_pointer()
            .px_1p5()
            .py_0p5()
            .rounded(px(4.))
            .bg(if active {
                accent.opacity(0.16)
            } else {
                gpui_kit::transparent_black()
            })
            .text_color(if active {
                accent
            } else {
                theme.muted_foreground
            })
            .font_weight(if active {
                FontWeight::MEDIUM
            } else {
                FontWeight::NORMAL
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                this.set_mitm_rewrite_op(&url_rule_id, &action_id, op, window, cx);
            }))
            .child(label)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_json_op_chip(
        &self,
        id_prefix: String,
        row_idx: usize,
        active: bool,
        accent: Hsla,
        label: &'static str,
        url_rule_id: String,
        action_id: String,
        op: JsonRewriteOp,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id((SharedString::from(id_prefix), row_idx))
            .cursor_pointer()
            .px_1p5()
            .py_0p5()
            .rounded(px(4.))
            .bg(if active {
                accent.opacity(0.16)
            } else {
                gpui_kit::transparent_black()
            })
            .text_color(if active {
                accent
            } else {
                theme.muted_foreground
            })
            .font_weight(if active {
                FontWeight::MEDIUM
            } else {
                FontWeight::NORMAL
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                this.set_mitm_json_op(&url_rule_id, &action_id, op, window, cx);
            }))
            .child(label)
    }

    fn set_mitm_rewrite_op(
        &mut self,
        url_rule_id: &str,
        action_id: &str,
        op: HeaderRewriteOp,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.language;
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(ur) = rule.url_rules.iter_mut().find(|u| u.id == url_rule_id)
            && let Some(act) = ur.header_rewrites.iter_mut().find(|a| a.id == action_id)
        {
            act.op = op;
            if let Some(inp) = self
                .mitm
                .rewrite_inputs
                .get(&(url_rule_id.to_string(), action_id.to_string()))
            {
                let ph = rewrite_value_placeholder(op, lang);
                inp.value
                    .update(cx, |s, cx| s.set_placeholder(ph, window, cx));
            }
            cx.notify();
        }
    }

    fn set_mitm_json_op(
        &mut self,
        url_rule_id: &str,
        action_id: &str,
        op: JsonRewriteOp,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.language;
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(ur) = rule.url_rules.iter_mut().find(|u| u.id == url_rule_id)
            && let Some(act) = ur.json_rewrites.iter_mut().find(|a| a.id == action_id)
        {
            act.op = op;
            if let Some(inp) = self
                .mitm
                .json_inputs
                .get(&(url_rule_id.to_string(), action_id.to_string()))
            {
                let ph = json_value_placeholder(op, lang);
                inp.value
                    .update(cx, |s, cx| s.set_placeholder(ph, window, cx));
            }
            cx.notify();
        }
    }
}
