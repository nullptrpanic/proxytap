use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::Input;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::{Icon, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_mitm::{
    HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget, HeaderValidationError,
    MitmMatchOrigin, MitmRuleAction, validate_header_action,
};
use proxytap_tray::config::AppLanguage;

use super::super::super::tag_input::{TagKind, render_tag_input_box, summarize_chips};
use super::super::super::theme::{
    danger_color, elevated_card_bg, section_card_bg, segmented_active_bg, segmented_track_bg,
    soft_border, soft_pill_bg, success_color, warning_color,
};
use super::super::super::window_shell::restore_window_focus;
use super::super::PrefsView;
use super::super::widgets::{count_chip, field_label, hit_badge, soft_badge, toolbar_icon_btn};
use super::{
    MitmRuleSimulation, MitmSubTab, format_inline_header_error, rewrite_value_placeholder,
};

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

        let q = self
            .mitm
            .search_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();

        let matched_custom_id = sim_result.and_then(|s| {
            s.rewrite
                .matched_rule_id
                .as_deref()
                .or(match &s.mitm.origin {
                    MitmMatchOrigin::CustomRule { id, .. } => Some(id.as_str()),
                    _ => None,
                })
        });

        let has_any_enabled_rewrites = self
            .mitm
            .rules
            .iter()
            .any(|r| r.enabled && r.active_rewrite_count() > 0);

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
                let rw_hay: String = rule
                    .header_rewrites
                    .iter()
                    .map(|a| format!("{} {}", a.name, a.value))
                    .collect::<Vec<_>>()
                    .join(" ");
                let hay = format!(
                    "{} {} {} {}",
                    rule.name,
                    rule.apps.join(" "),
                    rule.hosts.join(" "),
                    rw_hay,
                )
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
            let (badge_text, badge_color) = if is_decrypt {
                (t!(lang, "prefs.mitm.action.decrypt").to_string(), amber)
            } else {
                (
                    t!(lang, "prefs.mitm.action.bypass").to_string(),
                    theme.muted_foreground,
                )
            };
            let host_summary = summarize_chips(&rule.hosts);
            let app_summary = summarize_chips(&rule.apps);
            let summary_line = tf!(
                lang,
                "prefs.mitm.rules.summary_line",
                hosts = host_summary,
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
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .child(rule.display_name(lang)),
                                    )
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
                            .pl_6()
                            .font_family("Menlo")
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .truncate()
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
            // Inline Untrusted CA Reminder Bar (only when MITM is checked and Root CA isn't trusted yet)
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
                                        .flex_1()
                                        .min_w(px(0.))
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .truncate()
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
            // Subtle HTTP-only info bar when MITM is OFF but Header Rewrites are configured
            .when(!self.mitm.enabled && has_any_enabled_rewrites, |el| {
                el.child(
                    div()
                        .flex_shrink_0()
                        .px_4()
                        .py_2()
                        .border_b_1()
                        .border_color(amber.opacity(0.30))
                        .bg(amber.opacity(0.08))
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(Icon::new(LucideIcon::Info).size(px(13.5)).text_color(amber))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .text_xs()
                                .text_color(theme.foreground)
                                .truncate()
                                .child(t!(lang, "prefs.mitm.banner.mitm_off")),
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
                                            .flex_1()
                                            .min_w(px(0.))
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
        let rule_name_title = rule.display_name(lang);
        let host_chips = rule.hosts.clone();
        let app_chips = rule.apps.clone();
        let header_rewrites = rule.header_rewrites.clone();
        let ca_trusted = self.is_mitm_ca_trusted();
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
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .child(rule_name_title),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(t!(lang, "prefs.mitm.rules.order_hint")),
                            ),
                    )
                    .child(
                        div().flex_shrink_0().child(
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
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scrollbar()
                    .id("prefs-mitm-rule-detail-scroll")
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
                                    .child(Input::new(&self.mitm.rule_name_input).small()),
                            )
                            // Action Toggle (Decrypt vs Bypass)
                            .child(
                                div()
                                    .p_3p5()
                                    .rounded(px(10.))
                                    .border_1()
                                    .border_color(soft_border(is_dark))
                                    .bg(section_card_bg(is_dark))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_3()
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_0p5()
                                            .child(field_label(
                                                t!(lang, "prefs.mitm.rules.action_heading"),
                                                theme,
                                            ))
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .text_color(theme.muted_foreground)
                                                    .child(t!(lang, "prefs.mitm.rules.plain_http_note")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .gap_0p5()
                                            .p_0p5()
                                            .rounded(px(8.))
                                            .bg(segmented_track_bg(is_dark))
                                            .child(
                                                div()
                                                    .id("mitm-act-decrypt")
                                                    .cursor_pointer()
                                                    .px_3()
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
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            if let Some(r) =
                                                                this.selected_mitm_rule_mut()
                                                            {
                                                                r.action =
                                                                    MitmRuleAction::Decrypt;
                                                                cx.notify();
                                                            }
                                                        },
                                                    ))
                                                    .child(
                                                        Icon::new(LucideIcon::LockOpen)
                                                            .size(px(11.5)),
                                                    )
                                                    .child(t!(lang, "prefs.mitm.tester.https_decrypt")),
                                            )
                                            .child(
                                                div()
                                                    .id("mitm-act-bypass")
                                                    .cursor_pointer()
                                                    .px_3()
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
                                                    .on_click(cx.listener(
                                                        |this, _, _window, cx| {
                                                            if let Some(r) =
                                                                this.selected_mitm_rule_mut()
                                                            {
                                                                r.action =
                                                                    MitmRuleAction::Bypass;
                                                                cx.notify();
                                                            }
                                                        },
                                                    ))
                                                    .child(
                                                        Icon::new(LucideIcon::Lock)
                                                            .size(px(11.5)),
                                                    )
                                                    .child(t!(lang, "prefs.mitm.action.bypass_long")),
                                            ),
                                    ),
                            )
                            // Target Hosts Tag Input
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1p5()
                                    .child(field_label(
                                        t!(lang, "common.target_hosts"),
                                        theme,
                                    ))
                                    .child(render_tag_input_box(
                                        "mitm-hosts-tagbox",
                                        TagKind::Host,
                                        &host_chips,
                                        &self.mitm.rule_hosts_input,
                                        lang,
                                        theme,
                                        window,
                                        cx,
                                        |this, idx, _window, cx| {
                                            if let Some(r) = this.selected_mitm_rule_mut()
                                                && idx < r.hosts.len()
                                            {
                                                r.hosts.remove(idx);
                                                cx.notify();
                                            }
                                        },
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "prefs.mitm.rules.hosts_hint")),
                                    ),
                            )
                            // Optional Applications Tag Input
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
                                            .child(field_label(
                                                t!(lang, "prefs.mitm.rules.apps_optional"),
                                                theme,
                                            ))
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
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .child(t!(lang, "prefs.mitm.rules.apps_hint")),
                                    ),
                            )
                            // Embedded Header Rewrite Section (Request & Response Headers)
                            .child(self.render_mitm_header_rewrite_section(
                                &header_rewrites,
                                is_decrypt,
                                ca_trusted,
                                lang,
                                theme,
                                cx,
                            )),
                    ),
            )
    }

    fn render_mitm_header_rewrite_section(
        &self,
        actions: &[HeaderRewriteAction],
        is_decrypt: bool,
        ca_trusted: bool,
        lang: AppLanguage,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);

        let (scope_text, scope_color) = if !is_decrypt {
            (
                t!(lang, "prefs.mitm.rewrite.scope_plain_only_bypass"),
                theme.muted_foreground,
            )
        } else if !self.mitm.enabled {
            (t!(lang, "prefs.mitm.rewrite.scope_mitm_off"), amber)
        } else if !ca_trusted {
            (t!(lang, "prefs.mitm.rewrite.scope_ca_untrusted"), amber)
        } else {
            (t!(lang, "prefs.mitm.rewrite.scope_http_and_https"), green)
        };

        let req_actions: Vec<&HeaderRewriteAction> = actions
            .iter()
            .filter(|a| a.target == HeaderRewriteTarget::Request)
            .collect();
        let resp_actions: Vec<&HeaderRewriteAction> = actions
            .iter()
            .filter(|a| a.target == HeaderRewriteTarget::Response)
            .collect();

        div()
            .pt_1()
            .flex()
            .flex_col()
            .gap_2p5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(field_label(
                                t!(lang, "prefs.mitm.rewrite.section_title"),
                                theme,
                            ))
                            .child(count_chip(actions.len(), is_dark, theme)),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_full()
                            .bg(scope_color.opacity(0.12))
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(scope_color)
                            .child(scope_text),
                    ),
            )
            .child(self.render_header_rewrite_card(
                HeaderRewriteTarget::Request,
                t!(lang, "prefs.mitm.rewrite.request_headers"),
                &req_actions,
                theme.primary,
                lang,
                theme,
                cx,
            ))
            .child(self.render_header_rewrite_card(
                HeaderRewriteTarget::Response,
                t!(lang, "prefs.mitm.rewrite.response_headers"),
                &resp_actions,
                theme.primary,
                lang,
                theme,
                cx,
            ))
    }

    #[allow(clippy::too_many_arguments)]
    fn render_header_rewrite_card(
        &self,
        target: HeaderRewriteTarget,
        title: &'static str,
        actions: &[&HeaderRewriteAction],
        accent: Hsla,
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

        let mut rows: Vec<AnyElement> = Vec::new();
        if actions.is_empty() {
            rows.push(
                div()
                    .px_3p5()
                    .py_2p5()
                    .border_t_1()
                    .border_color(soft_border(is_dark))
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
                let Some(inputs) = self.mitm.rewrite_inputs.get(&act.id) else {
                    continue;
                };
                let aid_cb = act.id.clone();
                let aid_set = act.id.clone();
                let aid_replace = act.id.clone();
                let aid_append = act.id.clone();
                let aid_rm = act.id.clone();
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
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    Checkbox::new((
                                        SharedString::from(format!("mitm-rw-cb-{target_tag}")),
                                        row_idx,
                                    ))
                                    .small()
                                    .checked(act.enabled)
                                    .on_click(cx.listener(
                                        move |this, checked: &bool, _window, cx| {
                                            if let Some(r) = this.selected_mitm_rule_mut()
                                                && let Some(a) = r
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
                                // 4-Way Operation Switcher: Set | Edit (if exists) | Append | Remove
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
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-set-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(if is_set {
                                                    theme.primary.opacity(0.16)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_set {
                                                    theme.primary
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .font_weight(if is_set {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.set_mitm_rewrite_op(
                                                            &aid_set,
                                                            HeaderRewriteOp::Set,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(t!(lang, "prefs.mitm.rewrite.op_set")),
                                        )
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-rep-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(if is_replace {
                                                    amber.opacity(0.16)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_replace {
                                                    amber
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .font_weight(if is_replace {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.set_mitm_rewrite_op(
                                                            &aid_replace,
                                                            HeaderRewriteOp::Replace,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(t!(lang, "prefs.mitm.rewrite.op_replace")),
                                        )
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-app-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(if is_append {
                                                    green.opacity(0.16)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_append {
                                                    green
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .font_weight(if is_append {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.set_mitm_rewrite_op(
                                                            &aid_append,
                                                            HeaderRewriteOp::Append,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(t!(lang, "prefs.mitm.rewrite.op_append")),
                                        )
                                        .child(
                                            div()
                                                .id((
                                                    SharedString::from(format!(
                                                        "mitm-rw-rm-{target_tag}"
                                                    )),
                                                    row_idx,
                                                ))
                                                .cursor_pointer()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(if is_del {
                                                    red.opacity(0.16)
                                                } else {
                                                    gpui_kit::transparent_black()
                                                })
                                                .text_color(if is_del {
                                                    red
                                                } else {
                                                    theme.muted_foreground
                                                })
                                                .font_weight(if is_del {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.set_mitm_rewrite_op(
                                                            &aid_rm,
                                                            HeaderRewriteOp::Remove,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                ))
                                                .child(t!(lang, "common.delete")),
                                        ),
                                )
                                // Header Name Input
                                .child(
                                    div()
                                        .w(px(154.))
                                        .flex_shrink_0()
                                        .font_family("Menlo")
                                        .child(Input::new(&inputs.name).small()),
                                )
                                // Header Value Input (or Remove Explanation Box)
                                .child(if is_del {
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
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
                                        .flex_1()
                                        .min_w(px(0.))
                                        .font_family("Menlo")
                                        .child(Input::new(&inputs.value).small())
                                        .into_any_element()
                                })
                                // Delete Row Button
                                .child(
                                    div()
                                        .id((
                                            SharedString::from(format!("mitm-rw-del-{target_tag}")),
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
                                        .hover(move |s| s.bg(red.opacity(0.12)).text_color(red))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.remove_mitm_rewrite_action(
                                                aid_del.clone(),
                                                window,
                                                cx,
                                            );
                                        }))
                                        .child(Icon::new(LucideIcon::X).size(px(12.))),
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
            .rounded(px(10.))
            .border_1()
            .border_color(soft_border(is_dark))
            .bg(elevated_card_bg(is_dark))
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(
                div()
                    .px_3p5()
                    .py_2()
                    .bg(section_card_bg(is_dark))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.foreground)
                                    .child(title),
                            )
                            .child(count_chip(actions.len(), is_dark, theme)),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("mitm-rw-add-{target_tag}")))
                            .cursor_pointer()
                            .px_2p5()
                            .py_0p5()
                            .rounded(px(6.))
                            .bg(accent.opacity(0.13))
                            .hover(move |s| s.bg(accent.opacity(0.22)))
                            .flex()
                            .items_center()
                            .gap_1()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(accent)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.add_mitm_rewrite_action(target, window, cx);
                            }))
                            .child(Icon::new(LucideIcon::Plus).size(px(11.)))
                            .child(t!(lang, "common.add")),
                    ),
            )
            .children(rows)
    }

    fn set_mitm_rewrite_op(
        &mut self,
        action_id: &str,
        op: HeaderRewriteOp,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.language;
        if let Some(rule) = self.selected_mitm_rule_mut()
            && let Some(act) = rule.header_rewrites.iter_mut().find(|a| a.id == action_id)
        {
            act.op = op;
            if let Some(inp) = self.mitm.rewrite_inputs.get(action_id) {
                let ph = rewrite_value_placeholder(op, lang);
                inp.value
                    .update(cx, |s, cx| s.set_placeholder(ph, window, cx));
            }
            cx.notify();
        }
    }
}
