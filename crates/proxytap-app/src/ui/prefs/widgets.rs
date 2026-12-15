use std::time::Duration;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::Icon;
use gpui_kit::component::hover_card::HoverCard;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::super::theme::{
    elevated_card_bg, section_card_bg, segmented_active_bg, segmented_track_bg, soft_border,
    soft_pill_bg,
};
use super::super::tooltip::HoverTooltipExt;

pub(super) fn settings_page(
    id: &'static str,
    title: &'static str,
    description: &'static str,
    theme: &gpui_kit::component::Theme,
    content: impl FnOnce(Div) -> Div,
) -> AnyElement {
    div()
        .flex_1()
        .min_h(px(0.))
        .flex()
        .flex_col()
        .overflow_y_scrollbar()
        .id(id)
        .child(
            div()
                .w_full()
                .flex()
                .justify_center()
                .px_6()
                .py_6()
                .child(content(
                    div()
                        .w_full()
                        .max_w(px(620.))
                        .flex()
                        .flex_col()
                        .gap_4()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.foreground)
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(description),
                                ),
                        ),
                )),
        )
        .into_any_element()
}

pub(super) fn settings_card(is_dark: bool) -> Div {
    div()
        .p_5()
        .rounded(px(12.))
        .border_1()
        .border_color(soft_border(is_dark))
        .bg(section_card_bg(is_dark))
        .flex()
        .flex_col()
}

pub(super) fn subtab_track(is_dark: bool) -> Div {
    div()
        .flex()
        .items_center()
        .gap_0p5()
        .p_0p5()
        .rounded(px(8.))
        .bg(segmented_track_bg(is_dark))
}

pub(super) fn subtab_button(
    id: &'static str,
    active: bool,
    theme: &gpui_kit::component::Theme,
) -> Stateful<Div> {
    let is_dark = theme.is_dark();
    div()
        .id(id)
        .cursor_pointer()
        .px_3()
        .py_1()
        .rounded(px(6.))
        .flex()
        .items_center()
        .gap_1p5()
        .text_xs()
        .font_weight(if active {
            FontWeight::MEDIUM
        } else {
            FontWeight::NORMAL
        })
        .bg(if active {
            segmented_active_bg(is_dark)
        } else {
            gpui_kit::transparent_black()
        })
        .when(active, |el| el.shadow_xs())
        .text_color(if active {
            theme.foreground
        } else {
            theme.muted_foreground
        })
}

pub(super) fn aligned_row(
    label: &'static str,
    theme: &gpui_kit::component::Theme,
    content: impl IntoElement,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap_3p5()
        .child(
            div()
                .w(px(108.))
                .flex_shrink_0()
                .flex()
                .justify_end()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.muted_foreground)
                .child(label),
        )
        .child(content)
}

pub(super) fn field_label(text: &'static str, theme: &gpui_kit::component::Theme) -> Div {
    div()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme.muted_foreground)
        .child(text)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_help_hover_icon(
    id: impl Into<ElementId>,
    anchor: Anchor,
    title: Option<&'static str>,
    body: impl Into<String>,
    examples: Option<(&'static str, &'static [(&'static str, &'static str)])>,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> AnyElement {
    let fg = theme.foreground;
    let muted = theme.muted_foreground;
    let primary = theme.primary;
    let border = soft_border(is_dark);
    let pill = soft_pill_bg(is_dark);
    let body_text: String = body.into();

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
            for line in body_text.lines() {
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

pub(super) fn count_chip(count: usize, is_dark: bool, theme: &gpui_kit::component::Theme) -> Div {
    div()
        .font_family("Menlo")
        .text_size(px(10.5))
        .px_1p5()
        .py_0p5()
        .rounded_full()
        .bg(soft_pill_bg(is_dark))
        .text_color(theme.muted_foreground)
        .child(count.to_string())
}

pub(super) fn neutral_tag(
    text: &'static str,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Div {
    div()
        .flex_shrink_0()
        .text_size(px(10.5))
        .px_1p5()
        .py_0p5()
        .rounded(px(5.))
        .bg(soft_pill_bg(is_dark))
        .text_color(theme.muted_foreground)
        .child(text)
}

pub(super) fn hit_badge(text: &'static str, color: Hsla) -> Div {
    div()
        .flex_shrink_0()
        .text_size(px(10.))
        .font_weight(FontWeight::MEDIUM)
        .px_1p5()
        .py_0p5()
        .rounded_full()
        .bg(color.opacity(0.16))
        .text_color(color)
        .child(text)
}

pub(super) fn soft_badge(text: String, color: Hsla) -> Div {
    div()
        .flex_shrink_0()
        .max_w(px(140.))
        .px_2()
        .py_0p5()
        .rounded_full()
        .bg(color.opacity(0.13))
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(color)
        .truncate()
        .child(text)
}

pub(super) fn mono_chip(
    text: impl Into<SharedString>,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Div {
    div()
        .font_family("Menlo")
        .text_size(px(11.5))
        .px_2p5()
        .py_1()
        .rounded(px(6.))
        .bg(soft_pill_bg(is_dark))
        .text_color(theme.foreground)
        .child(text.into())
}

pub(super) fn summary_card(
    label: &'static str,
    value: impl Into<SharedString>,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Div {
    let val: SharedString = value.into();
    let val_tip = val.to_string();
    div()
        .flex_1()
        .min_w(px(0.))
        .p_3()
        .rounded(px(9.))
        .border_1()
        .border_color(soft_border(is_dark))
        .bg(elevated_card_bg(is_dark))
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_size(px(11.))
                .text_color(theme.muted_foreground)
                .child(label),
        )
        .child(
            div()
                .id(SharedString::from(format!("summary-card-val-{label}")))
                .font_family("Menlo")
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.foreground)
                .truncate()
                .full_text_tooltip(val_tip, true)
                .child(val),
        )
}

pub(super) fn toolbar_icon_btn(
    id: impl Into<ElementId>,
    icon: LucideIcon,
    enabled: bool,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(26.))
        .h(px(26.))
        .rounded(px(6.))
        .border_1()
        .border_color(soft_border(is_dark))
        .bg(elevated_card_bg(is_dark))
        .shadow_2xs()
        .flex()
        .items_center()
        .justify_center()
        .text_color(theme.foreground)
        .when(enabled, |el| {
            el.cursor_pointer()
                .hover(|s| s.border_color(theme.primary.opacity(0.6)))
        })
        .when(!enabled, |el| el.opacity(0.35))
        .child(Icon::new(icon).size(px(12.5)))
}
