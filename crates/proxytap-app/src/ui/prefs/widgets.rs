use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::Icon;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::super::theme::{elevated_card_bg, soft_border, soft_pill_bg};
use super::super::tooltip::HoverTooltipExt;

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
