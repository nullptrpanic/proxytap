use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::{Icon, Sizable};
use gpui_kit::*;
use proxytap_i18n::t;
use proxytap_transparent::{
    HostTokenError, HostTokenKind, PortTokenError, PortTokenKind, classify_host_token,
    classify_port_token, split_rule_tokens, validate_app_token,
};
use proxytap_tray::config::AppLanguage;

use super::theme::{elevated_card_bg, soft_border, soft_pill_bg};
use super::tooltip::HoverTooltipExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagKind {
    App,
    Host,
    Port,
}

/// Converts a stored model token list (where `["*"]` means match-all) into UI tag chips.
pub fn chips_from_model_tokens(tokens: Vec<String>) -> Vec<String> {
    tokens
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "*")
        .collect()
}

/// Converts UI tag chips back into a normalized model token list (empty -> `["*"]`).
pub fn model_tokens_from_chips(chips: &[String]) -> Vec<String> {
    let cleaned: Vec<String> = chips
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() || cleaned.iter().any(|t| t == "*") {
        vec!["*".to_string()]
    } else {
        cleaned
    }
}

pub fn summarize_chips(chips: &[String]) -> String {
    if chips.is_empty() {
        "*".to_string()
    } else {
        chips.join(", ")
    }
}

/// Parses `raw` (splitting on newline, `,`, `;`) and appends unique tokens into `chips`.
/// Adding a concrete token automatically removes any standalone `"*"`; adding `"*"` clears others.
pub fn commit_tag_tokens(chips: &mut Vec<String>, raw: &str) -> bool {
    let parsed = split_rule_tokens(raw);
    if parsed.is_empty() {
        return false;
    }
    let mut changed = false;
    for tok in parsed {
        if tok == "*" {
            if chips.as_slice() != ["*"] {
                chips.clear();
                chips.push("*".to_string());
                changed = true;
            }
            continue;
        }
        if chips.iter().any(|t| t == "*") {
            chips.retain(|t| t != "*");
            changed = true;
        }
        if !chips
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&tok))
        {
            chips.push(tok);
            changed = true;
        }
    }
    changed
}

/// Parses `raw` (splitting on newline, `,`, `;`) and appends unique port/range tokens without
/// special-casing `*` (since `*` is not valid in UDP exception port lists).
pub fn commit_port_tokens(chips: &mut Vec<String>, raw: &str) -> bool {
    let parsed = split_rule_tokens(raw);
    if parsed.is_empty() {
        return false;
    }
    let mut changed = false;
    for tok in parsed {
        if !chips
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&tok))
        {
            chips.push(tok);
            changed = true;
        }
    }
    changed
}

/// Inspects live text inside a single-line tag input on `InputEvent::Change`.
/// If the user typed `,`, `;`, or pasted multiline text, extracts completed tokens and returns
/// `Some((committed, remaining_text))` to update chips & input cleanly.
pub fn extract_delimited_tokens(raw: &str) -> Option<(Vec<String>, String)> {
    if !raw.contains([',', ';', '\n', '\r']) {
        return None;
    }
    let ends_with_delim = raw.ends_with([',', ';', '\n', '\r']);
    let mut parts: Vec<&str> = raw.split([',', ';', '\n', '\r']).collect();
    let remainder = if ends_with_delim {
        String::new()
    } else {
        parts.pop().unwrap_or_default().trim_start().to_string()
    };
    let committed: Vec<String> = parts
        .into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Some((committed, remainder))
}

pub fn host_token_label(kind: HostTokenKind, lang: AppLanguage) -> &'static str {
    match kind {
        HostTokenKind::Any => t!(lang, "tag_input.kind.any"),
        HostTokenKind::Ipv4Cidr => "CIDR",
        HostTokenKind::Ipv6Cidr => "IPv6",
        HostTokenKind::IpRange => t!(lang, "tag_input.kind.ip_range"),
        HostTokenKind::ExactIp => "IP",
        HostTokenKind::WildcardDomain => t!(lang, "tag_input.kind.wildcard"),
        HostTokenKind::ExactDomain => t!(lang, "tag_input.kind.domain"),
        HostTokenKind::Invalid(HostTokenError::InvalidCidr) => {
            t!(lang, "tag_input.err.invalid_cidr_short")
        }
        HostTokenKind::Invalid(HostTokenError::InvalidIpRange) => {
            t!(lang, "tag_input.err.invalid_ip_range_short")
        }
        HostTokenKind::Invalid(HostTokenError::UnsupportedWildcard) => {
            t!(lang, "tag_input.err.unsupported_wildcard_short")
        }
        HostTokenKind::Invalid(HostTokenError::InvalidWhitespace) => {
            t!(lang, "tag_input.err.invalid_whitespace_short")
        }
    }
}

pub fn host_token_error_detail(kind: HostTokenKind, lang: AppLanguage) -> &'static str {
    match kind {
        HostTokenKind::Invalid(HostTokenError::InvalidCidr) => {
            t!(lang, "tag_input.err.invalid_cidr")
        }
        HostTokenKind::Invalid(HostTokenError::InvalidIpRange) => {
            t!(lang, "tag_input.err.invalid_ip_range")
        }
        HostTokenKind::Invalid(HostTokenError::UnsupportedWildcard) => {
            t!(lang, "tag_input.err.unsupported_wildcard")
        }
        HostTokenKind::Invalid(HostTokenError::InvalidWhitespace) => {
            t!(lang, "tag_input.err.invalid_whitespace")
        }
        _ => host_token_label(kind, lang),
    }
}

pub fn port_token_label(kind: PortTokenKind, lang: AppLanguage) -> &'static str {
    match kind {
        PortTokenKind::ExactPort(_) => t!(lang, "tag_input.kind.port"),
        PortTokenKind::PortRange(_, _) => t!(lang, "tag_input.kind.port_range"),
        PortTokenKind::Invalid(PortTokenError::OutOfRange) => {
            t!(lang, "tag_input.err.invalid_port_out_of_range_short")
        }
        PortTokenKind::Invalid(PortTokenError::ReversedRange) => {
            t!(lang, "tag_input.err.invalid_port_range_short")
        }
        PortTokenKind::Invalid(PortTokenError::InvalidFormat) => {
            t!(lang, "tag_input.err.invalid_port_short")
        }
    }
}

pub fn port_token_error_detail(kind: PortTokenKind, lang: AppLanguage) -> &'static str {
    match kind {
        PortTokenKind::Invalid(PortTokenError::OutOfRange) => {
            t!(lang, "tag_input.err.invalid_port_out_of_range")
        }
        PortTokenKind::Invalid(PortTokenError::ReversedRange) => {
            t!(lang, "tag_input.err.invalid_port_range")
        }
        PortTokenKind::Invalid(PortTokenError::InvalidFormat) => {
            t!(lang, "tag_input.err.invalid_port")
        }
        _ => port_token_label(kind, lang),
    }
}

/// Renders a refined macOS-style in-box Tag Input: existing entries appear as removable pill cards
/// with a crisp vector `×` right inside the bordered input box alongside an inline borderless input.
#[allow(clippy::too_many_arguments)]
pub fn render_tag_input_box<V: 'static>(
    id_prefix: &'static str,
    kind: TagKind,
    tokens: &[String],
    input_state: &Entity<InputState>,
    lang: AppLanguage,
    theme: &gpui_kit::component::Theme,
    window: &Window,
    cx: &mut Context<V>,
    on_remove: impl Fn(&mut V, usize, &mut Window, &mut Context<V>) + 'static,
) -> Stateful<Div> {
    let is_dark = theme.is_dark();
    let focus_handle = input_state.read(cx).focus_handle(cx);
    let is_focused = focus_handle.is_focused(window);
    let click_focus = focus_handle.clone();
    let on_remove = std::rc::Rc::new(on_remove);

    let mut chip_elements: Vec<AnyElement> = Vec::with_capacity(tokens.len() + 1);
    for (idx, tok) in tokens.iter().enumerate() {
        let remove_cb = std::rc::Rc::clone(&on_remove);
        let (is_valid, sub_label): (bool, Option<&'static str>) = match kind {
            TagKind::App => match validate_app_token(tok) {
                Ok(()) => (true, None),
                Err(err) => (
                    false,
                    Some(host_token_label(HostTokenKind::Invalid(err), lang)),
                ),
            },
            TagKind::Host => match classify_host_token(tok) {
                Some(k) => (k.is_valid(), Some(host_token_label(k, lang))),
                None => (true, None),
            },
            TagKind::Port => match classify_port_token(tok) {
                Some(k) => (k.is_valid(), Some(port_token_label(k, lang))),
                None => (true, None),
            },
        };

        let bg_col = if is_valid {
            soft_pill_bg(is_dark)
        } else {
            theme.danger.opacity(0.13)
        };
        let border_col = if is_valid {
            soft_border(is_dark)
        } else {
            theme.danger.opacity(0.45)
        };
        let text_col = if is_valid {
            theme.foreground
        } else {
            theme.danger
        };
        let sub_col = if is_valid {
            theme.muted_foreground
        } else {
            theme.danger
        };

        let tok_id = SharedString::from(format!("{id_prefix}-tok-{idx}"));
        let mut card = div()
            .h(px(24.))
            .pl_2()
            .pr_1()
            .rounded(px(6.))
            .border_1()
            .border_color(border_col)
            .bg(bg_col)
            .flex()
            .items_center()
            .gap_1p5()
            .child(
                div()
                    .id(tok_id)
                    .font_family("Menlo")
                    .text_size(px(11.5))
                    .text_color(text_col)
                    .full_text_tooltip(tok.clone(), true)
                    .child(tok.clone()),
            );

        if let Some(lbl) = sub_label {
            card = card.child(div().text_size(px(10.)).text_color(sub_col).child(lbl));
        }

        let btn_id = format!("{id_prefix}-rm-{idx}");
        card = card.child(
            div()
                .id(SharedString::from(btn_id))
                .cursor_pointer()
                .w(px(16.))
                .h(px(16.))
                .rounded(px(4.))
                .flex()
                .items_center()
                .justify_center()
                .text_color(sub_col)
                .hover(|s| s.bg(theme.danger.opacity(0.16)).text_color(theme.danger))
                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation();
                })
                .on_click(cx.listener(move |this, _, window, cx| {
                    remove_cb(this, idx, window, cx);
                }))
                .child(Icon::new(gpui_kit::assets::IconName::X).size(px(10.5))),
        );

        chip_elements.push(card.into_any_element());
    }

    // Inline borderless compact input right inside the chip box
    chip_elements.push(
        div()
            .id(SharedString::from(format!("{id_prefix}-input-tip")))
            .flex_1()
            .min_w(px(160.))
            .input_value_tooltip(input_state, true)
            .child(
                Input::new(input_state)
                    .small()
                    .appearance(false)
                    .focus_bordered(false),
            )
            .into_any_element(),
    );

    div()
        .id(id_prefix)
        .w_full()
        .min_h(px(62.))
        .px_2p5()
        .py_1p5()
        .rounded(px(8.))
        .border_1()
        .border_color(if is_focused {
            theme.primary
        } else {
            theme.input
        })
        .bg(elevated_card_bg(is_dark))
        .shadow_2xs()
        .cursor_text()
        .flex()
        .flex_wrap()
        .items_center()
        .content_start()
        .gap_1p5()
        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
            window.focus(&click_focus, cx);
        })
        .children(chip_elements)
}
