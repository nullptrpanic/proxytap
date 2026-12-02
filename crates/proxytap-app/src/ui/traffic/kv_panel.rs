use std::collections::HashSet;

use gpui_kit::base::TextSelection;
use gpui_kit::component::input::{Copy, SelectAll};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_traffic::{HeaderRewriteRecord, TrafficRewriteOp};
use proxytap_tray::AppLanguage;

use crate::platform::{show_hud_toast, write_clipboard};

use super::super::selectable_text::SelectableText;
use super::super::theme::{
    danger_color, json_syntax_colors, soft_border, success_color, warning_color,
};
use super::TrafficView;

pub(super) struct KvCardSpec {
    pub(super) id_prefix: &'static str,

    pub(super) title: String,

    pub(super) copy_all_label: String,

    pub(super) copy_all_payload: String,

    pub(super) copy_all_toast: String,

    pub(super) header_key_accent: bool,

    pub(super) copy_row_with_key: bool,

    pub(super) rows: Vec<(String, String)>,

    pub(super) rewrite_changes: Vec<HeaderRewriteRecord>,

    pub(super) empty_placeholder: Option<String>,
}

impl TrafficView {
    pub(super) fn render_kv_panel(
        &mut self,
        panel_id: &'static str,
        cards: Vec<KvCardSpec>,
        footer: Option<AnyElement>,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();
        let palette = json_syntax_colors(is_dark);
        let sel_color = theme.primary.opacity(if is_dark { 0.35 } else { 0.24 });

        let total_rows: usize = cards.iter().map(|c| c.rows.len()).sum();
        self.ensure_kv_handles(total_rows * 2, window, cx);
        self.kv_tracker.reset(total_rows);

        let all_sections: Vec<String> = cards
            .iter()
            .filter(|c| !c.rows.is_empty())
            .map(|c| {
                c.rows
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .collect();
        self.kv_all_copy_text = all_sections.join("\n\n");

        let mut global_row_ix = 0usize;
        let mut card_elements = Vec::with_capacity(cards.len());

        for card in cards {
            let KvCardSpec {
                id_prefix,
                title,
                copy_all_label,
                copy_all_payload,
                copy_all_toast,
                header_key_accent,
                copy_row_with_key,
                rows,
                rewrite_changes,
                empty_placeholder,
            } = card;

            let key_color = if header_key_accent {
                palette.key
            } else {
                theme.muted_foreground
            };
            let green = success_color(is_dark);
            let amber = warning_color(is_dark);
            let red = danger_color(is_dark);

            let (row_badges, removed_rows) =
                match_header_rewrite_annotations(&rows, &rewrite_changes);

            let mut row_elements: Vec<AnyElement> =
                if rows.is_empty() && removed_rows.is_empty() {
                    vec![
                        div()
                            .px_3()
                            .py_4()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(empty_placeholder.unwrap_or_else(|| "—".to_string()))
                            .into_any_element(),
                    ]
                } else {
                    rows.into_iter()
                        .enumerate()
                        .map(|(i, (k, v))| {
                            let row_ix = global_row_ix;
                            global_row_ix += 1;

                            let key_handle = self.kv_handles[row_ix * 2].0.clone();
                            let val_handle = self.kv_handles[row_ix * 2 + 1].0.clone();
                            let doc_key = (row_ix * 2) as u64;
                            let doc_val = (row_ix * 2 + 1) as u64;

                            let group_name: SharedString = format!("{id_prefix}-row-{i}").into();
                            let row_copy = if copy_row_with_key {
                                format!("{k}: {v}")
                            } else if v.is_empty() {
                                k.clone()
                            } else {
                                v.clone()
                            };
                            let row_toast = tf!(lang, "traffic.toast.copied_field", key = k);

                            let annotation = row_badges.get(i).and_then(|b| b.as_ref());
                            let row_bg = match annotation.map(|(op, _)| *op) {
                                Some(TrafficRewriteOp::Set) => Some(theme.primary.opacity(0.06)),
                                Some(TrafficRewriteOp::Replace) => Some(amber.opacity(0.06)),
                                Some(TrafficRewriteOp::Append) => Some(green.opacity(0.06)),
                                _ => None,
                            };
                            let op_pill = annotation.map(|(op, _)| {
                                let (lbl, color) = match op {
                                    TrafficRewriteOp::Set => ("SET", theme.primary),
                                    TrafficRewriteOp::Replace => ("EDIT", amber),
                                    TrafficRewriteOp::Append => ("APPEND", green),
                                    TrafficRewriteOp::Remove => ("DEL", red),
                                };
                                div()
                                    .flex_shrink_0()
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded(px(4.))
                                    .bg(color.opacity(0.15))
                                    .font_family("Menlo")
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(color)
                                    .child(lbl)
                            });
                            let old_val_note = match annotation {
                                Some((
                                    TrafficRewriteOp::Set | TrafficRewriteOp::Replace,
                                    Some(old),
                                )) => Some(
                                    div()
                                        .mt_0p5()
                                        .flex()
                                        .items_center()
                                        .gap_1()
                                        .text_size(px(10.5))
                                        .text_color(theme.muted_foreground)
                                        .child(t!(lang, "traffic.rewrite.was_prefix"))
                                        .child(
                                            div()
                                                .font_family("Menlo")
                                                .line_through()
                                                .child(old.clone()),
                                        )
                                        .into_any_element(),
                                ),
                                Some((TrafficRewriteOp::Set, None)) => Some(
                                    div()
                                        .mt_0p5()
                                        .text_size(px(10.5))
                                        .text_color(theme.muted_foreground)
                                        .child(t!(lang, "traffic.rewrite.added_header"))
                                        .into_any_element(),
                                ),
                                _ => None,
                            };

                            div()
                                .group(group_name.clone())
                                .px_3()
                                .py_1p5()
                                .border_b_1()
                                .border_color(soft_border(is_dark))
                                .when_some(row_bg, |el, bg| el.bg(bg))
                                .hover(|s| s.bg(theme.table_hover))
                                .flex()
                                .items_start()
                                .gap_2()
                                .child(
                                    div()
                                        .w(px(148.))
                                        .flex_shrink_0()
                                        .font_family("Menlo")
                                        .text_xs()
                                        .text_color(key_color)
                                        .child(
                                            SelectableText::new(
                                                key_handle,
                                                k,
                                                doc_key,
                                                sel_color,
                                                self.kv_select_all,
                                            )
                                            .with_tracker(self.kv_tracker.clone(), row_ix, false),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.))
                                        .flex()
                                        .flex_col()
                                        .child(
                                            div()
                                                .font_family("Menlo")
                                                .text_xs()
                                                .text_color(theme.foreground)
                                                .child(
                                                    SelectableText::new(
                                                        val_handle,
                                                        v,
                                                        doc_val,
                                                        sel_color,
                                                        self.kv_select_all,
                                                    )
                                                    .with_tracker(
                                                        self.kv_tracker.clone(),
                                                        row_ix,
                                                        true,
                                                    ),
                                                ),
                                        )
                                        .when_some(old_val_note, |el, note| el.child(note)),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .gap_1p5()
                                        .when_some(op_pill, |el, pill| el.child(pill))
                                        .child(
                                            div()
                                                .id((id_prefix, i))
                                                .cursor_pointer()
                                                .opacity(0.0)
                                                .group_hover(group_name, |s| s.opacity(1.0))
                                                .text_size(px(11.))
                                                .text_color(theme.primary)
                                                .hover(|s| s.underline())
                                                .on_click(cx.listener(
                                                    move |_this, _, _window, cx| {
                                                        cx.stop_propagation();
                                                        write_clipboard(&row_copy);
                                                        show_hud_toast(&row_toast, cx);
                                                    },
                                                ))
                                                .child(t!(lang, "common.copy")),
                                        ),
                                )
                                .into_any_element()
                        })
                        .collect()
                };

            for rem in removed_rows {
                let old_text = rem.old_value.clone().unwrap_or_default();
                row_elements.push(
                    div()
                        .px_3()
                        .py_1p5()
                        .border_b_1()
                        .border_color(soft_border(is_dark))
                        .bg(red.opacity(0.05))
                        .flex()
                        .items_start()
                        .gap_2()
                        .child(
                            div()
                                .w(px(148.))
                                .flex_shrink_0()
                                .font_family("Menlo")
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .line_through()
                                .child(rem.name.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .font_family("Menlo")
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .line_through()
                                        .child(old_text),
                                )
                                .child(
                                    div()
                                        .mt_0p5()
                                        .text_size(px(10.5))
                                        .text_color(theme.muted_foreground)
                                        .child(t!(lang, "traffic.rewrite.removed_note")),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .px_1p5()
                                .py_0p5()
                                .rounded(px(4.))
                                .bg(red.opacity(0.15))
                                .font_family("Menlo")
                                .text_size(px(10.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(red)
                                .child("DEL"),
                        )
                        .into_any_element(),
                );
            }

            card_elements.push(
                div()
                    .w_full()
                    .min_w(px(0.))
                    .rounded(px(10.))
                    .border_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.background)
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .px_3()
                            .py_1p5()
                            .border_b_1()
                            .border_color(soft_border(is_dark))
                            .bg(theme.sidebar)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.foreground)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .id((id_prefix, 999_999usize))
                                    .cursor_pointer()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .text_size(px(11.))
                                    .text_color(theme.primary)
                                    .hover(|s| s.underline())
                                    .on_click(cx.listener(move |_this, _, _window, cx| {
                                        cx.stop_propagation();
                                        write_clipboard(&copy_all_payload);
                                        show_hud_toast(&copy_all_toast, cx);
                                    }))
                                    .child(copy_all_label),
                            ),
                    )
                    .children(row_elements),
            );
        }

        div()
            .id(panel_id)
            .track_focus(&self.kv_focus)
            .key_context("TrafficKvPanel")
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    window.focus(&this.kv_focus, cx);
                    if this.kv_select_all {
                        this.kv_select_all = false;
                        cx.notify();
                    }
                }),
            )
            .on_action(cx.listener(|this, _: &SelectAll, window, cx| {
                TextSelection::clear(window, cx);
                this.kv_select_all = true;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &Copy, window, cx| {
                let text = if this.kv_select_all {
                    this.kv_all_copy_text.clone()
                } else {
                    let tracked = this.kv_tracker.format_selected_text();
                    if !tracked.is_empty() {
                        tracked
                    } else {
                        TextSelection::selected_text(window, cx)
                    }
                };
                if !text.is_empty() {
                    write_clipboard(&text);
                    show_hud_toast(t!(this.lang, "traffic.toast.copied_selection"), cx);
                }
            }))
            .overflow_y_scrollbar()
            .flex()
            .flex_col()
            .gap_2p5()
            .children(card_elements)
            .when_some(footer, |el, f| el.child(f))
            .into_any_element()
    }
}

pub(super) fn render_soft_btn(
    id: &'static str,
    label: &'static str,
    height_px: f32,
    muted: bool,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> Stateful<Div> {
    let fg = if muted {
        theme.muted_foreground
    } else {
        theme.foreground
    };
    div()
        .id(id)
        .cursor_pointer()
        .flex_shrink_0()
        .whitespace_nowrap()
        .h(px(height_px))
        .px_2p5()
        .rounded(px(if height_px >= 27.0 { 7. } else { 6. }))
        .border_1()
        .border_color(soft_border(is_dark))
        .bg(theme.background)
        .hover(|s| {
            s.border_color(theme.primary.opacity(0.55))
                .bg(theme.table_hover)
                .text_color(theme.foreground)
        })
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(if height_px >= 27.0 { 12. } else { 11. }))
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .child(label)
}

pub(super) fn render_primary_outline_btn(
    id: &'static str,
    label: impl Into<SharedString>,
    height_px: f32,
    theme: &gpui_kit::component::Theme,
) -> Stateful<Div> {
    div()
        .id(id)
        .cursor_pointer()
        .flex_shrink_0()
        .whitespace_nowrap()
        .h(px(height_px))
        .px_2p5()
        .rounded(px(6.))
        .border_1()
        .border_color(theme.primary.opacity(0.32))
        .bg(theme.primary.opacity(0.12))
        .hover(|s| {
            s.border_color(theme.primary.opacity(0.55))
                .bg(theme.primary.opacity(0.18))
        })
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme.primary)
        .child(label.into())
}

pub(super) fn render_primary_solid_btn(
    id: &'static str,
    label: &'static str,
    theme: &gpui_kit::component::Theme,
) -> Stateful<Div> {
    div()
        .id(id)
        .cursor_pointer()
        .flex_shrink_0()
        .whitespace_nowrap()
        .px_2p5()
        .py_1()
        .rounded(px(6.))
        .bg(theme.primary)
        .hover(|s| s.opacity(0.9))
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme.primary_foreground)
        .child(label)
}

pub(super) fn format_headers_text(headers: &[(String, String)], empty_placeholder: &str) -> String {
    if headers.is_empty() {
        return empty_placeholder.to_string();
    }
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

type RowRewriteBadge = Option<(TrafficRewriteOp, Option<String>)>;

pub(super) fn match_header_rewrite_annotations<'a>(
    rows: &[(String, String)],
    changes: &'a [HeaderRewriteRecord],
) -> (Vec<RowRewriteBadge>, Vec<&'a HeaderRewriteRecord>) {
    let mut badges: Vec<RowRewriteBadge> = vec![None; rows.len()];
    if changes.is_empty() {
        return (badges, Vec::new());
    }

    // Track last effective Set/Replace per lowercase header name.
    let mut last_set: std::collections::HashMap<String, (TrafficRewriteOp, &str, Option<String>)> =
        std::collections::HashMap::new();
    let mut appends: Vec<&HeaderRewriteRecord> = Vec::new();
    let mut removes: Vec<&HeaderRewriteRecord> = Vec::new();

    for rec in changes {
        let key = rec.name.to_ascii_lowercase();
        match rec.op {
            TrafficRewriteOp::Set | TrafficRewriteOp::Replace => {
                // Overwriting a header supersedes any earlier Append on the same header name.
                appends.retain(|a| !a.name.eq_ignore_ascii_case(&rec.name));
                let first_old = last_set
                    .get(&key)
                    .and_then(|(_, _, old)| old.clone())
                    .or_else(|| rec.old_value.clone());
                last_set.insert(key, (rec.op, rec.value.as_deref().unwrap_or(""), first_old));
            }
            TrafficRewriteOp::Append => {
                appends.push(rec);
            }
            TrafficRewriteOp::Remove => {
                appends.retain(|a| !a.name.eq_ignore_ascii_case(&rec.name));
                last_set.remove(&key);
                removes.push(rec);
            }
        }
    }

    // Match Append entries from the tail backward so original earlier headers stay untagged.
    for rec in appends.into_iter().rev() {
        let target_val = rec.value.as_deref().unwrap_or("");
        for (i, (k, v)) in rows.iter().enumerate().rev() {
            if badges[i].is_none() && k.eq_ignore_ascii_case(&rec.name) && v == target_val {
                badges[i] = Some((TrafficRewriteOp::Append, None));
                break;
            }
        }
    }

    // Tag rows whose value came from Set/Replace (handling HTTP/2 `:authority` alias for `Host`).
    for (i, (k, v)) in rows.iter().enumerate() {
        if badges[i].is_some() {
            continue;
        }
        let lookup_key = if k == ":authority" {
            "host".to_string()
        } else {
            k.to_ascii_lowercase()
        };
        if let Some((op, set_val, old_val)) = last_set.get(&lookup_key)
            && v == set_val
        {
            badges[i] = Some((*op, old_val.clone()));
        }
    }

    // Collect deleted headers whose name is no longer present in the final header list (deduped).
    let mut seen_removed: HashSet<String> = HashSet::new();
    let mut removed_rows: Vec<&HeaderRewriteRecord> = Vec::new();
    for rec in removes.into_iter().rev() {
        let key = rec.name.to_ascii_lowercase();
        let still_present = rows.iter().any(|(k, _)| k.eq_ignore_ascii_case(&rec.name));
        if !still_present && seen_removed.insert(key) {
            removed_rows.push(rec);
        }
    }
    removed_rows.reverse();

    (badges, removed_rows)
}

fn percent_decode_query_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn parse_query_params(path: &str) -> Vec<(String, String)> {
    let Some((_, query)) = path.split_once('?') else {
        return Vec::new();
    };
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (
                percent_decode_query_component(k),
                percent_decode_query_component(v),
            ),
            None => (percent_decode_query_component(part), String::new()),
        })
        .collect()
}

pub(super) fn diagnose_traffic_error(err: &str, lang: AppLanguage) -> Option<&'static str> {
    let lower = err.to_ascii_lowercase();
    if lower.contains("downstream tls handshake")
        || lower.contains("client tls clienthello")
        || lower.contains("read client tls")
        || lower.contains("mitm leaf cert")
    {
        Some(t!(lang, "traffic.diag.downstream_tls"))
    } else if lower.contains("upstream tls handshake") {
        Some(t!(lang, "traffic.diag.upstream_tls"))
    } else if lower.contains("shadowsocks connect") {
        Some(t!(lang, "traffic.diag.shadowsocks"))
    } else if lower.contains("upstream http proxy")
        || lower.contains("socks5")
        || lower.contains("rejected connect")
    {
        Some(t!(lang, "traffic.diag.upstream_proxy"))
    } else if lower.contains("upstream http/") {
        Some(t!(lang, "traffic.diag.http_protocol"))
    } else if lower.contains("failed to resolve")
        || lower.contains("nodename nor servname")
        || lower.contains("no such host")
        || lower.contains("name or service not known")
        || lower.contains("no address")
        || lower.contains("dns")
    {
        Some(t!(lang, "traffic.diag.dns_failed"))
    } else if lower.contains("connection refused") || lower.contains("os error 61") {
        Some(t!(lang, "traffic.diag.conn_refused"))
    } else if lower.contains("timed out") || lower.contains("timeout") {
        Some(t!(lang, "traffic.diag.timeout"))
    } else if lower.contains("response body") {
        Some(t!(lang, "traffic.diag.body_stream_eof"))
    } else if lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("rst_stream")
        || lower.contains("closed before")
        || lower.contains("peer closed")
    {
        Some(t!(lang, "traffic.diag.conn_reset"))
    } else if lower.contains("direct connect") {
        Some(t!(lang, "traffic.diag.direct_failed"))
    } else {
        None
    }
}

pub(super) fn render_error_banner(
    id: &'static str,
    title: &str,
    error: &str,
    lang: AppLanguage,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> AnyElement {
    render_error_banner_with_hint(
        id,
        title,
        error,
        diagnose_traffic_error(error, lang),
        is_dark,
        theme,
    )
}

pub(super) fn render_error_banner_with_hint(
    id: &'static str,
    title: &str,
    error: &str,
    hint: Option<&str>,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> AnyElement {
    let red = danger_color(is_dark);
    div()
        .id(id)
        .flex_shrink_0()
        .mx_3()
        .mt_2p5()
        .px_3()
        .py_2()
        .rounded(px(10.))
        .border_1()
        .border_color(red.opacity(0.38))
        .bg(red.opacity(if is_dark { 0.14 } else { 0.08 }))
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .items_center()
                .gap_1p5()
                .child(
                    div()
                        .w(px(6.))
                        .h(px(6.))
                        .rounded_full()
                        .bg(red)
                        .flex_shrink_0(),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(red)
                        .child(title.to_string()),
                ),
        )
        .child(
            div()
                .font_family("Menlo")
                .text_size(px(11.))
                .text_color(theme.foreground)
                .child(error.to_string()),
        )
        .when_some(hint, |el, h| {
            el.child(
                div()
                    .text_size(px(11.))
                    .text_color(theme.muted_foreground)
                    .child(h.to_string()),
            )
        })
        .into_any_element()
}
