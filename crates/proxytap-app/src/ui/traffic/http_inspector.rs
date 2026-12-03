use std::sync::Arc;

use gpui_kit::component::input::{Copy, Editor, SelectAll};
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_traffic::{
    Direction, HttpExchangeSnapshot, HttpExchangeSummary, HttpKind, JsonBodyRewriteOp,
    JsonBodyRewriteRecord, JsonBodyRewriteStatus, now_unix_ms,
};
use proxytap_tray::AppLanguage;

use crate::platform::{format_byte_size, show_hud_toast, write_clipboard};

use super::super::syntax::{
    compute_json_fold_ranges, has_nested_fold_candidate, pretty_format_json,
};
use super::super::theme::{
    danger_color, elevated_card_bg, section_card_bg, segmented_active_bg, segmented_track_bg,
    soft_border, success_color, warning_color,
};
use super::super::tooltip::HoverTooltipExt;
use super::kv_panel::{
    KvCardSpec, diagnose_traffic_error, format_headers_text, parse_query_params,
    render_error_banner_with_hint, render_primary_outline_btn, render_soft_btn,
};
use super::sse_pane::{assemble_sse_text, format_raw_sse};
use super::tables::{
    fmt_duration, fmt_time_ms, format_hex_dump, render_http_status_badge,
    render_http_summary_status_badge, render_method_badge,
};
use super::{
    BodyFormat, BodySubTab, HttpInspectorTab, ResolvedHttpSelection, SseViewMode, TcpInspectorTab,
    TrafficArea, TrafficView, WsDirFilter,
};

impl TrafficView {
    /// Computes `(highlighter_language, text)` currently displayed inside the shared
    /// selectable read-only `Editor` for code/body/raw panes (TCP Raw JSON, Request/Response
    /// Body & Raw HTTP, SSE, and WS). Structured KV panels (Overview & TLS, Headers, Query)
    /// render natively as selectable two-column table cards via `render_kv_panel`.
    fn compute_editor_payload(&self, _cx: &App) -> Option<(&'static str, String)> {
        match self.area {
            TrafficArea::Tcp => {
                let (grp, conn) = self.resolved_tcp_selection(&self.cached_tcp_groups)?;
                match self.tcp_tab {
                    TcpInspectorTab::Overview | TcpInspectorTab::Connections => None,
                    TcpInspectorTab::RawJson => {
                        let json = match conn {
                            Some(c) => serde_json::to_string_pretty(&c).unwrap_or_default(),
                            None => serde_json::to_string_pretty(&grp).unwrap_or_default(),
                        };
                        Some(("json", json))
                    }
                }
            }
            TrafficArea::Http => {
                let ResolvedHttpSelection::Full(ex) =
                    self.resolved_http_selection(&self.cached_http_exchanges)?
                else {
                    return None;
                };
                match self.http_tab {
                    HttpInspectorTab::Overview => None,
                    HttpInspectorTab::Request => match self.req_sub_tab {
                        BodySubTab::Headers | BodySubTab::Query => None,
                        BodySubTab::Body => {
                            let lang = if self.body_format == BodyFormat::Hex {
                                "plain"
                            } else {
                                "json"
                            };
                            Some((
                                lang,
                                self.format_body_bytes(
                                    &ex.request_body,
                                    ex.request_body_truncated,
                                    t!(self.lang, "traffic.placeholder.no_req_body"),
                                ),
                            ))
                        }
                        BodySubTab::Raw => Some(("headers", build_raw_http_request(&ex))),
                    },
                    HttpInspectorTab::Response => match self.resp_sub_tab {
                        BodySubTab::Headers => None,
                        BodySubTab::Raw => Some(("headers", build_raw_http_response(&ex))),
                        _ => {
                            if ex.kind != HttpKind::Http {
                                None
                            } else {
                                let lang = if self.body_format == BodyFormat::Hex {
                                    "plain"
                                } else {
                                    "json"
                                };
                                Some((
                                    lang,
                                    self.format_body_bytes(
                                        &ex.response_body,
                                        ex.response_body_truncated,
                                        t!(self.lang, "traffic.placeholder.empty_resp_body"),
                                    ),
                                ))
                            }
                        }
                    },
                    HttpInspectorTab::Sse => match self.sse_mode {
                        SseViewMode::Assembled => Some(("plain", assemble_sse_text(&ex))),
                        SseViewMode::Raw => Some(("headers", format_raw_sse(&ex))),
                        SseViewMode::Events => {
                            let sel = self
                                .selected_sse_seq
                                .and_then(|s| ex.sse_events.iter().find(|e| e.seq == s))
                                .or_else(|| ex.sse_events.last());
                            let text = match sel {
                                Some(e) => {
                                    pretty_format_json(&e.data).unwrap_or_else(|| e.data.clone())
                                }
                                None => {
                                    t!(self.lang, "traffic.placeholder.waiting_sse").to_string()
                                }
                            };
                            Some(("json", text))
                        }
                    },
                    HttpInspectorTab::Ws => {
                        let filtered: Vec<_> = ex
                            .ws_frames
                            .iter()
                            .filter(|f| match self.ws_filter {
                                WsDirFilter::All => true,
                                WsDirFilter::Outbound => f.direction == Direction::Outbound,
                                WsDirFilter::Inbound => f.direction == Direction::Inbound,
                                WsDirFilter::HideControl => !f.opcode.is_control(),
                            })
                            .collect();
                        let sel = self
                            .selected_ws_seq
                            .and_then(|s| filtered.iter().find(|f| f.seq == s))
                            .or_else(|| filtered.last())
                            .copied();
                        match sel {
                            Some(f) => {
                                if let Some(txt) = f.payload_text.as_deref() {
                                    Some((
                                        "json",
                                        pretty_format_json(txt).unwrap_or_else(|| txt.to_string()),
                                    ))
                                } else {
                                    Some(("plain", format_hex_dump(&f.payload_bytes)))
                                }
                            }
                            None => Some((
                                "plain",
                                t!(self.lang, "traffic.placeholder.no_ws_frames").to_string(),
                            )),
                        }
                    }
                }
            }
        }
    }

    fn format_body_bytes(&self, bytes: &[u8], truncated: bool, empty_placeholder: &str) -> String {
        if bytes.is_empty() {
            return empty_placeholder.to_string();
        }
        let mut text = match self.body_format {
            BodyFormat::Hex => format_hex_dump(bytes),
            BodyFormat::Raw => String::from_utf8_lossy(bytes).into_owned(),
            BodyFormat::Pretty => match std::str::from_utf8(bytes) {
                Ok(s) => pretty_format_json(s).unwrap_or_else(|| s.to_string()),
                Err(_) => format_hex_dump(bytes),
            },
        };
        if truncated {
            let lang = self.controller.config().language;
            let notice = tf!(
                lang,
                "traffic.body.truncated_notice",
                limit = format_byte_size(self.snapshot.max_body_bytes as u64)
            );
            text.push_str("\n\n");
            text.push_str(&notice);
        }
        text
    }

    pub(super) fn sync_editor_content(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((next_lang, next_text)) = self.compute_editor_payload(cx) else {
            return;
        };
        let lang_changed = next_lang != self.last_editor_lang;
        let text_changed = next_text != self.last_editor_text;
        if !lang_changed && !text_changed {
            return;
        }
        let fold_ranges = if next_lang == "json" {
            compute_json_fold_ranges(&next_text)
        } else {
            Vec::new()
        };
        let has_folds = !fold_ranges.is_empty();
        self.editor_has_folds = has_folds;
        self.last_editor_lang = next_lang;
        self.last_editor_text = next_text.clone();
        self.detail_editor.update(cx, |ed, cx| {
            if lang_changed {
                ed.set_highlighter(next_lang, cx);
            }
            ed.set_folding(has_folds, window, cx);
            ed.set_line_number(has_folds, window, cx);
            ed.unfold_all(cx);
            ed.set_value(next_text, window, cx);
            if has_folds {
                ed.apply_highlighter_fold_candidates(fold_ranges, cx);
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_selectable_editor(
        &self,
        title: String,
        copy_btn_label: String,
        copy_payload: String,
        copy_toast: String,
        secondary_copy: Option<(String, String, String)>,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();
        let copy_menu = t!(lang, "common.copy");
        let select_all_menu = t!(lang, "common.select_all");

        div()
            .flex_1()
            .min_h(px(160.))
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
                    .text_size(px(11.))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .text_ellipsis()
                            .whitespace_nowrap()
                            .text_color(theme.muted_foreground)
                            .child(title),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .flex_shrink_0()
                            .when(self.editor_has_folds, |el| {
                                el.child(
                                    div()
                                        .id("traffic-editor-fold")
                                        .cursor_pointer()
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .text_color(theme.muted_foreground)
                                        .hover(|s| s.text_color(theme.primary).underline())
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.detail_editor.update(cx, |ed, cx| {
                                                if has_nested_fold_candidate(ed.fold_candidates()) {
                                                    ed.fold_at_level(2, cx);
                                                } else {
                                                    ed.fold_all(cx);
                                                }
                                            });
                                        }))
                                        .child(t!(lang, "common.fold")),
                                )
                                .child(
                                    div()
                                        .id("traffic-editor-unfold")
                                        .cursor_pointer()
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .text_color(theme.muted_foreground)
                                        .hover(|s| s.text_color(theme.primary).underline())
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.detail_editor.update(cx, |ed, cx| {
                                                ed.unfold_all(cx);
                                            });
                                        }))
                                        .child(t!(lang, "common.unfold")),
                                )
                            })
                            .when_some(secondary_copy, |el, (btn_lbl, payload, toast)| {
                                el.child(
                                    div()
                                        .id("traffic-editor-copy-secondary")
                                        .cursor_pointer()
                                        .flex_shrink_0()
                                        .whitespace_nowrap()
                                        .text_color(theme.primary)
                                        .hover(|s| s.underline())
                                        .on_click(cx.listener(move |_this, _, _window, cx| {
                                            write_clipboard(&payload);
                                            show_hud_toast(&toast, cx);
                                        }))
                                        .child(btn_lbl),
                                )
                            })
                            .child(
                                div()
                                    .id("traffic-editor-copy")
                                    .cursor_pointer()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .text_color(theme.primary)
                                    .hover(|s| s.underline())
                                    .on_click(cx.listener(move |_this, _, _window, cx| {
                                        write_clipboard(&copy_payload);
                                        show_hud_toast(&copy_toast, cx);
                                    }))
                                    .child(copy_btn_label),
                            ),
                    ),
            )
            .child(
                div().flex_1().min_h(px(0.)).min_w(px(0.)).p_1().child(
                    Editor::new(&self.detail_editor)
                        .readonly(true)
                        .appearance(false)
                        .bordered(false)
                        .size_full()
                        .font_family("Menlo")
                        .text_xs()
                        .context_menu(move |menu, _, _| {
                            menu.menu(copy_menu, Box::new(Copy))
                                .menu(select_all_menu, Box::new(SelectAll))
                        }),
                ),
            )
            .into_any_element()
    }

    pub(super) fn render_http_inspector(
        &mut self,
        exchanges: &[HttpExchangeSummary],
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();

        let ex = match self.resolved_http_selection(exchanges) {
            Some(ResolvedHttpSelection::Full(ex)) => ex,
            Some(ResolvedHttpSelection::EvictedSummary(summary)) => {
                return self.render_evicted_http_inspector(&summary, theme, window, cx);
            }
            None => {
                return div()
                    .size_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(t!(lang, "traffic.http.select_prompt"))
                    .into_any_element();
            }
        };

        let full_url = ex.full_url();
        let copy_url = full_url.clone();
        let copy_ex_id = ex.id;
        let now_ms = now_unix_ms();

        // Overview is ALWAYS the first tab.
        let tabs: Vec<(HttpInspectorTab, String)> = match ex.kind {
            HttpKind::Sse => vec![
                (
                    HttpInspectorTab::Overview,
                    t!(lang, "traffic.http.tab.overview").to_string(),
                ),
                (
                    HttpInspectorTab::Request,
                    t!(lang, "traffic.http.tab.request").to_string(),
                ),
                (
                    HttpInspectorTab::Response,
                    t!(lang, "traffic.http.tab.resp_headers").to_string(),
                ),
                (
                    HttpInspectorTab::Sse,
                    tf!(lang, "traffic.http.tab.sse", count = ex.sse_events.len()),
                ),
            ],
            HttpKind::WebSocket => vec![
                (
                    HttpInspectorTab::Overview,
                    t!(lang, "traffic.http.tab.overview").to_string(),
                ),
                (
                    HttpInspectorTab::Request,
                    t!(lang, "traffic.http.tab.handshake_req").to_string(),
                ),
                (
                    HttpInspectorTab::Response,
                    t!(lang, "traffic.http.tab.handshake_resp").to_string(),
                ),
                (
                    HttpInspectorTab::Ws,
                    tf!(lang, "traffic.http.tab.ws", count = ex.ws_frames.len()),
                ),
            ],
            HttpKind::Http => vec![
                (
                    HttpInspectorTab::Overview,
                    t!(lang, "traffic.http.tab.overview").to_string(),
                ),
                (
                    HttpInspectorTab::Request,
                    t!(lang, "traffic.http.tab.request").to_string(),
                ),
                (
                    HttpInspectorTab::Response,
                    t!(lang, "traffic.http.tab.response").to_string(),
                ),
            ],
        };

        let active_tab = if tabs.iter().any(|(t, _)| *t == self.http_tab) {
            self.http_tab
        } else {
            HttpInspectorTab::Overview
        };

        let conn_id_for_jump = ex.conn_id;
        let host_for_jump = ex.host.clone();
        let port_for_jump = ex.port;
        let body: AnyElement = match active_tab {
            HttpInspectorTab::Overview => {
                let rows = http_overview_rows(&ex, lang, now_ms);
                let overview_copy = format_headers_text(&rows, "");
                let kv_panel = self.render_kv_panel(
                    "http-overview-kv",
                    vec![KvCardSpec {
                        id_prefix: "http-ov",
                        title: t!(lang, "traffic.http.section.overview").to_string(),
                        copy_all_label: t!(lang, "traffic.http.action.copy_overview").to_string(),
                        copy_all_payload: overview_copy,
                        copy_all_toast: t!(lang, "traffic.toast.copied_overview").to_string(),
                        header_key_accent: false,
                        copy_row_with_key: false,
                        rows,
                        rewrite_changes: Vec::new(),
                        empty_placeholder: None,
                    }],
                    None,
                    theme,
                    window,
                    cx,
                );
                let http_err_banner: Option<(&'static str, String, Option<&'static str>)> =
                    if let Some(rw) = ex.rewrite.as_ref().filter(|r| r.blocked) {
                        let rule_name = rw
                            .matched_rule_name
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| t!(lang, "traffic.kv.mitm_rule"));
                        let rule_url = rw.matched_rule_url.as_deref().unwrap_or("*");
                        Some((
                            t!(lang, "traffic.http.blocked_title"),
                            tf!(
                                lang,
                                "traffic.http.blocked_desc",
                                rule = rule_name,
                                url = rule_url
                            ),
                            None,
                        ))
                    } else if let Some(err_msg) = ex.error.as_deref() {
                        let title = if ex.method == "TLS" {
                            t!(lang, "traffic.http.err.tls_failed")
                        } else if ex.method == "CONNECT" {
                            t!(lang, "traffic.http.err.tunnel_failed")
                        } else {
                            t!(lang, "traffic.http.err.request_error")
                        };
                        Some((
                            title,
                            err_msg.to_string(),
                            diagnose_traffic_error(err_msg, lang),
                        ))
                    } else if !ex.active && ex.status.is_none() {
                        Some((
                            t!(lang, "traffic.http.err.aborted_title"),
                            t!(lang, "traffic.http.err.aborted_desc").to_string(),
                            Some(t!(lang, "traffic.http.err.aborted_causes")),
                        ))
                    } else if !ex.active && ex.incomplete {
                        Some((
                            t!(lang, "traffic.http.err.incomplete_title"),
                            t!(lang, "traffic.http.err.incomplete_desc").to_string(),
                            Some(t!(lang, "traffic.http.err.incomplete_causes")),
                        ))
                    } else {
                        None
                    };
                if let Some((title, err_msg, hint)) = http_err_banner {
                    div()
                        .size_full()
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(render_error_banner_with_hint(
                            "http-err-banner",
                            title,
                            &err_msg,
                            hint,
                            is_dark,
                            theme,
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_h(px(0.))
                                .overflow_hidden()
                                .child(kv_panel),
                        )
                        .into_any_element()
                } else {
                    kv_panel
                }
            }
            HttpInspectorTab::Request => self.render_http_request_pane(&ex, theme, window, cx),
            HttpInspectorTab::Response => self.render_http_response_pane(&ex, theme, window, cx),
            HttpInspectorTab::Sse => self.render_sse_pane(&ex, theme, cx),
            HttpInspectorTab::Ws => self.render_ws_pane(&ex, theme, cx),
        };

        let ttfb_label = ex
            .ttfb_ms
            .map(|ms| format!("TTFB {}", fmt_duration(ms)))
            .unwrap_or_else(|| "TTFB —".to_string());

        div()
            .size_full()
            .min_w(px(0.))
            .overflow_hidden()
            .flex()
            .flex_col()
            .bg(theme.background)
            .child(
                // Inspector header (two clean full-width rows: Copy URL / Copy cURL flush-right on row 1,
                // ↗ TCP #id flush-right directly beneath on row 2 at every window/split width)
                div()
                    .px_3p5()
                    .py_2p5()
                    .border_b_1()
                    .border_color(soft_border(is_dark))
                    .bg(section_card_bg(is_dark))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .overflow_hidden()
                    .child(
                        div()
                            .min_w(px(0.))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(render_method_badge(&ex.method, ex.kind, is_dark))
                                    .child(render_http_status_badge(
                                        "http-insp-hdr-dot",
                                        &ex,
                                        lang,
                                        is_dark,
                                        theme.muted_foreground,
                                    ))
                                    .when_some(
                                        ex.rewrite
                                            .as_ref()
                                            .map(|rw| rw.total_changes())
                                            .filter(|&c| c > 0),
                                        |el, count| {
                                            let pill_text =
                                                tf!(lang, "traffic.rewrite.pill", count = count);
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px_2()
                                                    .py_0p5()
                                                    .rounded_full()
                                                    .bg(theme.primary.opacity(0.14))
                                                    .text_size(px(11.))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(theme.primary)
                                                    .child(pill_text),
                                            )
                                        },
                                    )
                                    .when(
                                        ex.rewrite.as_ref().is_some_and(|rw| rw.has_body_warning()),
                                        |el| {
                                            let amber = warning_color(is_dark);
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px_2()
                                                    .py_0p5()
                                                    .rounded_full()
                                                    .bg(amber.opacity(0.15))
                                                    .text_size(px(11.))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(amber)
                                                    .child(t!(lang, "traffic.rewrite.pill_warn")),
                                            )
                                        },
                                    )
                                    .child(
                                        div()
                                            .id("http-insp-full-url-tip")
                                            .min_w(px(0.))
                                            .flex_1()
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .font_family("Menlo")
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .full_text_tooltip(full_url.clone(), true)
                                            .child(full_url),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .flex_shrink_0()
                                    .child(
                                        render_soft_btn(
                                            "http-copy-url",
                                            t!(lang, "traffic.http.action.copy_url"),
                                            26.0,
                                            false,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(move |_this, _, _window, cx| {
                                                write_clipboard(&copy_url);
                                                show_hud_toast(
                                                    t!(lang, "traffic.toast.copied_url"),
                                                    cx,
                                                );
                                            }),
                                        ),
                                    )
                                    .child(
                                        render_soft_btn(
                                            "http-copy-curl",
                                            t!(lang, "traffic.http.action.copy_curl"),
                                            26.0,
                                            false,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(move |this, _, _window, cx| {
                                                let detail = this
                                                    .selected_http_detail
                                                    .as_ref()
                                                    .filter(|d| d.id == copy_ex_id)
                                                    .cloned()
                                                    .or_else(|| {
                                                        this.controller
                                                            .traffic_hub()
                                                            .http_exchange(copy_ex_id)
                                                            .map(Arc::new)
                                                    });
                                                if let Some(detail) = detail {
                                                    let curl = detail.to_curl_detailed();
                                                    write_clipboard(&curl.command);
                                                    let toast = if curl.body_omitted_binary {
                                                        t!(lang, "traffic.toast.copied_curl_binary")
                                                    } else if curl.body_truncated {
                                                        t!(
                                                            lang,
                                                            "traffic.toast.copied_curl_truncated"
                                                        )
                                                    } else {
                                                        t!(lang, "traffic.toast.copied_curl")
                                                    };
                                                    show_hud_toast(toast, cx);
                                                }
                                            }),
                                        ),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .min_w(px(0.))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .overflow_hidden()
                            .child({
                                let meta_summary = format!(
                                    "{}   ↑ {}   ↓ {}   {ttfb_label} · {}",
                                    ex.protocol,
                                    format_byte_size(ex.req_bytes),
                                    format_byte_size(ex.resp_bytes),
                                    fmt_duration(ex.duration_ms(now_ms)),
                                );
                                div()
                                    .id("http-insp-meta-tip")
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .font_family("Menlo")
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .full_text_tooltip(meta_summary.clone(), true)
                                    .child(meta_summary)
                            })
                            .child(
                                render_primary_outline_btn(
                                    "http-jump-tcp",
                                    format!("↗ TCP #{conn_id_for_jump}"),
                                    22.0,
                                    theme,
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        this.jump_http_to_tcp(
                                            conn_id_for_jump,
                                            host_for_jump.clone(),
                                            port_for_jump,
                                            window,
                                            cx,
                                        );
                                    },
                                )),
                            ),
                    ),
            )
            .child(
                // Inspector tab bar (Overview first!)
                div()
                    .px_3p5()
                    .h(px(36.))
                    .border_b_1()
                    .border_color(soft_border(is_dark))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .flex()
                            .items_center()
                            .gap_1()
                            .children(tabs.into_iter().enumerate().map(|(i, (tab, label))| {
                                let on = active_tab == tab;
                                div()
                                    .id(("http-insp-tab", i))
                                    .cursor_pointer()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .px_2p5()
                                    .py_1()
                                    .rounded(px(6.))
                                    .bg(if on {
                                        theme.primary.opacity(0.14)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .text_xs()
                                    .font_weight(if on {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if on {
                                        theme.primary
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .hover(|s| s.text_color(theme.foreground))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.clear_kv_selection(window, cx);
                                        this.http_tab = tab;
                                        this.sync_editor_content(window, cx);
                                        cx.notify();
                                    }))
                                    .child(label)
                            })),
                    )
                    .child(
                        div()
                            .id("http-copy-full-msg")
                            .cursor_pointer()
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .hover(|s| s.text_color(theme.primary))
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                let detail = this
                                    .selected_http_detail
                                    .as_ref()
                                    .filter(|d| d.id == copy_ex_id)
                                    .cloned()
                                    .or_else(|| {
                                        this.controller
                                            .traffic_hub()
                                            .http_exchange(copy_ex_id)
                                            .map(Arc::new)
                                    });
                                if let Some(detail) = detail {
                                    let copy_all_raw = format!(
                                        "{}\n\n====================\n\n{}",
                                        build_raw_http_request(&detail),
                                        build_raw_http_response(&detail)
                                    );
                                    write_clipboard(&copy_all_raw);
                                    show_hud_toast(t!(lang, "traffic.toast.copied_full_http"), cx);
                                }
                            }))
                            .child(t!(lang, "traffic.http.action.copy_full")),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .min_w(px(0.))
                    .p_3()
                    .flex()
                    .flex_col()
                    .child(body),
            )
            .into_any_element()
    }

    fn render_evicted_http_inspector(
        &mut self,
        summary: &HttpExchangeSummary,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();
        let amber = warning_color(is_dark);
        let now_ms = now_unix_ms();
        let full_url = summary.full_url();
        let copy_url = full_url.clone();
        let conn_id_for_jump = summary.conn_id;
        let host_for_jump = summary.host.clone();
        let port_for_jump = summary.port;
        let ttfb_label = summary
            .ttfb_ms
            .map(|ms| format!("TTFB {}", fmt_duration(ms)))
            .unwrap_or_else(|| "TTFB —".to_string());
        let rows = http_summary_overview_rows(summary, lang, now_ms);
        let overview_copy_text = format_headers_text(&rows, "");
        let evicted_desc = tf!(
            lang,
            "traffic.http.evicted_desc",
            max = self.snapshot.max_http_exchanges
        );

        let kv_panel = self.render_kv_panel(
            "http-evicted-overview-kv",
            vec![KvCardSpec {
                id_prefix: "http-ev-ov",
                title: t!(lang, "traffic.http.section.overview").to_string(),
                copy_all_label: t!(lang, "traffic.http.action.copy_overview").to_string(),
                copy_all_payload: overview_copy_text,
                copy_all_toast: t!(lang, "traffic.toast.copied_overview").to_string(),
                header_key_accent: false,
                copy_row_with_key: false,
                rows,
                rewrite_changes: Vec::new(),
                empty_placeholder: None,
            }],
            None,
            theme,
            window,
            cx,
        );

        div()
            .size_full()
            .min_w(px(0.))
            .overflow_hidden()
            .flex()
            .flex_col()
            .bg(theme.background)
            .child(
                div()
                    .px_3p5()
                    .py_2p5()
                    .border_b_1()
                    .border_color(soft_border(is_dark))
                    .bg(section_card_bg(is_dark))
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .overflow_hidden()
                    .child(
                        div()
                            .min_w(px(0.))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(render_method_badge(
                                        &summary.method,
                                        summary.kind,
                                        is_dark,
                                    ))
                                    .child(render_http_summary_status_badge(
                                        "http-ev-hdr-dot",
                                        summary,
                                        lang,
                                        is_dark,
                                        theme.muted_foreground,
                                    ))
                                    .child(
                                        div()
                                            .id("http-ev-full-url-tip")
                                            .min_w(px(0.))
                                            .flex_1()
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .font_family("Menlo")
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .full_text_tooltip(full_url.clone(), true)
                                            .child(full_url),
                                    ),
                            )
                            .child(
                                div().flex().items_center().gap_1p5().flex_shrink_0().child(
                                    render_soft_btn(
                                        "http-ev-copy-url",
                                        t!(lang, "traffic.http.action.copy_url"),
                                        26.0,
                                        false,
                                        is_dark,
                                        theme,
                                    )
                                    .on_click(cx.listener(
                                        move |_this, _, _window, cx| {
                                            write_clipboard(&copy_url);
                                            show_hud_toast(
                                                t!(lang, "traffic.toast.copied_url"),
                                                cx,
                                            );
                                        },
                                    )),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .min_w(px(0.))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .overflow_hidden()
                            .child({
                                let meta_summary = format!(
                                    "{}   ↑ {}   ↓ {}   {ttfb_label} · {}",
                                    summary.protocol,
                                    format_byte_size(summary.req_bytes),
                                    format_byte_size(summary.resp_bytes),
                                    fmt_duration(summary.duration_ms(now_ms)),
                                );
                                div()
                                    .id("http-ev-meta-tip")
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .font_family("Menlo")
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .full_text_tooltip(meta_summary.clone(), true)
                                    .child(meta_summary)
                            })
                            .child(
                                render_primary_outline_btn(
                                    "http-ev-jump-tcp",
                                    format!("↗ TCP #{conn_id_for_jump}"),
                                    22.0,
                                    theme,
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        this.jump_http_to_tcp(
                                            conn_id_for_jump,
                                            host_for_jump.clone(),
                                            port_for_jump,
                                            window,
                                            cx,
                                        );
                                    },
                                )),
                            ),
                    ),
            )
            .child(
                div()
                    .px_3p5()
                    .py_2()
                    .border_b_1()
                    .border_color(amber.opacity(0.28))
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
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(amber)
                                    .child(t!(lang, "traffic.http.evicted_title")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(theme.foreground)
                                    .child(evicted_desc),
                            ),
                    )
                    .child(
                        render_primary_outline_btn(
                            "http-ev-refresh-latest",
                            t!(lang, "traffic.http.action.refresh_latest"),
                            24.0,
                            theme,
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.poll_hub(true, window, cx);
                            this.scroll_http_to_latest(cx);
                        })),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .min_w(px(0.))
                    .p_3()
                    .flex()
                    .flex_col()
                    .child(kv_panel),
            )
            .into_any_element()
    }

    fn render_http_request_pane(
        &mut self,
        ex: &HttpExchangeSnapshot,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();
        let query_pairs = parse_query_params(&ex.path);

        let mut sub_tabs = vec![
            (
                BodySubTab::Headers,
                format!("Headers ({})", ex.request_headers.len()),
            ),
            (
                BodySubTab::Body,
                if ex.request_body.is_empty() {
                    "Body".to_string()
                } else {
                    format!("Body ({})", format_byte_size(ex.request_body.len() as u64))
                },
            ),
        ];
        if !query_pairs.is_empty() {
            sub_tabs.push((BodySubTab::Query, format!("Query ({})", query_pairs.len())));
        }
        sub_tabs.push((BodySubTab::Raw, "Raw HTTP".to_string()));

        let active = if sub_tabs.iter().any(|(t, _)| *t == self.req_sub_tab) {
            self.req_sub_tab
        } else {
            BodySubTab::Headers
        };

        let content: AnyElement = match active {
            BodySubTab::Headers => self.render_kv_panel(
                "http-req-hdr-kv",
                vec![KvCardSpec {
                    id_prefix: "req-hdr",
                    title: "Request Headers".to_string(),
                    copy_all_label: t!(lang, "traffic.http.action.copy_all_headers").to_string(),
                    copy_all_payload: format_headers_text(
                        &ex.request_headers,
                        t!(lang, "traffic.placeholder.no_req_headers"),
                    ),
                    copy_all_toast: t!(lang, "traffic.toast.copied_req_headers").to_string(),
                    header_key_accent: true,
                    copy_row_with_key: true,
                    rows: ex.request_headers.clone(),
                    rewrite_changes: ex
                        .rewrite
                        .as_ref()
                        .map(|r| r.request_changes.clone())
                        .unwrap_or_default(),
                    empty_placeholder: Some(
                        t!(lang, "traffic.placeholder.no_req_headers").to_string(),
                    ),
                }],
                None,
                theme,
                window,
                cx,
            ),
            BodySubTab::Query => self.render_kv_panel(
                "http-req-query-kv",
                vec![KvCardSpec {
                    id_prefix: "req-qry",
                    title: t!(lang, "traffic.http.section.query").to_string(),
                    copy_all_label: t!(lang, "traffic.tcp.action.copy_all").to_string(),
                    copy_all_payload: format_headers_text(
                        &query_pairs,
                        t!(lang, "traffic.placeholder.no_query"),
                    ),
                    copy_all_toast: t!(lang, "traffic.toast.copied_query").to_string(),
                    header_key_accent: true,
                    copy_row_with_key: false,
                    rows: query_pairs,
                    rewrite_changes: Vec::new(),
                    empty_placeholder: Some(t!(lang, "traffic.placeholder.no_query").to_string()),
                }],
                None,
                theme,
                window,
                cx,
            ),
            BodySubTab::Raw => self.render_selectable_editor(
                t!(lang, "traffic.http.raw_request_hint").to_string(),
                t!(lang, "traffic.tcp.copy_content").to_string(),
                build_raw_http_request(ex),
                t!(lang, "traffic.toast.copied_raw_req").to_string(),
                None,
                theme,
                cx,
            ),
            BodySubTab::Body => {
                let enc_note = if ex.request_decompressed {
                    format!(
                        " · {} {}",
                        t!(lang, "traffic.http.decompressed"),
                        ex.request_content_encoding.as_deref().unwrap_or("")
                    )
                } else {
                    String::new()
                };
                let editor = self.render_selectable_editor(
                    format!("Request Body · {:?}{enc_note}", self.body_format),
                    t!(lang, "traffic.tcp.copy_content").to_string(),
                    self.format_body_bytes(
                        &ex.request_body,
                        ex.request_body_truncated,
                        t!(lang, "traffic.placeholder.no_req_body"),
                    ),
                    t!(lang, "traffic.toast.copied_req_body").to_string(),
                    None,
                    theme,
                    cx,
                );
                let skip_reason = ex
                    .rewrite
                    .as_ref()
                    .and_then(|r| r.request_body_skip_reason.as_deref());
                let body_changes = ex
                    .rewrite
                    .as_ref()
                    .map(|r| r.request_body_changes.as_slice())
                    .unwrap_or(&[]);
                wrap_body_editor_with_rewrite_info(
                    "req-body",
                    skip_reason,
                    body_changes,
                    editor,
                    lang,
                    is_dark,
                    theme,
                )
            }
        };

        div()
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .flex()
            .flex_col()
            .gap_2p5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(self.render_sub_tab_strip(
                        "req-sub", sub_tabs, active, true, is_dark, theme, cx,
                    ))
                    .when(active == BodySubTab::Body, |el| {
                        el.child(self.render_body_format_switcher(is_dark, theme, cx))
                    }),
            )
            .child(content)
            .into_any_element()
    }

    fn render_http_response_pane(
        &mut self,
        ex: &HttpExchangeSnapshot,
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();

        let mut sub_tabs = vec![(
            BodySubTab::Headers,
            format!("Headers ({})", ex.response_headers.len()),
        )];
        if ex.kind == HttpKind::Http {
            sub_tabs.push((
                BodySubTab::Body,
                format!("Body ({})", format_byte_size(ex.resp_bytes)),
            ));
        }
        sub_tabs.push((BodySubTab::Raw, "Raw HTTP".to_string()));

        let active = if sub_tabs.iter().any(|(t, _)| *t == self.resp_sub_tab) {
            self.resp_sub_tab
        } else {
            sub_tabs[0].0
        };

        let content: AnyElement = match active {
            BodySubTab::Headers => self.render_kv_panel(
                "http-resp-hdr-kv",
                vec![KvCardSpec {
                    id_prefix: "resp-hdr",
                    title: "Response Headers".to_string(),
                    copy_all_label: t!(lang, "traffic.http.action.copy_all_headers").to_string(),
                    copy_all_payload: format_headers_text(
                        &ex.response_headers,
                        t!(lang, "traffic.placeholder.no_resp_headers"),
                    ),
                    copy_all_toast: t!(lang, "traffic.toast.copied_resp_headers").to_string(),
                    header_key_accent: true,
                    copy_row_with_key: true,
                    rows: ex.response_headers.clone(),
                    rewrite_changes: ex
                        .rewrite
                        .as_ref()
                        .map(|r| r.response_changes.clone())
                        .unwrap_or_default(),
                    empty_placeholder: Some(
                        t!(lang, "traffic.placeholder.no_resp_headers").to_string(),
                    ),
                }],
                None,
                theme,
                window,
                cx,
            ),
            BodySubTab::Raw => self.render_selectable_editor(
                t!(lang, "traffic.http.raw_response_hint").to_string(),
                t!(lang, "traffic.tcp.copy_content").to_string(),
                build_raw_http_response(ex),
                t!(lang, "traffic.toast.copied_raw_resp").to_string(),
                None,
                theme,
                cx,
            ),
            _ => {
                if ex.kind != HttpKind::Http {
                    self.render_kv_panel(
                        "http-resp-hdr-fallback-kv",
                        vec![KvCardSpec {
                            id_prefix: "resp-hdr-fb",
                            title: "Response Headers".to_string(),
                            copy_all_label: t!(lang, "traffic.http.action.copy_all_headers")
                                .to_string(),
                            copy_all_payload: format_headers_text(
                                &ex.response_headers,
                                t!(lang, "traffic.placeholder.no_resp_headers"),
                            ),
                            copy_all_toast: t!(lang, "traffic.toast.copied_resp_headers")
                                .to_string(),
                            header_key_accent: true,
                            copy_row_with_key: true,
                            rows: ex.response_headers.clone(),
                            rewrite_changes: ex
                                .rewrite
                                .as_ref()
                                .map(|r| r.response_changes.clone())
                                .unwrap_or_default(),
                            empty_placeholder: Some(
                                t!(lang, "traffic.placeholder.no_resp_headers").to_string(),
                            ),
                        }],
                        None,
                        theme,
                        window,
                        cx,
                    )
                } else {
                    let enc_note = if ex.response_decompressed {
                        format!(
                            " · {} {}",
                            t!(lang, "traffic.http.decompressed"),
                            ex.content_encoding.as_deref().unwrap_or("")
                        )
                    } else {
                        String::new()
                    };
                    let editor = self.render_selectable_editor(
                        format!("Response Body · {:?}{enc_note}", self.body_format),
                        t!(lang, "traffic.tcp.copy_content").to_string(),
                        self.format_body_bytes(
                            &ex.response_body,
                            ex.response_body_truncated,
                            t!(lang, "traffic.placeholder.empty_resp_body"),
                        ),
                        t!(lang, "traffic.toast.copied_resp_body").to_string(),
                        None,
                        theme,
                        cx,
                    );
                    let skip_reason = ex
                        .rewrite
                        .as_ref()
                        .and_then(|r| r.response_body_skip_reason.as_deref());
                    let body_changes = ex
                        .rewrite
                        .as_ref()
                        .map(|r| r.response_body_changes.as_slice())
                        .unwrap_or(&[]);
                    wrap_body_editor_with_rewrite_info(
                        "resp-body",
                        skip_reason,
                        body_changes,
                        editor,
                        lang,
                        is_dark,
                        theme,
                    )
                }
            }
        };

        div()
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .flex()
            .flex_col()
            .gap_2p5()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(self.render_sub_tab_strip(
                        "resp-sub", sub_tabs, active, false, is_dark, theme, cx,
                    ))
                    .when(active == BodySubTab::Body, |el| {
                        el.child(self.render_body_format_switcher(is_dark, theme, cx))
                    }),
            )
            .child(content)
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_sub_tab_strip(
        &self,
        id_prefix: &'static str,
        tabs: Vec<(BodySubTab, String)>,
        active: BodySubTab,
        is_request: bool,
        is_dark: bool,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .flex()
            .items_center()
            .gap_1()
            .p_0p5()
            .rounded(px(7.))
            .bg(segmented_track_bg(is_dark))
            .border_1()
            .border_color(soft_border(is_dark))
            .children(tabs.into_iter().enumerate().map(|(i, (tab, lbl))| {
                let on = active == tab;
                div()
                    .id((id_prefix, i))
                    .cursor_pointer()
                    .px_2p5()
                    .py_0p5()
                    .rounded(px(5.))
                    .bg(if on {
                        segmented_active_bg(is_dark)
                    } else {
                        gpui_kit::transparent_black()
                    })
                    .when(on, |el| el.shadow_xs())
                    .text_size(px(11.))
                    .font_weight(if on {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if on {
                        theme.foreground
                    } else {
                        theme.muted_foreground
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.clear_kv_selection(window, cx);
                        if is_request {
                            this.req_sub_tab = tab;
                        } else {
                            this.resp_sub_tab = tab;
                        }
                        this.sync_editor_content(window, cx);
                        cx.notify();
                    }))
                    .child(lbl)
            }))
            .into_any_element()
    }

    pub(super) fn render_body_format_switcher(
        &self,
        is_dark: bool,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .flex()
            .items_center()
            .gap_1()
            .p_0p5()
            .rounded(px(7.))
            .bg(segmented_track_bg(is_dark))
            .border_1()
            .border_color(soft_border(is_dark))
            .children(
                [
                    (BodyFormat::Pretty, "Pretty"),
                    (BodyFormat::Raw, "Raw"),
                    (BodyFormat::Hex, "Hex"),
                ]
                .into_iter()
                .enumerate()
                .map(|(i, (fmt, lbl))| {
                    let on = self.body_format == fmt;
                    div()
                        .id(("body-fmt", i))
                        .cursor_pointer()
                        .px_2()
                        .py_0p5()
                        .rounded(px(5.))
                        .bg(if on {
                            segmented_active_bg(is_dark)
                        } else {
                            gpui_kit::transparent_black()
                        })
                        .when(on, |el| el.shadow_xs())
                        .text_size(px(11.))
                        .text_color(if on {
                            theme.foreground
                        } else {
                            theme.muted_foreground
                        })
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.body_format = fmt;
                            this.sync_editor_content(window, cx);
                            cx.notify();
                        }))
                        .child(lbl)
                }),
            )
            .into_any_element()
    }
}

fn http_summary_overview_rows(
    ex: &HttpExchangeSummary,
    lang: AppLanguage,
    now_ms: i64,
) -> Vec<(String, String)> {
    let status_str = match ex.status {
        Some(s) if !ex.status_text.is_empty() => {
            if ex.incomplete {
                format!(
                    "{s} {} ({})",
                    ex.status_text,
                    t!(lang, "traffic.kv.incomplete")
                )
            } else {
                format!("{s} {}", ex.status_text)
            }
        }
        Some(s) => {
            if ex.incomplete {
                format!("{s} ({})", t!(lang, "traffic.kv.incomplete"))
            } else {
                s.to_string()
            }
        }
        None if !ex.active => {
            if ex.blocked {
                t!(lang, "traffic.status.blocked").to_string()
            } else if ex.method == "TLS" {
                t!(lang, "traffic.http.err.tls_failed").to_string()
            } else if ex.error.is_some() {
                t!(lang, "traffic.kv.request_failed").to_string()
            } else {
                t!(lang, "traffic.kv.aborted_no_resp").to_string()
            }
        }
        None => t!(lang, "traffic.kv.pending").to_string(),
    };
    let proc_str = ex
        .process
        .as_ref()
        .map(|p| {
            if let Some(d) = p.detail.as_deref() {
                format!("{} ({d})", p.display_label())
            } else {
                p.display_label()
            }
        })
        .unwrap_or_else(|| "—".to_string());
    let enc_str = ex
        .content_encoding
        .clone()
        .unwrap_or_else(|| t!(lang, "traffic.kv.no_compression").to_string());
    let ttfb_str = ex
        .ttfb_ms
        .map(fmt_duration)
        .unwrap_or_else(|| "—".to_string());
    let mut rows = vec![
        ("URL".to_string(), ex.full_url()),
        (
            t!(lang, "traffic.kv.method_status").to_string(),
            format!("{}  →  {status_str}", ex.method),
        ),
    ];
    if let Some(err) = ex.error.as_deref() {
        rows.push((
            t!(lang, "traffic.kv.error_msg").to_string(),
            err.to_string(),
        ));
        if let Some(hint) = diagnose_traffic_error(err, lang) {
            rows.push((
                t!(lang, "traffic.kv.troubleshoot_hint").to_string(),
                hint.to_string(),
            ));
        }
    }
    rows.extend(vec![
        (
            t!(lang, "traffic.col.protocol").to_string(),
            match ex.stream_id {
                Some(sid) => format!("{} (stream #{sid})", ex.protocol),
                None => ex.protocol.clone(),
            },
        ),
        (
            "Content-Type".to_string(),
            ex.content_type.clone().unwrap_or_else(|| "—".to_string()),
        ),
        (t!(lang, "traffic.kv.encoding").to_string(), enc_str),
        (
            t!(lang, "traffic.kv.connection").to_string(),
            format!("TCP #{} ({}:{})", ex.conn_id, ex.host, ex.port),
        ),
        (t!(lang, "traffic.kv.source_process").to_string(), proc_str),
        (
            t!(lang, "traffic.kv.egress_route").to_string(),
            ex.route.as_str().to_string(),
        ),
        (
            t!(lang, "traffic.kv.timing").to_string(),
            format!(
                "{} · TTFB {} · Total {}",
                fmt_time_ms(ex.started_at_ms),
                ttfb_str,
                fmt_duration(ex.duration_ms(now_ms))
            ),
        ),
        (
            t!(lang, "traffic.kv.sizes").to_string(),
            format!(
                "↑ {}  ·  ↓ {}",
                format_byte_size(ex.req_bytes),
                format_byte_size(ex.resp_bytes)
            ),
        ),
    ]);
    rows
}

fn http_overview_rows(
    ex: &HttpExchangeSnapshot,
    lang: AppLanguage,
    now_ms: i64,
) -> Vec<(String, String)> {
    let status_str = match ex.status {
        Some(s) if !ex.status_text.is_empty() => {
            if ex.incomplete {
                format!(
                    "{s} {} ({})",
                    ex.status_text,
                    t!(lang, "traffic.kv.incomplete")
                )
            } else {
                format!("{s} {}", ex.status_text)
            }
        }
        Some(s) => {
            if ex.incomplete {
                format!("{s} ({})", t!(lang, "traffic.kv.incomplete"))
            } else {
                s.to_string()
            }
        }
        None if !ex.active => {
            if ex.rewrite.as_ref().is_some_and(|r| r.blocked) {
                t!(lang, "traffic.status.blocked").to_string()
            } else if ex.method == "TLS" {
                t!(lang, "traffic.http.err.tls_failed").to_string()
            } else if ex.error.is_some() {
                t!(lang, "traffic.kv.request_failed").to_string()
            } else {
                t!(lang, "traffic.kv.aborted_no_resp").to_string()
            }
        }
        None => t!(lang, "traffic.kv.pending").to_string(),
    };
    let proc_str = ex
        .process
        .as_ref()
        .map(|p| {
            if let Some(d) = p.detail.as_deref() {
                format!("{} ({d})", p.display_label())
            } else {
                p.display_label()
            }
        })
        .unwrap_or_else(|| "—".to_string());
    let enc_str = match (ex.content_encoding.as_deref(), ex.response_decompressed) {
        (Some(enc), true) => format!(
            "{enc} ({} → {})",
            format_byte_size(ex.resp_wire_bytes),
            format_byte_size(ex.resp_bytes)
        ),
        (Some(enc), false) => enc.to_string(),
        (None, _) => t!(lang, "traffic.kv.no_compression").to_string(),
    };
    let ttfb_str = ex
        .ttfb_ms
        .map(fmt_duration)
        .unwrap_or_else(|| "—".to_string());
    let mut rows = vec![
        ("URL".to_string(), ex.full_url()),
        (
            t!(lang, "traffic.kv.method_status").to_string(),
            format!("{}  →  {status_str}", ex.method),
        ),
    ];
    if let Some(err) = ex.error.as_deref() {
        rows.push((
            t!(lang, "traffic.kv.error_msg").to_string(),
            err.to_string(),
        ));
        if let Some(hint) = diagnose_traffic_error(err, lang) {
            rows.push((
                t!(lang, "traffic.kv.troubleshoot_hint").to_string(),
                hint.to_string(),
            ));
        }
    }
    if let Some(rw) = ex.rewrite.as_ref().filter(|r| !r.is_empty()) {
        let rule_label = rw
            .matched_rule_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| t!(lang, "traffic.kv.mitm_rule"));
        if rw.blocked {
            let url_label = rw.matched_rule_url.as_deref().unwrap_or("*");
            rows.push((
                t!(lang, "traffic.kv.policy_rule").to_string(),
                tf!(
                    lang,
                    "traffic.kv.blocked_value",
                    rule = rule_label,
                    url = url_label
                ),
            ));
        } else {
            let req_b = rw
                .request_body_changes
                .iter()
                .filter(|r| r.status == JsonBodyRewriteStatus::Applied)
                .count();
            let resp_b = rw
                .response_body_changes
                .iter()
                .filter(|r| r.status == JsonBodyRewriteStatus::Applied)
                .count();
            let mut summary_text = tf!(
                lang,
                "traffic.rewrite.summary_full",
                rule = rule_label,
                req_h = rw.request_changes.len(),
                resp_h = rw.response_changes.len(),
                req_b = req_b,
                resp_b = resp_b,
                total = rw.total_changes()
            );
            if let Some(url) = rw.matched_rule_url.as_deref() {
                summary_text.push_str(&format!(" · {url}"));
            }
            rows.push((t!(lang, "traffic.kv.policy_rule").to_string(), summary_text));
        }
    }
    if let Some(req_enc) = ex.request_content_encoding.as_deref() {
        let req_enc_val = if ex.request_decompressed {
            format!("{req_enc} ({})", t!(lang, "traffic.http.decompressed"))
        } else {
            req_enc.to_string()
        };
        rows.push((t!(lang, "traffic.kv.req_encoding").to_string(), req_enc_val));
    }
    rows.extend(vec![
        (
            t!(lang, "traffic.col.protocol").to_string(),
            match ex.stream_id {
                Some(sid) => format!("{} (stream #{sid})", ex.protocol),
                None => ex.protocol.clone(),
            },
        ),
        (
            "Content-Type".to_string(),
            ex.content_type.clone().unwrap_or_else(|| "—".to_string()),
        ),
        (t!(lang, "traffic.kv.encoding").to_string(), enc_str),
        (
            t!(lang, "traffic.kv.connection").to_string(),
            format!("TCP #{} ({}:{})", ex.conn_id, ex.host, ex.port),
        ),
        (t!(lang, "traffic.kv.source_process").to_string(), proc_str),
        (
            t!(lang, "traffic.kv.egress_route").to_string(),
            ex.route.as_str().to_string(),
        ),
        (
            t!(lang, "traffic.kv.timing").to_string(),
            format!(
                "{} · TTFB {} · Total {}",
                fmt_time_ms(ex.started_at_ms),
                ttfb_str,
                fmt_duration(ex.duration_ms(now_ms))
            ),
        ),
        (
            t!(lang, "traffic.kv.sizes").to_string(),
            format!(
                "↑ {}  ·  ↓ {}",
                format_byte_size(ex.req_bytes),
                format_byte_size(ex.resp_bytes)
            ),
        ),
    ]);
    rows
}

fn build_raw_http_request(ex: &HttpExchangeSnapshot) -> String {
    let mut out = format!("{} {} {}\r\n", ex.method, ex.path, ex.protocol);
    for (k, v) in &ex.request_headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    if !ex.request_body.is_empty() {
        out.push_str(&String::from_utf8_lossy(&ex.request_body));
    }
    out
}

fn build_raw_http_response(ex: &HttpExchangeSnapshot) -> String {
    let status = ex.status.unwrap_or(0);
    let mut out = format!("{} {} {}\r\n", ex.protocol, status, ex.status_text);
    for (k, v) in &ex.response_headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    if ex.kind == HttpKind::Sse {
        out.push_str(&format_raw_sse(ex));
    } else if !ex.response_body.is_empty() {
        out.push_str(&String::from_utf8_lossy(&ex.response_body));
    }
    out
}

fn format_body_skip_reason(code: &str, lang: AppLanguage) -> String {
    match code {
        "body_too_large" => t!(lang, "traffic.rewrite.skip_body_too_large").to_string(),
        "decompressed_too_large" => {
            t!(lang, "traffic.rewrite.skip_decompressed_too_large").to_string()
        }
        "unsupported_encoding" => t!(lang, "traffic.rewrite.skip_unsupported_encoding").to_string(),
        other => other.to_string(),
    }
}

fn wrap_body_editor_with_rewrite_info(
    id_prefix: &'static str,
    skip_reason: Option<&str>,
    changes: &[JsonBodyRewriteRecord],
    editor: AnyElement,
    lang: AppLanguage,
    is_dark: bool,
    theme: &gpui_kit::component::Theme,
) -> AnyElement {
    if skip_reason.is_none() && changes.is_empty() {
        return editor;
    }
    let amber = warning_color(is_dark);
    let green = success_color(is_dark);
    let red = danger_color(is_dark);

    let mut wrapper = div()
        .flex_1()
        .min_h(px(0.))
        .min_w(px(0.))
        .flex()
        .flex_col()
        .gap_2();

    if let Some(code) = skip_reason {
        let msg = format_body_skip_reason(code, lang);
        wrapper = wrapper.child(
            div()
                .id(SharedString::from(format!("{id_prefix}-skip-banner")))
                .flex_shrink_0()
                .px_3()
                .py_2()
                .rounded(px(8.))
                .border_1()
                .border_color(amber.opacity(0.35))
                .bg(amber.opacity(0.10))
                .flex()
                .items_center()
                .gap_2()
                .text_xs()
                .text_color(amber)
                .child("⚠")
                .child(div().flex_1().text_color(theme.foreground).child(msg)),
        );
    }

    if !changes.is_empty() {
        let diff_rows: Vec<AnyElement> = changes
            .iter()
            .enumerate()
            .map(|(i, rec)| {
                let is_rejected = rec.status == JsonBodyRewriteStatus::Rejected;
                let (tag, color) = if is_rejected {
                    (t!(lang, "traffic.rewrite.body_rejected"), amber)
                } else {
                    match rec.op {
                        JsonBodyRewriteOp::Add => ("ADD", green),
                        JsonBodyRewriteOp::Edit => ("EDIT", theme.primary),
                        JsonBodyRewriteOp::Delete => ("DEL", red),
                    }
                };
                let detail_str = if is_rejected {
                    let reason = match rec.reason.as_deref() {
                        Some("type_mismatch") | None => {
                            t!(lang, "traffic.rewrite.reason_type_mismatch").to_string()
                        }
                        Some(r) => r.to_string(),
                    };
                    format!(
                        "{} ↛ {} ({})",
                        rec.old_value.as_deref().unwrap_or("—"),
                        rec.new_value.as_deref().unwrap_or("—"),
                        reason
                    )
                } else {
                    match rec.op {
                        JsonBodyRewriteOp::Add => {
                            if let Some(old_val) = rec.old_value.as_deref() {
                                format!(
                                    "{} → {}",
                                    old_val,
                                    rec.new_value.as_deref().unwrap_or("null")
                                )
                            } else {
                                format!(
                                    "{}: {}",
                                    t!(lang, "traffic.rewrite.body_added"),
                                    rec.new_value.as_deref().unwrap_or("null")
                                )
                            }
                        }
                        JsonBodyRewriteOp::Edit => format!(
                            "{} → {}",
                            rec.old_value.as_deref().unwrap_or("—"),
                            rec.new_value.as_deref().unwrap_or("null")
                        ),
                        JsonBodyRewriteOp::Delete => format!(
                            "{} ({} {})",
                            t!(lang, "traffic.rewrite.body_deleted"),
                            t!(lang, "traffic.rewrite.was_prefix"),
                            rec.old_value.as_deref().unwrap_or("—")
                        ),
                    }
                };

                div()
                    .id((SharedString::from(format!("{id_prefix}-jdiff")), i))
                    .px_2p5()
                    .py_1()
                    .border_t_1()
                    .border_color(soft_border(is_dark))
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_size(px(11.))
                    .child(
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
                            .child(tag),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_family("Menlo")
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.foreground)
                            .child(rec.path.clone()),
                    )
                    .when_some(rec.value_type.as_deref(), |el, vt| {
                        el.child(
                            div()
                                .flex_shrink_0()
                                .px_1()
                                .rounded(px(3.))
                                .bg(section_card_bg(is_dark))
                                .font_family("Menlo")
                                .text_size(px(10.))
                                .text_color(theme.muted_foreground)
                                .child(vt.to_string()),
                        )
                    })
                    .child(
                        div()
                            .id((
                                SharedString::from(format!("{id_prefix}-jdiff-detail-tip")),
                                i,
                            ))
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .font_family("Menlo")
                            .text_color(theme.muted_foreground)
                            .full_text_tooltip(detail_str.clone(), true)
                            .child(detail_str),
                    )
                    .into_any_element()
            })
            .collect();

        wrapper = wrapper.child(
            div()
                .flex_shrink_0()
                .max_h(px(150.))
                .rounded(px(8.))
                .border_1()
                .border_color(soft_border(is_dark))
                .bg(elevated_card_bg(is_dark))
                .overflow_hidden()
                .flex()
                .flex_col()
                .child(
                    div()
                        .px_2p5()
                        .py_1()
                        .bg(section_card_bg(is_dark))
                        .flex()
                        .items_center()
                        .justify_between()
                        .text_size(px(11.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.foreground)
                        .child(format!(
                            "{} ({})",
                            t!(lang, "traffic.rewrite.body_section_title"),
                            changes.len()
                        )),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("{id_prefix}-jdiff-scroll")))
                        .flex_1()
                        .min_h(px(0.))
                        .overflow_y_scrollbar()
                        .child(div().w_full().flex().flex_col().children(diff_rows)),
                ),
        );
    }

    wrapper.child(editor).into_any_element()
}
