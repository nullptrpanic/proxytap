use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_traffic::HttpExchangeSnapshot;

use crate::platform::{show_hud_toast, write_clipboard};

use super::super::syntax::pretty_format_json;
use super::super::theme::{
    segmented_active_bg, segmented_track_bg, soft_border, soft_pill_bg, success_color,
};
use super::super::tooltip::HoverTooltipExt;
use super::kv_panel::render_soft_btn;
use super::tables::{TimeSort, render_pulsing_dot};
use super::{SseViewMode, TrafficView};

impl TrafficView {
    pub(super) fn render_sse_pane(
        &self,
        ex: &HttpExchangeSnapshot,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();
        let raw_sse = format_raw_sse(ex);
        let assembled = assemble_sse_text(ex);
        let green = success_color(is_dark);

        let sel_seq = self
            .selected_sse_seq
            .filter(|s| ex.sse_events.iter().any(|e| e.seq == *s))
            .or_else(|| ex.sse_events.last().map(|e| e.seq));

        let main_view: AnyElement = match self.sse_mode {
            SseViewMode::Assembled => self.render_selectable_editor(
                t!(lang, "traffic.sse.assembled_hint").to_string(),
                t!(lang, "traffic.tcp.copy_content").to_string(),
                assembled,
                t!(lang, "traffic.toast.copied_sse_assembled").to_string(),
                None,
                theme,
                cx,
            ),
            SseViewMode::Raw => self.render_selectable_editor(
                t!(lang, "traffic.sse.raw_hint").to_string(),
                t!(lang, "traffic.tcp.copy_content").to_string(),
                raw_sse.clone(),
                t!(lang, "traffic.toast.copied_sse_raw").to_string(),
                None,
                theme,
                cx,
            ),
            SseViewMode::Events => {
                let mut ordered_events: Vec<_> = ex.sse_events.iter().collect();
                ordered_events.sort_by(|a, b| match self.sse_time_sort {
                    TimeSort::Desc => b
                        .offset_ms
                        .cmp(&a.offset_ms)
                        .then_with(|| b.seq.cmp(&a.seq)),
                    TimeSort::Asc => a
                        .offset_ms
                        .cmp(&b.offset_ms)
                        .then_with(|| a.seq.cmp(&b.seq)),
                });
                let latest_seq = ex.sse_events.iter().map(|e| e.seq).max();
                let sse_len = ordered_events.len();

                let sel_evt = sel_seq.and_then(|s| ex.sse_events.iter().find(|e| e.seq == s));
                let sel_title = match sel_evt {
                    Some(e) => format!(
                        "Event #{} (event={}, id={}) · Data",
                        e.seq,
                        e.event_type,
                        e.id.as_deref().unwrap_or("—")
                    ),
                    None => "Event Data".to_string(),
                };
                let sel_copy = sel_evt
                    .map(|e| pretty_format_json(&e.data).unwrap_or_else(|| e.data.clone()))
                    .unwrap_or_default();
                let offset_hdr = match self.sse_time_sort {
                    TimeSort::Desc => t!(lang, "traffic.sse.offset_desc"),
                    TimeSort::Asc => t!(lang, "traffic.sse.offset_asc"),
                };

                div()
                    .flex_1()
                    .min_h(px(0.))
                    .min_w(px(0.))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .child(
                        div()
                            .h(px(210.))
                            .flex_shrink_0()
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
                                    .py_1()
                                    .border_b_1()
                                    .border_color(soft_border(is_dark))
                                    .bg(theme.sidebar)
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(div().w(px(36.)).flex_shrink_0().child("#"))
                                    .child(
                                        div()
                                            .id("sse-hdr-time-sort")
                                            .w(px(68.))
                                            .flex_shrink_0()
                                            .cursor_pointer()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .hover(|s| s.text_color(theme.primary))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.sse_time_sort = this.sse_time_sort.toggle();
                                                this.sse_follow_latest = true;
                                                this.scroll_sse_to_latest(sse_len);
                                                this.sync_editor_content(window, cx);
                                                cx.notify();
                                            }))
                                            .child(offset_hdr),
                                    )
                                    .child(div().w(px(74.)).flex_shrink_0().child("Event"))
                                    .child(div().flex_1().min_w(px(0.)).child("Data")),
                            )
                            .child(
                                div()
                                    .relative()
                                    .flex_1()
                                    .min_h(px(0.))
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .id("sse-events-scroll")
                                            .size_full()
                                            .overflow_y_scroll()
                                            .track_scroll(&self.sse_scroll_handle)
                                            .children(ordered_events.into_iter().enumerate().map(
                                                |(i, e)| {
                                                    let on = sel_seq == Some(e.seq);
                                                    let seq = e.seq;
                                                    let is_latest = latest_seq == Some(seq);
                                                    div()
                                                        .id(("sse-evt-row", i))
                                                        .cursor_pointer()
                                                        .px_3()
                                                        .py_1()
                                                        .border_b_1()
                                                        .border_color(soft_border(is_dark))
                                                        .bg(if on {
                                                            theme.table_active
                                                        } else {
                                                            gpui_kit::transparent_black()
                                                        })
                                                        .hover(|s| s.bg(theme.table_hover))
                                                        .flex()
                                                        .items_center()
                                                        .gap_2()
                                                        .overflow_hidden()
                                                        .font_family("Menlo")
                                                        .text_size(px(11.))
                                                        .on_click(cx.listener(
                                                            move |this, _, window, cx| {
                                                                this.selected_sse_seq = Some(seq);
                                                                this.sse_follow_latest = is_latest;
                                                                this.sync_editor_content(
                                                                    window, cx,
                                                                );
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(
                                                            div()
                                                                .w(px(36.))
                                                                .flex_shrink_0()
                                                                .text_color(theme.muted_foreground)
                                                                .child(e.seq.to_string()),
                                                        )
                                                        .child(
                                                            div()
                                                                .w(px(68.))
                                                                .flex_shrink_0()
                                                                .text_color(theme.muted_foreground)
                                                                .child(format!(
                                                                    "+{}ms",
                                                                    e.offset_ms
                                                                )),
                                                        )
                                                        .child(
                                                            div()
                                                                .id((
                                                                    "sse-evt-type-tip",
                                                                    seq as usize,
                                                                ))
                                                                .w(px(74.))
                                                                .flex_shrink_0()
                                                                .text_color(green)
                                                                .truncate()
                                                                .full_text_tooltip(
                                                                    e.event_type.clone(),
                                                                    true,
                                                                )
                                                                .child(e.event_type.clone()),
                                                        )
                                                        .child(
                                                            div()
                                                                .id((
                                                                    "sse-evt-data-tip",
                                                                    seq as usize,
                                                                ))
                                                                .flex_1()
                                                                .min_w(px(0.))
                                                                .text_color(theme.foreground)
                                                                .truncate()
                                                                .full_text_tooltip(
                                                                    e.data.clone(),
                                                                    true,
                                                                )
                                                                .child(e.data.replace('\n', " ")),
                                                        )
                                                },
                                            )),
                                    )
                                    .vertical_scrollbar(&self.sse_scroll_handle),
                            ),
                    )
                    .child(self.render_selectable_editor(
                        sel_title,
                        t!(lang, "traffic.tcp.copy_content").to_string(),
                        sel_copy,
                        t!(lang, "traffic.toast.copied_sse_event").to_string(),
                        None,
                        theme,
                        cx,
                    ))
                    .into_any_element()
            }
        };

        let copy_all_sse = raw_sse;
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
                    .overflow_hidden()
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_full()
                            .bg(if ex.active {
                                green.opacity(0.14)
                            } else {
                                soft_pill_bg(is_dark)
                            })
                            .text_color(if ex.active {
                                green
                            } else {
                                theme.muted_foreground
                            })
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .flex_shrink_0()
                            .when(ex.active, |el| {
                                el.child(render_pulsing_dot("sse-live-dot", 6.0, green))
                            })
                            .child(if ex.active {
                                tf!(lang, "traffic.sse.header_live", count = ex.sse_events.len())
                            } else {
                                tf!(
                                    lang,
                                    "traffic.sse.header_stream",
                                    count = ex.sse_events.len()
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .flex_shrink_0()
                            .child(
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
                                            (
                                                SseViewMode::Events,
                                                t!(lang, "traffic.sse.mode.events"),
                                            ),
                                            (
                                                SseViewMode::Assembled,
                                                t!(lang, "traffic.sse.mode.assembled"),
                                            ),
                                            (SseViewMode::Raw, t!(lang, "traffic.sse.mode.raw")),
                                        ]
                                        .into_iter()
                                        .enumerate()
                                        .map(
                                            |(i, (mode, lbl))| {
                                                let on = self.sse_mode == mode;
                                                div()
                                                    .id(("sse-mode", i))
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
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            this.sse_mode = mode;
                                                            this.sync_editor_content(window, cx);
                                                            cx.notify();
                                                        },
                                                    ))
                                                    .child(lbl)
                                            },
                                        ),
                                    ),
                            )
                            .when(self.sse_mode == SseViewMode::Events, |el| {
                                let sse_total = ex.sse_events.len();
                                el.child(
                                    render_soft_btn(
                                        "sse-sort-toggle",
                                        self.sse_time_sort.label(lang),
                                        24.0,
                                        true,
                                        is_dark,
                                        theme,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, window, cx| {
                                            this.sse_time_sort = this.sse_time_sort.toggle();
                                            this.sse_follow_latest = true;
                                            this.scroll_sse_to_latest(sse_total);
                                            this.sync_editor_content(window, cx);
                                            cx.notify();
                                        },
                                    )),
                                )
                            })
                            .child(
                                render_soft_btn(
                                    "sse-copy-all",
                                    t!(lang, "traffic.tcp.action.copy_all"),
                                    24.0,
                                    false,
                                    is_dark,
                                    theme,
                                )
                                .on_click(cx.listener(
                                    move |_this, _, _window, cx| {
                                        write_clipboard(&copy_all_sse);
                                        show_hud_toast(
                                            t!(lang, "traffic.toast.copied_sse_all"),
                                            cx,
                                        );
                                    },
                                )),
                            ),
                    ),
            )
            .child(main_view)
            .into_any_element()
    }
}

pub(super) fn format_raw_sse(ex: &HttpExchangeSnapshot) -> String {
    let mut out = String::new();
    for e in &ex.sse_events {
        if let Some(id) = e.id.as_deref() {
            out.push_str(&format!("id: {id}\n"));
        }
        out.push_str(&format!("event: {}\n", e.event_type));
        for line in e.data.lines() {
            out.push_str(&format!("data: {line}\n"));
        }
        out.push('\n');
    }
    out
}

pub(super) fn assemble_sse_text(ex: &HttpExchangeSnapshot) -> String {
    let mut assembled = String::new();
    for e in &ex.sse_events {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&e.data) {
            // OpenAI Chat Completions
            if let Some(chunk) = val
                .pointer("/choices/0/delta/content")
                .and_then(|v| v.as_str())
            {
                assembled.push_str(chunk);
                continue;
            }
            // Anthropic Messages API
            if let Some(chunk) = val.pointer("/delta/text").and_then(|v| v.as_str()) {
                assembled.push_str(chunk);
                continue;
            }
            // OpenAI Responses API (`response.output_text.delta`)
            if val.get("type").and_then(|v| v.as_str()) == Some("response.output_text.delta")
                && let Some(chunk) = val.get("delta").and_then(|v| v.as_str())
            {
                assembled.push_str(chunk);
                continue;
            }
            // Google Gemini generateContent SSE
            if let Some(chunk) = val
                .pointer("/candidates/0/content/parts/0/text")
                .and_then(|v| v.as_str())
            {
                assembled.push_str(chunk);
                continue;
            }
        }
    }
    if assembled.is_empty() {
        format_raw_sse(ex)
    } else {
        assembled
    }
}
