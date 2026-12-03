use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::t;
use proxytap_traffic::{Direction, HttpExchangeSnapshot};

use crate::platform::{format_byte_size, show_hud_toast, write_clipboard};

use super::super::syntax::pretty_format_json;
use super::super::theme::{segmented_active_bg, segmented_track_bg, soft_border, success_color};
use super::super::tooltip::HoverTooltipExt;
use super::kv_panel::render_soft_btn;
use super::tables::{TimeSort, fmt_time_ms, format_hex_dump};
use super::{TrafficView, WsDirFilter};

impl TrafficView {
    pub(super) fn render_ws_pane(
        &self,
        ex: &HttpExchangeSnapshot,
        theme: &gpui_kit::component::Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();
        let green = success_color(is_dark);
        let sky: Hsla = if is_dark {
            rgb(0x38BDF8).into()
        } else {
            rgb(0x0369A1).into()
        };

        let mut frames: Vec<_> = ex
            .ws_frames
            .iter()
            .filter(|f| match self.ws_filter {
                WsDirFilter::All => true,
                WsDirFilter::Outbound => f.direction == Direction::Outbound,
                WsDirFilter::Inbound => f.direction == Direction::Inbound,
                WsDirFilter::HideControl => !f.opcode.is_control(),
            })
            .collect();
        frames.sort_by(|a, b| match self.ws_time_sort {
            TimeSort::Desc => b
                .timestamp_ms
                .cmp(&a.timestamp_ms)
                .then_with(|| b.seq.cmp(&a.seq)),
            TimeSort::Asc => a
                .timestamp_ms
                .cmp(&b.timestamp_ms)
                .then_with(|| a.seq.cmp(&b.seq)),
        });

        let latest_seq = frames.iter().map(|f| f.seq).max();
        let frames_len = frames.len();
        let sel_seq = self
            .selected_ws_seq
            .filter(|s| frames.iter().any(|f| f.seq == *s))
            .or(latest_seq);
        let sel_frame = sel_seq
            .and_then(|s| frames.iter().find(|f| f.seq == s))
            .copied();

        let all_ws_text = ex
            .ws_frames
            .iter()
            .map(|f| {
                let dir = match f.direction {
                    Direction::Outbound => "↑ CLIENT",
                    Direction::Inbound => "↓ SERVER",
                };
                let body = f
                    .payload_text
                    .clone()
                    .unwrap_or_else(|| format_hex_dump(&f.payload_bytes));
                format!(
                    "[{}] {} ({}, {} B)\n{}",
                    fmt_time_ms(f.timestamp_ms),
                    dir,
                    f.opcode.label(),
                    f.size_bytes,
                    body
                )
            })
            .collect::<Vec<_>>()
            .join("\n\n");

        let sel_title = match sel_frame {
            Some(f) => format!(
                "Frame #{} · {} · {} ({} B)",
                f.seq,
                match f.direction {
                    Direction::Outbound => "↑ Client → Server",
                    Direction::Inbound => "↓ Server → Client",
                },
                f.opcode.label(),
                f.size_bytes
            ),
            None => "WebSocket Frame".to_string(),
        };
        let sel_copy = sel_frame
            .map(|f| {
                f.payload_text
                    .as_deref()
                    .map(|t| pretty_format_json(t).unwrap_or_else(|| t.to_string()))
                    .unwrap_or_else(|| format_hex_dump(&f.payload_bytes))
            })
            .unwrap_or_default();
        let ws_time_hdr = match self.ws_time_sort {
            TimeSort::Desc => t!(lang, "traffic.ws.time_desc"),
            TimeSort::Asc => t!(lang, "traffic.ws.time_asc"),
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
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .overflow_hidden()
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
                            .overflow_hidden()
                            .children(
                                [
                                    (WsDirFilter::All, t!(lang, "common.all")),
                                    (WsDirFilter::Outbound, t!(lang, "traffic.ws.dir_out")),
                                    (WsDirFilter::Inbound, t!(lang, "traffic.ws.dir_in")),
                                    (WsDirFilter::HideControl, t!(lang, "traffic.ws.data_only")),
                                ]
                                .into_iter()
                                .enumerate()
                                .map(|(i, (flt, lbl))| {
                                    let on = self.ws_filter == flt;
                                    div()
                                        .id(("ws-flt", i))
                                        .cursor_pointer()
                                        .flex_shrink_0()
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
                                            this.ws_filter = flt;
                                            this.ws_follow_latest = true;
                                            this.scroll_ws_to_latest(frames_len);
                                            this.sync_editor_content(window, cx);
                                            cx.notify();
                                        }))
                                        .child(lbl)
                                }),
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
                                    "ws-sort-toggle",
                                    self.ws_time_sort.label(lang),
                                    24.0,
                                    true,
                                    is_dark,
                                    theme,
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        this.ws_time_sort = this.ws_time_sort.toggle();
                                        this.ws_follow_latest = true;
                                        this.scroll_ws_to_latest(frames_len);
                                        this.sync_editor_content(window, cx);
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                render_soft_btn(
                                    "ws-copy-all",
                                    t!(lang, "traffic.tcp.action.copy_all"),
                                    24.0,
                                    false,
                                    is_dark,
                                    theme,
                                )
                                .on_click(cx.listener(
                                    move |_this, _, _window, cx| {
                                        write_clipboard(&all_ws_text);
                                        show_hud_toast(t!(lang, "traffic.toast.copied_ws_all"), cx);
                                    },
                                )),
                            ),
                    ),
            )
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
                            .overflow_hidden()
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .child(
                                div()
                                    .w(px(54.))
                                    .flex_shrink_0()
                                    .child(t!(lang, "traffic.ws.col.dir")),
                            )
                            .child(
                                div()
                                    .id("ws-hdr-time-sort")
                                    .w(px(86.))
                                    .flex_shrink_0()
                                    .cursor_pointer()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.foreground)
                                    .hover(|s| s.text_color(theme.primary))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.ws_time_sort = this.ws_time_sort.toggle();
                                        this.ws_follow_latest = true;
                                        this.scroll_ws_to_latest(frames_len);
                                        this.sync_editor_content(window, cx);
                                        cx.notify();
                                    }))
                                    .child(ws_time_hdr),
                            )
                            .child(
                                div()
                                    .w(px(56.))
                                    .flex_shrink_0()
                                    .child(t!(lang, "traffic.ws.col.type")),
                            )
                            .child(
                                div()
                                    .w(px(56.))
                                    .flex_shrink_0()
                                    .text_right()
                                    .child(t!(lang, "traffic.col.size")),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .child(t!(lang, "traffic.ws.col.preview")),
                            ),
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
                                    .id("ws-frames-scroll")
                                    .size_full()
                                    .overflow_y_scroll()
                                    .track_scroll(&self.ws_scroll_handle)
                                    .children(frames.into_iter().enumerate().map(|(i, f)| {
                                        let on = sel_seq == Some(f.seq);
                                        let seq = f.seq;
                                        let is_latest = latest_seq == Some(seq);
                                        let preview = f
                                            .payload_text
                                            .as_deref()
                                            .map(|s| s.replace(['\r', '\n'], " "))
                                            .unwrap_or_else(|| {
                                                format!("<{} bytes binary>", f.size_bytes)
                                            });
                                        div()
                                            .id(("ws-frame-row", i))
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
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.selected_ws_seq = Some(seq);
                                                this.ws_follow_latest = is_latest;
                                                this.sync_editor_content(window, cx);
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .w(px(54.))
                                                    .flex_shrink_0()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(match f.direction {
                                                        Direction::Outbound => sky,
                                                        Direction::Inbound => green,
                                                    })
                                                    .child(match f.direction {
                                                        Direction::Outbound => {
                                                            t!(lang, "traffic.ws.dir_out")
                                                        }
                                                        Direction::Inbound => {
                                                            t!(lang, "traffic.ws.dir_in")
                                                        }
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .w(px(86.))
                                                    .flex_shrink_0()
                                                    .text_color(theme.muted_foreground)
                                                    .child(fmt_time_ms(f.timestamp_ms)),
                                            )
                                            .child(
                                                div()
                                                    .w(px(56.))
                                                    .flex_shrink_0()
                                                    .text_color(theme.foreground)
                                                    .child(f.opcode.label()),
                                            )
                                            .child(
                                                div()
                                                    .w(px(56.))
                                                    .flex_shrink_0()
                                                    .text_right()
                                                    .text_color(theme.muted_foreground)
                                                    .child(format_byte_size(f.size_bytes as u64)),
                                            )
                                            .child({
                                                let preview_tip = f
                                                    .payload_text
                                                    .clone()
                                                    .unwrap_or_else(|| preview.clone());
                                                div()
                                                    .id(("ws-frame-preview-tip", i))
                                                    .flex_1()
                                                    .min_w(px(0.))
                                                    .text_color(theme.foreground)
                                                    .truncate()
                                                    .full_text_tooltip(preview_tip, true)
                                                    .child(preview)
                                            })
                                    })),
                            )
                            .vertical_scrollbar(&self.ws_scroll_handle),
                    ),
            )
            .child(self.render_selectable_editor(
                sel_title,
                t!(lang, "traffic.tcp.copy_content").to_string(),
                sel_copy,
                t!(lang, "traffic.toast.copied_ws_frame").to_string(),
                None,
                theme,
                cx,
            ))
            .into_any_element()
    }
}
