use std::sync::Arc;
use std::time::Duration;

use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::Button;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::resizable::{h_resizable, resizable_panel};
use gpui_kit::component::scroll::{Scrollbar, ScrollbarAxis, ScrollbarMode};
use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableEvent, TableState};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use crate::platform::{LogTailer, show_hud_toast, write_clipboard};

use super::theme::{active_tab_bg, json_syntax_colors};
use super::{NoticeCallback, SharedController};

const MAX_DISPLAY_LOG_ROWS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevelFilter {
    All,
    Info,
    Warn,
    Error,
}

impl LogLevelFilter {
    const ALL: &'static [(LogLevelFilter, &'static str)] = &[
        (LogLevelFilter::All, "全部"),
        (LogLevelFilter::Info, "INFO"),
        (LogLevelFilter::Warn, "WARN"),
        (LogLevelFilter::Error, "ERROR"),
    ];

    fn matches(self, level: &str) -> bool {
        match self {
            LogLevelFilter::All => true,
            LogLevelFilter::Info => level.eq_ignore_ascii_case("INFO"),
            LogLevelFilter::Warn => level.eq_ignore_ascii_case("WARN"),
            LogLevelFilter::Error => level.eq_ignore_ascii_case("ERROR"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRow {
    pub raw: String,
    pub time_short: String,
    pub level: String,
    pub source: String,
    pub pretty_json: Option<String>,
}

pub fn parse_log_row(line: &str) -> LogRow {
    let raw = line.to_string();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
        return LogRow {
            raw,
            time_short: "—".to_string(),
            level: "LOG".to_string(),
            source: "—".to_string(),
            pretty_json: None,
        };
    };

    let time_full = val
        .get("time")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let time_short = if time_full.len() > 5 && time_full.as_bytes()[4] == b'-' {
        time_full[5..].to_string()
    } else if time_full.is_empty() {
        "—".to_string()
    } else {
        time_full
    };

    let level = val
        .get("level")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| "INFO".to_string());

    let file_name = val
        .get("file")
        .and_then(|v| v.as_str())
        .map(|p| p.rsplit('/').next().unwrap_or(p));
    let line_num = val.get("line").and_then(|v| v.as_u64());
    let source = match (file_name, line_num) {
        (Some(f), Some(n)) => format!("{f}:{n}"),
        (Some(f), None) => f.to_string(),
        _ => "—".to_string(),
    };

    let pretty_json = serde_json::to_string_pretty(&val).ok();

    LogRow {
        raw,
        time_short,
        level,
        source,
        pretty_json,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonTokenKind {
    Key,
    String,
    Number,
    Keyword,
    Punctuation,
    Plain,
}

/// Tokenizes a single line of JSON (pretty-printed or compact) for syntax highlighting.
pub fn tokenize_json_line(line: &str) -> Vec<(JsonTokenKind, String)> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];

        // Preserve leading / inline whitespace cleanly.
        if b.is_ascii_whitespace() {
            let start = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push((JsonTokenKind::Plain, line[start..i].to_string()));
            continue;
        }

        // JSON string literal (key if followed by whitespace + ':').
        if b == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < len {
                let c = bytes[i];
                i += 1;
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    break;
                }
            }
            let mut lookahead = i;
            while lookahead < len && bytes[lookahead].is_ascii_whitespace() {
                lookahead += 1;
            }
            let kind = if lookahead < len && bytes[lookahead] == b':' {
                JsonTokenKind::Key
            } else {
                JsonTokenKind::String
            };
            tokens.push((kind, line[start..i].to_string()));
            continue;
        }

        // Structural punctuation.
        if matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',') {
            tokens.push((JsonTokenKind::Punctuation, (b as char).to_string()));
            i += 1;
            continue;
        }

        // Number literal.
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_digit()
                    || matches!(bytes[i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                i += 1;
            }
            tokens.push((JsonTokenKind::Number, line[start..i].to_string()));
            continue;
        }

        // Keywords: true / false / null.
        if line[i..].starts_with("true") && is_token_boundary(bytes, i + 4) {
            tokens.push((JsonTokenKind::Keyword, "true".to_string()));
            i += 4;
            continue;
        }
        if line[i..].starts_with("false") && is_token_boundary(bytes, i + 5) {
            tokens.push((JsonTokenKind::Keyword, "false".to_string()));
            i += 5;
            continue;
        }
        if line[i..].starts_with("null") && is_token_boundary(bytes, i + 4) {
            tokens.push((JsonTokenKind::Keyword, "null".to_string()));
            i += 4;
            continue;
        }

        // Fallback plain text run (for non-JSON log lines).
        let start = i;
        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
        while i < len
            && !matches!(
                bytes[i],
                b'"' | b'{' | b'}' | b'[' | b']' | b':' | b',' | b' ' | b'\t'
            )
        {
            let step = line[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
        }
        tokens.push((JsonTokenKind::Plain, line[start..i].to_string()));
    }

    tokens
}

fn is_token_boundary(bytes: &[u8], pos: usize) -> bool {
    pos >= bytes.len()
        || bytes[pos].is_ascii_whitespace()
        || matches!(bytes[pos], b',' | b'}' | b']' | b':')
}

struct LogsTableDelegate {
    columns: Vec<Column>,
    rows: Vec<LogRow>,
}

impl LogsTableDelegate {
    fn new() -> Self {
        let columns = vec![
            Column::new("time", "时间")
                .width(px(158.))
                .min_width(px(110.))
                .max_width(px(280.))
                .resizable(true)
                .movable(false),
            Column::new("level", "级别")
                .width(px(74.))
                .min_width(px(58.))
                .max_width(px(120.))
                .text_center()
                .resizable(true)
                .movable(false),
            Column::new("source", "来源文件")
                .width(px(152.))
                .min_width(px(85.))
                .max_width(px(420.))
                .resizable(true)
                .movable(false),
            Column::new("content", "日志内容")
                .width(px(760.))
                .min_width(px(220.))
                .max_width(px(3200.))
                .resizable(true)
                .movable(false),
        ];
        Self {
            columns,
            rows: Vec::new(),
        }
    }

    fn set_rows(&mut self, rows: Vec<LogRow>) {
        self.rows = rows;
    }

    fn row(&self, row_ix: usize) -> Option<&LogRow> {
        self.rows.get(row_ix)
    }
}

fn level_colors(level: &str, is_dark: bool) -> (Hsla, Hsla) {
    match level {
        "ERROR" => {
            if is_dark {
                (rgb(0x451A1F).into(), rgb(0xFF7B7B).into())
            } else {
                (rgb(0xFDE8E8).into(), rgb(0xC81E1E).into())
            }
        }
        "WARN" => {
            if is_dark {
                (rgb(0x423015).into(), rgb(0xFBBF24).into())
            } else {
                (rgb(0xFEF3C7).into(), rgb(0xB45309).into())
            }
        }
        _ => {
            if is_dark {
                (rgb(0x133359).into(), rgb(0x6BB5FF).into())
            } else {
                (rgb(0xE3F0FF).into(), rgb(0x005EC4).into())
            }
        }
    }
}

impl TableDelegate for LogsTableDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        self.columns[col_ix].clone()
    }

    fn render_empty(
        &mut self,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .text_sm()
            .text_color(cx.theme().muted_foreground)
            .child("暂无匹配的日志")
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let theme = cx.theme();
        let is_dark = theme.is_dark();
        let Some(row) = self.rows.get(row_ix) else {
            return div().into_any_element();
        };

        match col_ix {
            0 => div()
                .w_full()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family("Menlo")
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(row.time_short.clone())
                .into_any_element(),
            1 => {
                let (bg, fg) = level_colors(&row.level, is_dark);
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_full()
                            .bg(bg)
                            .text_color(fg)
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .child(row.level.clone()),
                    )
                    .into_any_element()
            }
            2 => div()
                .w_full()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family("Menlo")
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(row.source.clone())
                .into_any_element(),
            _ => div()
                .w_full()
                .overflow_hidden()
                .whitespace_nowrap()
                .font_family("Menlo")
                .text_xs()
                .text_color(theme.foreground)
                .child(row.raw.clone())
                .into_any_element(),
        }
    }
}

pub struct LogsView {
    controller: SharedController,
    on_notice: NoticeCallback,
    filter_input: Entity<InputState>,
    table_state: Entity<TableState<LogsTableDelegate>>,
    level_filter: LogLevelFilter,
    tailer: LogTailer,
    log_path_display: String,
    last_filter: String,
    row_count: usize,
    selected_row: Option<usize>,
    inspector_visible: bool,
    inspector_pretty: bool,
    inspector_tokens: Arc<Vec<Vec<(JsonTokenKind, String)>>>,
    json_scroll: ScrollHandle,
    _filter_sub: Subscription,
    _table_sub: Subscription,
    _poll_task: Task<()>,
}

impl LogsView {
    pub fn new(
        controller: SharedController,
        on_notice: NoticeCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let filter_input = cx.new(|cx| InputState::new(window, cx).placeholder("过滤关键字…"));
        let table_state = cx.new(|cx| {
            TableState::new(LogsTableDelegate::new(), window, cx)
                .col_resizable(true)
                .col_movable(false)
                .col_selectable(false)
                .row_selectable(true)
                .sortable(false)
        });

        let filter_sub = cx.subscribe_in(
            &filter_input,
            window,
            |this, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.recompute_filtered(cx);
                }
            },
        );

        let table_sub = cx.subscribe_in(
            &table_state,
            window,
            |this, _, event: &TableEvent, _window, cx| match event {
                TableEvent::SelectRow(ix) | TableEvent::DoubleClickedRow(ix) => {
                    this.selected_row = Some(*ix);
                    this.inspector_visible = true;
                    this.rebuild_inspector_tokens(cx);
                    cx.notify();
                }
                TableEvent::ClearSelection => {
                    this.selected_row = None;
                    this.inspector_tokens = Arc::new(Vec::new());
                    cx.notify();
                }
                _ => {}
            },
        );

        let poll_task = cx.spawn_in(window, async move |weak, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let keep_going = weak
                    .update_in(cx, |this, window, cx| {
                        this.refresh_if_changed(window, cx);
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
            }
        });

        let mut view = Self {
            controller,
            on_notice,
            filter_input,
            table_state,
            level_filter: LogLevelFilter::All,
            tailer: LogTailer::default(),
            log_path_display: String::new(),
            last_filter: String::new(),
            row_count: 0,
            selected_row: None,
            inspector_visible: true,
            inspector_pretty: true,
            inspector_tokens: Arc::new(Vec::new()),
            json_scroll: ScrollHandle::new(),
            _filter_sub: filter_sub,
            _table_sub: table_sub,
            _poll_task: poll_task,
        };
        view.refresh_if_changed(window, cx);
        view
    }

    pub fn refresh_if_changed(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let path = self.controller.log_path();
        let display = path.display().to_string();
        let path_changed = display != self.log_path_display;
        if path_changed {
            self.log_path_display = display;
        }
        let file_changed = self.tailer.poll(&path);
        let filter = self.filter_input.read(cx).value().to_string();
        if !file_changed && !path_changed && filter == self.last_filter {
            return;
        }
        self.recompute_filtered(cx);
    }

    fn recompute_filtered(&mut self, cx: &mut Context<Self>) {
        let filter = self.filter_input.read(cx).value().to_string();
        let kw = filter.trim().to_ascii_lowercase();
        let level_filter = self.level_filter;

        let mut parsed: Vec<LogRow> = self
            .tailer
            .content()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter(|line| kw.is_empty() || line.to_ascii_lowercase().contains(&kw))
            .map(parse_log_row)
            .filter(|row| level_filter.matches(&row.level))
            .collect();

        if parsed.len() > MAX_DISPLAY_LOG_ROWS {
            let drain_end = parsed.len() - MAX_DISPLAY_LOG_ROWS;
            parsed.drain(..drain_end);
        }

        self.last_filter = filter;
        self.row_count = parsed.len();

        let next_selected = if self.row_count == 0 {
            None
        } else {
            self.selected_row
                .map(|ix| ix.min(self.row_count - 1))
                .or(Some(self.row_count - 1))
        };
        self.selected_row = next_selected;

        self.table_state.update(cx, |table, cx| {
            table.delegate_mut().set_rows(parsed);
            if let Some(ix) = next_selected {
                table.set_selected_row(ix, cx);
            } else {
                table.clear_selection(cx);
            }
            cx.notify();
        });

        self.rebuild_inspector_tokens(cx);
        cx.notify();
    }

    fn selected_log_row(&self, cx: &App) -> Option<LogRow> {
        let ix = self.selected_row?;
        self.table_state.read(cx).delegate().row(ix).cloned()
    }

    fn inspector_text(&self, row: &LogRow) -> String {
        if self.inspector_pretty
            && let Some(pretty) = &row.pretty_json
        {
            return pretty.clone();
        }
        row.raw.clone()
    }

    fn rebuild_inspector_tokens(&mut self, cx: &App) {
        self.json_scroll.set_offset(point(px(0.), px(0.)));
        let Some(row) = self.selected_log_row(cx) else {
            self.inspector_tokens = Arc::new(Vec::new());
            return;
        };
        let text = self.inspector_text(&row);
        let tokenized: Vec<Vec<(JsonTokenKind, String)>> =
            text.lines().map(tokenize_json_line).collect();
        self.inspector_tokens = Arc::new(tokenized);
    }

    fn clear_logs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ctrl = Arc::clone(&self.controller);
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.clear_logs() })
                .await;
            let _ = weak.update_in(cx, |this, _window, cx| match res {
                Ok(()) => {
                    this.tailer.reset();
                    this.row_count = 0;
                    this.selected_row = None;
                    this.inspector_tokens = Arc::new(Vec::new());
                    this.table_state.update(cx, |table, cx| {
                        table.delegate_mut().set_rows(Vec::new());
                        table.clear_selection(cx);
                        cx.notify();
                    });
                    cx.notify();
                }
                Err(err) => {
                    (this.on_notice)(Some(err.to_string()), true, cx);
                }
            });
        })
        .detach();
    }
}

impl Render for LogsView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();
        let syntax = json_syntax_colors(is_dark);
        let path_text = self.log_path_display.clone();
        let selected_row = self.selected_log_row(cx);
        let show_inspector = self.inspector_visible && selected_row.is_some();

        let inspector_pane = if let Some(row) = selected_row {
            let (lvl_bg, lvl_fg) = level_colors(&row.level, is_dark);
            let time_label = row.time_short.clone();
            let copy_text = self.inspector_text(&row);
            let tokens = Arc::clone(&self.inspector_tokens);
            let fg = theme.foreground;

            div()
                .size_full()
                .min_w(px(0.))
                .overflow_hidden()
                .flex()
                .flex_col()
                .bg(theme.background)
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .border_b_1()
                        .border_color(theme.border)
                        .bg(theme.sidebar)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .min_w(px(0.))
                                .child(
                                    div()
                                        .px_2()
                                        .py_0p5()
                                        .rounded_full()
                                        .bg(lvl_bg)
                                        .text_color(lvl_fg)
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(row.level),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family("Menlo")
                                        .text_color(theme.muted_foreground)
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(time_label),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .flex_shrink_0()
                                .when(row.pretty_json.is_some(), |el| {
                                    el.child(
                                        Button::new("log-insp-fmt")
                                            .label(if self.inspector_pretty {
                                                "原始"
                                            } else {
                                                "美化"
                                            })
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.inspector_pretty = !this.inspector_pretty;
                                                this.rebuild_inspector_tokens(cx);
                                                cx.notify();
                                            })),
                                    )
                                })
                                .child(Button::new("log-insp-copy").label("复制").on_click(
                                    cx.listener(move |_this, _, _window, cx| {
                                        write_clipboard(&copy_text);
                                        show_hud_toast("已复制日志 JSON", cx);
                                    }),
                                ))
                                .child(
                                    div()
                                        .id("log-insp-close")
                                        .px_1p5()
                                        .py_1()
                                        .rounded(px(4.))
                                        .cursor_pointer()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .hover(|s| s.bg(theme.accent).text_color(theme.foreground))
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.inspector_visible = false;
                                            cx.notify();
                                        }))
                                        .child("✕"),
                                ),
                        ),
                )
                .child(
                    // Dedicated 2D scroll container with always-visible draggable horizontal &
                    // vertical scrollbars whenever JSON lines overflow the inspector viewport.
                    div()
                        .relative()
                        .flex_1()
                        .min_h(px(0.))
                        .min_w(px(0.))
                        .overflow_hidden()
                        .child(
                            div()
                                .id("log-json-scroll-area")
                                .size_full()
                                .flex()
                                .overflow_scroll()
                                .track_scroll(&self.json_scroll)
                                .child(
                                    div()
                                        .flex_none()
                                        .size_auto()
                                        .min_size_full()
                                        .p_3p5()
                                        .pb_5()
                                        .pr_5()
                                        .font_family("Menlo")
                                        .text_xs()
                                        .flex()
                                        .flex_col()
                                        .items_start()
                                        .gap_0p5()
                                        .children(tokens.iter().map(|line_tokens| {
                                            div()
                                                .flex()
                                                .flex_shrink_0()
                                                .items_center()
                                                .whitespace_nowrap()
                                                .children(line_tokens.iter().map(|(kind, text)| {
                                                    let color = match kind {
                                                        JsonTokenKind::Key => syntax.key,
                                                        JsonTokenKind::String => syntax.string,
                                                        JsonTokenKind::Number => syntax.number,
                                                        JsonTokenKind::Keyword => syntax.keyword,
                                                        JsonTokenKind::Punctuation => {
                                                            syntax.punctuation
                                                        }
                                                        JsonTokenKind::Plain => fg,
                                                    };
                                                    div()
                                                        .flex_shrink_0()
                                                        .whitespace_nowrap()
                                                        .text_color(color)
                                                        .child(text.clone())
                                                }))
                                        })),
                                ),
                        )
                        .child(
                            div().absolute().inset_0().child(
                                Scrollbar::new(&self.json_scroll)
                                    .id("log-json-scrollbar")
                                    .axis(ScrollbarAxis::Both)
                                    .mode(ScrollbarMode::Always)
                                    .viewport_from_layout(),
                            ),
                        ),
                )
                .into_any_element()
        } else {
            div().into_any_element()
        };

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            .child(
                // Top filter & action bar
                div()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .px_4()
                    .py_2p5()
                    .border_b_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .child(div().w(px(240.)).child(Input::new(&self.filter_input)))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .p_0p5()
                            .rounded(px(7.))
                            .border_1()
                            .border_color(theme.border)
                            .bg(theme.background)
                            .children(LogLevelFilter::ALL.iter().enumerate().map(
                                |(i, (lvl, label))| {
                                    let active = self.level_filter == *lvl;
                                    let target = *lvl;
                                    div()
                                        .id(("log-lvl", i))
                                        .px_2p5()
                                        .py_1()
                                        .rounded(px(5.))
                                        .text_xs()
                                        .cursor_pointer()
                                        .bg(if active {
                                            active_tab_bg(is_dark)
                                        } else {
                                            gpui_kit::transparent_black()
                                        })
                                        .font_weight(if active {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_color(if active {
                                            theme.foreground
                                        } else {
                                            theme.muted_foreground
                                        })
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            if this.level_filter != target {
                                                this.level_filter = target;
                                                this.recompute_filtered(cx);
                                            }
                                        }))
                                        .child(*label)
                                },
                            )),
                    )
                    .child(
                        Button::new("logs-refresh")
                            .min_w(px(64.))
                            .label("刷新")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.tailer.reset();
                                this.refresh_if_changed(window, cx);
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("logs-toggle-inspector")
                            .label(if show_inspector {
                                "隐藏详情"
                            } else {
                                "JSON 详情"
                            })
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.inspector_visible = !this.inspector_visible;
                                if this.inspector_visible
                                    && this.selected_row.is_none()
                                    && this.row_count > 0
                                {
                                    this.selected_row = Some(this.row_count - 1);
                                    this.rebuild_inspector_tokens(cx);
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("logs-clear")
                            .min_w(px(64.))
                            .label("清空")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.clear_logs(window, cx);
                            })),
                    ),
            )
            .child(
                div().flex_1().min_h(px(0.)).child(
                    h_resizable("logs-split-pane")
                        .child(
                            resizable_panel().size_range(px(300.)..Pixels::MAX).child(
                                DataTable::new(&self.table_state)
                                    .bordered(false)
                                    .stripe(true)
                                    .scrollbar_visible(true, true)
                                    .scrollbar_mode(ScrollbarMode::Always),
                            ),
                        )
                        .child(
                            resizable_panel()
                                .visible(show_inspector)
                                .size(px(360.))
                                .size_range(px(240.)..px(680.))
                                .fixed()
                                .child(inspector_pane),
                        ),
                ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .bg(theme.sidebar)
                    .px_4()
                    .py_2()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(
                        div()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(format!("日志文件：{path_text}")),
                    )
                    .child(div().flex_shrink_0().child(format!(
                        "共 {} 条 · 点击任意行查看高亮 JSON",
                        self.row_count
                    ))),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{JsonTokenKind, parse_log_row, tokenize_json_line};

    #[test]
    fn parse_log_row_extracts_structured_fields_and_falls_back_for_plain_text() {
        let json_line = r#"{"bytes":101173,"message":"gfwlist downloaded","time":"2026-11-27 14:38:12.184","file":"proxytap-core/src/pac/updater.rs","line":40,"level":"INFO"}"#;
        let row = parse_log_row(json_line);
        assert_eq!(row.time_short, "11-27 14:38:12.184");
        assert_eq!(row.level, "INFO");
        assert_eq!(row.source, "updater.rs:40");
        assert!(row.pretty_json.as_deref().unwrap().contains("\n"));

        let plain = parse_log_row("non-json fallback line");
        assert_eq!(plain.level, "LOG");
        assert_eq!(plain.source, "—");
        assert!(plain.pretty_json.is_none());
    }

    #[test]
    fn tokenize_json_line_classifies_keys_strings_numbers_keywords_and_punctuation() {
        let tokens = tokenize_json_line(r#"  "ok": true, "port": 1087, "msg": "hi""#);
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::Key && v == "\"ok\"")
        );
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::Keyword && v == "true")
        );
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::Number && v == "1087")
        );
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::String && v == "\"hi\"")
        );
        assert!(
            tokens
                .iter()
                .any(|(k, v)| *k == JsonTokenKind::Punctuation && v == ":")
        );
    }
}
