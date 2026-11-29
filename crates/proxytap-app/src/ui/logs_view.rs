use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::Button;
use gpui_kit::component::input::{
    Copy, Editor, EditorState, FoldRange, HighlightStyleResolver, Input, InputEdit, InputEvent,
    InputHighlighter, InputState, Rope, SelectAll,
};
use gpui_kit::component::resizable::{ResizableState, h_resizable, resizable_panel};
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::table::{Column, DataTable, TableDelegate, TableEvent, TableState};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_logger::normalize_log_file;
use proxytap_tray::AppLanguage;

use crate::platform::{LogPollOutcome, LogTailer, show_hud_toast, write_clipboard};

use super::i18n::{format_controller_error, tr};
use super::theme::{active_tab_bg, json_syntax_colors};
use super::{NoticeCallback, SharedController};

const MAX_DISPLAY_LOG_ROWS: usize = 500;
const MAX_CACHED_LOG_ROWS: usize = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevelFilter {
    All,
    Info,
    Warn,
    Error,
}

impl LogLevelFilter {
    const ALL: &'static [LogLevelFilter] = &[
        LogLevelFilter::All,
        LogLevelFilter::Info,
        LogLevelFilter::Warn,
        LogLevelFilter::Error,
    ];

    fn label(self, lang: AppLanguage) -> &'static str {
        match self {
            LogLevelFilter::All => tr(lang, "全部", "All"),
            LogLevelFilter::Info => "INFO",
            LogLevelFilter::Warn => "WARN",
            LogLevelFilter::Error => "ERROR",
        }
    }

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
    pub raw_lower: String,
    pub time_short: String,
    pub level: String,
    pub source: String,
    pub is_json: bool,
}

pub fn pretty_format_json(raw: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    serde_json::to_string_pretty(&val).ok()
}

pub fn parse_log_row(line: &str) -> LogRow {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line) else {
        let raw = line.to_string();
        let raw_lower = raw.to_ascii_lowercase();
        return LogRow {
            raw,
            raw_lower,
            time_short: "—".to_string(),
            level: "LOG".to_string(),
            source: "—".to_string(),
            is_json: false,
        };
    };

    // Normalize legacy absolute file paths already sitting in historical proxytap.log files
    // so both table and JSON detail always show clean relative paths.
    let mut normalized_file_changed = false;
    if let Some(obj) = val.as_object_mut()
        && let Some(raw_file) = obj.get("file").and_then(|v| v.as_str())
    {
        let normalized = normalize_log_file(raw_file);
        if normalized != raw_file {
            obj.insert(
                "file".to_string(),
                serde_json::Value::String(normalized.to_string()),
            );
            normalized_file_changed = true;
        }
    }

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

    let raw = if normalized_file_changed {
        serde_json::to_string(&val).unwrap_or_else(|_| line.to_string())
    } else {
        line.to_string()
    };
    let raw_lower = raw.to_ascii_lowercase();

    LogRow {
        raw,
        raw_lower,
        time_short,
        level,
        source,
        is_json: true,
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

/// Lightweight parser-free JSON syntax highlighter feeding `gpui_kit::component::input::Editor`
/// so the log detail panel provides native drag/double-click/triple-click selection and copying
/// without pulling in tree-sitter or syntect grammars.
pub(super) struct JsonLogHighlighter {
    is_dark: Arc<AtomicBool>,
    spans: Vec<(Range<usize>, JsonTokenKind)>,
}

impl JsonLogHighlighter {
    pub(super) fn new(is_dark: Arc<AtomicBool>) -> Self {
        Self {
            is_dark,
            spans: Vec::new(),
        }
    }

    fn reparse(&mut self, full_text: &str) {
        self.spans.clear();
        let mut offset = 0usize;
        for chunk in full_text.split_inclusive('\n') {
            let line_body = chunk.trim_end_matches(['\r', '\n']);
            let mut cursor = offset;
            for (kind, tok) in tokenize_json_line(line_body) {
                let end = cursor + tok.len();
                if end > cursor {
                    self.spans.push((cursor..end, kind));
                }
                cursor = end;
            }
            let chunk_end = offset + chunk.len();
            if chunk_end > cursor {
                self.spans.push((cursor..chunk_end, JsonTokenKind::Plain));
            }
            offset = chunk_end;
        }
    }
}

impl InputHighlighter for JsonLogHighlighter {
    fn language(&self) -> SharedString {
        "json".into()
    }

    fn update(
        &mut self,
        _edit: Option<InputEdit>,
        text: &Rope,
        _folding: bool,
        _window: &mut Window,
        _cx: &mut Context<EditorState>,
    ) {
        self.reparse(&text.to_string());
    }

    fn styles(
        &self,
        range: &Range<usize>,
        _resolver: &dyn HighlightStyleResolver,
    ) -> Vec<(Range<usize>, HighlightStyle)> {
        if range.start >= range.end {
            return Vec::new();
        }
        let palette = json_syntax_colors(self.is_dark.load(Ordering::Relaxed));
        let mut runs = Vec::new();
        let mut cursor = range.start;

        let start_idx = self
            .spans
            .partition_point(|(span, _)| span.end <= range.start);
        for (span, kind) in &self.spans[start_idx..] {
            if span.start >= range.end {
                break;
            }
            let seg_start = span.start.max(range.start);
            let seg_end = span.end.min(range.end);
            if seg_start > cursor {
                runs.push((cursor..seg_start, HighlightStyle::default()));
            }
            if seg_end > seg_start {
                let style = match kind {
                    JsonTokenKind::Key => HighlightStyle {
                        color: Some(palette.key),
                        ..Default::default()
                    },
                    JsonTokenKind::String => HighlightStyle {
                        color: Some(palette.string),
                        ..Default::default()
                    },
                    JsonTokenKind::Number => HighlightStyle {
                        color: Some(palette.number),
                        ..Default::default()
                    },
                    JsonTokenKind::Keyword => HighlightStyle {
                        color: Some(palette.keyword),
                        ..Default::default()
                    },
                    JsonTokenKind::Punctuation => HighlightStyle {
                        color: Some(palette.punctuation),
                        ..Default::default()
                    },
                    JsonTokenKind::Plain => HighlightStyle::default(),
                };
                runs.push((seg_start..seg_end, style));
                cursor = seg_end;
            }
        }
        if cursor < range.end {
            runs.push((cursor..range.end, HighlightStyle::default()));
        }
        runs
    }

    fn fold_ranges(&self, text: &Rope) -> Vec<FoldRange> {
        compute_json_fold_ranges(&text.to_string())
    }
}

/// Computes multi-line JSON object (`{ ... }`) and array (`[ ... ]`) fold ranges so
/// every JSON key with a nested object/array value gets a native fold chevron in the gutter.
pub(super) fn compute_json_fold_ranges(text: &str) -> Vec<FoldRange> {
    let mut stack: Vec<(u8, usize)> = Vec::new();
    let mut by_start: std::collections::BTreeMap<usize, usize> = std::collections::BTreeMap::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut line = 0usize;

    for &b in text.as_bytes() {
        if b == b'\n' {
            line += 1;
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => stack.push((b, line)),
            b'}' | b']' => {
                let expected = if b == b'}' { b'{' } else { b'[' };
                if let Some(&(open, start_line)) = stack.last()
                    && open == expected
                {
                    stack.pop();
                    if line > start_line {
                        // Keep the outermost fold range when multiple brackets open on the same line.
                        by_start
                            .entry(start_line)
                            .and_modify(|end| *end = (*end).max(line))
                            .or_insert(line);
                    }
                }
            }
            _ => {}
        }
    }

    by_start
        .into_iter()
        .map(|(start, end)| FoldRange::new(start, end))
        .collect()
}

/// Returns true when at least one fold candidate sits strictly inside another (e.g. a
/// nested JSON key object/array inside a root `{ ... }`), so `fold_at_level(2)` collapses
/// top-level keys while leaving the root brace open.
pub(super) fn has_nested_fold_candidate(candidates: &[FoldRange]) -> bool {
    let mut open: Vec<usize> = Vec::new();
    for c in candidates {
        while open.last().is_some_and(|&end| end < c.end_line) {
            open.pop();
        }
        if !open.is_empty() {
            return true;
        }
        open.push(c.end_line);
    }
    false
}

struct LogsTableDelegate {
    lang: AppLanguage,
    columns: Vec<Column>,
    rows: Vec<LogRow>,
}

impl LogsTableDelegate {
    fn build_columns(lang: AppLanguage) -> Vec<Column> {
        vec![
            Column::new("time", tr(lang, "时间", "Time"))
                .width(px(158.))
                .min_width(px(110.))
                .max_width(px(280.))
                .resizable(true)
                .movable(false),
            Column::new("level", tr(lang, "级别", "Level"))
                .width(px(74.))
                .min_width(px(58.))
                .max_width(px(120.))
                .text_center()
                .resizable(true)
                .movable(false),
            Column::new("source", tr(lang, "来源文件", "Source"))
                .width(px(152.))
                .min_width(px(85.))
                .max_width(px(420.))
                .resizable(true)
                .movable(false),
            Column::new("content", tr(lang, "日志内容", "Message"))
                .width(px(760.))
                .min_width(px(220.))
                .max_width(px(3200.))
                .resizable(true)
                .movable(false),
        ]
    }

    fn new(lang: AppLanguage) -> Self {
        Self {
            lang,
            columns: Self::build_columns(lang),
            rows: Vec::new(),
        }
    }

    fn apply_column_widths(&mut self, widths: &[Pixels]) {
        for (col, &w) in self.columns.iter_mut().zip(widths.iter()) {
            col.width = w;
        }
    }

    fn set_language(&mut self, lang: AppLanguage) {
        if self.lang != lang {
            let saved_widths: Vec<Pixels> = self.columns.iter().map(|c| c.width).collect();
            self.lang = lang;
            self.columns = Self::build_columns(lang);
            self.apply_column_widths(&saved_widths);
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
            .child(tr(self.lang, "暂无匹配的日志", "No matching logs"))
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
    split_state: Entity<ResizableState>,
    table_state: Entity<TableState<LogsTableDelegate>>,
    json_editor: Entity<EditorState>,
    is_dark_flag: Arc<AtomicBool>,
    level_filter: LogLevelFilter,
    tailer: LogTailer,
    parsed_cache: Vec<LogRow>,
    pending_line: String,
    log_path_display: String,
    last_filter: String,
    last_inspector_text: String,
    row_count: usize,
    selected_row: Option<usize>,
    newest_first: bool,
    has_pending_logs: bool,
    inspector_visible: bool,
    inspector_pretty: bool,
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
        let lang = controller.config().language;
        let is_dark_flag = Arc::new(AtomicBool::new(cx.theme().is_dark()));
        let filter_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(lang, "过滤关键字…", "Filter keyword…"))
        });
        let split_state = cx.new(|_| ResizableState::default());
        let table_state = cx.new(|cx| {
            TableState::new(LogsTableDelegate::new(lang), window, cx)
                .col_resizable(true)
                .col_movable(false)
                .col_selectable(false)
                .row_selectable(true)
                .sortable(false)
        });

        let dark_for_hl = Arc::clone(&is_dark_flag);
        let json_editor = cx.new(|cx| {
            let mut state = EditorState::new(window, cx)
                .soft_wrap(false)
                .line_number(true)
                .folding(true)
                .active_line_only_when_focused(true);
            state.set_highlighter_factory(
                Rc::new(move |_lang| {
                    Some(Box::new(JsonLogHighlighter::new(Arc::clone(&dark_for_hl))))
                }),
                cx,
            );
            state.set_highlighter("json", cx);
            state
        });

        let filter_sub = cx.subscribe_in(
            &filter_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.recompute_filtered(true, window, cx);
                }
            },
        );

        let table_sub = cx.subscribe_in(
            &table_state,
            window,
            |this, table, event: &TableEvent, window, cx| match event {
                TableEvent::SelectRow(ix) | TableEvent::DoubleClickedRow(ix) => {
                    this.selected_row = Some(*ix);
                    this.inspector_visible = true;
                    this.sync_inspector_editor(window, cx);
                    cx.notify();
                }
                TableEvent::ClearSelection => {
                    this.selected_row = None;
                    this.sync_inspector_editor(window, cx);
                    cx.notify();
                }
                TableEvent::ColumnWidthsChanged(widths) => {
                    table.update(cx, |t, _| t.delegate_mut().apply_column_widths(widths));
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
            split_state,
            table_state,
            json_editor,
            is_dark_flag,
            level_filter: LogLevelFilter::All,
            tailer: LogTailer::default(),
            parsed_cache: Vec::new(),
            pending_line: String::new(),
            log_path_display: String::new(),
            last_filter: String::new(),
            last_inspector_text: String::new(),
            row_count: 0,
            selected_row: None,
            newest_first: true,
            has_pending_logs: false,
            inspector_visible: true,
            inspector_pretty: true,
            _filter_sub: filter_sub,
            _table_sub: table_sub,
            _poll_task: poll_task,
        };
        view.refresh_if_changed_with_scroll(true, window, cx);
        view
    }

    pub fn sync_language(&mut self, lang: AppLanguage, cx: &mut Context<Self>) {
        self.table_state.update(cx, |table, cx| {
            let widths: Vec<Pixels> = (0..table.delegate().columns_count(cx))
                .filter_map(|i| table.col_width(i))
                .collect();
            table.delegate_mut().apply_column_widths(&widths);
            table.delegate_mut().set_language(lang);
            table.refresh(cx);
        });
        cx.notify();
    }

    pub fn refresh_if_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.refresh_if_changed_with_scroll(false, window, cx);
    }

    fn is_table_at_latest(&self, cx: &App) -> bool {
        let tbl = self.table_state.read(cx);
        let base = &tbl.vertical_scroll_handle.0.borrow().base_handle;
        let scrolled_y: f32 = (-base.offset().y).into();
        let max_y: f32 = base.max_offset().y.into();
        if max_y <= 0.0 {
            return true;
        }
        if self.newest_first {
            scrolled_y <= 4.0
        } else {
            scrolled_y >= max_y - 4.0
        }
    }

    pub fn refresh_if_changed_with_scroll(
        &mut self,
        force_scroll_latest: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let path = self.controller.log_path();
        let display = path.display().to_string();
        let path_changed = display != self.log_path_display;
        if path_changed {
            self.log_path_display = display;
        }
        let outcome = self.tailer.poll_delta(&path);
        let file_changed = match outcome {
            LogPollOutcome::Unchanged => false,
            LogPollOutcome::Appended(delta) => {
                self.ingest_delta(&delta);
                true
            }
            LogPollOutcome::Replaced => {
                self.rebuild_parsed_cache();
                true
            }
        };
        let filter = self.filter_input.read(cx).value().to_string();
        let filter_changed = filter != self.last_filter;
        let at_latest = self.is_table_at_latest(cx);

        // Do not auto-refresh or yank the viewport while the user is reading scrolled-down logs.
        if !force_scroll_latest && !path_changed && !filter_changed && !at_latest {
            if file_changed && !self.has_pending_logs {
                self.has_pending_logs = true;
                cx.notify();
            }
            return;
        }
        if !force_scroll_latest
            && !file_changed
            && !path_changed
            && !filter_changed
            && !self.has_pending_logs
        {
            return;
        }
        self.has_pending_logs = false;
        self.recompute_filtered(force_scroll_latest, window, cx);
    }

    fn rebuild_parsed_cache(&mut self) {
        self.parsed_cache.clear();
        self.pending_line.clear();
        let content = self.tailer.content();
        let mut lines: Vec<&str> = content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        let has_trailing_nl = content.ends_with('\n');
        if !has_trailing_nl && let Some(last) = lines.pop() {
            self.pending_line.push_str(last);
        }
        let start = lines.len().saturating_sub(MAX_CACHED_LOG_ROWS);
        self.parsed_cache
            .extend(lines[start..].iter().map(|line| parse_log_row(line)));
    }

    fn ingest_delta(&mut self, delta: &str) {
        self.pending_line.push_str(delta);
        let mut consumed = 0usize;
        while let Some(rel_nl) = self.pending_line[consumed..].find('\n') {
            let line = self.pending_line[consumed..consumed + rel_nl].trim_end_matches('\r');
            if !line.trim().is_empty() {
                self.parsed_cache.push(parse_log_row(line));
            }
            consumed += rel_nl + 1;
        }
        if consumed > 0 {
            self.pending_line.drain(..consumed);
        }
        if self.parsed_cache.len() > MAX_CACHED_LOG_ROWS {
            let drain_end = self.parsed_cache.len() - MAX_CACHED_LOG_ROWS;
            self.parsed_cache.drain(..drain_end);
        }
    }

    fn latest_row_index(&self, len: usize) -> Option<usize> {
        if len == 0 {
            None
        } else if self.newest_first {
            Some(0)
        } else {
            Some(len - 1)
        }
    }

    fn recompute_filtered(
        &mut self,
        force_scroll_latest: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev_latest = self.latest_row_index(self.row_count);
        let was_on_latest = self.selected_row.is_none() || self.selected_row == prev_latest;
        let prev_selected_raw = if !force_scroll_latest && !was_on_latest {
            self.selected_log_row(cx).map(|r| r.raw)
        } else {
            None
        };

        let filter = self.filter_input.read(cx).value().to_string();
        let kw = filter.trim().to_ascii_lowercase();
        let level_filter = self.level_filter;

        // Collect at most `MAX_DISPLAY_LOG_ROWS` matching rows from the tail of the
        // incrementally parsed cache (plus any unfinished trailing line) without re-parsing JSON.
        let pending_row = (!self.pending_line.trim().is_empty())
            .then(|| parse_log_row(self.pending_line.trim_end_matches('\r')));
        let mut parsed: Vec<LogRow> = self
            .parsed_cache
            .iter()
            .chain(pending_row.iter())
            .rev()
            .filter(|row| level_filter.matches(&row.level))
            .filter(|row| kw.is_empty() || row.raw_lower.contains(&kw))
            .take(MAX_DISPLAY_LOG_ROWS)
            .cloned()
            .collect();
        if !self.newest_first {
            parsed.reverse();
        }

        self.last_filter = filter;
        self.row_count = parsed.len();

        let should_follow_latest =
            force_scroll_latest || (was_on_latest && self.is_table_at_latest(cx));
        let next_selected = if self.row_count == 0 {
            None
        } else if should_follow_latest {
            self.latest_row_index(self.row_count)
        } else if let Some(prev_raw) = prev_selected_raw
            && let Some(pos) = parsed.iter().position(|r| r.raw == prev_raw)
        {
            Some(pos)
        } else {
            self.selected_row
                .map(|ix| ix.min(self.row_count - 1))
                .or_else(|| self.latest_row_index(self.row_count))
        };
        self.selected_row = next_selected;

        self.table_state.update(cx, |table, cx| {
            table.delegate_mut().set_rows(parsed);
            if let Some(ix) = next_selected {
                table.set_selected_row(ix, cx);
                if should_follow_latest {
                    table.scroll_to_row(ix, cx);
                }
            } else {
                table.clear_selection(cx);
            }
            cx.notify();
        });

        self.sync_inspector_editor(window, cx);
        cx.notify();
    }

    fn selected_log_row(&self, cx: &App) -> Option<LogRow> {
        let ix = self.selected_row?;
        self.table_state.read(cx).delegate().row(ix).cloned()
    }

    fn inspector_text(&self, row: &LogRow) -> String {
        if self.inspector_pretty
            && row.is_json
            && let Some(pretty) = pretty_format_json(&row.raw)
        {
            return pretty;
        }
        row.raw.clone()
    }

    fn sync_inspector_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next_text = self
            .selected_log_row(cx)
            .map(|row| self.inspector_text(&row))
            .unwrap_or_default();
        // Avoid calling `set_value` when the displayed log hasn't changed so live 1s polling
        // never clears the user's active text selection.
        if next_text == self.last_inspector_text {
            return;
        }
        self.last_inspector_text = next_text.clone();
        let fold_ranges = compute_json_fold_ranges(&next_text);
        self.json_editor.update(cx, |state, cx| {
            state.unfold_all(cx);
            state.set_value(next_text, window, cx);
            state.apply_highlighter_fold_candidates(fold_ranges, cx);
        });
    }

    fn clear_logs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ctrl = Arc::clone(&self.controller);
        let lang = self.controller.config().language;
        cx.spawn_in(window, async move |weak, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { ctrl.clear_logs() })
                .await;
            let _ = weak.update_in(cx, |this, window, cx| match res {
                Ok(()) => {
                    this.tailer.reset();
                    this.parsed_cache.clear();
                    this.pending_line.clear();
                    this.row_count = 0;
                    this.selected_row = None;
                    this.has_pending_logs = false;
                    this.last_inspector_text.clear();
                    this.json_editor.update(cx, |state, cx| {
                        state.set_value("", window, cx);
                    });
                    this.table_state.update(cx, |table, cx| {
                        table.delegate_mut().set_rows(Vec::new());
                        table.clear_selection(cx);
                        cx.notify();
                    });
                    cx.notify();
                }
                Err(err) => {
                    (this.on_notice)(Some(format_controller_error(lang, &err)), true, cx);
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
        let lang = self.controller.config().language;
        let prev_dark = self.is_dark_flag.swap(is_dark, Ordering::Relaxed);
        if prev_dark != is_dark {
            self.json_editor.update(cx, |state, cx| {
                state.set_highlighter("json", cx);
            });
        }

        let path_text = self.log_path_display.clone();
        let selected_row = self.selected_log_row(cx);
        let show_inspector = self.inspector_visible && selected_row.is_some();

        let copy_menu_label = tr(lang, "复制", "Copy");
        let select_all_menu_label = tr(lang, "全选", "Select All");

        let inspector_pane = if let Some(row) = selected_row {
            let (lvl_bg, lvl_fg) = level_colors(&row.level, is_dark);
            let time_label = row.time_short.clone();
            let copy_text = self.inspector_text(&row);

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
                                .flex_1()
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
                                .when(row.is_json && self.inspector_pretty, |el| {
                                    el.child(
                                        Button::new("log-insp-fold")
                                            .label(tr(lang, "折叠", "Fold"))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.json_editor.update(cx, |ed, cx| {
                                                    if has_nested_fold_candidate(
                                                        ed.fold_candidates(),
                                                    ) {
                                                        ed.fold_at_level(2, cx);
                                                    } else {
                                                        ed.fold_all(cx);
                                                    }
                                                });
                                            })),
                                    )
                                    .child(
                                        Button::new("log-insp-unfold")
                                            .label(tr(lang, "展开", "Unfold"))
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.json_editor.update(cx, |ed, cx| {
                                                    ed.unfold_all(cx);
                                                });
                                            })),
                                    )
                                })
                                .when(row.is_json, |el| {
                                    el.child(
                                        Button::new("log-insp-fmt")
                                            .label(if self.inspector_pretty {
                                                tr(lang, "原始", "Raw")
                                            } else {
                                                tr(lang, "美化", "Pretty")
                                            })
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.inspector_pretty = !this.inspector_pretty;
                                                this.sync_inspector_editor(window, cx);
                                                cx.notify();
                                            })),
                                    )
                                })
                                .child(
                                    Button::new("log-insp-copy")
                                        .label(tr(lang, "复制", "Copy"))
                                        .on_click(cx.listener(move |_this, _, _window, cx| {
                                            write_clipboard(&copy_text);
                                            show_hud_toast(
                                                tr(lang, "已复制日志 JSON", "Copied log JSON"),
                                                cx,
                                            );
                                        })),
                                )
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
                    // Native read-only code Editor: supports mouse drag selection, double-click
                    // word selection, triple-click line selection, Cmd+C / Cmd+A, right-click
                    // copy, 2D scrolling, and Light/Dark JSON syntax highlighting.
                    div().flex_1().min_h(px(0.)).min_w(px(0.)).child(
                        Editor::new(&self.json_editor)
                            .readonly(true)
                            .appearance(false)
                            .bordered(false)
                            .size_full()
                            .font_family("Menlo")
                            .text_xs()
                            .context_menu(move |menu, _, _| {
                                menu.menu(copy_menu_label, Box::new(Copy))
                                    .menu(select_all_menu_label, Box::new(SelectAll))
                            }),
                    ),
                )
                .into_any_element()
        } else {
            div().into_any_element()
        };

        let log_file_label = match lang {
            AppLanguage::Zh => format!("日志文件：{path_text}"),
            AppLanguage::En => format!("Log file: {path_text}"),
        };
        let row_summary = match lang {
            AppLanguage::Zh => format!("共 {} 条 · 右侧支持划词/双击复制", self.row_count),
            AppLanguage::En => format!(
                "{} entries · Drag or double-click right pane to copy",
                self.row_count
            ),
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
                            .children(LogLevelFilter::ALL.iter().enumerate().map(|(i, lvl)| {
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
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        if this.level_filter != target {
                                            this.level_filter = target;
                                            this.recompute_filtered(true, window, cx);
                                        }
                                    }))
                                    .child(target.label(lang))
                            })),
                    )
                    .child(
                        Button::new("logs-sort-order")
                            .label(if self.newest_first {
                                tr(lang, "最新在前 ↓", "Newest ↓")
                            } else {
                                tr(lang, "时间正序 ↑", "Oldest ↑")
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.newest_first = !this.newest_first;
                                this.recompute_filtered(true, window, cx);
                            })),
                    )
                    .child(
                        Button::new("logs-refresh")
                            .min_w(px(64.))
                            .label(tr(lang, "刷新", "Refresh"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.tailer.reset();
                                this.refresh_if_changed_with_scroll(true, window, cx);
                            })),
                    )
                    .when(self.has_pending_logs, |el| {
                        let lbl = if self.newest_first {
                            tr(lang, "↑ 有新日志 · 回顶部", "↑ New Logs · Top")
                        } else {
                            tr(lang, "↓ 有新日志 · 到底部", "↓ New Logs · Bottom")
                        };
                        el.child(
                            Button::new("logs-resume-live")
                                .label(lbl)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.has_pending_logs = false;
                                    this.recompute_filtered(true, window, cx);
                                })),
                        )
                    })
                    .child(div().flex_1())
                    .child(
                        Button::new("logs-toggle-inspector")
                            .label(if show_inspector {
                                tr(lang, "隐藏详情", "Hide JSON")
                            } else {
                                tr(lang, "JSON 详情", "JSON Detail")
                            })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.inspector_visible = !this.inspector_visible;
                                if this.inspector_visible
                                    && this.selected_row.is_none()
                                    && let Some(latest) = this.latest_row_index(this.row_count)
                                {
                                    this.selected_row = Some(latest);
                                    this.sync_inspector_editor(window, cx);
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("logs-clear")
                            .min_w(px(64.))
                            .label(tr(lang, "清空", "Clear"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.clear_logs(window, cx);
                            })),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .min_w(px(0.))
                    .overflow_hidden()
                    .child(
                        h_resizable("logs-split-pane")
                            .with_state(&self.split_state)
                            .child(
                                resizable_panel()
                                    .overflow_hidden()
                                    .size_range(px(300.)..Pixels::MAX)
                                    .child(
                                        DataTable::new(&self.table_state)
                                            .bordered(false)
                                            .stripe(true)
                                            .scrollbar_visible(true, true)
                                            .scrollbar_mode(ScrollbarMode::Always),
                                    ),
                            )
                            .child(
                                resizable_panel()
                                    .overflow_hidden()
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
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .child(log_file_label),
                    )
                    .child(div().flex_shrink_0().child(row_summary)),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        JsonTokenKind, compute_json_fold_ranges, has_nested_fold_candidate, parse_log_row,
        pretty_format_json, tokenize_json_line,
    };

    #[test]
    fn parse_log_row_extracts_structured_fields_and_falls_back_for_plain_text() {
        let json_line = r#"{"bytes":101173,"message":"gfwlist downloaded","time":"2026-11-27 14:38:12.184","file":"proxytap-core/src/pac/updater.rs","line":40,"level":"INFO"}"#;
        let row = parse_log_row(json_line);
        assert_eq!(row.time_short, "11-27 14:38:12.184");
        assert_eq!(row.level, "INFO");
        assert_eq!(row.source, "updater.rs:40");
        assert!(row.is_json);
        assert!(pretty_format_json(&row.raw).unwrap().contains("\n"));

        let plain = parse_log_row("non-json fallback line");
        assert_eq!(plain.level, "LOG");
        assert_eq!(plain.source, "—");
        assert!(!plain.is_json);
        assert!(pretty_format_json(&plain.raw).is_none());
    }

    #[test]
    fn parse_log_row_normalizes_legacy_absolute_cargo_file_paths() {
        let legacy = r#"{"message":"err","time":"2026-11-27 20:43:55.400","file":"/Users/bytedance/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/gpui-pre-0.3.14/src/window.rs","line":2251,"level":"ERROR"}"#;
        let row = parse_log_row(legacy);
        assert_eq!(row.source, "window.rs:2251");
        assert!(!row.raw.contains("/Users/bytedance"));
        assert!(
            pretty_format_json(&row.raw)
                .unwrap()
                .contains("\"gpui-pre-0.3.14/src/window.rs\"")
        );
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

    #[test]
    fn compute_json_fold_ranges_handles_nested_keys_arrays_and_braces_in_strings() {
        let json = "{\n  \"msg\": \"literal { not a brace }\",\n  \"tls\": {\n    \"sni\": \"chatgpt.com\",\n    \"groups\": [\n      \"X25519\",\n      \"secp256r1\"\n    ]\n  },\n  \"empty\": {}\n}";
        let ranges = compute_json_fold_ranges(json);
        let pairs: Vec<(usize, usize)> =
            ranges.iter().map(|r| (r.start_line, r.end_line)).collect();
        assert_eq!(pairs, vec![(0, 10), (2, 8), (4, 7)]);
        assert!(has_nested_fold_candidate(&ranges));

        let flat = compute_json_fold_ranges("{\n  \"a\": 1,\n  \"b\": 2\n}");
        assert_eq!(
            flat.iter()
                .map(|r| (r.start_line, r.end_line))
                .collect::<Vec<_>>(),
            vec![(0, 3)]
        );
        assert!(!has_nested_fold_candidate(&flat));
    }
}
