use std::collections::HashSet;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui_kit::base::{TextSelection, TextSelectionHandle};
use gpui_kit::component::ActiveTheme;
use gpui_kit::component::input::{
    Copy, Editor, EditorState, FoldRange, HighlightStyleResolver, Input, InputEdit, InputEvent,
    InputHighlighter, InputState, Rope, SelectAll,
};
use gpui_kit::component::resizable::{ResizableState, h_resizable, resizable_panel};
use gpui_kit::component::scroll::{ScrollableElement, ScrollbarMode};
use gpui_kit::component::table::{DataTable, TableDelegate, TableEvent, TableState};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_traffic::{
    Direction, HeaderRewriteRecord, HttpExchangeSnapshot, HttpExchangeSummary, HttpKind,
    TcpConnectionSnapshot, TcpGroupSnapshot, TcpProtocol, TrafficHub, TrafficRewriteOp,
    TrafficSnapshot, TrafficSource, now_unix_ms,
};
use proxytap_tray::AppLanguage;

use crate::platform::{format_byte_size, show_hud_toast, write_clipboard};

use super::i18n::tr;
use super::logs_view::{compute_json_fold_ranges, has_nested_fold_candidate, pretty_format_json};
use super::selectable_text::{KvSelectionTracker, SelectableText};
use super::theme::{
    danger_color, json_syntax_colors, section_card_bg, segmented_active_bg, segmented_track_bg,
    soft_border, soft_pill_bg, success_color, warning_color,
};
use super::traffic_tables::{
    HttpDomainRow, HttpDomainTableDelegate, TcpTableDelegate, TcpTableRow, TimeSort, fmt_duration,
    fmt_time_ms, format_hex_dump, render_conn_state_badge, render_http_status_badge,
    render_method_badge, render_pulsing_dot, render_tcp_proto_badge,
};
use super::{SharedController, ToggleMitmCallback};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawHttpTokenKind {
    StartLine,
    HeaderKey,
    Punctuation,
    Plain,
}

/// Lightweight highlighter for read-only selectable Raw HTTP requests/responses and
/// raw SSE streams so users get native mouse drag-selection, `⌘A` / `⌘C`, and clean coloring.
struct HttpRawHighlighter {
    is_dark: Arc<AtomicBool>,
    spans: Vec<(Range<usize>, RawHttpTokenKind)>,
}

impl HttpRawHighlighter {
    fn new(is_dark: Arc<AtomicBool>) -> Self {
        Self {
            is_dark,
            spans: Vec::new(),
        }
    }

    fn reparse(&mut self, full_text: &str) {
        self.spans.clear();
        let mut offset = 0usize;
        let mut in_http_body = false;

        for (line_idx, chunk) in full_text.split_inclusive('\n').enumerate() {
            let line = chunk.trim_end_matches(['\r', '\n']);
            let line_end = offset + line.len();
            let chunk_end = offset + chunk.len();

            if in_http_body {
                if chunk_end > offset {
                    self.spans
                        .push((offset..chunk_end, RawHttpTokenKind::Plain));
                }
            } else if line.is_empty() {
                in_http_body = true;
                if chunk_end > offset {
                    self.spans
                        .push((offset..chunk_end, RawHttpTokenKind::Plain));
                }
            } else {
                let colon = if let Some(rest) = line.strip_prefix(':') {
                    rest.find(':').map(|i| i + 1)
                } else {
                    line.find(':')
                };
                if let Some(c) = colon {
                    if c > 0 {
                        self.spans
                            .push((offset..offset + c, RawHttpTokenKind::HeaderKey));
                    }
                    self.spans
                        .push((offset + c..offset + c + 1, RawHttpTokenKind::Punctuation));
                    if chunk_end > offset + c + 1 {
                        self.spans
                            .push((offset + c + 1..chunk_end, RawHttpTokenKind::Plain));
                    }
                } else if line_idx == 0 && (line.starts_with("HTTP/") || line.contains(" HTTP/")) {
                    self.spans
                        .push((offset..line_end, RawHttpTokenKind::StartLine));
                    if chunk_end > line_end {
                        self.spans
                            .push((line_end..chunk_end, RawHttpTokenKind::Plain));
                    }
                } else if chunk_end > offset {
                    self.spans
                        .push((offset..chunk_end, RawHttpTokenKind::Plain));
                }
            }

            offset = chunk_end;
        }
    }
}

impl InputHighlighter for HttpRawHighlighter {
    fn language(&self) -> SharedString {
        "headers".into()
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
                    RawHttpTokenKind::StartLine => HighlightStyle {
                        color: Some(palette.key),
                        font_weight: Some(FontWeight::SEMIBOLD),
                        ..Default::default()
                    },
                    RawHttpTokenKind::HeaderKey => HighlightStyle {
                        color: Some(palette.key),
                        ..Default::default()
                    },
                    RawHttpTokenKind::Punctuation => HighlightStyle {
                        color: Some(palette.punctuation),
                        ..Default::default()
                    },
                    RawHttpTokenKind::Plain => HighlightStyle::default(),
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

    fn fold_ranges(&self, _text: &Rope) -> Vec<FoldRange> {
        Vec::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HttpConnFilter {
    Single(u64),
    Group {
        label: String,
        conn_ids: HashSet<u64>,
    },
}

impl HttpConnFilter {
    fn matches(&self, conn_id: u64) -> bool {
        match self {
            Self::Single(cid) => *cid == conn_id,
            Self::Group { conn_ids, .. } => conn_ids.contains(&conn_id),
        }
    }

    fn chip_label(&self) -> String {
        match self {
            Self::Single(cid) => format!("TCP #{cid} ×"),
            Self::Group { label, .. } => format!("{label} ×"),
        }
    }
}

struct KvCardSpec {
    id_prefix: &'static str,
    title: String,
    copy_all_label: String,
    copy_all_payload: String,
    copy_all_toast: String,
    header_key_accent: bool,
    copy_row_with_key: bool,
    rows: Vec<(String, String)>,
    rewrite_changes: Vec<HeaderRewriteRecord>,
    empty_placeholder: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficArea {
    Tcp,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpFilter {
    All,
    Active,
    Tls,
    WithHttp,
    Errors,
    OtherPorts,
}

impl TcpFilter {
    const ALL: &'static [Self] = &[
        Self::All,
        Self::Active,
        Self::Tls,
        Self::WithHttp,
        Self::Errors,
        Self::OtherPorts,
    ];

    fn label(self, lang: AppLanguage) -> &'static str {
        match self {
            Self::All => tr(lang, "全部", "All"),
            Self::Active => tr(lang, "仅活跃", "Active"),
            Self::Tls => "TLS",
            Self::WithHttp => tr(lang, "含 HTTP", "With HTTP"),
            Self::Errors => tr(lang, "报错", "Errors"),
            Self::OtherPorts => tr(lang, "其他端口", "Other Ports"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpFilter {
    All,
    Json,
    Sse,
    WebSocket,
    NetworkErrors,
    Errors,
}

impl HttpFilter {
    const ALL: &'static [Self] = &[
        Self::All,
        Self::Json,
        Self::Sse,
        Self::WebSocket,
        Self::NetworkErrors,
        Self::Errors,
    ];

    fn label(self, lang: AppLanguage) -> &'static str {
        match self {
            Self::All => tr(lang, "全部", "All"),
            Self::Json => "JSON",
            Self::Sse => "SSE",
            Self::WebSocket => "WebSocket",
            Self::NetworkErrors => tr(lang, "网络报错", "Net Errors"),
            Self::Errors => tr(lang, "报错 / 4xx+", "Errors / 4xx+"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TcpSelection {
    Group(String),
    Conn { group_key: String, conn_id: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpInspectorTab {
    Overview,
    Connections,
    RawJson,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpInspectorTab {
    Overview,
    Request,
    Response,
    Sse,
    Ws,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodySubTab {
    Headers,
    Body,
    Query,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFormat {
    Pretty,
    Raw,
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SseViewMode {
    Events,
    Assembled,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsDirFilter {
    All,
    Outbound,
    Inbound,
    HideControl,
}

pub struct TrafficView {
    controller: SharedController,
    hub: Arc<TrafficHub>,
    on_toggle_mitm: ToggleMitmCallback,
    lang: AppLanguage,

    search_input: Entity<InputState>,
    split_state: Entity<ResizableState>,
    tcp_table: Entity<TableState<TcpTableDelegate>>,
    http_dom_table: Entity<TableState<HttpDomainTableDelegate>>,
    detail_editor: Entity<EditorState>,
    sse_scroll_handle: ScrollHandle,
    ws_scroll_handle: ScrollHandle,
    is_dark_flag: Arc<AtomicBool>,
    kv_focus: FocusHandle,
    kv_handles: Vec<(TextSelectionHandle, Subscription)>,
    kv_tracker: KvSelectionTracker,
    kv_select_all: bool,
    kv_all_copy_text: String,
    editor_has_folds: bool,
    has_pending_live_updates: bool,

    snapshot: TrafficSnapshot,
    cached_tcp_groups: Arc<Vec<TcpGroupSnapshot>>,
    cached_http_exchanges: Arc<Vec<HttpExchangeSummary>>,
    last_version: u64,
    last_search: String,
    last_editor_text: String,
    last_editor_lang: &'static str,
    last_active_tick: std::time::Instant,
    last_tcp_conn_count: usize,
    last_http_count: usize,
    last_sse_count: usize,
    last_ws_count: usize,

    area: TrafficArea,
    tcp_filter: TcpFilter,
    http_filter: HttpFilter,
    tcp_time_sort: TimeSort,
    http_time_sort: TimeSort,
    sse_time_sort: TimeSort,
    ws_time_sort: TimeSort,
    sse_follow_latest: bool,
    ws_follow_latest: bool,
    tcp_conn_filter: Option<u64>,
    http_conn_filter: Option<HttpConnFilter>,

    expanded_tcp_groups: HashSet<String>,
    auto_expanded_initial_tcp: bool,
    collapsed_http_domains: HashSet<String>,
    selected_tcp: Option<TcpSelection>,
    tcp_tab: TcpInspectorTab,

    selected_http_id: Option<u64>,
    selected_http_detail: Option<Arc<HttpExchangeSnapshot>>,
    http_tab: HttpInspectorTab,
    req_sub_tab: BodySubTab,
    resp_sub_tab: BodySubTab,
    body_format: BodyFormat,
    sse_mode: SseViewMode,
    selected_sse_seq: Option<u64>,
    ws_filter: WsDirFilter,
    selected_ws_seq: Option<u64>,

    _subs: Vec<Subscription>,
    _poll_task: Task<()>,
}

impl TrafficView {
    pub fn new(
        controller: SharedController,
        on_toggle_mitm: ToggleMitmCallback,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let lang = controller.config().language;
        let hub = controller.traffic_hub();
        let is_dark_flag = Arc::new(AtomicBool::new(cx.theme().is_dark()));

        let search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(tr(
                lang,
                "过滤 IP、端口、域名、路径、进程或状态码…",
                "Filter IP, port, host, path, process, or status…",
            ))
        });

        let split_state = cx.new(|_| ResizableState::default());

        let weak_for_tcp_toggle = cx.entity().downgrade();
        let on_toggle_tcp_group = Rc::new(move |key: String, window: &mut Window, cx: &mut App| {
            let _ = weak_for_tcp_toggle.update(cx, |this, cx| {
                this.toggle_tcp_group(&key, window, cx);
            });
        });

        let weak_for_tcp_sort = cx.entity().downgrade();
        let on_tcp_sort = Rc::new(move |sort: TimeSort, window: &mut Window, cx: &mut App| {
            let weak = weak_for_tcp_sort.clone();
            window.defer(cx, move |window, cx| {
                let _ = weak.update(cx, |this, cx| {
                    this.set_tcp_time_sort(sort, window, cx);
                });
            });
        });

        let weak_for_http_toggle = cx.entity().downgrade();
        let on_toggle_http_group =
            Rc::new(move |key: String, window: &mut Window, cx: &mut App| {
                let _ = weak_for_http_toggle.update(cx, |this, cx| {
                    this.toggle_http_domain(&key, window, cx);
                });
            });

        let weak_for_http_sort_dom = cx.entity().downgrade();
        let on_http_sort_dom = Rc::new(move |sort: TimeSort, window: &mut Window, cx: &mut App| {
            let weak = weak_for_http_sort_dom.clone();
            window.defer(cx, move |window, cx| {
                let _ = weak.update(cx, |this, cx| {
                    this.set_http_time_sort(sort, window, cx);
                });
            });
        });

        let tcp_table = cx.new(|cx| {
            TableState::new(
                TcpTableDelegate::new(lang, on_toggle_tcp_group, on_tcp_sort),
                window,
                cx,
            )
            .col_resizable(true)
            .col_movable(false)
            .sortable(true)
        });

        let http_dom_table = cx.new(|cx| {
            TableState::new(
                HttpDomainTableDelegate::new(lang, on_toggle_http_group, on_http_sort_dom),
                window,
                cx,
            )
            .col_resizable(true)
            .col_movable(false)
            .sortable(true)
        });

        let dark_for_hl = Arc::clone(&is_dark_flag);
        let detail_editor = cx.new(|cx| {
            let mut state = EditorState::new(window, cx)
                .soft_wrap(true)
                .line_number(true)
                .folding(true)
                .active_line_only_when_focused(true);
            state.set_highlighter_factory(
                Rc::new(move |lang| match lang {
                    "headers" => Some(Box::new(HttpRawHighlighter::new(Arc::clone(&dark_for_hl)))),
                    "json" => Some(Box::new(super::logs_view::JsonLogHighlighter::new(
                        Arc::clone(&dark_for_hl),
                    ))),
                    _ => None,
                }),
                cx,
            );
            state.set_highlighter("json", cx);
            state
        });

        cx.bind_keys([
            KeyBinding::new("cmd-a", SelectAll, Some("TrafficKvPanel")),
            KeyBinding::new("ctrl-a", SelectAll, Some("TrafficKvPanel")),
            KeyBinding::new("cmd-c", Copy, Some("TrafficKvPanel")),
            KeyBinding::new("ctrl-c", Copy, Some("TrafficKvPanel")),
        ]);
        let kv_focus = cx.focus_handle();

        let mut subs = Vec::new();

        subs.push(cx.subscribe_in(
            &search_input,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.last_search = this.search_input.read(cx).value().to_string();
                    this.rebuild_tables(window, cx);
                    this.sync_editor_content(window, cx);
                    cx.notify();
                }
            },
        ));

        subs.push(cx.subscribe_in(
            &tcp_table,
            window,
            |this, table, event: &TableEvent, window, cx| match event {
                TableEvent::SelectRow(ix) => {
                    let row = table.read(cx).delegate().row(*ix).cloned();
                    match row {
                        Some(TcpTableRow::Group { group_key, .. }) => {
                            this.selected_tcp = Some(TcpSelection::Group(group_key));
                        }
                        Some(TcpTableRow::Conn { group_key, conn }) => {
                            this.selected_tcp = Some(TcpSelection::Conn {
                                group_key,
                                conn_id: conn.conn_id,
                            });
                            if this.tcp_tab == TcpInspectorTab::Connections {
                                this.tcp_tab = TcpInspectorTab::Overview;
                            }
                        }
                        None => {}
                    }
                    this.clear_kv_selection(window, cx);
                    this.sync_editor_content(window, cx);
                    cx.notify();
                }
                TableEvent::DoubleClickedRow(ix) => {
                    let row = table.read(cx).delegate().row(*ix).cloned();
                    if let Some(TcpTableRow::Group { group_key, .. }) = row {
                        this.toggle_tcp_group(&group_key, window, cx);
                    }
                }
                TableEvent::ColumnWidthsChanged(widths) => {
                    table.update(cx, |t, _| t.delegate_mut().apply_column_widths(widths));
                }
                _ => {}
            },
        ));

        subs.push(cx.subscribe_in(
            &http_dom_table,
            window,
            |this, table, event: &TableEvent, window, cx| match event {
                TableEvent::SelectRow(ix) => {
                    let row = table.read(cx).delegate().row(*ix).cloned();
                    match row {
                        Some(HttpDomainRow::Exchange(ex)) => {
                            this.select_http_exchange(&ex, window, cx);
                        }
                        Some(HttpDomainRow::Group { origin, .. }) => {
                            this.toggle_http_domain(&origin, window, cx);
                        }
                        None => {}
                    }
                }
                TableEvent::ColumnWidthsChanged(widths) => {
                    table.update(cx, |t, _| t.delegate_mut().apply_column_widths(widths));
                }
                _ => {}
            },
        ));

        let poll_task = cx.spawn_in(window, async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;
                let keep_going = weak
                    .update_in(cx, |this, window, cx| {
                        this.poll_hub_if_changed(window, cx);
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
            }
        });

        let mut view = Self {
            controller,
            hub,
            on_toggle_mitm,
            lang,
            search_input,
            split_state,
            tcp_table,
            http_dom_table,
            detail_editor,
            sse_scroll_handle: ScrollHandle::new(),
            ws_scroll_handle: ScrollHandle::new(),
            is_dark_flag,
            kv_focus,
            kv_handles: Vec::new(),
            kv_tracker: KvSelectionTracker::new(),
            kv_select_all: false,
            kv_all_copy_text: String::new(),
            editor_has_folds: false,
            has_pending_live_updates: false,
            snapshot: TrafficSnapshot::default(),
            cached_tcp_groups: Arc::new(Vec::new()),
            cached_http_exchanges: Arc::new(Vec::new()),
            last_version: 0,
            last_search: String::new(),
            last_editor_text: String::new(),
            last_editor_lang: "json",
            last_active_tick: std::time::Instant::now(),
            last_tcp_conn_count: 0,
            last_http_count: 0,
            last_sse_count: 0,
            last_ws_count: 0,
            area: TrafficArea::Tcp,
            tcp_filter: TcpFilter::All,
            http_filter: HttpFilter::All,
            tcp_time_sort: TimeSort::Desc,
            http_time_sort: TimeSort::Desc,
            sse_time_sort: TimeSort::Desc,
            ws_time_sort: TimeSort::Desc,
            sse_follow_latest: true,
            ws_follow_latest: true,
            tcp_conn_filter: None,
            http_conn_filter: None,
            expanded_tcp_groups: HashSet::new(),
            auto_expanded_initial_tcp: false,
            collapsed_http_domains: HashSet::new(),
            selected_tcp: None,
            tcp_tab: TcpInspectorTab::Overview,
            selected_http_id: None,
            selected_http_detail: None,
            http_tab: HttpInspectorTab::Overview,
            req_sub_tab: BodySubTab::Headers,
            resp_sub_tab: BodySubTab::Body,
            body_format: BodyFormat::Pretty,
            sse_mode: SseViewMode::Events,
            selected_sse_seq: None,
            ws_filter: WsDirFilter::All,
            selected_ws_seq: None,
            _subs: subs,
            _poll_task: poll_task,
        };
        view.poll_hub_if_changed(window, cx);
        view
    }

    pub fn sync_language(&mut self, lang: AppLanguage, cx: &mut Context<Self>) {
        if self.lang != lang {
            self.lang = lang;
            self.tcp_table.update(cx, |t, cx| {
                let widths: Vec<Pixels> = (0..t.delegate().columns_count(cx))
                    .filter_map(|i| t.col_width(i))
                    .collect();
                t.delegate_mut().apply_column_widths(&widths);
                t.delegate_mut().set_language(lang);
                t.refresh(cx);
            });
            self.http_dom_table.update(cx, |t, cx| {
                let widths: Vec<Pixels> = (0..t.delegate().columns_count(cx))
                    .filter_map(|i| t.col_width(i))
                    .collect();
                t.delegate_mut().apply_column_widths(&widths);
                t.delegate_mut().set_language(lang);
                t.refresh(cx);
            });
        }
        cx.notify();
    }

    fn set_tcp_time_sort(&mut self, sort: TimeSort, window: &mut Window, cx: &mut Context<Self>) {
        self.tcp_time_sort = sort;
        self.tcp_table.update(cx, |t, cx| {
            let widths: Vec<Pixels> = (0..t.delegate().columns_count(cx))
                .filter_map(|i| t.col_width(i))
                .collect();
            t.delegate_mut().apply_column_widths(&widths);
            t.delegate_mut().set_time_sort(sort);
            t.refresh(cx);
        });
        self.poll_hub(true, window, cx);
        self.scroll_tcp_to_latest(cx);
    }

    fn set_http_time_sort(&mut self, sort: TimeSort, window: &mut Window, cx: &mut Context<Self>) {
        self.http_time_sort = sort;
        self.http_dom_table.update(cx, |t, cx| {
            let widths: Vec<Pixels> = (0..t.delegate().columns_count(cx))
                .filter_map(|i| t.col_width(i))
                .collect();
            t.delegate_mut().apply_column_widths(&widths);
            t.delegate_mut().set_time_sort(sort);
            t.refresh(cx);
        });
        self.poll_hub(true, window, cx);
        self.scroll_http_to_latest(cx);
    }

    fn is_tcp_table_at_latest(&self, cx: &App) -> bool {
        let tbl = self.tcp_table.read(cx);
        let base = &tbl.vertical_scroll_handle.0.borrow().base_handle;
        is_scroll_at_latest(base, self.tcp_time_sort == TimeSort::Desc)
    }

    fn is_http_dom_table_at_latest(&self, cx: &App) -> bool {
        let tbl = self.http_dom_table.read(cx);
        let base = &tbl.vertical_scroll_handle.0.borrow().base_handle;
        is_scroll_at_latest(base, self.http_time_sort == TimeSort::Desc)
    }

    fn is_active_table_at_latest(&self, cx: &App) -> bool {
        match self.area {
            TrafficArea::Tcp => self.is_tcp_table_at_latest(cx),
            TrafficArea::Http => self.is_http_dom_table_at_latest(cx),
        }
    }

    fn scroll_tcp_to_latest(&self, cx: &mut Context<Self>) {
        let sort = self.tcp_time_sort;
        self.tcp_table.update(cx, |t, cx| {
            let count = t.delegate().rows_count(cx);
            if count > 0 {
                let row = match sort {
                    TimeSort::Desc => 0,
                    TimeSort::Asc => count - 1,
                };
                t.scroll_to_row(row, cx);
            }
        });
    }

    fn scroll_http_to_latest(&self, cx: &mut Context<Self>) {
        let sort = self.http_time_sort;
        self.http_dom_table.update(cx, |t, cx| {
            let count = t.delegate().rows_count(cx);
            if count > 0 {
                let row = match sort {
                    TimeSort::Desc => 0,
                    TimeSort::Asc => count - 1,
                };
                t.scroll_to_row(row, cx);
            }
        });
    }

    fn scroll_sse_to_latest(&self, len: usize) {
        if len == 0 {
            return;
        }
        match self.sse_time_sort {
            TimeSort::Desc => self.sse_scroll_handle.scroll_to_top_of_item(0),
            TimeSort::Asc => self.sse_scroll_handle.scroll_to_item(len - 1),
        }
    }

    fn scroll_ws_to_latest(&self, len: usize) {
        if len == 0 {
            return;
        }
        match self.ws_time_sort {
            TimeSort::Desc => self.ws_scroll_handle.scroll_to_top_of_item(0),
            TimeSort::Asc => self.ws_scroll_handle.scroll_to_item(len - 1),
        }
    }

    fn has_active_traffic(&self) -> bool {
        self.snapshot.active_tcp_connections > 0
            || self.snapshot.http_exchanges.iter().any(|e| e.active)
    }

    fn poll_hub_if_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.poll_hub(false, window, cx);
    }

    fn poll_hub(&mut self, force_refresh: bool, window: &mut Window, cx: &mut Context<Self>) {
        let ver = self.hub.version();
        let search = self.search_input.read(cx).value().to_string();
        let search_changed = search != self.last_search;
        let active_at_latest = self.is_active_table_at_latest(cx);

        // When the user scrolled away from the top (or bottom in Asc mode), freeze background
        // live refreshes so visible rows never shift or yank back to the top.
        if !force_refresh && !search_changed && !active_at_latest {
            if ver != self.last_version && !self.has_pending_live_updates {
                self.has_pending_live_updates = true;
                cx.notify();
            }
            return;
        }

        if !force_refresh
            && ver == self.last_version
            && !search_changed
            && !self.has_pending_live_updates
        {
            if self.has_active_traffic()
                && self.last_active_tick.elapsed() >= Duration::from_secs(1)
            {
                self.last_active_tick = std::time::Instant::now();
                let now_ms = now_unix_ms();
                self.http_dom_table.update(cx, |t, cx| {
                    t.delegate_mut().update_now_ms(now_ms);
                    cx.notify();
                });
                cx.notify();
            }
            return;
        }

        let tcp_at_latest = force_refresh || self.is_tcp_table_at_latest(cx);
        let http_dom_at_latest = force_refresh || self.is_http_dom_table_at_latest(cx);

        self.has_pending_live_updates = false;
        self.last_version = ver;
        self.last_search = search;
        self.last_active_tick = std::time::Instant::now();
        self.snapshot = self.hub.snapshot();

        let new_tcp_arrived = self.snapshot.total_tcp_connections > self.last_tcp_conn_count;
        let new_http_arrived = self.snapshot.http_exchanges.len() > self.last_http_count;
        self.last_tcp_conn_count = self.snapshot.total_tcp_connections;
        self.last_http_count = self.snapshot.http_exchanges.len();

        // Auto-expand the first TCP group once when traffic first arrives, without fighting manual collapse.
        if !self.auto_expanded_initial_tcp
            && self.expanded_tcp_groups.is_empty()
            && let Some(first) = self.snapshot.tcp_groups.first()
        {
            self.expanded_tcp_groups.insert(first.group_key.clone());
            self.auto_expanded_initial_tcp = true;
        }

        self.rebuild_tables(window, cx);
        if new_tcp_arrived && tcp_at_latest {
            self.scroll_tcp_to_latest(cx);
        }
        if new_http_arrived && http_dom_at_latest {
            self.scroll_http_to_latest(cx);
        }

        // Auto-follow & auto-scroll live SSE events / WS frames only when scrolled at the latest edge.
        let mut sse_scroll_len = None;
        let mut ws_scroll_len = None;
        let sse_at_latest = is_scroll_at_latest(
            &self.sse_scroll_handle,
            self.sse_time_sort == TimeSort::Desc,
        );
        let ws_at_latest =
            is_scroll_at_latest(&self.ws_scroll_handle, self.ws_time_sort == TimeSort::Desc);
        if let Some(detail) = self.selected_http_detail.as_ref() {
            let sse_len = detail.sse_events.len();
            if sse_len > self.last_sse_count && self.sse_follow_latest && sse_at_latest {
                self.selected_sse_seq = detail.sse_events.last().map(|e| e.seq);
                sse_scroll_len = Some(sse_len);
            }
            self.last_sse_count = sse_len;

            let ws_len = detail.ws_frames.len();
            if ws_len > self.last_ws_count && self.ws_follow_latest && ws_at_latest {
                let latest_seq = detail
                    .ws_frames
                    .iter()
                    .filter(|f| match self.ws_filter {
                        WsDirFilter::All => true,
                        WsDirFilter::Outbound => f.direction == Direction::Outbound,
                        WsDirFilter::Inbound => f.direction == Direction::Inbound,
                        WsDirFilter::HideControl => !f.opcode.is_control(),
                    })
                    .map(|f| f.seq)
                    .next_back();
                if latest_seq.is_some() {
                    self.selected_ws_seq = latest_seq;
                    ws_scroll_len = Some(
                        detail
                            .ws_frames
                            .iter()
                            .filter(|f| match self.ws_filter {
                                WsDirFilter::All => true,
                                WsDirFilter::Outbound => f.direction == Direction::Outbound,
                                WsDirFilter::Inbound => f.direction == Direction::Inbound,
                                WsDirFilter::HideControl => !f.opcode.is_control(),
                            })
                            .count(),
                    );
                }
            }
            self.last_ws_count = ws_len;
        } else {
            self.last_sse_count = 0;
            self.last_ws_count = 0;
        }
        if let Some(n) = sse_scroll_len {
            self.scroll_sse_to_latest(n);
        }
        if let Some(n) = ws_scroll_len {
            self.scroll_ws_to_latest(n);
        }

        self.sync_editor_content(window, cx);
        cx.notify();
    }

    fn toggle_tcp_group(&mut self, key: &str, window: &mut Window, cx: &mut Context<Self>) {
        if !self.expanded_tcp_groups.remove(key) {
            self.expanded_tcp_groups.insert(key.to_string());
        }
        self.rebuild_tables(window, cx);
        cx.notify();
    }

    fn toggle_http_domain(&mut self, origin: &str, window: &mut Window, cx: &mut Context<Self>) {
        if !self.collapsed_http_domains.remove(origin) {
            self.collapsed_http_domains.insert(origin.to_string());
        }
        self.rebuild_tables(window, cx);
        cx.notify();
    }

    fn ensure_kv_handles(&mut self, needed: usize, window: &mut Window, cx: &mut Context<Self>) {
        while self.kv_handles.len() < needed {
            let handle = TextSelectionHandle::new("", cx);
            let sub = handle.refresh_window_on_change(window, cx);
            self.kv_handles.push((handle, sub));
        }
    }

    fn clear_kv_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.kv_select_all = false;
        TextSelection::clear(window, cx);
    }

    fn clear_search_if_needed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.search_input.read(cx).value().is_empty() {
            self.last_search.clear();
            self.search_input.update(cx, |input, cx| {
                input.set_value("", window, cx);
            });
        }
    }

    fn jump_tcp_to_http(
        &mut self,
        filter: HttpConnFilter,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang;
        self.snapshot = self.hub.snapshot();
        self.last_version = self.hub.version();
        self.has_pending_live_updates = false;
        self.clear_kv_selection(window, cx);
        self.clear_search_if_needed(window, cx);
        self.area = TrafficArea::Http;
        self.http_filter = HttpFilter::All;
        self.tcp_conn_filter = None;
        self.http_conn_filter = Some(filter.clone());
        // Ensure any matching domain groups are expanded so jumped rows are visible immediately.
        for ex in &self.snapshot.http_exchanges {
            if filter.matches(ex.conn_id) {
                self.collapsed_http_domains.remove(&ex.origin());
            }
        }
        self.rebuild_tables(window, cx);
        let first = self.cached_http_exchanges.first().cloned();
        if let Some(first) = first {
            let first_id = first.id;
            self.select_http_exchange(&first, window, cx);
            self.http_dom_table.update(cx, |t, cx| {
                let rows = t.delegate().rows_count(cx);
                if rows > 0 {
                    let target = (0..rows)
                        .find(|&ix| {
                            matches!(t.delegate().row(ix), Some(HttpDomainRow::Exchange(e)) if e.id == first_id)
                        })
                        .unwrap_or(0);
                    t.set_selected_row(target, cx);
                    t.scroll_to_row(0, cx);
                }
                cx.notify();
            });
        } else {
            show_hud_toast(
                tr(
                    lang,
                    "该连接对应的 HTTP 记录已超出缓冲上限",
                    "HTTP exchanges for this connection were evicted from buffer",
                ),
                cx,
            );
        }
        cx.notify();
    }

    fn jump_http_to_tcp(
        &mut self,
        conn_id: u64,
        host: String,
        port: u16,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let lang = self.lang;
        self.snapshot = self.hub.snapshot();
        self.last_version = self.hub.version();
        self.has_pending_live_updates = false;

        if let Some(grp) = self
            .snapshot
            .tcp_groups
            .iter()
            .find(|g| g.connections.iter().any(|c| c.conn_id == conn_id))
            .cloned()
        {
            self.clear_kv_selection(window, cx);
            self.clear_search_if_needed(window, cx);
            self.area = TrafficArea::Tcp;
            self.tcp_filter = TcpFilter::All;
            self.http_conn_filter = None;
            self.tcp_conn_filter = Some(conn_id);
            self.expanded_tcp_groups.insert(grp.group_key.clone());
            self.selected_tcp = Some(TcpSelection::Conn {
                group_key: grp.group_key,
                conn_id,
            });
            self.tcp_tab = TcpInspectorTab::Overview;
            self.rebuild_tables(window, cx);
            self.tcp_table.update(cx, |t, cx| {
                let rows = t.delegate().rows_count(cx);
                if rows > 1 {
                    t.set_selected_row(1, cx);
                    t.scroll_to_row(0, cx);
                } else if rows > 0 {
                    t.set_selected_row(0, cx);
                    t.scroll_to_row(0, cx);
                }
                cx.notify();
            });
            self.sync_editor_content(window, cx);
            cx.notify();
            return;
        }

        // Fallback if the exact conn_id was evicted from the 2000-conn ring buffer:
        // jump to any still-live TCP group serving the same host:port.
        if let Some(grp) = self
            .snapshot
            .tcp_groups
            .iter()
            .find(|g| {
                g.dest_port == port
                    && (g.group_addr.eq_ignore_ascii_case(&host)
                        || g.domains.iter().any(|d| d.eq_ignore_ascii_case(&host)))
            })
            .cloned()
        {
            self.clear_kv_selection(window, cx);
            self.clear_search_if_needed(window, cx);
            self.area = TrafficArea::Tcp;
            self.tcp_filter = TcpFilter::All;
            self.http_conn_filter = None;
            self.tcp_conn_filter = None;
            self.expanded_tcp_groups.insert(grp.group_key.clone());
            self.selected_tcp = Some(TcpSelection::Group(grp.group_key.clone()));
            self.tcp_tab = TcpInspectorTab::Overview;
            self.rebuild_tables(window, cx);
            self.sync_editor_content(window, cx);
            let msg = match lang {
                AppLanguage::Zh => {
                    format!(
                        "TCP #{conn_id} 已过期，已定位到同目标分组 {}",
                        grp.group_key
                    )
                }
                AppLanguage::En => {
                    format!("TCP #{conn_id} evicted; jumped to group {}", grp.group_key)
                }
            };
            show_hud_toast(&msg, cx);
            cx.notify();
            return;
        }

        let msg = match lang {
            AppLanguage::Zh => format!("TCP #{conn_id} 已超出连接缓冲上限"),
            AppLanguage::En => format!("TCP #{conn_id} was evicted from connection buffer"),
        };
        show_hud_toast(&msg, cx);
    }

    fn select_http_exchange(
        &mut self,
        ex: &HttpExchangeSummary,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.clear_kv_selection(window, cx);
        self.selected_http_id = Some(ex.id);
        let detail = self.hub.http_exchange(ex.id).map(Arc::new);
        let sse_len = detail.as_ref().map(|d| d.sse_events.len()).unwrap_or(0);
        let ws_len = detail.as_ref().map(|d| d.ws_frames.len()).unwrap_or(0);
        self.last_sse_count = sse_len;
        self.last_ws_count = ws_len;
        self.sse_follow_latest = true;
        self.ws_follow_latest = true;
        self.selected_sse_seq = detail
            .as_ref()
            .and_then(|d| d.sse_events.last().map(|e| e.seq));
        self.selected_ws_seq = detail
            .as_ref()
            .and_then(|d| d.ws_frames.last().map(|f| f.seq));
        self.selected_http_detail = detail;
        if ex.kind == HttpKind::Sse && self.http_tab == HttpInspectorTab::Ws {
            self.http_tab = HttpInspectorTab::Sse;
        } else if ex.kind == HttpKind::WebSocket && self.http_tab == HttpInspectorTab::Sse {
            self.http_tab = HttpInspectorTab::Ws;
        } else if ex.kind == HttpKind::Http
            && matches!(self.http_tab, HttpInspectorTab::Sse | HttpInspectorTab::Ws)
        {
            self.http_tab = HttpInspectorTab::Overview;
        }
        self.scroll_sse_to_latest(sse_len);
        self.scroll_ws_to_latest(ws_len);
        self.sync_editor_content(window, cx);
        cx.notify();
    }

    fn filtered_tcp_groups(&self, query: &str) -> Vec<TcpGroupSnapshot> {
        let q = query.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for g in &self.snapshot.tcp_groups {
            // Symmetric cross-filter when jumping from HTTP `↗ TCP #id`.
            let candidate = if let Some(cid) = self.tcp_conn_filter {
                let matching: Vec<_> = g
                    .connections
                    .iter()
                    .filter(|c| {
                        c.conn_id == cid
                            && (self.tcp_filter != TcpFilter::Errors || c.error.is_some())
                    })
                    .cloned()
                    .collect();
                if matching.is_empty() {
                    continue;
                }
                let active_count = matching.iter().filter(|c| c.active).count();
                let error_count = matching.iter().filter(|c| c.error.is_some()).count();
                let total_sent_bytes = matching.iter().map(|c| c.sent_bytes).sum();
                let total_recv_bytes = matching.iter().map(|c| c.recv_bytes).sum();
                let mut domains = Vec::new();
                for c in &matching {
                    let dom = c.tls.as_ref().and_then(|t| t.sni.as_deref()).or_else(|| {
                        (!c.dest_host.is_empty() && c.dest_host != g.group_addr)
                            .then_some(c.dest_host.as_str())
                    });
                    if let Some(d) = dom
                        && !domains.iter().any(|existing| existing == d)
                    {
                        domains.push(d.to_string());
                    }
                }
                TcpGroupSnapshot {
                    group_key: g.group_key.clone(),
                    group_addr: g.group_addr.clone(),
                    dest_port: g.dest_port,
                    ip_known: g.ip_known,
                    active_count,
                    error_count,
                    total_count: matching.len(),
                    total_sent_bytes,
                    total_recv_bytes,
                    domains,
                    connections: matching,
                }
            } else {
                let matches_chip = match self.tcp_filter {
                    TcpFilter::All => true,
                    TcpFilter::Active => g.active_count > 0,
                    TcpFilter::Tls => g.connections.iter().any(|c| c.protocol == TcpProtocol::Tls),
                    TcpFilter::WithHttp => g
                        .connections
                        .iter()
                        .any(|c| c.protocol == TcpProtocol::Http || c.http_count > 0),
                    TcpFilter::Errors => g.error_count > 0,
                    TcpFilter::OtherPorts => g
                        .connections
                        .iter()
                        .any(|c| !matches!(c.protocol, TcpProtocol::Tls | TcpProtocol::Http)),
                };
                if !matches_chip {
                    continue;
                }
                if self.tcp_filter == TcpFilter::Errors {
                    let failing: Vec<_> = g
                        .connections
                        .iter()
                        .filter(|c| c.error.is_some())
                        .cloned()
                        .collect();
                    TcpGroupSnapshot {
                        group_key: g.group_key.clone(),
                        group_addr: g.group_addr.clone(),
                        dest_port: g.dest_port,
                        ip_known: g.ip_known,
                        active_count: failing.iter().filter(|c| c.active).count(),
                        error_count: failing.len(),
                        total_count: failing.len(),
                        total_sent_bytes: failing.iter().map(|c| c.sent_bytes).sum(),
                        total_recv_bytes: failing.iter().map(|c| c.recv_bytes).sum(),
                        domains: g.domains.clone(),
                        connections: failing,
                    }
                } else {
                    g.clone()
                }
            };

            if !q.is_empty() {
                let matches_query = candidate.group_key.to_ascii_lowercase().contains(&q)
                    || candidate
                        .domains
                        .iter()
                        .any(|d| d.to_ascii_lowercase().contains(&q))
                    || candidate.connections.iter().any(|c| {
                        c.dest_host.to_ascii_lowercase().contains(&q)
                            || c.protocol.label().to_ascii_lowercase().contains(&q)
                            || c.route.as_str().to_ascii_lowercase().contains(&q)
                            || c.error
                                .as_deref()
                                .is_some_and(|e| e.to_ascii_lowercase().contains(&q))
                            || c.process
                                .as_ref()
                                .is_some_and(|p| p.name.to_ascii_lowercase().contains(&q))
                    });
                if !matches_query {
                    continue;
                }
            }
            let mut candidate = candidate;
            candidate
                .connections
                .sort_by(|a, b| match self.tcp_time_sort {
                    TimeSort::Desc => b
                        .started_at_ms
                        .cmp(&a.started_at_ms)
                        .then_with(|| b.conn_id.cmp(&a.conn_id)),
                    TimeSort::Asc => a
                        .started_at_ms
                        .cmp(&b.started_at_ms)
                        .then_with(|| a.conn_id.cmp(&b.conn_id)),
                });
            out.push(candidate);
        }
        out.sort_by(|a, b| {
            let a_ts = a
                .connections
                .iter()
                .map(|c| c.started_at_ms)
                .max()
                .unwrap_or(0);
            let b_ts = b
                .connections
                .iter()
                .map(|c| c.started_at_ms)
                .max()
                .unwrap_or(0);
            match self.tcp_time_sort {
                TimeSort::Desc => b_ts.cmp(&a_ts).then_with(|| a.group_key.cmp(&b.group_key)),
                TimeSort::Asc => a_ts.cmp(&b_ts).then_with(|| a.group_key.cmp(&b.group_key)),
            }
        });
        out
    }

    fn filtered_http_exchanges(&self, query: &str) -> Vec<HttpExchangeSummary> {
        let q = query.trim().to_ascii_lowercase();
        let mut out: Vec<HttpExchangeSummary> = self
            .snapshot
            .http_exchanges
            .iter()
            .filter(|ex| {
                if let Some(ref flt) = self.http_conn_filter
                    && !flt.matches(ex.conn_id)
                {
                    return false;
                }
                match self.http_filter {
                    HttpFilter::All => true,
                    HttpFilter::Json => ex
                        .content_type
                        .as_deref()
                        .is_some_and(|ct| ct.to_ascii_lowercase().contains("json")),
                    HttpFilter::Sse => ex.kind == HttpKind::Sse,
                    HttpFilter::WebSocket => ex.kind == HttpKind::WebSocket,
                    HttpFilter::NetworkErrors => ex.has_network_error(),
                    HttpFilter::Errors => ex.has_error(),
                }
            })
            .filter(|ex| {
                if q.is_empty() {
                    return true;
                }
                ex.full_url().to_ascii_lowercase().contains(&q)
                    || ex.method.to_ascii_lowercase().contains(&q)
                    || ex.protocol.to_ascii_lowercase().contains(&q)
                    || ex.status.is_some_and(|s| s.to_string().contains(&q))
                    || ex
                        .error
                        .as_deref()
                        .is_some_and(|e| e.to_ascii_lowercase().contains(&q))
                    || ex
                        .process
                        .as_ref()
                        .is_some_and(|p| p.name.to_ascii_lowercase().contains(&q))
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| match self.http_time_sort {
            TimeSort::Desc => b
                .started_at_ms
                .cmp(&a.started_at_ms)
                .then_with(|| b.id.cmp(&a.id)),
            TimeSort::Asc => a
                .started_at_ms
                .cmp(&b.started_at_ms)
                .then_with(|| a.id.cmp(&b.id)),
        });
        out
    }

    fn rebuild_tables(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let query = self.search_input.read(cx).value().to_string();
        let now_ms = now_unix_ms();

        let tcp_groups = self.filtered_tcp_groups(&query);
        let expanded = self.expanded_tcp_groups.clone();
        self.tcp_table.update(cx, |table, cx| {
            table.delegate_mut().set_groups(&tcp_groups, &expanded);
            cx.notify();
        });

        let http_exchanges = self.filtered_http_exchanges(&query);
        let collapsed = self.collapsed_http_domains.clone();
        let http_sort = self.http_time_sort;
        self.http_dom_table.update(cx, |table, cx| {
            table
                .delegate_mut()
                .set_exchanges(&http_exchanges, &collapsed, now_ms, http_sort);
            cx.notify();
        });

        // Keep selection valid if current selection disappeared after clear/filter.
        if self.selected_tcp.is_none()
            && let Some(first) = tcp_groups.first()
        {
            self.selected_tcp = Some(TcpSelection::Group(first.group_key.clone()));
        }
        if self.selected_http_id.is_none()
            && let Some(first) = http_exchanges.first()
        {
            self.selected_http_id = Some(first.id);
        }
        self.refresh_selected_http_detail(&http_exchanges);
        self.cached_tcp_groups = Arc::new(tcp_groups);
        self.cached_http_exchanges = Arc::new(http_exchanges);
    }

    fn refresh_selected_http_detail(&mut self, summaries: &[HttpExchangeSummary]) {
        let target_id = self
            .selected_http_id
            .filter(|id| summaries.iter().any(|s| s.id == *id))
            .or_else(|| summaries.first().map(|s| s.id));
        self.selected_http_detail = target_id
            .and_then(|id| self.hub.http_exchange(id))
            .map(Arc::new);
    }

    fn resolved_tcp_selection(
        &self,
        groups: &[TcpGroupSnapshot],
    ) -> Option<(TcpGroupSnapshot, Option<TcpConnectionSnapshot>)> {
        match self.selected_tcp.as_ref() {
            Some(TcpSelection::Group(key)) => groups
                .iter()
                .find(|g| &g.group_key == key)
                .or_else(|| groups.first())
                .map(|g| (g.clone(), None)),
            Some(TcpSelection::Conn { group_key, conn_id }) => {
                if let Some(g) = groups.iter().find(|g| &g.group_key == group_key)
                    && let Some(c) = g.connections.iter().find(|c| c.conn_id == *conn_id)
                {
                    return Some((g.clone(), Some(c.clone())));
                }
                // Resilient fallback when async remote DNS resolves and moves conn_id to its real IP:Port group.
                if let Some(g) = groups
                    .iter()
                    .find(|g| g.connections.iter().any(|c| c.conn_id == *conn_id))
                {
                    let c = g
                        .connections
                        .iter()
                        .find(|c| c.conn_id == *conn_id)
                        .cloned();
                    return Some((g.clone(), c));
                }
                groups.first().map(|g| (g.clone(), None))
            }
            None => groups.first().map(|g| (g.clone(), None)),
        }
    }

    fn resolved_http_selection(
        &self,
        exchanges: &[HttpExchangeSummary],
    ) -> Option<Arc<HttpExchangeSnapshot>> {
        let target_id = self
            .selected_http_id
            .filter(|id| exchanges.iter().any(|e| e.id == *id))
            .or_else(|| exchanges.first().map(|e| e.id))?;
        self.selected_http_detail
            .as_ref()
            .filter(|d| d.id == target_id)
            .cloned()
    }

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
                let ex = self.resolved_http_selection(&self.cached_http_exchanges)?;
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
                                    tr(self.lang, "(无请求体)", "(No request body)"),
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
                                        tr(self.lang, "(空响应体)", "(Empty response body)"),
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
                                    tr(self.lang, "等待 SSE 事件到达…", "Waiting for SSE events…")
                                        .to_string()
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
                                tr(self.lang, "暂无 WebSocket 帧", "No WebSocket frames")
                                    .to_string(),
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
            text.push_str(&format!(
                "\n\n--- [已达到单 Body 捕获上限 {}，后续字节仅计入流量统计] ---",
                format_byte_size(self.snapshot.max_body_bytes as u64)
            ));
        }
        text
    }

    fn sync_editor_content(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    fn render_kv_panel(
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
                            let row_toast = match lang {
                                AppLanguage::Zh => format!("已复制 {k}"),
                                AppLanguage::En => format!("Copied {k}"),
                            };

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
                                        .child(tr(lang, "原值：", "Was:"))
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
                                        .child(tr(lang, "新增 Header", "Added header"))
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
                                                .child(tr(lang, "复制", "Copy")),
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
                                        .child(tr(
                                            lang,
                                            "已被规则删除（复制 Headers / cURL 时自动排除）",
                                            "Removed by rule (excluded from Copy Headers / cURL)",
                                        )),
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
                    show_hud_toast(tr(this.lang, "已复制选中内容", "Copied selection"), cx);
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

    #[allow(clippy::too_many_arguments)]
    fn render_selectable_editor(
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
        let copy_menu = tr(lang, "复制", "Copy");
        let select_all_menu = tr(lang, "全选", "Select All");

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
                                        .child(tr(lang, "折叠", "Fold")),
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
                                        .child(tr(lang, "展开", "Unfold")),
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

    fn render_tcp_inspector(
        &mut self,
        groups: &[TcpGroupSnapshot],
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();

        let Some((grp, sel_conn)) = self.resolved_tcp_selection(groups) else {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(tr(
                    lang,
                    "选择一个 IP:端口 分组或连接查看详情",
                    "Select an IP:port group or connection to inspect",
                ))
                .into_any_element();
        };

        let sample_conn = sel_conn
            .as_ref()
            .or_else(|| grp.connections.first())
            .cloned();
        let target_addr = format!("{}:{}", grp.group_addr, grp.dest_port);
        let sent_total = sel_conn
            .as_ref()
            .map(|c| c.sent_bytes)
            .unwrap_or(grp.total_sent_bytes);
        let recv_total = sel_conn
            .as_ref()
            .map(|c| c.recv_bytes)
            .unwrap_or(grp.total_recv_bytes);
        let json_payload = match sel_conn.as_ref() {
            Some(c) => serde_json::to_string_pretty(c).unwrap_or_default(),
            None => serde_json::to_string_pretty(&grp).unwrap_or_default(),
        };

        let copy_addr = target_addr.clone();
        let copy_json = json_payload.clone();

        // Compute linked HTTP target cleanly across both single connection and IP:Port group.
        let group_conn_ids: HashSet<u64> = grp.connections.iter().map(|c| c.conn_id).collect();
        let conn_http_count = sel_conn.as_ref().map_or(0, |sc| {
            let live = self
                .snapshot
                .http_exchanges
                .iter()
                .filter(|e| e.conn_id == sc.conn_id)
                .count();
            live.max(sc.http_count)
        });
        let group_http_count = {
            let live = self
                .snapshot
                .http_exchanges
                .iter()
                .filter(|e| group_conn_ids.contains(&e.conn_id))
                .count();
            let sum: usize = grp.connections.iter().map(|c| c.http_count).sum();
            live.max(sum)
        };
        let jump_http_target: Option<(HttpConnFilter, usize, bool)> =
            if let Some(sc) = sel_conn.as_ref() {
                if conn_http_count > 0 {
                    Some((HttpConnFilter::Single(sc.conn_id), conn_http_count, false))
                } else if group_http_count > 0 {
                    Some((
                        HttpConnFilter::Group {
                            label: target_addr.clone(),
                            conn_ids: group_conn_ids,
                        },
                        group_http_count,
                        true,
                    ))
                } else {
                    None
                }
            } else if group_http_count > 0 {
                Some((
                    HttpConnFilter::Group {
                        label: target_addr.clone(),
                        conn_ids: group_conn_ids,
                    },
                    group_http_count,
                    false,
                ))
            } else {
                None
            };

        let tabs: Vec<(TcpInspectorTab, String)> = if sel_conn.is_some() {
            vec![
                (
                    TcpInspectorTab::Overview,
                    tr(lang, "概览 & 握手", "Overview & TLS").to_string(),
                ),
                (
                    TcpInspectorTab::RawJson,
                    tr(lang, "原始 JSON", "Raw JSON").to_string(),
                ),
            ]
        } else {
            vec![
                (
                    TcpInspectorTab::Overview,
                    tr(lang, "概览 & 握手", "Overview & TLS").to_string(),
                ),
                (
                    TcpInspectorTab::Connections,
                    match lang {
                        AppLanguage::Zh => format!("连接明细 ({})", grp.total_count),
                        AppLanguage::En => format!("Connections ({})", grp.total_count),
                    },
                ),
                (
                    TcpInspectorTab::RawJson,
                    tr(lang, "原始 JSON", "Raw JSON").to_string(),
                ),
            ]
        };

        let active_tab = if tabs.iter().any(|(t, _)| *t == self.tcp_tab) {
            self.tcp_tab
        } else {
            TcpInspectorTab::Overview
        };

        let body: AnyElement = match active_tab {
            TcpInspectorTab::RawJson => self.render_selectable_editor(
                tr(
                    lang,
                    "只读可选中 JSON（左侧可按 key 折叠 / 拖选 / ⌘A）",
                    "Read-only JSON (fold by key / drag / ⌘A)",
                )
                .to_string(),
                tr(lang, "复制内容", "Copy").to_string(),
                json_payload,
                tr(lang, "已复制 TCP 详情 JSON", "Copied TCP JSON").to_string(),
                None,
                theme,
                cx,
            ),
            TcpInspectorTab::Connections => {
                let gkey = grp.group_key.clone();
                let now_ms = now_unix_ms();
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scrollbar()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .children(grp.connections.iter().enumerate().map(|(i, c)| {
                        let cid = c.conn_id;
                        let gk = gkey.clone();
                        div()
                            .id(("tcp-conn-card", i))
                            .cursor_pointer()
                            .p_2p5()
                            .rounded(px(10.))
                            .border_1()
                            .border_color(soft_border(is_dark))
                            .bg(theme.background)
                            .hover(|s| s.border_color(theme.primary.opacity(0.55)))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.clear_kv_selection(window, cx);
                                this.selected_tcp = Some(TcpSelection::Conn {
                                    group_key: gk.clone(),
                                    conn_id: cid,
                                });
                                this.tcp_tab = TcpInspectorTab::Overview;
                                this.sync_editor_content(window, cx);
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .min_w(px(0.))
                                    .overflow_hidden()
                                    .child(render_conn_state_badge(
                                        ("tcp-card-dot", i),
                                        c.active,
                                        c.error.as_deref(),
                                        lang,
                                        is_dark,
                                        theme.muted_foreground,
                                    ))
                                    .child(
                                        div()
                                            .font_family("Menlo")
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.muted_foreground)
                                            .flex_shrink_0()
                                            .child(format!("#{}", c.conn_id)),
                                    )
                                    .child(
                                        div()
                                            .min_w(px(0.))
                                            .font_family("Menlo")
                                            .text_xs()
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .child(c.display_target()),
                                    )
                                    .when_some(c.process.as_ref(), |el, p| {
                                        el.child(
                                            div()
                                                .px_1p5()
                                                .rounded(px(4.))
                                                .bg(soft_pill_bg(is_dark))
                                                .text_size(px(10.5))
                                                .text_color(theme.muted_foreground)
                                                .flex_shrink_0()
                                                .child(p.name.clone()),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .font_family("Menlo")
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .flex_shrink_0()
                                    .child(format!(
                                        "{} · {} · ↑ {} · ↓ {}",
                                        fmt_time_ms(c.started_at_ms),
                                        fmt_duration(c.duration_ms(now_ms)),
                                        format_byte_size(c.sent_bytes),
                                        format_byte_size(c.recv_bytes)
                                    )),
                            )
                    }))
                    .into_any_element()
            }
            TcpInspectorTab::Overview => {
                let now_ms = now_unix_ms();
                let overview_rows = tcp_overview_rows(&grp, sel_conn.as_ref(), lang, now_ms);
                let overview_copy = format_headers_text(&overview_rows, "");
                let mut cards = vec![KvCardSpec {
                    id_prefix: "tcp-ov",
                    title: tr(lang, "连接与流量统计", "Connection & Traffic Stats").to_string(),
                    copy_all_label: tr(lang, "复制全部", "Copy All").to_string(),
                    copy_all_payload: overview_copy,
                    copy_all_toast: tr(lang, "已复制连接统计", "Copied connection stats")
                        .to_string(),
                    header_key_accent: false,
                    copy_row_with_key: false,
                    rows: overview_rows,
                    rewrite_changes: Vec::new(),
                    empty_placeholder: None,
                }];

                if let Some(tls) = sample_conn.as_ref().and_then(|c| c.tls.as_ref()) {
                    let tls_rows = tcp_tls_rows(tls, lang);
                    cards.push(KvCardSpec {
                        id_prefix: "tcp-tls",
                        title: tr(
                            lang,
                            "TLS 握手信息（ClientHello 被动识别）",
                            "TLS Handshake (Passive ClientHello)",
                        )
                        .to_string(),
                        copy_all_label: tr(lang, "复制握手", "Copy TLS").to_string(),
                        copy_all_payload: serde_json::to_string_pretty(tls).unwrap_or_default(),
                        copy_all_toast: tr(lang, "已复制 TLS 握手信息", "Copied TLS handshake")
                            .to_string(),
                        header_key_accent: false,
                        copy_row_with_key: false,
                        rows: tls_rows,
                        rewrite_changes: Vec::new(),
                        empty_placeholder: None,
                    });
                }

                let footer = jump_http_target
                    .clone()
                    .map(|(flt, count, is_group_fallback)| {
                        div()
                        .flex_shrink_0()
                        .px_3()
                        .py_2()
                        .rounded(px(10.))
                        .border_1()
                        .border_color(theme.primary.opacity(0.32))
                        .bg(theme.primary.opacity(0.1))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .min_w(px(0.))
                                .text_xs()
                                .text_color(theme.foreground)
                                .child(match (lang, is_group_fallback) {
                                    (AppLanguage::Zh, true) => format!(
                                        "同组 {target_addr} 已解析出 {count} 条 HTTP 请求"
                                    ),
                                    (AppLanguage::Zh, false) => {
                                        format!("该目标已解析出 {count} 条 HTTP 请求")
                                    }
                                    (AppLanguage::En, true) => format!(
                                        "{count} HTTP exchange(s) decoded in group {target_addr}"
                                    ),
                                    (AppLanguage::En, false) => format!(
                                        "{count} HTTP exchange(s) decoded on this target"
                                    ),
                                }),
                        )
                        .child(
                            render_primary_solid_btn(
                                "tcp-jump-http",
                                tr(lang, "去 HTTP 区查看 →", "View in HTTP →"),
                                theme,
                            )
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.jump_tcp_to_http(flt.clone(), window, cx);
                            })),
                        )
                        .into_any_element()
                    });

                let tcp_err_banner: Option<(String, String)> = if let Some(sc) = sel_conn.as_ref() {
                    sc.error.as_ref().map(|err| {
                        (
                            tr(lang, "连接异常", "Connection Error").to_string(),
                            err.clone(),
                        )
                    })
                } else if grp.error_count > 0 {
                    grp.connections
                        .iter()
                        .find_map(|c| c.error.as_ref().map(|e| (c.conn_id, e)))
                        .map(|(cid, err)| {
                            let title = match lang {
                                AppLanguage::Zh => format!(
                                    "组内有 {} 条异常连接（最近 #{}）",
                                    grp.error_count, cid
                                ),
                                AppLanguage::En => format!(
                                    "{} failed connection(s) in group (latest #{})",
                                    grp.error_count, cid
                                ),
                            };
                            (title, err.clone())
                        })
                } else {
                    None
                };

                let kv_panel =
                    self.render_kv_panel("tcp-overview-kv", cards, footer, theme, window, cx);
                if let Some((title, err_msg)) = tcp_err_banner {
                    div()
                        .size_full()
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(render_error_banner(
                            "tcp-err-banner",
                            &title,
                            &err_msg,
                            lang,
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
        };

        let header_domains = if let Some(sc) = sel_conn.as_ref() {
            sc.tls
                .as_ref()
                .and_then(|t| t.sni.clone())
                .unwrap_or_else(|| sc.dest_host.clone())
        } else if grp.domains.is_empty() {
            "—".to_string()
        } else {
            grp.domains.join(", ")
        };

        div()
            .size_full()
            .min_w(px(0.))
            .overflow_hidden()
            .flex()
            .flex_col()
            .bg(theme.background)
            .child(
                // Inspector header (two clean full-width rows so right-aligned actions stay aligned at any width)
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
                                    .gap_2()
                                    .child(
                                        div()
                                            .font_family("Menlo")
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .child(target_addr),
                                    )
                                    .when_some(sample_conn.as_ref(), |el, sc| {
                                        el.child(render_tcp_proto_badge(
                                            sc,
                                            is_dark,
                                            theme.muted_foreground,
                                        ))
                                    })
                                    .child(
                                        div()
                                            .font_family("Menlo")
                                            .text_size(px(11.))
                                            .text_color(theme.muted_foreground)
                                            .flex_shrink_0()
                                            .child(if let Some(sc) = sel_conn.as_ref() {
                                                match lang {
                                                    AppLanguage::Zh => {
                                                        format!("连接 #{}", sc.conn_id)
                                                    }
                                                    AppLanguage::En => {
                                                        format!("Conn #{}", sc.conn_id)
                                                    }
                                                }
                                            } else {
                                                match lang {
                                                    AppLanguage::Zh => format!(
                                                        "IP:端口 聚合（{} 连接）",
                                                        grp.total_count
                                                    ),
                                                    AppLanguage::En => {
                                                        format!("Group ({} conns)", grp.total_count)
                                                    }
                                                }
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
                                            "tcp-copy-addr",
                                            tr(lang, "复制 IP:端口", "Copy Addr"),
                                            26.0,
                                            false,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(move |_this, _, _window, cx| {
                                                write_clipboard(&copy_addr);
                                                show_hud_toast(
                                                    tr(lang, "已复制目的地址", "Copied address"),
                                                    cx,
                                                );
                                            }),
                                        ),
                                    )
                                    .child(
                                        render_soft_btn(
                                            "tcp-copy-json",
                                            tr(lang, "复制 JSON", "Copy JSON"),
                                            26.0,
                                            false,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(move |_this, _, _window, cx| {
                                                write_clipboard(&copy_json);
                                                show_hud_toast(
                                                    tr(lang, "已复制 TCP JSON", "Copied TCP JSON"),
                                                    cx,
                                                );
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
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .font_family("Menlo")
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(format!(
                                        "{} {header_domains}   ↑ {}   ↓ {}",
                                        tr(lang, "域名", "Host"),
                                        format_byte_size(sent_total),
                                        format_byte_size(recv_total),
                                    )),
                            )
                            .when_some(jump_http_target, |el, (flt, count, is_group_fallback)| {
                                let label = match (lang, is_group_fallback) {
                                    (AppLanguage::Zh, true) => format!("↗ 同组 HTTP ({count})"),
                                    (_, _) => format!("↗ HTTP ({count})"),
                                };
                                el.child(
                                    render_primary_outline_btn(
                                        "tcp-hdr-jump-http",
                                        label,
                                        22.0,
                                        theme,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, window, cx| {
                                            this.jump_tcp_to_http(flt.clone(), window, cx);
                                        },
                                    )),
                                )
                            }),
                    ),
            )
            .child(
                // Inspector tab bar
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
                            .flex()
                            .items_center()
                            .gap_1()
                            .min_w(px(0.))
                            .overflow_hidden()
                            .children(tabs.into_iter().enumerate().map(|(i, (tab, label))| {
                                let on = active_tab == tab;
                                div()
                                    .id(("tcp-insp-tab", i))
                                    .cursor_pointer()
                                    .flex_shrink_0()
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
                                        this.tcp_tab = tab;
                                        this.sync_editor_content(window, cx);
                                        cx.notify();
                                    }))
                                    .child(label)
                            })),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_size(px(11.))
                            .text_color(theme.muted_foreground)
                            .child(tr(lang, "可拖选 / ⌘A 全选", "Drag / ⌘A Select")),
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

    fn render_http_inspector(
        &mut self,
        exchanges: &[HttpExchangeSummary],
        theme: &gpui_kit::component::Theme,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let lang = self.lang;
        let is_dark = theme.is_dark();

        let Some(ex) = self.resolved_http_selection(exchanges) else {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(tr(
                    lang,
                    "选择一条 HTTP / SSE / WebSocket 请求查看完整报文",
                    "Select an HTTP / SSE / WebSocket exchange to inspect",
                ))
                .into_any_element();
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
                    tr(lang, "概览", "Overview").to_string(),
                ),
                (
                    HttpInspectorTab::Request,
                    tr(lang, "请求", "Request").to_string(),
                ),
                (
                    HttpInspectorTab::Response,
                    tr(lang, "响应头", "Resp Headers").to_string(),
                ),
                (
                    HttpInspectorTab::Sse,
                    match lang {
                        AppLanguage::Zh => format!("SSE 事件流 ({})", ex.sse_events.len()),
                        AppLanguage::En => format!("SSE Events ({})", ex.sse_events.len()),
                    },
                ),
            ],
            HttpKind::WebSocket => vec![
                (
                    HttpInspectorTab::Overview,
                    tr(lang, "概览", "Overview").to_string(),
                ),
                (
                    HttpInspectorTab::Request,
                    tr(lang, "握手请求", "Handshake Req").to_string(),
                ),
                (
                    HttpInspectorTab::Response,
                    tr(lang, "握手响应", "Handshake Resp").to_string(),
                ),
                (
                    HttpInspectorTab::Ws,
                    match lang {
                        AppLanguage::Zh => format!("WS 消息 ({})", ex.ws_frames.len()),
                        AppLanguage::En => format!("WS Frames ({})", ex.ws_frames.len()),
                    },
                ),
            ],
            HttpKind::Http => vec![
                (
                    HttpInspectorTab::Overview,
                    tr(lang, "概览", "Overview").to_string(),
                ),
                (
                    HttpInspectorTab::Request,
                    tr(lang, "请求", "Request").to_string(),
                ),
                (
                    HttpInspectorTab::Response,
                    tr(lang, "响应", "Response").to_string(),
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
                        title: tr(lang, "请求概览", "Request Overview").to_string(),
                        copy_all_label: tr(lang, "复制概览", "Copy Overview").to_string(),
                        copy_all_payload: overview_copy,
                        copy_all_toast: tr(lang, "已复制请求概览", "Copied request overview")
                            .to_string(),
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
                    if let Some(err_msg) = ex.error.as_deref() {
                        let title = if ex.method == "TLS" {
                            tr(lang, "TLS 握手失败", "TLS Handshake Failed")
                        } else if ex.method == "CONNECT" {
                            tr(lang, "代理建连失败", "Proxy Tunnel Failed")
                        } else {
                            tr(lang, "请求异常", "Request Error")
                        };
                        Some((
                            title,
                            err_msg.to_string(),
                            diagnose_traffic_error(err_msg, lang),
                        ))
                    } else if !ex.active && ex.status.is_none() {
                        Some((
                            tr(
                                lang,
                                "请求中断（未收到响应）",
                                "Request Aborted (No Response)",
                            ),
                            tr(
                                lang,
                                "连接在收到上游完整响应头前已关闭。",
                                "Connection closed before receiving upstream response headers.",
                            )
                            .to_string(),
                            Some(tr(
                                lang,
                                "常见原因：客户端主动取消请求、上游服务器提前断连，或网络/代理链路中途断开。",
                                "Common causes: client cancelled the request, upstream server closed early, or the proxy/network link dropped mid-flight.",
                            )),
                        ))
                    } else if !ex.active && ex.incomplete {
                        Some((
                            tr(lang, "响应不完整（连接提前中断）", "Incomplete Response"),
                            tr(
                                lang,
                                "已收到响应头，但响应体传输完成前连接已断开。",
                                "Response headers arrived, but the connection closed before the body completed.",
                            )
                            .to_string(),
                            Some(tr(
                                lang,
                                "常见原因：客户端提前关闭流式连接（SSE/长连接）、网络抖动或上游提前终止传输。",
                                "Common causes: client closed a streaming connection (SSE/long-poll), network jitter, or upstream terminated early.",
                            )),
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
                                            .filter(|rw| !rw.is_empty())
                                            .map(|rw| rw.total_changes()),
                                        |el, count| {
                                            let pill_text = match lang {
                                                AppLanguage::Zh => format!("✎ 已改写 ({count})"),
                                                AppLanguage::En => format!("✎ Rewritten ({count})"),
                                            };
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
                                    .child(
                                        div()
                                            .min_w(px(0.))
                                            .flex_1()
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .font_family("Menlo")
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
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
                                            tr(lang, "复制 URL", "Copy URL"),
                                            26.0,
                                            false,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(move |_this, _, _window, cx| {
                                                write_clipboard(&copy_url);
                                                show_hud_toast(
                                                    tr(lang, "已复制完整 URL", "Copied full URL"),
                                                    cx,
                                                );
                                            }),
                                        ),
                                    )
                                    .child(
                                        render_soft_btn(
                                            "http-copy-curl",
                                            tr(lang, "复制 cURL", "Copy cURL"),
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
                                                        tr(
                                                            lang,
                                                            "已复制 cURL（二进制/过大请求体已省略）",
                                                            "Copied cURL (binary/oversized body omitted)",
                                                        )
                                                    } else if curl.body_truncated {
                                                        tr(
                                                            lang,
                                                            "已复制 cURL（注意：请求体已截断）",
                                                            "Copied cURL (warning: request body truncated)",
                                                        )
                                                    } else {
                                                        tr(
                                                            lang,
                                                            "已复制 cURL 命令",
                                                            "Copied cURL command",
                                                        )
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
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .font_family("Menlo")
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .child(format!(
                                        "{}   ↑ {}   ↓ {}   {ttfb_label} · {}",
                                        ex.protocol,
                                        format_byte_size(ex.req_bytes),
                                        format_byte_size(ex.resp_bytes),
                                        fmt_duration(ex.duration_ms(now_ms)),
                                    )),
                            )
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
                                    show_hud_toast(
                                        tr(
                                            lang,
                                            "已复制请求 + 响应完整报文",
                                            "Copied full HTTP message",
                                        ),
                                        cx,
                                    );
                                }
                            }))
                            .child(tr(lang, "复制完整报文", "Copy Full")),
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
                    copy_all_label: tr(lang, "复制全部 Headers", "Copy All Headers").to_string(),
                    copy_all_payload: format_headers_text(
                        &ex.request_headers,
                        tr(lang, "(无 Request Headers)", "(No Request Headers)"),
                    ),
                    copy_all_toast: tr(lang, "已复制 Request Headers", "Copied Request Headers")
                        .to_string(),
                    header_key_accent: true,
                    copy_row_with_key: true,
                    rows: ex.request_headers.clone(),
                    rewrite_changes: ex
                        .rewrite
                        .as_ref()
                        .map(|r| r.request_changes.clone())
                        .unwrap_or_default(),
                    empty_placeholder: Some(
                        tr(lang, "(无 Request Headers)", "(No Request Headers)").to_string(),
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
                    title: tr(lang, "Query 参数", "Query Parameters").to_string(),
                    copy_all_label: tr(lang, "复制全部", "Copy All").to_string(),
                    copy_all_payload: format_headers_text(
                        &query_pairs,
                        tr(lang, "(无 Query 参数)", "(No Query Parameters)"),
                    ),
                    copy_all_toast: tr(lang, "已复制 Query 参数", "Copied Query params")
                        .to_string(),
                    header_key_accent: true,
                    copy_row_with_key: false,
                    rows: query_pairs,
                    rewrite_changes: Vec::new(),
                    empty_placeholder: Some(
                        tr(lang, "(无 Query 参数)", "(No Query Parameters)").to_string(),
                    ),
                }],
                None,
                theme,
                window,
                cx,
            ),
            BodySubTab::Raw => self.render_selectable_editor(
                tr(
                    lang,
                    "Raw HTTP Request（可拖选 / ⌘A 全选 / ⌘C）",
                    "Raw HTTP Request (drag / ⌘A / ⌘C)",
                )
                .to_string(),
                tr(lang, "复制内容", "Copy").to_string(),
                build_raw_http_request(ex),
                tr(lang, "已复制 Raw Request", "Copied Raw Request").to_string(),
                None,
                theme,
                cx,
            ),
            BodySubTab::Body => self.render_selectable_editor(
                format!("Request Body · {:?}", self.body_format),
                tr(lang, "复制内容", "Copy").to_string(),
                self.format_body_bytes(
                    &ex.request_body,
                    ex.request_body_truncated,
                    tr(lang, "(无请求体)", "(No request body)"),
                ),
                tr(lang, "已复制 Request Body", "Copied Request Body").to_string(),
                None,
                theme,
                cx,
            ),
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
                    copy_all_label: tr(lang, "复制全部 Headers", "Copy All Headers").to_string(),
                    copy_all_payload: format_headers_text(
                        &ex.response_headers,
                        tr(lang, "(无 Response Headers)", "(No Response Headers)"),
                    ),
                    copy_all_toast: tr(lang, "已复制 Response Headers", "Copied Response Headers")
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
                        tr(lang, "(无 Response Headers)", "(No Response Headers)").to_string(),
                    ),
                }],
                None,
                theme,
                window,
                cx,
            ),
            BodySubTab::Raw => self.render_selectable_editor(
                tr(
                    lang,
                    "Raw HTTP Response（可拖选 / ⌘A 全选 / ⌘C）",
                    "Raw HTTP Response (drag / ⌘A / ⌘C)",
                )
                .to_string(),
                tr(lang, "复制内容", "Copy").to_string(),
                build_raw_http_response(ex),
                tr(lang, "已复制 Raw Response", "Copied Raw Response").to_string(),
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
                            copy_all_label: tr(lang, "复制全部 Headers", "Copy All Headers")
                                .to_string(),
                            copy_all_payload: format_headers_text(
                                &ex.response_headers,
                                tr(lang, "(无 Response Headers)", "(No Response Headers)"),
                            ),
                            copy_all_toast: tr(
                                lang,
                                "已复制 Response Headers",
                                "Copied Response Headers",
                            )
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
                                tr(lang, "(无 Response Headers)", "(No Response Headers)")
                                    .to_string(),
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
                            tr(lang, "已解压", "Decompressed"),
                            ex.content_encoding.as_deref().unwrap_or("")
                        )
                    } else {
                        String::new()
                    };
                    self.render_selectable_editor(
                        format!("Response Body · {:?}{enc_note}", self.body_format),
                        tr(lang, "复制内容", "Copy").to_string(),
                        self.format_body_bytes(
                            &ex.response_body,
                            ex.response_body_truncated,
                            tr(lang, "(空响应体)", "(Empty response body)"),
                        ),
                        tr(lang, "已复制 Response Body", "Copied Response Body").to_string(),
                        None,
                        theme,
                        cx,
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

    fn render_sse_pane(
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
                tr(
                    lang,
                    "SSE 合并文本预览（自动拼接 LLM delta.content / delta.text）",
                    "Assembled SSE text preview (auto-joins LLM delta chunks)",
                )
                .to_string(),
                tr(lang, "复制内容", "Copy").to_string(),
                assembled,
                tr(lang, "已复制合并文本", "Copied assembled SSE text").to_string(),
                None,
                theme,
                cx,
            ),
            SseViewMode::Raw => self.render_selectable_editor(
                tr(lang, "SSE 原始事件流 (text/event-stream)", "Raw SSE stream").to_string(),
                tr(lang, "复制内容", "Copy").to_string(),
                raw_sse.clone(),
                tr(lang, "已复制原始 SSE 流", "Copied raw SSE stream").to_string(),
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
                    TimeSort::Desc => tr(lang, "偏移 ↓", "Offset ↓"),
                    TimeSort::Asc => tr(lang, "偏移 ↑", "Offset ↑"),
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
                                                                .w(px(74.))
                                                                .flex_shrink_0()
                                                                .text_color(green)
                                                                .truncate()
                                                                .child(e.event_type.clone()),
                                                        )
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w(px(0.))
                                                                .text_color(theme.foreground)
                                                                .truncate()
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
                        tr(lang, "复制内容", "Copy").to_string(),
                        sel_copy,
                        tr(lang, "已复制 SSE 事件内容", "Copied SSE event data").to_string(),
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
                            .child(match lang {
                                AppLanguage::Zh => format!(
                                    "{} · {} 条事件",
                                    if ex.active {
                                        "SSE 实时流"
                                    } else {
                                        "SSE 事件流"
                                    },
                                    ex.sse_events.len()
                                ),
                                AppLanguage::En => format!(
                                    "{} · {} events",
                                    if ex.active { "SSE Live" } else { "SSE Stream" },
                                    ex.sse_events.len()
                                ),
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
                                            (SseViewMode::Events, tr(lang, "事件列表", "Events")),
                                            (
                                                SseViewMode::Assembled,
                                                tr(lang, "合并文本", "Assembled"),
                                            ),
                                            (SseViewMode::Raw, tr(lang, "原始流", "Raw Stream")),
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
                                    tr(lang, "复制全部", "Copy All"),
                                    24.0,
                                    false,
                                    is_dark,
                                    theme,
                                )
                                .on_click(cx.listener(
                                    move |_this, _, _window, cx| {
                                        write_clipboard(&copy_all_sse);
                                        show_hud_toast(
                                            tr(
                                                lang,
                                                "已复制全部 SSE 事件",
                                                "Copied all SSE events",
                                            ),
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

    fn render_ws_pane(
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
            TimeSort::Desc => tr(lang, "时间 ↓", "Time ↓"),
            TimeSort::Asc => tr(lang, "时间 ↑", "Time ↑"),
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
                                    (WsDirFilter::All, tr(lang, "全部", "All")),
                                    (WsDirFilter::Outbound, tr(lang, "↑ 发送", "↑ Out")),
                                    (WsDirFilter::Inbound, tr(lang, "↓ 接收", "↓ In")),
                                    (
                                        WsDirFilter::HideControl,
                                        tr(lang, "隐藏 Ping/Pong", "Data Only"),
                                    ),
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
                                    tr(lang, "复制全部", "Copy All"),
                                    24.0,
                                    false,
                                    is_dark,
                                    theme,
                                )
                                .on_click(cx.listener(
                                    move |_this, _, _window, cx| {
                                        write_clipboard(&all_ws_text);
                                        show_hud_toast(
                                            tr(
                                                lang,
                                                "已复制全部 WebSocket 帧",
                                                "Copied all WS frames",
                                            ),
                                            cx,
                                        );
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
                                    .child(tr(lang, "方向", "Dir")),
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
                                    .child(tr(lang, "类型", "Type")),
                            )
                            .child(
                                div()
                                    .w(px(56.))
                                    .flex_shrink_0()
                                    .text_right()
                                    .child(tr(lang, "大小", "Size")),
                            )
                            .child(div().flex_1().min_w(px(0.)).truncate().child(tr(
                                lang,
                                "内容摘要",
                                "Preview",
                            ))),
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
                                                            tr(lang, "↑ 发送", "↑ Out")
                                                        }
                                                        Direction::Inbound => {
                                                            tr(lang, "↓ 接收", "↓ In")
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
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(0.))
                                                    .text_color(theme.foreground)
                                                    .truncate()
                                                    .child(preview),
                                            )
                                    })),
                            )
                            .vertical_scrollbar(&self.ws_scroll_handle),
                    ),
            )
            .child(self.render_selectable_editor(
                sel_title,
                tr(lang, "复制内容", "Copy").to_string(),
                sel_copy,
                tr(lang, "已复制 WebSocket 帧内容", "Copied WS frame payload").to_string(),
                None,
                theme,
                cx,
            ))
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn render_sub_tab_strip(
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

    fn render_body_format_switcher(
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

impl Render for TrafficView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();
        self.is_dark_flag.store(is_dark, Ordering::Relaxed);
        let lang = self.lang;
        let mitm_enabled = self.controller.config().mitm.enabled;
        let recording = self.snapshot.recording;
        let green = success_color(is_dark);
        let amber = warning_color(is_dark);

        let tcp_groups = Arc::clone(&self.cached_tcp_groups);
        let http_exchanges = Arc::clone(&self.cached_http_exchanges);

        let left_table: AnyElement = match self.area {
            TrafficArea::Tcp => DataTable::new(&self.tcp_table)
                .bordered(false)
                .stripe(false)
                .scrollbar_visible(true, true)
                .scrollbar_mode(ScrollbarMode::Always)
                .into_any_element(),
            TrafficArea::Http => DataTable::new(&self.http_dom_table)
                .bordered(false)
                .stripe(false)
                .scrollbar_visible(true, true)
                .scrollbar_mode(ScrollbarMode::Always)
                .into_any_element(),
        };

        let right_inspector = match self.area {
            TrafficArea::Tcp => self.render_tcp_inspector(&tcp_groups, &theme, window, cx),
            TrafficArea::Http => self.render_http_inspector(&http_exchanges, &theme, window, cx),
        };

        let toggle_mitm_cb = Rc::clone(&self.on_toggle_mitm);
        let banner_toggle_mitm_cb = Rc::clone(&self.on_toggle_mitm);

        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(theme.background)
            // ==================== TOP UNIFIED TOOLBAR ====================
            .child(
                div()
                    .px_3p5()
                    .h(px(46.))
                    .border_b_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.sidebar)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        // Primary Area Segmented Control: TCP | HTTP
                        div()
                            .flex()
                            .items_center()
                            .p_0p5()
                            .rounded(px(8.))
                            .bg(segmented_track_bg(is_dark))
                            .border_1()
                            .border_color(soft_border(is_dark))
                            .child({
                                let on = self.area == TrafficArea::Tcp;
                                div()
                                    .id("traffic-area-tcp")
                                    .cursor_pointer()
                                    .px_3()
                                    .py_1()
                                    .rounded(px(6.))
                                    .bg(if on {
                                        segmented_active_bg(is_dark)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .when(on, |el| el.shadow_xs())
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_xs()
                                    .font_weight(if on {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if on {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.clear_kv_selection(window, cx);
                                        this.area = TrafficArea::Tcp;
                                        this.poll_hub_if_changed(window, cx);
                                        this.sync_editor_content(window, cx);
                                        cx.notify();
                                    }))
                                    .child("TCP")
                                    .child(
                                        div()
                                            .px_1p5()
                                            .rounded_full()
                                            .bg(if on {
                                                theme.primary.opacity(0.15)
                                            } else {
                                                soft_pill_bg(is_dark)
                                            })
                                            .font_family("Menlo")
                                            .text_size(px(10.))
                                            .text_color(if on {
                                                theme.primary
                                            } else {
                                                theme.muted_foreground
                                            })
                                            .child(self.snapshot.tcp_groups.len().to_string()),
                                    )
                            })
                            .child({
                                let on = self.area == TrafficArea::Http;
                                div()
                                    .id("traffic-area-http")
                                    .cursor_pointer()
                                    .px_3()
                                    .py_1()
                                    .rounded(px(6.))
                                    .bg(if on {
                                        segmented_active_bg(is_dark)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .when(on, |el| el.shadow_xs())
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_xs()
                                    .font_weight(if on {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if on {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.clear_kv_selection(window, cx);
                                        this.area = TrafficArea::Http;
                                        this.poll_hub_if_changed(window, cx);
                                        this.sync_editor_content(window, cx);
                                        cx.notify();
                                    }))
                                    .child("HTTP")
                                    .child(
                                        div()
                                            .px_1p5()
                                            .rounded_full()
                                            .bg(if on {
                                                theme.primary.opacity(0.15)
                                            } else {
                                                soft_pill_bg(is_dark)
                                            })
                                            .font_family("Menlo")
                                            .text_size(px(10.))
                                            .text_color(if on {
                                                theme.primary
                                            } else {
                                                theme.muted_foreground
                                            })
                                            .child(self.snapshot.http_exchanges.len().to_string()),
                                    )
                            }),
                    )
                    .child(
                        // Search box + symmetric TCP/HTTP conn cross-filter chip
                        div()
                            .flex_1()
                            .max_w(px(400.))
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(div().flex_1().child(Input::new(&self.search_input)))
                            .when_some(
                                match self.area {
                                    TrafficArea::Tcp => {
                                        self.tcp_conn_filter.map(|cid| format!("TCP #{cid} ×"))
                                    }
                                    TrafficArea::Http => {
                                        self.http_conn_filter.as_ref().map(|f| f.chip_label())
                                    }
                                },
                                |el, chip_label| {
                                    let is_tcp_area = self.area == TrafficArea::Tcp;
                                    el.child(
                                        div()
                                            .id("clear-conn-flt")
                                            .cursor_pointer()
                                            .flex_shrink_0()
                                            .px_2()
                                            .py_1()
                                            .rounded(px(6.))
                                            .border_1()
                                            .border_color(theme.primary.opacity(0.32))
                                            .bg(theme.primary.opacity(0.14))
                                            .font_family("Menlo")
                                            .text_size(px(11.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.primary)
                                            .hover(|s| s.bg(theme.primary.opacity(0.22)))
                                            .on_click(cx.listener(move |this, _, window, cx| {
                                                this.clear_kv_selection(window, cx);
                                                if is_tcp_area {
                                                    this.tcp_conn_filter = None;
                                                } else {
                                                    this.http_conn_filter = None;
                                                }
                                                this.rebuild_tables(window, cx);
                                                this.sync_editor_content(window, cx);
                                                cx.notify();
                                            }))
                                            .child(chip_label),
                                    )
                                },
                            ),
                    )
                    .child(
                        // Right Controls: MITM Toggle + Pulsing Record/Pause + Clear (all 28px aligned)
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_shrink_0()
                            .child(
                                div()
                                    .id("traffic-mitm-toggle")
                                    .cursor_pointer()
                                    .h(px(28.))
                                    .px_2p5()
                                    .rounded(px(7.))
                                    .border_1()
                                    .border_color(if mitm_enabled {
                                        green.opacity(0.35)
                                    } else {
                                        soft_border(is_dark)
                                    })
                                    .bg(if mitm_enabled {
                                        green.opacity(0.12)
                                    } else {
                                        theme.background
                                    })
                                    .hover(|s| s.border_color(theme.primary.opacity(0.55)))
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if mitm_enabled {
                                        green
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .on_click(cx.listener(move |_this, _, _window, cx| {
                                        toggle_mitm_cb(cx);
                                    }))
                                    .child(
                                        div()
                                            .w(px(6.))
                                            .h(px(6.))
                                            .rounded_full()
                                            .bg(if mitm_enabled {
                                                green
                                            } else {
                                                theme.muted_foreground.opacity(0.55)
                                            }),
                                    )
                                    .child(if mitm_enabled {
                                        tr(lang, "MITM 开启", "MITM On")
                                    } else {
                                        tr(lang, "MITM 未开启", "MITM Off")
                                    }),
                            )
                            .child(
                                div()
                                    .id("traffic-record-toggle")
                                    .cursor_pointer()
                                    .h(px(28.))
                                    .px_2p5()
                                    .rounded(px(7.))
                                    .border_1()
                                    .border_color(soft_border(is_dark))
                                    .bg(theme.background)
                                    .hover(|s| {
                                        s.border_color(theme.primary.opacity(0.55))
                                            .bg(theme.table_hover)
                                    })
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(if recording {
                                        theme.foreground
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let next = !this.hub.is_recording();
                                        this.hub.set_recording(next);
                                        this.snapshot.recording = next;
                                        this.poll_hub_if_changed(window, cx);
                                        show_hud_toast(
                                            if next {
                                                tr(lang, "已恢复流量录制", "Resumed capture")
                                            } else {
                                                tr(lang, "已暂停流量录制", "Paused capture")
                                            },
                                            cx,
                                        );
                                        cx.notify();
                                    }))
                                    .when(recording, |el| {
                                        el.child(render_pulsing_dot(
                                            "traffic-rec-pulse-dot",
                                            7.0,
                                            rgb(0xF43F5E).into(),
                                        ))
                                        .child(tr(lang, "录制中", "Recording"))
                                    })
                                    .when(!recording, |el| {
                                        el.child("▶").child(tr(lang, "已暂停", "Paused"))
                                    }),
                            )
                            .child(
                                render_soft_btn(
                                    "traffic-clear",
                                    tr(lang, "清空", "Clear"),
                                    28.0,
                                    true,
                                    is_dark,
                                    &theme,
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.clear_kv_selection(window, cx);
                                    this.hub.clear();
                                    this.tcp_conn_filter = None;
                                    this.http_conn_filter = None;
                                    this.selected_tcp = None;
                                    this.selected_http_id = None;
                                    this.selected_http_detail = None;
                                    this.expanded_tcp_groups.clear();
                                    this.auto_expanded_initial_tcp = false;
                                    this.collapsed_http_domains.clear();
                                    this.last_tcp_conn_count = 0;
                                    this.last_http_count = 0;
                                    this.last_sse_count = 0;
                                    this.last_ws_count = 0;
                                    this.sse_follow_latest = true;
                                    this.ws_follow_latest = true;
                                    this.last_editor_text.clear();
                                    this.editor_has_folds = false;
                                    this.has_pending_live_updates = false;
                                    this.detail_editor.update(cx, |ed, cx| {
                                        ed.unfold_all(cx);
                                        ed.set_value("", window, cx);
                                    });
                                    this.poll_hub(true, window, cx);
                                    show_hud_toast(
                                        tr(lang, "已清空流量看板", "Cleared traffic dashboard"),
                                        cx,
                                    );
                                })),
                            ),
                    ),
            )
            // ==================== SUB-TOOLBAR (FILTERS + VIEW MODE) ====================
            .child(
                div()
                    .px_3p5()
                    .h(px(36.))
                    .border_b_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.background)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(if self.area == TrafficArea::Tcp {
                        let tcp_err_count: usize = if let Some(cid) = self.tcp_conn_filter {
                            self.snapshot
                                .tcp_groups
                                .iter()
                                .flat_map(|g| g.connections.iter())
                                .filter(|c| c.conn_id == cid && c.error.is_some())
                                .count()
                        } else {
                            self.snapshot.tcp_groups.iter().map(|g| g.error_count).sum()
                        };
                        let red = danger_color(is_dark);
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .children(TcpFilter::ALL.iter().enumerate().map(|(i, flt)| {
                                let on = self.tcp_filter == *flt;
                                let target = *flt;
                                let err_badge =
                                    (*flt == TcpFilter::Errors && tcp_err_count > 0)
                                        .then_some(tcp_err_count);
                                let is_err_chip = *flt == TcpFilter::Errors;
                                let accent = if is_err_chip && (on || err_badge.is_some()) {
                                    red
                                } else {
                                    theme.primary
                                };
                                div()
                                    .id(("tcp-flt", i))
                                    .cursor_pointer()
                                    .px_2p5()
                                    .py_0p5()
                                    .rounded_full()
                                    .border_1()
                                    .border_color(if on {
                                        accent.opacity(0.36)
                                    } else if err_badge.is_some() {
                                        red.opacity(0.24)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .bg(if on {
                                        accent.opacity(0.14)
                                    } else if err_badge.is_some() {
                                        red.opacity(0.06)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .text_xs()
                                    .font_weight(if on || err_badge.is_some() {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if on || err_badge.is_some() {
                                        accent
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .hover(|s| s.bg(theme.table_hover))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.tcp_filter = target;
                                        if target == TcpFilter::Errors {
                                            for g in this
                                                .snapshot
                                                .tcp_groups
                                                .iter()
                                                .filter(|g| g.error_count > 0)
                                                .take(50)
                                            {
                                                this.expanded_tcp_groups
                                                    .insert(g.group_key.clone());
                                            }
                                        }
                                        this.rebuild_tables(window, cx);
                                        this.sync_editor_content(window, cx);
                                        cx.notify();
                                    }))
                                    .child(flt.label(lang))
                                    .when_some(err_badge, |el, count| {
                                        el.child(
                                            div()
                                                .px_1()
                                                .rounded(px(4.))
                                                .bg(red.opacity(0.18))
                                                .font_family("Menlo")
                                                .text_size(px(10.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(red)
                                                .child(count.to_string()),
                                        )
                                    })
                            }))
                            .into_any_element()
                    } else {
                        let (http_net_err_count, http_all_err_count) =
                            self.snapshot.http_exchanges.iter().fold(
                                (0usize, 0usize),
                                |(net, all), ex| {
                                    if let Some(ref flt) = self.http_conn_filter
                                        && !flt.matches(ex.conn_id)
                                    {
                                        return (net, all);
                                    }
                                    (
                                        net + usize::from(ex.has_network_error()),
                                        all + usize::from(ex.has_error()),
                                    )
                                },
                            );
                        let red = danger_color(is_dark);
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .children(HttpFilter::ALL.iter().enumerate().map(|(i, flt)| {
                                let on = self.http_filter == *flt;
                                let target = *flt;
                                let err_badge = match *flt {
                                    HttpFilter::NetworkErrors if http_net_err_count > 0 => {
                                        Some(http_net_err_count)
                                    }
                                    HttpFilter::Errors if http_all_err_count > 0 => {
                                        Some(http_all_err_count)
                                    }
                                    _ => None,
                                };
                                let is_err_chip = matches!(
                                    *flt,
                                    HttpFilter::NetworkErrors | HttpFilter::Errors
                                );
                                let accent = if is_err_chip && (on || err_badge.is_some()) {
                                    red
                                } else {
                                    theme.primary
                                };
                                div()
                                    .id(("http-flt", i))
                                    .cursor_pointer()
                                    .px_2p5()
                                    .py_0p5()
                                    .rounded_full()
                                    .border_1()
                                    .border_color(if on {
                                        accent.opacity(0.36)
                                    } else if err_badge.is_some() {
                                        red.opacity(0.24)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .bg(if on {
                                        accent.opacity(0.14)
                                    } else if err_badge.is_some() {
                                        red.opacity(0.06)
                                    } else {
                                        gpui_kit::transparent_black()
                                    })
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .text_xs()
                                    .font_weight(if on || err_badge.is_some() {
                                        FontWeight::MEDIUM
                                    } else {
                                        FontWeight::NORMAL
                                    })
                                    .text_color(if on || err_badge.is_some() {
                                        accent
                                    } else {
                                        theme.muted_foreground
                                    })
                                    .hover(|s| s.bg(theme.table_hover))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.http_filter = target;
                                        if matches!(
                                            target,
                                            HttpFilter::Errors | HttpFilter::NetworkErrors
                                        ) {
                                            for ex in &this.snapshot.http_exchanges {
                                                let matches = match target {
                                                    HttpFilter::NetworkErrors => {
                                                        ex.has_network_error()
                                                    }
                                                    HttpFilter::Errors => ex.has_error(),
                                                    _ => false,
                                                };
                                                if matches {
                                                    this.collapsed_http_domains
                                                        .remove(&ex.origin());
                                                }
                                            }
                                        }
                                        this.rebuild_tables(window, cx);
                                        this.sync_editor_content(window, cx);
                                        cx.notify();
                                    }))
                                    .child(flt.label(lang))
                                    .when_some(err_badge, |el, count| {
                                        el.child(
                                            div()
                                                .px_1()
                                                .rounded(px(4.))
                                                .bg(red.opacity(0.18))
                                                .font_family("Menlo")
                                                .text_size(px(10.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(red)
                                                .child(count.to_string()),
                                        )
                                    })
                            }))
                            .into_any_element()
                    })
                    .child(if self.area == TrafficArea::Tcp {
                        let pending_lbl = match self.tcp_time_sort {
                            TimeSort::Desc => tr(lang, "↑ 有新记录 · 回顶部", "↑ New · Top"),
                            TimeSort::Asc => tr(lang, "↓ 有新记录 · 到底部", "↓ New · Bottom"),
                        };
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_shrink_0()
                            .when(self.has_pending_live_updates, |el| {
                                el.child(
                                    render_primary_outline_btn(
                                        "tcp-resume-live",
                                        pending_lbl,
                                        24.0,
                                        &theme,
                                    )
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.poll_hub(true, window, cx);
                                        this.scroll_tcp_to_latest(cx);
                                    })),
                                )
                            })
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_0p5()
                                    .text_size(px(11.))
                                    .child(
                                        div()
                                            .text_color(theme.muted_foreground)
                                            .child(tr(lang, "分组：", "Group: ")),
                                    )
                                    .child(
                                        div()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .child(tr(lang, "目的 IP : 端口", "Dest IP:Port")),
                                    ),
                            )
                            .child(
                                render_soft_btn(
                                    "tcp-expand-all",
                                    tr(lang, "展开 / 折叠", "Expand / Collapse"),
                                    24.0,
                                    true,
                                    is_dark,
                                    &theme,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    if !this.expanded_tcp_groups.is_empty() {
                                        this.expanded_tcp_groups.clear();
                                    } else {
                                        for g in &this.snapshot.tcp_groups {
                                            this.expanded_tcp_groups.insert(g.group_key.clone());
                                        }
                                    }
                                    this.rebuild_tables(window, cx);
                                    cx.notify();
                                })),
                            )
                            .into_any_element()
                    } else {
                        let pending_lbl = match self.http_time_sort {
                            TimeSort::Desc => tr(lang, "↑ 有新记录 · 回顶部", "↑ New · Top"),
                            TimeSort::Asc => tr(lang, "↓ 有新记录 · 到底部", "↓ New · Bottom"),
                        };
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_shrink_0()
                            .when(self.has_pending_live_updates, |el| {
                                el.child(
                                    render_primary_outline_btn(
                                        "http-resume-live",
                                        pending_lbl,
                                        24.0,
                                        &theme,
                                    )
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.poll_hub(true, window, cx);
                                        this.scroll_http_to_latest(cx);
                                    })),
                                )
                            })
                            .into_any_element()
                    }),
            )
            // ==================== MITM-OFF NOTICE BANNER (HTTP AREA ONLY) ====================
            .when(self.area == TrafficArea::Http && !mitm_enabled, |el| {
                el.child(
                    div()
                        .px_3p5()
                        .py_1p5()
                        .border_b_1()
                        .border_color(amber.opacity(0.25))
                        .bg(amber.opacity(0.1))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.foreground)
                                .child(tr(
                                    lang,
                                    "当前未开启中间人解密 (MITM)：此处仅展示明文 http:// 请求，加密 HTTPS 流量请在 TCP 区查看。",
                                    "MITM decryption is off: only plaintext http:// requests appear here; see TCP for encrypted HTTPS.",
                                )),
                        )
                        .child(
                            render_primary_solid_btn(
                                "banner-enable-mitm",
                                tr(lang, "开启 MITM 查看 HTTPS →", "Enable MITM →"),
                                &theme,
                            )
                            .on_click(cx.listener(move |_this, _, _window, cx| {
                                banner_toggle_mitm_cb(cx);
                            })),
                        ),
                )
            })
            // ==================== MAIN RESIZABLE SPLIT PANE ====================
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.))
                    .min_w(px(0.))
                    .overflow_hidden()
                    .child(
                        h_resizable("traffic-split-pane")
                            .with_state(&self.split_state)
                            .child(
                                resizable_panel()
                                    .overflow_hidden()
                                    .size(px(620.))
                                    .size_range(px(300.)..Pixels::MAX)
                                    .child(
                                        div()
                                            .size_full()
                                            .min_w(px(0.))
                                            .overflow_hidden()
                                            .child(left_table),
                                    ),
                            )
                            .child(
                                resizable_panel()
                                    .overflow_hidden()
                                    .size_range(px(340.)..Pixels::MAX)
                                    .child(
                                        div()
                                            .size_full()
                                            .min_w(px(0.))
                                            .overflow_hidden()
                                            .child(right_inspector),
                                    ),
                            ),
                    ),
            )
            // ==================== BOTTOM STATUS BAR ====================
            .child(
                div()
                    .px_3p5()
                    .h(px(28.))
                    .border_t_1()
                    .border_color(soft_border(is_dark))
                    .bg(theme.sidebar)
                    .flex()
                    .items_center()
                    .justify_between()
                    .font_family("Menlo")
                    .text_size(px(11.))
                    .text_color(theme.muted_foreground)
                    .child(format!(
                        "↑ {}   ↓ {}   ·   {} / {} TCP ({} {})   ·   {} HTTP",
                        format_byte_size(self.snapshot.total_sent_bytes),
                        format_byte_size(self.snapshot.total_recv_bytes),
                        self.snapshot.active_tcp_connections,
                        self.snapshot.total_tcp_connections,
                        self.snapshot.tcp_groups.len(),
                        tr(lang, "组", "groups"),
                        self.snapshot.http_exchanges.len()
                    ))
                    .child(format!(
                        "{} {}/{} · Body ≤ {}{} · {}",
                        tr(lang, "缓冲", "Buffer"),
                        self.snapshot.http_exchanges.len(),
                        self.snapshot.max_http_exchanges,
                        format_byte_size(self.snapshot.max_body_bytes as u64),
                        if self.snapshot.dropped_events > 0 {
                            format!(" · dropped {}", self.snapshot.dropped_events)
                        } else {
                            String::new()
                        },
                        tr(lang, "详情可拖选 / ⌘A 全选", "Drag / ⌘A to select"),
                    )),
            )
    }
}

fn scroll_offset_is_at_latest(scrolled_y: f32, max_y: f32, newest_first: bool) -> bool {
    if max_y <= 0.0 {
        return true;
    }
    if newest_first {
        scrolled_y <= 4.0
    } else {
        scrolled_y >= max_y - 4.0
    }
}

fn is_scroll_at_latest(handle: &ScrollHandle, newest_first: bool) -> bool {
    let scrolled_y: f32 = (-handle.offset().y).into();
    let max_y: f32 = handle.max_offset().y.into();
    scroll_offset_is_at_latest(scrolled_y, max_y, newest_first)
}

fn render_soft_btn(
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

fn render_primary_outline_btn(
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

fn render_primary_solid_btn(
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

fn format_headers_text(headers: &[(String, String)], empty_placeholder: &str) -> String {
    if headers.is_empty() {
        return empty_placeholder.to_string();
    }
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn tcp_overview_rows(
    grp: &TcpGroupSnapshot,
    sel_conn: Option<&TcpConnectionSnapshot>,
    lang: AppLanguage,
    now_ms: i64,
) -> Vec<(String, String)> {
    let Some(c) = sel_conn.or_else(|| grp.connections.first()) else {
        return Vec::new();
    };
    let sent_total = sel_conn
        .map(|x| x.sent_bytes)
        .unwrap_or(grp.total_sent_bytes);
    let recv_total = sel_conn
        .map(|x| x.recv_bytes)
        .unwrap_or(grp.total_recv_bytes);
    let domains_str = if let Some(sc) = sel_conn {
        sc.tls
            .as_ref()
            .and_then(|t| t.sni.clone())
            .unwrap_or_else(|| sc.dest_host.clone())
    } else if grp.domains.is_empty() {
        "—".to_string()
    } else {
        grp.domains.join(", ")
    };
    let proc_str = c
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
    let source_str = match c.source {
        TrafficSource::SystemProxy => {
            tr(lang, "系统代理 (127.0.0.1)", "System Proxy (127.0.0.1)").to_string()
        }
        TrafficSource::TransparentProxy => {
            tr(lang, "透明代理 (NETransparentProxy)", "Transparent Proxy").to_string()
        }
    };
    let mut rows = vec![(
        tr(lang, "目的 IP", "Dest IP").to_string(),
        if let Some(ip) = c.dest_ip.as_deref() {
            ip.to_string()
        } else if grp.ip_known {
            grp.group_addr.clone()
        } else {
            tr(
                lang,
                "未观测（由远端代理按域名解析）",
                "Unknown (resolved remotely by proxy)",
            )
            .to_string()
        },
    )];
    if c.dest_ip.is_none()
        && let Some(ref_ip) = c.dns_reference_ip.as_deref()
    {
        rows.push((
            tr(lang, "DNS 参考 IP", "DNS Reference IP").to_string(),
            format!(
                "{ref_ip} ({})",
                tr(
                    lang,
                    "远端代理辅助查询，非实测连接地址",
                    "remote DNS lookup, not observed peer"
                )
            ),
        ));
    }
    rows.extend([
        (
            tr(lang, "目的端口", "Dest Port").to_string(),
            grp.dest_port.to_string(),
        ),
        (
            tr(lang, "关联域名", "Domains / SNI").to_string(),
            domains_str,
        ),
        (
            tr(lang, "协议识别", "Protocol").to_string(),
            c.protocol_reason.clone(),
        ),
        (tr(lang, "来源进程", "Process").to_string(), proc_str),
        (
            tr(lang, "出口路由", "Route").to_string(),
            c.route.as_str().to_string(),
        ),
        (tr(lang, "采集来源", "Source").to_string(), source_str),
        (
            tr(lang, "↑ 发送流量", "↑ Sent").to_string(),
            format!("{} ({} bytes)", format_byte_size(sent_total), sent_total),
        ),
        (
            tr(lang, "↓ 接收流量", "↓ Recv").to_string(),
            format!("{} ({} bytes)", format_byte_size(recv_total), recv_total),
        ),
    ]);
    if let Some(sc) = sel_conn {
        rows.push((
            tr(lang, "建立时间 / 耗时", "Started / Time").to_string(),
            format!(
                "{} · {}",
                fmt_time_ms(sc.started_at_ms),
                fmt_duration(sc.duration_ms(now_ms))
            ),
        ));
        if let Some(err) = sc.error.as_deref() {
            rows.push((tr(lang, "错误信息", "Error").to_string(), err.to_string()));
            if let Some(hint) = diagnose_traffic_error(err, lang) {
                rows.push((tr(lang, "排查建议", "Hint").to_string(), hint.to_string()));
            }
        }
    } else {
        rows.push((
            tr(lang, "连接数", "Connections").to_string(),
            if grp.error_count > 0 {
                format!(
                    "{} {} / {} {} / {} {}",
                    grp.active_count,
                    tr(lang, "活跃", "active"),
                    grp.error_count,
                    tr(lang, "异常", "failed"),
                    grp.total_count,
                    tr(lang, "总计", "total")
                )
            } else {
                format!(
                    "{} {} / {} {}",
                    grp.active_count,
                    tr(lang, "活跃", "active"),
                    grp.total_count,
                    tr(lang, "总计", "total")
                )
            },
        ));
        if grp.error_count > 0
            && let Some((cid, err)) = grp
                .connections
                .iter()
                .find_map(|c| c.error.as_deref().map(|e| (c.conn_id, e)))
        {
            rows.push((
                tr(lang, "最近异常", "Latest Error").to_string(),
                format!("#{cid}: {err}"),
            ));
        }
    }
    rows
}

fn tcp_tls_rows(
    tls: &proxytap_traffic::TlsHandshakeInfo,
    lang: AppLanguage,
) -> Vec<(String, String)> {
    let mut tls_rows = vec![
        (
            "SNI".to_string(),
            tls.sni.clone().unwrap_or_else(|| "—".to_string()),
        ),
        (
            tr(lang, "TLS 版本", "TLS Version").to_string(),
            tls.tls_version.clone(),
        ),
        (
            "Client ALPN".to_string(),
            if tls.client_alpns.is_empty() {
                "—".to_string()
            } else {
                tls.client_alpns.join(", ")
            },
        ),
        (
            tr(lang, "协商 ALPN", "Negotiated ALPN").to_string(),
            tls.negotiated_alpn
                .clone()
                .unwrap_or_else(|| "—".to_string()),
        ),
        (
            tr(lang, "密码套件", "Cipher Suite").to_string(),
            tls.cipher_suite.clone().unwrap_or_else(|| "—".to_string()),
        ),
        (
            "ClientHello".to_string(),
            format!(
                "{} suites · Groups: {}",
                tls.client_cipher_count,
                if tls.supported_groups.is_empty() {
                    "—".to_string()
                } else {
                    tls.supported_groups.join(", ")
                }
            ),
        ),
    ];
    if let Some(cert) = tls.cert.as_ref() {
        tls_rows.push((
            tr(lang, "证书 CN", "Cert CN").to_string(),
            cert.subject_cn.clone(),
        ));
        tls_rows.push((
            tr(lang, "颁发者", "Issuer").to_string(),
            cert.issuer.clone(),
        ));
        if !cert.sans.is_empty() {
            tls_rows.push(("SAN".to_string(), cert.sans.join(", ")));
        }
        tls_rows.push((
            tr(lang, "有效期", "Validity").to_string(),
            format!("{} ~ {}", cert.not_before, cert.not_after),
        ));
        tls_rows.push(("SHA-256".to_string(), cert.sha256_fingerprint.clone()));
    } else {
        tls_rows.push((
            tr(lang, "证书说明", "Certificate").to_string(),
            tr(
                lang,
                "TLS 1.3 握手证书加密（ClientHello 信息完整可用）",
                "Encrypted in TLS 1.3 handshake (ClientHello metadata available)",
            )
            .to_string(),
        ));
    }
    tls_rows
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
                    tr(lang, "未完成 / 连接中断", "Incomplete / Interrupted")
                )
            } else {
                format!("{s} {}", ex.status_text)
            }
        }
        Some(s) => {
            if ex.incomplete {
                format!(
                    "{s} ({})",
                    tr(lang, "未完成 / 连接中断", "Incomplete / Interrupted")
                )
            } else {
                s.to_string()
            }
        }
        None if !ex.active => {
            if ex.method == "TLS" {
                tr(lang, "TLS 握手失败", "TLS Handshake Failed").to_string()
            } else if ex.error.is_some() {
                tr(lang, "请求失败", "Request Failed").to_string()
            } else {
                tr(lang, "连接中断（未收到响应）", "Aborted (no response)").to_string()
            }
        }
        None => tr(lang, "等待响应", "Pending").to_string(),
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
        (None, _) => tr(lang, "无压缩", "None").to_string(),
    };
    let ttfb_str = ex
        .ttfb_ms
        .map(fmt_duration)
        .unwrap_or_else(|| "—".to_string());
    let mut rows = vec![
        ("URL".to_string(), ex.full_url()),
        (
            tr(lang, "方法 / 状态", "Method / Status").to_string(),
            format!("{}  →  {status_str}", ex.method),
        ),
    ];
    if let Some(err) = ex.error.as_deref() {
        rows.push((tr(lang, "错误信息", "Error").to_string(), err.to_string()));
        if let Some(hint) = diagnose_traffic_error(err, lang) {
            rows.push((tr(lang, "排查建议", "Hint").to_string(), hint.to_string()));
        }
    }
    if let Some(rw) = ex.rewrite.as_ref().filter(|r| !r.is_empty()) {
        let rule_label = rw
            .matched_rule_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| tr(lang, "中间人规则", "MITM Rule"));
        let summary_text = match lang {
            AppLanguage::Zh => format!(
                "{rule_label}（请求 {} · 响应 {}，共 {} 处变更）",
                rw.request_changes.len(),
                rw.response_changes.len(),
                rw.total_changes()
            ),
            AppLanguage::En => format!(
                "{rule_label} (req {} · resp {}, {} total)",
                rw.request_changes.len(),
                rw.response_changes.len(),
                rw.total_changes()
            ),
        };
        rows.push((
            tr(lang, "Header 改写", "Header Rewrite").to_string(),
            summary_text,
        ));
    }
    rows.extend(vec![
        (
            tr(lang, "协议", "Protocol").to_string(),
            match ex.stream_id {
                Some(sid) => format!("{} (stream #{sid})", ex.protocol),
                None => ex.protocol.clone(),
            },
        ),
        (
            "Content-Type".to_string(),
            ex.content_type.clone().unwrap_or_else(|| "—".to_string()),
        ),
        (tr(lang, "内容编码", "Encoding").to_string(), enc_str),
        (
            tr(lang, "承载连接", "Connection").to_string(),
            format!("TCP #{} ({}:{})", ex.conn_id, ex.host, ex.port),
        ),
        (tr(lang, "来源进程", "Process").to_string(), proc_str),
        (
            tr(lang, "出口路由", "Route").to_string(),
            ex.route.as_str().to_string(),
        ),
        (
            tr(lang, "时间", "Timing").to_string(),
            format!(
                "{} · TTFB {} · Total {}",
                fmt_time_ms(ex.started_at_ms),
                ttfb_str,
                fmt_duration(ex.duration_ms(now_ms))
            ),
        ),
        (
            tr(lang, "流量大小", "Sizes").to_string(),
            format!(
                "↑ {}  ·  ↓ {}",
                format_byte_size(ex.req_bytes),
                format_byte_size(ex.resp_bytes)
            ),
        ),
    ]);
    rows
}

type RowRewriteBadge = Option<(TrafficRewriteOp, Option<String>)>;

fn match_header_rewrite_annotations<'a>(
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

fn parse_query_params(path: &str) -> Vec<(String, String)> {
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

fn format_raw_sse(ex: &HttpExchangeSnapshot) -> String {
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

fn assemble_sse_text(ex: &HttpExchangeSnapshot) -> String {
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

fn diagnose_traffic_error(err: &str, lang: AppLanguage) -> Option<&'static str> {
    let lower = err.to_ascii_lowercase();
    if lower.contains("downstream tls handshake")
        || lower.contains("client tls clienthello")
        || lower.contains("read client tls")
        || lower.contains("mitm leaf cert")
    {
        Some(tr(
            lang,
            "客户端拒绝了代理证书或中断了 TLS 握手。常见原因：该进程不读系统钥匙串根证书（如 Electron/Node.js 需读取 NODE_USE_SYSTEM_CA / NODE_EXTRA_CA_CERTS，开启 MITM 后请重启该应用一次）或启用了 SSL Pinning；也可在 MITM 规则中对该域名添加 Bypass 放行。",
            "Client rejected the MITM certificate or aborted the TLS handshake. Common causes: the process ignores macOS Keychain roots (restart Electron/Node.js apps once after enabling MITM so NODE_USE_SYSTEM_CA / NODE_EXTRA_CA_CERTS takes effect) or enforces SSL pinning; you can also add a MITM Bypass rule for this host.",
        ))
    } else if lower.contains("upstream tls handshake") {
        Some(tr(
            lang,
            "ProxyTap 连接上游服务器时 TLS 握手失败（可能是上游证书过期/不受信任、代理链路中断，或目标站点要求客户端证书 mTLS）。",
            "Upstream TLS handshake failed from ProxyTap to the target server (invalid upstream cert, proxy disconnect, or mTLS required).",
        ))
    } else if lower.contains("shadowsocks connect") {
        Some(tr(
            lang,
            "通过 Shadowsocks 代理节点建连失败。请检查服务器地址、端口、密码与加密方式是否正确，或节点当前是否可达。",
            "Failed to connect through the Shadowsocks server. Verify the server address, port, password, cipher, and node reachability.",
        ))
    } else if lower.contains("upstream http proxy")
        || lower.contains("socks5")
        || lower.contains("rejected connect")
    {
        Some(tr(
            lang,
            "连接自定义上游代理失败（上游代理未启动、认证失败，或拒绝了对目标地址的 CONNECT 隧道）。",
            "Failed to connect through the configured upstream proxy (proxy unreachable, authentication failed, or CONNECT rejected).",
        ))
    } else if lower.contains("upstream http/") {
        Some(tr(
            lang,
            "与目标服务器的 HTTP 协议握手或请求传输失败（可能是上游提前断连、协议版本不兼容或代理链路抖动）。",
            "HTTP protocol handshake or request exchange with the upstream server failed (early close, protocol mismatch, or unstable proxy link).",
        ))
    } else if lower.contains("failed to resolve")
        || lower.contains("nodename nor servname")
        || lower.contains("no such host")
        || lower.contains("name or service not known")
        || lower.contains("no address")
        || lower.contains("dns")
    {
        Some(tr(
            lang,
            "域名 DNS 解析失败。请检查域名是否正确、本地 DNS/网络是否可用，或将该域名加入代理规则走远端解析。",
            "DNS resolution failed. Check the hostname, local DNS/network connectivity, or route the host via Proxy for remote resolution.",
        ))
    } else if lower.contains("connection refused") || lower.contains("os error 61") {
        Some(tr(
            lang,
            "目标主机拒绝了连接（目标服务未在对应端口监听，或被本机/远端防火墙拦截）。",
            "Target refused the TCP connection (service is not listening on that port, or blocked by a firewall).",
        ))
    } else if lower.contains("timed out") || lower.contains("timeout") {
        Some(tr(
            lang,
            "网络建连或读取响应超时。请检查目标服务是否可达、网络是否丢包，或代理节点延迟是否过高。",
            "Connection or response timed out. Check target reachability, network packet loss, or proxy server latency.",
        ))
    } else if lower.contains("response body") {
        Some(tr(
            lang,
            "接收响应体时流式连接异常中断，已捕获的响应内容可能不完整。",
            "Response body stream was interrupted before completion; captured payload may be truncated.",
        ))
    } else if lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("rst_stream")
        || lower.contains("closed before")
        || lower.contains("peer closed")
    {
        Some(tr(
            lang,
            "网络连接被对端重置或中途断开（常见于防火墙干扰、上游超时踢线，或客户端主动取消请求）。",
            "Network connection was reset or closed mid-flight (firewall interference, upstream idle timeout, or client cancellation).",
        ))
    } else if lower.contains("direct connect") {
        Some(tr(
            lang,
            "直连目标服务器失败。请检查目标地址是否可达，或尝试将该域名配置为走代理访问。",
            "Direct TCP connection to the target failed. Check target reachability or route this host through Proxy.",
        ))
    } else {
        None
    }
}

fn render_error_banner(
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

fn render_error_banner_with_hint(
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

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use super::{
        HeaderRewriteRecord, HttpConnFilter, HttpRawHighlighter, RawHttpTokenKind,
        TrafficRewriteOp, match_header_rewrite_annotations, scroll_offset_is_at_latest,
    };

    #[test]
    fn scroll_offset_is_at_latest_pauses_when_scrolled_away_from_edge() {
        assert!(scroll_offset_is_at_latest(0.0, 0.0, true));
        assert!(scroll_offset_is_at_latest(2.0, 500.0, true));
        assert!(!scroll_offset_is_at_latest(48.0, 500.0, true));
        assert!(scroll_offset_is_at_latest(498.0, 500.0, false));
        assert!(!scroll_offset_is_at_latest(300.0, 500.0, false));
    }

    #[test]
    fn http_raw_highlighter_parses_http2_pseudo_headers_and_stops_at_body() {
        let mut hl = HttpRawHighlighter::new(Arc::new(AtomicBool::new(false)));
        let text = "POST /v1/chat HTTP/2\r\n:authority: api.openai.com\r\ncontent-type: application/json\r\n\r\n{\"key\": \"val\"}";
        hl.reparse(text);

        let key_slices: Vec<&str> = hl
            .spans
            .iter()
            .filter(|(_, k)| *k == RawHttpTokenKind::HeaderKey)
            .map(|(r, _)| &text[r.clone()])
            .collect();
        assert_eq!(key_slices, vec![":authority", "content-type"]);

        let section_slices: Vec<&str> = hl
            .spans
            .iter()
            .filter(|(_, k)| *k == RawHttpTokenKind::StartLine)
            .map(|(r, _)| &text[r.clone()])
            .collect();
        assert_eq!(section_slices, vec!["POST /v1/chat HTTP/2"]);
    }

    #[test]
    fn http_conn_filter_matches_single_and_group_connections() {
        let single = HttpConnFilter::Single(42);
        assert!(single.matches(42));
        assert!(!single.matches(43));
        assert_eq!(single.chip_label(), "TCP #42 ×");

        let group = HttpConnFilter::Group {
            label: "104.18.32.47:443".to_string(),
            conn_ids: HashSet::from([10, 12, 15]),
        };
        assert!(group.matches(12));
        assert!(!group.matches(99));
        assert_eq!(group.chip_label(), "104.18.32.47:443 ×");
    }

    #[test]
    fn match_header_rewrite_annotations_tags_set_append_and_removed_accurately() {
        let rows = vec![
            ("host".to_string(), "api.example.com".to_string()),
            ("x-env".to_string(), "staging".to_string()),
            ("x-lgw-os-type".to_string(), "0".to_string()),
            ("set-cookie".to_string(), "orig=1".to_string()),
            ("set-cookie".to_string(), "canary=1".to_string()),
        ];
        let changes = vec![
            HeaderRewriteRecord {
                name: "X-Env".to_string(),
                op: TrafficRewriteOp::Set,
                value: Some("staging".to_string()),
                old_value: Some("prod".to_string()),
            },
            HeaderRewriteRecord {
                name: "x-lgw-os-type".to_string(),
                op: TrafficRewriteOp::Replace,
                value: Some("0".to_string()),
                old_value: Some("2".to_string()),
            },
            HeaderRewriteRecord {
                name: "Set-Cookie".to_string(),
                op: TrafficRewriteOp::Append,
                value: Some("canary=1".to_string()),
                old_value: None,
            },
            HeaderRewriteRecord {
                name: "X-Fingerprint".to_string(),
                op: TrafficRewriteOp::Remove,
                value: None,
                old_value: Some("fp-999".to_string()),
            },
        ];

        let (badges, removed) = match_header_rewrite_annotations(&rows, &changes);
        assert_eq!(badges[0], None);
        assert_eq!(
            badges[1],
            Some((TrafficRewriteOp::Set, Some("prod".to_string())))
        );
        assert_eq!(
            badges[2],
            Some((TrafficRewriteOp::Replace, Some("2".to_string())))
        );
        assert_eq!(badges[3], None); // Original Set-Cookie remains untagged!
        assert_eq!(badges[4], Some((TrafficRewriteOp::Append, None)));
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].name, "X-Fingerprint");
        assert_eq!(removed[0].old_value.as_deref(), Some("fp-999"));

        // Append followed by Set on the same header must NOT leave a stale Append badge!
        let rows2 = vec![("x-tag".to_string(), "v1".to_string())];
        let changes2 = vec![
            HeaderRewriteRecord {
                name: "X-Tag".to_string(),
                op: TrafficRewriteOp::Append,
                value: Some("v1".to_string()),
                old_value: None,
            },
            HeaderRewriteRecord {
                name: "X-Tag".to_string(),
                op: TrafficRewriteOp::Set,
                value: Some("v1".to_string()),
                old_value: Some("orig, v1".to_string()),
            },
        ];
        let (badges2, _) = match_header_rewrite_annotations(&rows2, &changes2);
        assert_eq!(
            badges2[0],
            Some((TrafficRewriteOp::Set, Some("orig, v1".to_string())))
        );
    }

    #[test]
    fn diagnose_traffic_error_gives_actionable_hint_for_common_network_failures() {
        let zh_down = super::diagnose_traffic_error(
            "downstream TLS handshake failed for chatgpt.com: tls handshake eof",
            super::AppLanguage::Zh,
        )
        .expect("downstream TLS error must produce Chinese hint");
        assert!(zh_down.contains("NODE_USE_SYSTEM_CA"));

        let en_up = super::diagnose_traffic_error(
            "upstream TLS handshake failed for example.com: invalid peer certificate",
            super::AppLanguage::En,
        )
        .expect("upstream TLS error must produce English hint");
        assert!(en_up.contains("Upstream TLS handshake failed"));

        let ss = super::diagnose_traffic_error(
            "shadowsocks connect to example.com:443 failed: connection refused",
            super::AppLanguage::Zh,
        )
        .expect("Shadowsocks failure must produce hint");
        assert!(ss.contains("Shadowsocks"));

        let dns = super::diagnose_traffic_error(
            "failed to resolve upstream HTTP proxy proxy.local:8080",
            super::AppLanguage::Zh,
        )
        .expect("upstream proxy / DNS error must produce hint");
        assert!(!dns.is_empty());

        let pure_dns = super::diagnose_traffic_error(
            "direct connect to nope.invalid:443 failed: failed to lookup address information: nodename nor servname provided",
            super::AppLanguage::Zh,
        )
        .expect("DNS lookup failure must produce DNS hint");
        assert!(pure_dns.contains("DNS"));

        let refused = super::diagnose_traffic_error(
            "direct connect to 127.0.0.1:9999 failed: Connection refused (os error 61)",
            super::AppLanguage::Zh,
        )
        .expect("connection refused must produce hint");
        assert!(refused.contains("拒绝"));

        let timeout = super::diagnose_traffic_error(
            "upstream HTTP/2 handshake failed: timed out",
            super::AppLanguage::Zh,
        )
        .expect("upstream HTTP/2 error must produce hint");
        assert!(timeout.contains("HTTP"));

        let reset =
            super::diagnose_traffic_error("connection reset by peer", super::AppLanguage::Zh)
                .expect("connection reset must produce hint");
        assert!(reset.contains("重置"));

        let body = super::diagnose_traffic_error(
            "response body error: unexpected EOF",
            super::AppLanguage::Zh,
        )
        .expect("response body error must produce hint");
        assert!(body.contains("响应体"));

        assert!(super::diagnose_traffic_error("plain tcp reset", super::AppLanguage::En).is_none());
    }
}
