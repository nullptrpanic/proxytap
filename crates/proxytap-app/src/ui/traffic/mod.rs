mod http_inspector;
mod kv_panel;
mod sse_pane;
mod tables;
mod tcp_inspector;
#[cfg(test)]
mod tests;
mod ws_pane;

use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui_kit::base::{TextSelection, TextSelectionHandle};
use gpui_kit::component::ActiveTheme;
use gpui_kit::component::input::{Copy, EditorState, Input, InputEvent, InputState, SelectAll};
use gpui_kit::component::resizable::{ResizableState, h_resizable, resizable_panel};
use gpui_kit::component::scroll::ScrollbarMode;
use gpui_kit::component::table::{DataTable, TableDelegate, TableEvent, TableState};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_traffic::{
    Direction, HttpExchangeSnapshot, HttpExchangeSummary, HttpKind, TcpConnectionSnapshot,
    TcpGroupSnapshot, TcpProtocol, TrafficHub, TrafficSnapshot, export_traffic_to_zip_file,
    now_unix_ms,
};
use proxytap_tray::AppLanguage;

use crate::platform::{format_byte_size, show_hud_toast};

use super::selectable_text::KvSelectionTracker;
use super::syntax::{HttpRawHighlighter, JsonLogHighlighter};
use super::theme::{
    danger_color, segmented_active_bg, segmented_track_bg, soft_border, soft_pill_bg,
    success_color, warning_color,
};
use super::tooltip::HoverTooltipExt;
use super::window_shell::restore_window_focus;
use super::{SharedController, ToggleMitmCallback};
use kv_panel::{render_primary_outline_btn, render_primary_solid_btn, render_soft_btn};
use tables::{
    HttpDomainRow, HttpDomainTableDelegate, TcpTableDelegate, TcpTableRow, TimeSort,
    render_pulsing_dot,
};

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
            Self::All => t!(lang, "common.all"),
            Self::Active => t!(lang, "traffic.filter.active_only"),
            Self::Tls => "TLS",
            Self::WithHttp => t!(lang, "traffic.filter.with_http"),
            Self::Errors => t!(lang, "traffic.filter.errors"),
            Self::OtherPorts => t!(lang, "traffic.filter.other_ports"),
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
            Self::All => t!(lang, "common.all"),
            Self::Json => "JSON",
            Self::Sse => "SSE",
            Self::WebSocket => "WebSocket",
            Self::NetworkErrors => t!(lang, "traffic.filter.net_errors"),
            Self::Errors => t!(lang, "traffic.filter.errors_4xx"),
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

#[derive(Debug, Clone)]
pub(super) enum ResolvedHttpSelection {
    Full(Arc<HttpExchangeSnapshot>),
    EvictedSummary(Box<HttpExchangeSummary>),
}

pub(super) fn resolve_http_selection(
    selected_http_id: Option<u64>,
    selected_http_detail: Option<&Arc<HttpExchangeSnapshot>>,
    exchanges: &[HttpExchangeSummary],
) -> Option<ResolvedHttpSelection> {
    let summary = selected_http_id
        .and_then(|id| exchanges.iter().find(|e| e.id == id))
        .or_else(|| exchanges.first())?;
    if let Some(detail) = selected_http_detail.filter(|d| d.id == summary.id) {
        Some(ResolvedHttpSelection::Full(Arc::clone(detail)))
    } else {
        Some(ResolvedHttpSelection::EvictedSummary(Box::new(
            summary.clone(),
        )))
    }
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
    last_frozen_live_http_count: usize,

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
    exporting: bool,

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
            InputState::new(window, cx).placeholder(t!(lang, "traffic.placeholder.search"))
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
                    "json" => Some(Box::new(JsonLogHighlighter::new(Arc::clone(&dark_for_hl)))),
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
            last_frozen_live_http_count: 0,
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
            exporting: false,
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

    fn start_export_traffic_zip(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.exporting {
            return;
        }
        let lang = self.lang;
        if self.snapshot.tcp_groups.is_empty() && self.snapshot.http_exchanges.is_empty() {
            show_hud_toast(t!(lang, "traffic.toast.export_empty"), cx);
            return;
        }

        let default_dir = default_export_dir();
        let suggested = format!(
            "proxytap-traffic-{}.zip",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        self.exporting = true;
        cx.notify();

        let receiver = cx.prompt_for_new_path(&default_dir, Some(&suggested));
        cx.spawn_in(window, async move |weak, cx| {
            let prompt_res = receiver.await;
            let selected_path = match prompt_res {
                Ok(Ok(Some(path))) => Some(ensure_zip_extension(path)),
                _ => None,
            };

            let Some(dest_path) = selected_path else {
                let _ = weak.update_in(cx, |this, window, cx| {
                    this.exporting = false;
                    restore_window_focus(window, cx);
                    cx.notify();
                });
                return;
            };

            let export_ctx = weak
                .update_in(cx, |this, window, cx| {
                    restore_window_focus(window, cx);
                    (Arc::clone(&this.hub), this.lang)
                })
                .ok();
            let Some((hub, lang)) = export_ctx else {
                return;
            };

            let dest_for_write = dest_path.clone();
            let write_res = cx
                .background_executor()
                .spawn(async move {
                    let snapshot = hub.export_snapshot();
                    if snapshot.is_empty() {
                        return Ok(None);
                    }
                    let stats = export_traffic_to_zip_file(&snapshot, &dest_for_write)?;
                    Ok::<_, std::io::Error>(Some(stats))
                })
                .await;

            let _ = weak.update_in(cx, |this, _window, cx| {
                this.exporting = false;
                match write_res {
                    Ok(Some(stats)) => {
                        let msg = tf!(
                            lang,
                            "traffic.toast.exported",
                            http = stats.http_exchange_count,
                            tcp = stats.tcp_connection_count,
                            path = dest_path.display()
                        );
                        show_hud_toast(&msg, cx);
                    }
                    Ok(None) => {
                        show_hud_toast(t!(lang, "traffic.toast.export_empty"), cx);
                    }
                    Err(err) => {
                        let msg = tf!(lang, "traffic.toast.export_failed", error = err);
                        show_hud_toast(&msg, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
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
        let row_count = tbl.delegate().rows_count(cx);
        let base = &tbl.vertical_scroll_handle.0.borrow().base_handle;
        is_table_scroll_at_latest(row_count, base, self.tcp_time_sort == TimeSort::Desc)
    }

    fn is_http_dom_table_at_latest(&self, cx: &App) -> bool {
        let tbl = self.http_dom_table.read(cx);
        let row_count = tbl.delegate().rows_count(cx);
        let base = &tbl.vertical_scroll_handle.0.borrow().base_handle;
        is_table_scroll_at_latest(row_count, base, self.http_time_sort == TimeSort::Desc)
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
            } else {
                t.vertical_scroll_handle = UniformListScrollHandle::new();
                cx.notify();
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
            } else {
                t.vertical_scroll_handle = UniformListScrollHandle::new();
                cx.notify();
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
            if ver != self.last_version {
                let live_http = self.hub.live_http_count();
                if !self.has_pending_live_updates || live_http != self.last_frozen_live_http_count {
                    self.has_pending_live_updates = true;
                    self.last_frozen_live_http_count = live_http;
                    cx.notify();
                }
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
        self.last_frozen_live_http_count = 0;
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
            show_hud_toast(t!(lang, "traffic.toast.http_evicted"), cx);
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
            let msg = tf!(
                lang,
                "traffic.toast.tcp_evicted_group",
                conn_id = conn_id,
                group = grp.group_key
            );
            show_hud_toast(&msg, cx);
            cx.notify();
            return;
        }

        let msg = tf!(lang, "traffic.toast.tcp_evicted", conn_id = conn_id);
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
            if table.delegate().rows_count(cx) == 0 {
                table.vertical_scroll_handle = UniformListScrollHandle::new();
                table.clear_selection(cx);
            }
            cx.notify();
        });

        let http_exchanges = self.filtered_http_exchanges(&query);
        let collapsed = self.collapsed_http_domains.clone();
        let http_sort = self.http_time_sort;
        self.http_dom_table.update(cx, |table, cx| {
            table
                .delegate_mut()
                .set_exchanges(&http_exchanges, &collapsed, now_ms, http_sort);
            if table.delegate().rows_count(cx) == 0 {
                table.vertical_scroll_handle = UniformListScrollHandle::new();
                table.clear_selection(cx);
            }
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
    ) -> Option<ResolvedHttpSelection> {
        resolve_http_selection(
            self.selected_http_id,
            self.selected_http_detail.as_ref(),
            exchanges,
        )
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
                            .child(
                                div()
                                    .id("traffic-search-input-tip")
                                    .flex_1()
                                    .input_value_tooltip(&self.search_input, false)
                                    .child(Input::new(&self.search_input)),
                            )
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
                        // Right Controls: MITM Toggle + Pulsing Record/Pause + Export + Clear (all 28px aligned)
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
                                    .child(div().w(px(6.)).h(px(6.)).rounded_full().bg(
                                        if mitm_enabled {
                                            green
                                        } else {
                                            theme.muted_foreground.opacity(0.55)
                                        },
                                    ))
                                    .child(if mitm_enabled {
                                        t!(lang, "traffic.toolbar.mitm_on")
                                    } else {
                                        t!(lang, "traffic.toolbar.mitm_off")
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
                                                t!(lang, "traffic.toast.resumed")
                                            } else {
                                                t!(lang, "traffic.toast.paused")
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
                                        .child(t!(lang, "traffic.toolbar.recording"))
                                    })
                                    .when(!recording, |el| {
                                        el.child("▶").child(t!(lang, "traffic.toolbar.paused"))
                                    }),
                            )
                            .child(
                                render_soft_btn(
                                    "traffic-export",
                                    if self.exporting {
                                        t!(lang, "traffic.toolbar.exporting")
                                    } else {
                                        t!(lang, "traffic.toolbar.export")
                                    },
                                    28.0,
                                    self.exporting,
                                    is_dark,
                                    &theme,
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.start_export_traffic_zip(window, cx);
                                    },
                                )),
                            )
                            .child(
                                render_soft_btn(
                                    "traffic-clear",
                                    t!(lang, "common.clear"),
                                    28.0,
                                    true,
                                    is_dark,
                                    &theme,
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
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
                                        this.tcp_table.update(cx, |t, cx| {
                                            t.vertical_scroll_handle =
                                                UniformListScrollHandle::new();
                                            t.clear_selection(cx);
                                        });
                                        this.http_dom_table.update(cx, |t, cx| {
                                            t.vertical_scroll_handle =
                                                UniformListScrollHandle::new();
                                            t.clear_selection(cx);
                                        });
                                        this.sse_scroll_handle = ScrollHandle::new();
                                        this.ws_scroll_handle = ScrollHandle::new();
                                        this.detail_editor.update(cx, |ed, cx| {
                                            ed.unfold_all(cx);
                                            ed.set_value("", window, cx);
                                        });
                                        this.poll_hub(true, window, cx);
                                        show_hud_toast(t!(lang, "traffic.toast.cleared"), cx);
                                    },
                                )),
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
                                let err_badge = (*flt == TcpFilter::Errors && tcp_err_count > 0)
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
                        let (http_net_err_count, http_all_err_count) = self
                            .snapshot
                            .http_exchanges
                            .iter()
                            .fold((0usize, 0usize), |(net, all), ex| {
                                if let Some(ref flt) = self.http_conn_filter
                                    && !flt.matches(ex.conn_id)
                                {
                                    return (net, all);
                                }
                                (
                                    net + usize::from(ex.has_network_error()),
                                    all + usize::from(ex.has_error()),
                                )
                            });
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
                                let is_err_chip =
                                    matches!(*flt, HttpFilter::NetworkErrors | HttpFilter::Errors);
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
                            TimeSort::Desc => t!(lang, "traffic.pending.top"),
                            TimeSort::Asc => t!(lang, "traffic.pending.bottom"),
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
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.poll_hub(true, window, cx);
                                            this.scroll_tcp_to_latest(cx);
                                        },
                                    )),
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
                                            .child(t!(lang, "traffic.group.prefix")),
                                    )
                                    .child(
                                        div()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.foreground)
                                            .child(t!(lang, "traffic.group.dest_ip_port")),
                                    ),
                            )
                            .child(
                                render_soft_btn(
                                    "tcp-expand-all",
                                    t!(lang, "traffic.group.expand_collapse"),
                                    24.0,
                                    true,
                                    is_dark,
                                    &theme,
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        if !this.expanded_tcp_groups.is_empty() {
                                            this.expanded_tcp_groups.clear();
                                        } else {
                                            for g in &this.snapshot.tcp_groups {
                                                this.expanded_tcp_groups
                                                    .insert(g.group_key.clone());
                                            }
                                        }
                                        this.rebuild_tables(window, cx);
                                        cx.notify();
                                    },
                                )),
                            )
                            .into_any_element()
                    } else {
                        let pending_lbl = match self.http_time_sort {
                            TimeSort::Desc => t!(lang, "traffic.pending.top"),
                            TimeSort::Asc => t!(lang, "traffic.pending.bottom"),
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
                                    .on_click(cx.listener(
                                        |this, _, window, cx| {
                                            this.poll_hub(true, window, cx);
                                            this.scroll_http_to_latest(cx);
                                        },
                                    )),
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
                                .child(t!(lang, "traffic.banner.mitm_off")),
                        )
                        .child(
                            render_primary_solid_btn(
                                "banner-enable-mitm",
                                t!(lang, "traffic.banner.enable_mitm"),
                                &theme,
                            )
                            .on_click(cx.listener(
                                move |_this, _, _window, cx| {
                                    banner_toggle_mitm_cb(cx);
                                },
                            )),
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
                        t!(lang, "traffic.footer.groups"),
                        self.snapshot.http_exchanges.len()
                    ))
                    .child({
                        let live_http = self.hub.live_http_count();
                        let buffer_el = if self.has_pending_live_updates {
                            let frozen_label = tf!(
                                lang,
                                "traffic.footer.frozen_buffer",
                                view = self.snapshot.http_exchanges.len(),
                                live = live_http,
                                max = self.snapshot.max_http_exchanges
                            );
                            div()
                                .text_color(amber)
                                .font_weight(FontWeight::MEDIUM)
                                .child(frozen_label)
                        } else {
                            div().child(format!(
                                "{} {}/{}",
                                t!(lang, "traffic.footer.buffer"),
                                self.snapshot.http_exchanges.len(),
                                self.snapshot.max_http_exchanges,
                            ))
                        };
                        let tail = format!(
                            " · Body ≤ {}{} · {}",
                            format_byte_size(self.snapshot.max_body_bytes as u64),
                            if self.snapshot.dropped_events > 0 {
                                format!(" · dropped {}", self.snapshot.dropped_events)
                            } else {
                                String::new()
                            },
                            t!(lang, "traffic.hint.footer_select"),
                        );
                        div().flex().items_center().child(buffer_el).child(tail)
                    }),
            )
    }
}

fn table_scroll_is_at_latest(
    row_count: usize,
    scrolled_y: f32,
    max_y: f32,
    newest_first: bool,
) -> bool {
    // When a DataTable has 0 rows, gpui-component skips rendering the uniform_list,
    // leaving stale offset / max_offset values in the scroll handle. An empty table
    // must always be treated as "at latest" so live polling never freezes after clear
    // or an empty filter.
    if row_count == 0 {
        return true;
    }
    scroll_offset_is_at_latest(scrolled_y, max_y, newest_first)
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

fn is_table_scroll_at_latest(row_count: usize, handle: &ScrollHandle, newest_first: bool) -> bool {
    let scrolled_y: f32 = (-handle.offset().y).into();
    let max_y: f32 = handle.max_offset().y.into();
    table_scroll_is_at_latest(row_count, scrolled_y, max_y, newest_first)
}

fn default_export_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let downloads = home.join("Downloads");
        if downloads.is_dir() {
            return downloads;
        }
        if home.is_dir() {
            return home;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub(super) fn ensure_zip_extension(path: PathBuf) -> PathBuf {
    let has_zip = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    if has_zip {
        path
    } else {
        let mut os = path.into_os_string();
        os.push(".zip");
        PathBuf::from(os)
    }
}
