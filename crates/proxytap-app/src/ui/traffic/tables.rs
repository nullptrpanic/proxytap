use std::collections::HashSet;
use std::rc::Rc;
use std::time::Duration;

use gpui_kit::component::table::{Column, ColumnSort, TableDelegate, TableState};
use gpui_kit::component::{ActiveTheme, Icon, IconName};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_traffic::{
    HttpExchangeSnapshot, HttpExchangeSummary, HttpKind, TcpConnectionSnapshot, TcpGroupSnapshot,
    TcpProtocol,
};
use proxytap_tray::AppLanguage;

use crate::platform::format_byte_size;

use super::super::theme::{danger_color, soft_pill_bg, success_color, warning_color};
use super::super::tooltip::HoverTooltipExt;

pub type ToggleGroupCallback = Rc<dyn Fn(String, &mut Window, &mut App)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeSort {
    #[default]
    Desc,
    Asc,
}

impl TimeSort {
    pub fn to_column_sort(self) -> ColumnSort {
        match self {
            Self::Desc => ColumnSort::Descending,
            Self::Asc => ColumnSort::Ascending,
        }
    }

    pub fn from_column_sort(sort: ColumnSort) -> Self {
        match sort {
            ColumnSort::Ascending => Self::Asc,
            ColumnSort::Descending | ColumnSort::Default => Self::Desc,
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::Desc => Self::Asc,
            Self::Asc => Self::Desc,
        }
    }

    pub fn label(self, lang: AppLanguage) -> &'static str {
        match self {
            Self::Desc => t!(lang, "traffic.sort.newest"),
            Self::Asc => t!(lang, "traffic.sort.oldest"),
        }
    }
}

pub type SortChangeCallback = Rc<dyn Fn(TimeSort, &mut Window, &mut App)>;

// ==================== SHARED FORMATTING & BADGES ====================

pub fn fmt_duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{:.2} s", ms as f64 / 1000.0)
    } else {
        let mins = ms / 60_000;
        let secs = (ms % 60_000) / 1000;
        format!("{mins}m {secs}s")
    }
}

pub fn fmt_time_ms(unix_ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(unix_ms)
        .map(|dt| {
            dt.with_timezone(&chrono::Local)
                .format("%H:%M:%S%.3f")
                .to_string()
        })
        .unwrap_or_else(|| "—".to_string())
}

pub fn format_hex_dump(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "(empty)".to_string();
    }
    let cap = bytes.len().min(64 * 1024);
    let mut out = String::new();
    for (idx, chunk) in bytes[..cap].chunks(16).enumerate() {
        let addr = idx * 16;
        let mut hex = String::with_capacity(48);
        let mut ascii = String::with_capacity(16);
        for (j, &b) in chunk.iter().enumerate() {
            if j > 0 {
                hex.push(' ');
            }
            hex.push_str(&format!("{b:02x}"));
            if (32..=126).contains(&b) {
                ascii.push(b as char);
            } else {
                ascii.push('.');
            }
        }
        out.push_str(&format!("{addr:08x}  {hex:<47}  |{ascii}|\n"));
    }
    if bytes.len() > cap {
        out.push_str(&format!(
            "\n... ({} bytes total; hex preview capped at 64 KB)",
            bytes.len()
        ));
    }
    out
}

/// Smooth phase-locked pulsing status dot matching the prototype's `.pulse-dot`
/// (1.6s cycle, 24fps cap, respects macOS reduce-motion automatically).
pub fn render_pulsing_dot(id: impl Into<ElementId>, size_px: f32, color: Hsla) -> AnyElement {
    div()
        .w(px(size_px))
        .h(px(size_px))
        .rounded_full()
        .bg(color)
        .flex_shrink_0()
        .with_animation(
            id,
            Animation::new(Duration::from_millis(1600))
                .repeat_synced()
                .with_easing(pulsating_between(0.28, 1.0))
                .with_max_fps(24.0),
            |el, alpha| el.opacity(alpha),
        )
        .into_any_element()
}

pub fn render_status_pill(
    dot_id: impl Into<ElementId>,
    label: String,
    active_dot: bool,
    fg: Hsla,
    bg: Hsla,
) -> impl IntoElement {
    div()
        .px_1p5()
        .py_0p5()
        .rounded(px(5.))
        .bg(bg)
        .text_color(fg)
        .text_size(px(10.5))
        .font_weight(FontWeight::SEMIBOLD)
        .flex()
        .items_center()
        .gap_1()
        .flex_shrink_0()
        .whitespace_nowrap()
        .when(active_dot, |el| {
            el.child(render_pulsing_dot(dot_id, 5.5, fg))
        })
        .child(label)
}

pub fn render_group_state_badge(
    dot_id: impl Into<ElementId>,
    active: bool,
    error_count: usize,
    lang: AppLanguage,
    is_dark: bool,
    muted_fg: Hsla,
) -> AnyElement {
    if active {
        let green = success_color(is_dark);
        render_status_pill(
            dot_id,
            t!(lang, "traffic.status.active").to_string(),
            true,
            green,
            green.opacity(0.16),
        )
        .into_any_element()
    } else if error_count > 0 {
        let red = danger_color(is_dark);
        render_status_pill(
            dot_id,
            t!(lang, "common.error").to_string(),
            false,
            red,
            red.opacity(0.16),
        )
        .into_any_element()
    } else {
        render_status_pill(
            dot_id,
            t!(lang, "traffic.status.idle").to_string(),
            false,
            muted_fg,
            soft_pill_bg(is_dark),
        )
        .into_any_element()
    }
}

pub fn render_conn_state_badge(
    dot_id: impl Into<ElementId>,
    active: bool,
    error: Option<&str>,
    lang: AppLanguage,
    is_dark: bool,
    muted_fg: Hsla,
) -> AnyElement {
    if active {
        let green = success_color(is_dark);
        render_status_pill(
            dot_id,
            t!(lang, "traffic.status.active").to_string(),
            true,
            green,
            green.opacity(0.16),
        )
        .into_any_element()
    } else if let Some(err) = error {
        let red = danger_color(is_dark);
        let label = if err.to_ascii_lowercase().contains("tls") {
            t!(lang, "traffic.status.tls_fail")
        } else {
            t!(lang, "common.error")
        };
        render_status_pill(dot_id, label.to_string(), false, red, red.opacity(0.16))
            .into_any_element()
    } else {
        render_status_pill(
            dot_id,
            t!(lang, "traffic.status.closed").to_string(),
            false,
            muted_fg,
            soft_pill_bg(is_dark),
        )
        .into_any_element()
    }
}

fn render_group_error_count_pill(
    error_count: usize,
    lang: AppLanguage,
    is_dark: bool,
) -> AnyElement {
    let red = danger_color(is_dark);
    let label = tf!(lang, "traffic.status.error_count", count = error_count);
    div()
        .px_1p5()
        .rounded(px(4.))
        .bg(red.opacity(0.16))
        .font_family("Menlo")
        .text_size(px(10.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(red)
        .flex_shrink_0()
        .child(label)
        .into_any_element()
}

pub fn method_colors(method: &str, kind: HttpKind, is_dark: bool) -> (Hsla, Hsla) {
    if kind == HttpKind::WebSocket {
        let fg: Hsla = if is_dark {
            rgb(0xC084FC).into()
        } else {
            rgb(0x7E22CE).into()
        };
        return (fg.opacity(0.16), fg);
    }
    match method {
        "GET" => {
            let fg: Hsla = if is_dark {
                rgb(0x38BDF8).into()
            } else {
                rgb(0x0369A1).into()
            };
            (fg.opacity(0.16), fg)
        }
        "POST" => {
            let fg = success_color(is_dark);
            (fg.opacity(0.16), fg)
        }
        "PUT" | "PATCH" | "CONNECT" => {
            let fg = warning_color(is_dark);
            (fg.opacity(0.16), fg)
        }
        "DELETE" | "TLS" => {
            let fg = danger_color(is_dark);
            (fg.opacity(0.16), fg)
        }
        _ => {
            let fg: Hsla = if is_dark {
                rgb(0x9A9AA6).into()
            } else {
                rgb(0x6E6E73).into()
            };
            (soft_pill_bg(is_dark), fg)
        }
    }
}

pub fn render_method_badge(method: &str, kind: HttpKind, is_dark: bool) -> AnyElement {
    let label = if kind == HttpKind::WebSocket {
        "WS".to_string()
    } else {
        method.to_string()
    };
    let (bg, fg) = method_colors(method, kind, is_dark);
    div()
        .px_1p5()
        .py_0p5()
        .rounded(px(4.))
        .bg(bg)
        .text_color(fg)
        .font_family("Menlo")
        .text_size(px(10.))
        .font_weight(FontWeight::SEMIBOLD)
        .flex_shrink_0()
        .child(label)
        .into_any_element()
}

pub fn render_http_status_badge(
    dot_id: impl Into<ElementId>,
    ex: &HttpExchangeSnapshot,
    lang: AppLanguage,
    is_dark: bool,
    muted_fg: Hsla,
) -> AnyElement {
    render_http_status_badge_fields(
        dot_id,
        &ex.method,
        ex.kind,
        ex.status,
        ex.active,
        ex.incomplete,
        ex.rewrite.as_ref().is_some_and(|r| r.blocked),
        ex.error.as_deref(),
        lang,
        is_dark,
        muted_fg,
    )
}

pub fn render_http_summary_status_badge(
    dot_id: impl Into<ElementId>,
    ex: &HttpExchangeSummary,
    lang: AppLanguage,
    is_dark: bool,
    muted_fg: Hsla,
) -> AnyElement {
    render_http_status_badge_fields(
        dot_id,
        &ex.method,
        ex.kind,
        ex.status,
        ex.active,
        ex.incomplete,
        ex.blocked,
        ex.error.as_deref(),
        lang,
        is_dark,
        muted_fg,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_http_status_badge_fields(
    dot_id: impl Into<ElementId>,
    method: &str,
    kind: HttpKind,
    status: Option<u16>,
    active: bool,
    incomplete: bool,
    blocked: bool,
    error: Option<&str>,
    lang: AppLanguage,
    is_dark: bool,
    muted_fg: Hsla,
) -> AnyElement {
    if blocked {
        let red = danger_color(is_dark);
        return render_status_pill(
            dot_id,
            t!(lang, "traffic.status.blocked").to_string(),
            false,
            red,
            red.opacity(0.18),
        )
        .into_any_element();
    }
    if kind == HttpKind::Sse {
        let code = status.unwrap_or(200);
        if (incomplete || error.is_some()) && !active {
            let amber = warning_color(is_dark);
            return render_status_pill(
                dot_id,
                format!("{code} SSE !"),
                false,
                amber,
                amber.opacity(0.16),
            )
            .into_any_element();
        }
        let green = success_color(is_dark);
        return render_status_pill(
            dot_id,
            format!("{code} SSE"),
            active,
            green,
            green.opacity(0.16),
        )
        .into_any_element();
    }
    if kind == HttpKind::WebSocket {
        if (incomplete || error.is_some()) && !active {
            let amber = warning_color(is_dark);
            return render_status_pill(
                dot_id,
                "101 WS !".to_string(),
                false,
                amber,
                amber.opacity(0.16),
            )
            .into_any_element();
        }
        let purple: Hsla = if is_dark {
            rgb(0xC084FC).into()
        } else {
            rgb(0x7E22CE).into()
        };
        return render_status_pill(
            dot_id,
            "101 WS".to_string(),
            active,
            purple,
            purple.opacity(0.16),
        )
        .into_any_element();
    }
    match status {
        None if !active => {
            let red = danger_color(is_dark);
            let label = if method == "TLS"
                || error.is_some_and(|e| e.to_ascii_lowercase().contains("tls"))
            {
                t!(lang, "traffic.status.tls_fail")
            } else if error.is_some() {
                t!(lang, "traffic.status.failed")
            } else {
                t!(lang, "traffic.status.aborted")
            };
            render_status_pill(dot_id, label.to_string(), false, red, red.opacity(0.16))
                .into_any_element()
        }
        None => {
            let blue: Hsla = if is_dark {
                rgb(0x38BDF8).into()
            } else {
                rgb(0x0369A1).into()
            };
            render_status_pill(dot_id, "…".to_string(), active, blue, blue.opacity(0.16))
                .into_any_element()
        }
        Some(code) if code >= 500 => {
            let red: Hsla = if is_dark {
                rgb(0xFB7185).into()
            } else {
                rgb(0xBE123C).into()
            };
            let label = if incomplete && !active {
                format!("{code} !")
            } else {
                code.to_string()
            };
            render_status_pill(dot_id, label, false, red, red.opacity(0.16)).into_any_element()
        }
        Some(code) if (incomplete || error.is_some()) && !active => {
            let amber = warning_color(is_dark);
            render_status_pill(
                dot_id,
                format!("{code} !"),
                false,
                amber,
                amber.opacity(0.16),
            )
            .into_any_element()
        }
        Some(code) if code >= 400 => {
            let amber = warning_color(is_dark);
            render_status_pill(dot_id, code.to_string(), false, amber, amber.opacity(0.16))
                .into_any_element()
        }
        Some(code) if code >= 300 => {
            let blue: Hsla = if is_dark {
                rgb(0x38BDF8).into()
            } else {
                rgb(0x0369A1).into()
            };
            render_status_pill(dot_id, code.to_string(), false, blue, blue.opacity(0.16))
                .into_any_element()
        }
        Some(code) => {
            let green = success_color(is_dark);
            let _ = muted_fg;
            render_status_pill(dot_id, code.to_string(), false, green, green.opacity(0.16))
                .into_any_element()
        }
    }
}

pub fn render_tcp_proto_badge(
    conn: &TcpConnectionSnapshot,
    is_dark: bool,
    muted_fg: Hsla,
) -> AnyElement {
    let label = if let Some(tls) = conn.tls.as_ref() {
        if let Some(alpn) = tls.negotiated_alpn.as_deref() {
            format!("{} · {alpn}", tls.tls_version)
        } else {
            tls.tls_version.clone()
        }
    } else {
        conn.protocol.label().to_string()
    };
    let fg: Hsla = match conn.protocol {
        TcpProtocol::Tls => success_color(is_dark),
        TcpProtocol::Http => {
            if is_dark {
                rgb(0x38BDF8).into()
            } else {
                rgb(0x0369A1).into()
            }
        }
        TcpProtocol::Ssh => warning_color(is_dark),
        TcpProtocol::Postgresql | TcpProtocol::Mysql => {
            if is_dark {
                rgb(0x818CF8).into()
            } else {
                rgb(0x4338CA).into()
            }
        }
        TcpProtocol::Redis | TcpProtocol::Mongodb => {
            if is_dark {
                rgb(0xFB7185).into()
            } else {
                rgb(0xBE123C).into()
            }
        }
        _ => muted_fg,
    };
    let bg = if conn.protocol == TcpProtocol::Tcp {
        soft_pill_bg(is_dark)
    } else {
        fg.opacity(0.15)
    };
    div()
        .px_1p5()
        .py_0p5()
        .rounded(px(4.))
        .bg(bg)
        .text_color(fg)
        .font_family("Menlo")
        .text_size(px(10.))
        .font_weight(FontWeight::MEDIUM)
        .overflow_hidden()
        .whitespace_nowrap()
        .child(label)
        .into_any_element()
}

// ==================== TCP TREE TABLE DELEGATE ====================

#[derive(Debug, Clone)]
pub enum TcpTableRow {
    Group {
        group_key: String,
        group_addr: String,
        dest_port: u16,
        total_count: usize,
        error_count: usize,
        latest_started_at_ms: i64,
        active: bool,
        expanded: bool,
    },
    Conn {
        group_key: String,
        conn: Box<TcpConnectionSnapshot>,
    },
}

pub struct TcpTableDelegate {
    lang: AppLanguage,
    time_sort: TimeSort,
    columns: Vec<Column>,
    rows: Vec<TcpTableRow>,
    on_toggle_group: ToggleGroupCallback,
    on_sort_change: SortChangeCallback,
}

impl TcpTableDelegate {
    fn build_columns(lang: AppLanguage, time_sort: TimeSort) -> Vec<Column> {
        vec![
            Column::new("target", t!(lang, "traffic.col.dest_ip_port"))
                .width(px(230.))
                .min_width(px(140.))
                .max_width(px(620.))
                .resizable(true)
                .movable(false),
            Column::new("time", t!(lang, "traffic.col.time"))
                .width(px(94.))
                .min_width(px(76.))
                .max_width(px(160.))
                .sort(time_sort.to_column_sort())
                .resizable(true)
                .movable(false),
            Column::new("process", t!(lang, "traffic.col.process"))
                .width(px(86.))
                .min_width(px(56.))
                .max_width(px(240.))
                .resizable(true)
                .movable(false),
            Column::new("state", t!(lang, "traffic.col.status"))
                .width(px(82.))
                .min_width(px(66.))
                .max_width(px(140.))
                .resizable(true)
                .movable(false),
            Column::new("protocol", t!(lang, "traffic.col.protocol"))
                .width(px(90.))
                .min_width(px(60.))
                .max_width(px(200.))
                .resizable(true)
                .movable(false),
            Column::new("sent", t!(lang, "traffic.col.sent"))
                .width(px(76.))
                .min_width(px(58.))
                .max_width(px(160.))
                .text_right()
                .resizable(true)
                .movable(false),
            Column::new("recv", t!(lang, "traffic.col.recv"))
                .width(px(76.))
                .min_width(px(58.))
                .max_width(px(160.))
                .text_right()
                .resizable(true)
                .movable(false),
            Column::new("route", t!(lang, "traffic.col.route"))
                .width(px(60.))
                .min_width(px(48.))
                .max_width(px(120.))
                .text_right()
                .resizable(true)
                .movable(false),
        ]
    }

    pub fn new(
        lang: AppLanguage,
        on_toggle_group: ToggleGroupCallback,
        on_sort_change: SortChangeCallback,
    ) -> Self {
        let time_sort = TimeSort::Desc;
        Self {
            lang,
            time_sort,
            columns: Self::build_columns(lang, time_sort),
            rows: Vec::new(),
            on_toggle_group,
            on_sort_change,
        }
    }

    pub fn apply_column_widths(&mut self, widths: &[Pixels]) {
        for (col, &w) in self.columns.iter_mut().zip(widths.iter()) {
            col.width = w;
        }
    }

    pub fn set_time_sort(&mut self, sort: TimeSort) {
        self.time_sort = sort;
        if let Some(col) = self.columns.get_mut(1) {
            col.sort = Some(sort.to_column_sort());
        }
    }

    pub fn set_language(&mut self, lang: AppLanguage) {
        if self.lang != lang {
            let saved_widths: Vec<Pixels> = self.columns.iter().map(|c| c.width).collect();
            self.lang = lang;
            self.columns = Self::build_columns(lang, self.time_sort);
            self.apply_column_widths(&saved_widths);
        }
    }

    pub fn set_groups(&mut self, groups: &[TcpGroupSnapshot], expanded: &HashSet<String>) {
        self.rows.clear();
        for g in groups {
            let is_exp = expanded.contains(&g.group_key);
            let latest_started_at_ms = g
                .connections
                .iter()
                .map(|c| c.started_at_ms)
                .max()
                .unwrap_or(0);
            self.rows.push(TcpTableRow::Group {
                group_key: g.group_key.clone(),
                group_addr: g.group_addr.clone(),
                dest_port: g.dest_port,
                total_count: g.total_count,
                error_count: g.error_count,
                latest_started_at_ms,
                active: g.active_count > 0,
                expanded: is_exp,
            });
            if is_exp {
                for conn in &g.connections {
                    self.rows.push(TcpTableRow::Conn {
                        group_key: g.group_key.clone(),
                        conn: Box::new(conn.clone()),
                    });
                }
            }
        }
    }

    pub fn row(&self, ix: usize) -> Option<&TcpTableRow> {
        self.rows.get(ix)
    }
}

impl TableDelegate for TcpTableDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        self.columns[col_ix].clone()
    }

    fn perform_sort(
        &mut self,
        col_ix: usize,
        sort: ColumnSort,
        window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        if col_ix == 1 {
            let next = TimeSort::from_column_sort(sort);
            self.set_time_sort(next);
            let cb = Rc::clone(&self.on_sort_change);
            cb(next, window, cx);
        }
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
            .child(t!(self.lang, "traffic.empty.tcp"))
    }

    fn render_tr(
        &mut self,
        row_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> Stateful<Div> {
        let mut tr = div().id(("tcp-tr", row_ix));
        if matches!(self.rows.get(row_ix), Some(TcpTableRow::Group { .. })) {
            let theme = cx.theme();
            let tint = theme
                .foreground
                .opacity(if theme.is_dark() { 0.04 } else { 0.028 });
            tr = tr.bg(tint);
        }
        tr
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

        match row {
            TcpTableRow::Group {
                group_key,
                group_addr,
                dest_port,
                total_count,
                error_count,
                latest_started_at_ms,
                active,
                expanded,
            } => match col_ix {
                0 => {
                    let key_clone = group_key.clone();
                    let toggle_cb = Rc::clone(&self.on_toggle_group);
                    div()
                        .w_full()
                        .h_full()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .overflow_hidden()
                        .child(
                            div()
                                .id(("tcp-grp-chevron", row_ix))
                                .w(px(20.))
                                .h(px(20.))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_center()
                                .cursor_pointer()
                                .rounded(px(4.))
                                .text_color(theme.muted_foreground)
                                .hover(|s| s.text_color(theme.foreground).bg(soft_pill_bg(is_dark)))
                                .on_click(move |_, window, cx| {
                                    cx.stop_propagation();
                                    toggle_cb(key_clone.clone(), window, cx);
                                })
                                .child(
                                    Icon::new(if *expanded {
                                        IconName::ChevronDown
                                    } else {
                                        IconName::ChevronRight
                                    })
                                    .size(px(14.)),
                                ),
                        )
                        .child(
                            div()
                                .id(("tcp-grp-addr-tip", row_ix))
                                .flex_1()
                                .min_w(px(0.))
                                .overflow_hidden()
                                .flex()
                                .items_center()
                                .full_text_tooltip(format!("{group_addr}:{dest_port}"), true)
                                .child(
                                    div()
                                        .min_w(px(0.))
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .font_family("Menlo")
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.foreground)
                                        .child(group_addr.clone()),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .font_family("Menlo")
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(format!(":{dest_port}")),
                                ),
                        )
                        .child(
                            div()
                                .px_1p5()
                                .rounded(px(4.))
                                .bg(soft_pill_bg(is_dark))
                                .font_family("Menlo")
                                .text_size(px(10.))
                                .text_color(theme.muted_foreground)
                                .flex_shrink_0()
                                .child(total_count.to_string()),
                        )
                        .when(*error_count > 0, |el| {
                            el.child(render_group_error_count_pill(
                                *error_count,
                                self.lang,
                                is_dark,
                            ))
                        })
                        .into_any_element()
                }
                1 => div()
                    .w_full()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family("Menlo")
                    .text_size(px(11.))
                    .text_color(theme.muted_foreground)
                    .child(fmt_time_ms(*latest_started_at_ms))
                    .into_any_element(),
                3 => div()
                    .w_full()
                    .h_full()
                    .flex()
                    .items_center()
                    .child(render_group_state_badge(
                        ("tcp-grp-dot", row_ix),
                        *active,
                        *error_count,
                        self.lang,
                        is_dark,
                        theme.muted_foreground,
                    ))
                    .into_any_element(),
                _ => div().w_full().h_full().into_any_element(),
            },
            TcpTableRow::Conn { conn, .. } => match col_ix {
                0 => {
                    let target = conn.display_target();
                    div()
                        .id(("tcp-conn-target-tip", row_ix))
                        .w_full()
                        .pl_5()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .font_family("Menlo")
                        .text_xs()
                        .text_color(theme.foreground)
                        .full_text_tooltip(target.clone(), true)
                        .child(target)
                        .into_any_element()
                }
                1 => div()
                    .w_full()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family("Menlo")
                    .text_size(px(11.))
                    .text_color(theme.muted_foreground)
                    .child(fmt_time_ms(conn.started_at_ms))
                    .into_any_element(),
                2 => {
                    let proc_name = conn
                        .process
                        .as_ref()
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| "—".to_string());
                    div()
                        .id(("tcp-conn-proc-tip", row_ix))
                        .w_full()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .full_text_tooltip(proc_name.clone(), false)
                        .child(proc_name)
                        .into_any_element()
                }
                3 => div()
                    .w_full()
                    .flex()
                    .items_center()
                    .child(render_conn_state_badge(
                        ("tcp-conn-dot", row_ix),
                        conn.active,
                        conn.error.as_deref(),
                        self.lang,
                        is_dark,
                        theme.muted_foreground,
                    ))
                    .into_any_element(),
                4 => div()
                    .w_full()
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .child(render_tcp_proto_badge(
                        conn,
                        is_dark,
                        theme.muted_foreground,
                    ))
                    .into_any_element(),
                5 => div()
                    .w_full()
                    .text_right()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family("Menlo")
                    .text_xs()
                    .text_color(theme.foreground)
                    .child(format_byte_size(conn.sent_bytes))
                    .into_any_element(),
                6 => div()
                    .w_full()
                    .text_right()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family("Menlo")
                    .text_xs()
                    .text_color(theme.foreground)
                    .child(format_byte_size(conn.recv_bytes))
                    .into_any_element(),
                _ => div()
                    .id(("tcp-conn-route-tip", row_ix))
                    .w_full()
                    .text_right()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .full_text_tooltip(conn.route.as_str(), false)
                    .child(conn.route.as_str())
                    .into_any_element(),
            },
        }
    }
}

// ==================== HTTP DOMAIN TREE TABLE DELEGATE ====================

#[derive(Debug, Clone)]
pub enum HttpDomainRow {
    Group {
        origin: String,
        count: usize,
        error_count: usize,
        latest_started_at_ms: i64,
        active: bool,
        expanded: bool,
    },
    Exchange(Box<HttpExchangeSummary>),
}

pub struct HttpDomainTableDelegate {
    lang: AppLanguage,
    time_sort: TimeSort,
    columns: Vec<Column>,
    rows: Vec<HttpDomainRow>,
    now_ms: i64,
    on_toggle_group: ToggleGroupCallback,
    on_sort_change: SortChangeCallback,
}

impl HttpDomainTableDelegate {
    fn build_columns(lang: AppLanguage, time_sort: TimeSort) -> Vec<Column> {
        vec![
            Column::new("origin_path", t!(lang, "traffic.col.domain_path"))
                .width(px(250.))
                .min_width(px(140.))
                .max_width(px(720.))
                .resizable(true)
                .movable(false),
            Column::new("time", t!(lang, "traffic.col.time"))
                .width(px(94.))
                .min_width(px(76.))
                .max_width(px(160.))
                .sort(time_sort.to_column_sort())
                .resizable(true)
                .movable(false),
            Column::new("process", t!(lang, "traffic.col.process"))
                .width(px(86.))
                .min_width(px(56.))
                .max_width(px(240.))
                .resizable(true)
                .movable(false),
            Column::new("status", t!(lang, "traffic.col.status"))
                .width(px(84.))
                .min_width(px(66.))
                .max_width(px(140.))
                .resizable(true)
                .movable(false),
            Column::new("size", t!(lang, "traffic.col.size"))
                .width(px(74.))
                .min_width(px(56.))
                .max_width(px(150.))
                .text_right()
                .resizable(true)
                .movable(false),
            Column::new("duration", t!(lang, "traffic.col.duration"))
                .width(px(66.))
                .min_width(px(52.))
                .max_width(px(140.))
                .text_right()
                .resizable(true)
                .movable(false),
        ]
    }

    pub fn new(
        lang: AppLanguage,
        on_toggle_group: ToggleGroupCallback,
        on_sort_change: SortChangeCallback,
    ) -> Self {
        let time_sort = TimeSort::Desc;
        Self {
            lang,
            time_sort,
            columns: Self::build_columns(lang, time_sort),
            rows: Vec::new(),
            now_ms: proxytap_traffic::now_unix_ms(),
            on_toggle_group,
            on_sort_change,
        }
    }

    pub fn apply_column_widths(&mut self, widths: &[Pixels]) {
        for (col, &w) in self.columns.iter_mut().zip(widths.iter()) {
            col.width = w;
        }
    }

    pub fn set_time_sort(&mut self, sort: TimeSort) {
        self.time_sort = sort;
        if let Some(col) = self.columns.get_mut(1) {
            col.sort = Some(sort.to_column_sort());
        }
    }

    pub fn set_language(&mut self, lang: AppLanguage) {
        if self.lang != lang {
            let saved_widths: Vec<Pixels> = self.columns.iter().map(|c| c.width).collect();
            self.lang = lang;
            self.columns = Self::build_columns(lang, self.time_sort);
            self.apply_column_widths(&saved_widths);
        }
    }

    pub fn set_exchanges(
        &mut self,
        exchanges: &[HttpExchangeSummary],
        collapsed: &HashSet<String>,
        now_ms: i64,
        time_sort: TimeSort,
    ) {
        self.now_ms = now_ms;
        self.rows.clear();

        let mut grouped: std::collections::HashMap<String, Vec<HttpExchangeSummary>> =
            std::collections::HashMap::new();
        for ex in exchanges {
            grouped.entry(ex.origin()).or_default().push(ex.clone());
        }

        let mut groups: Vec<(String, i64, Vec<HttpExchangeSummary>)> = grouped
            .into_iter()
            .map(|(origin, mut list)| {
                list.sort_by(|a, b| match time_sort {
                    TimeSort::Desc => b
                        .started_at_ms
                        .cmp(&a.started_at_ms)
                        .then_with(|| b.id.cmp(&a.id)),
                    TimeSort::Asc => a
                        .started_at_ms
                        .cmp(&b.started_at_ms)
                        .then_with(|| a.id.cmp(&b.id)),
                });
                let latest_started_at_ms = list.iter().map(|e| e.started_at_ms).max().unwrap_or(0);
                (origin, latest_started_at_ms, list)
            })
            .collect();

        groups.sort_by(|a, b| match time_sort {
            TimeSort::Desc => b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)),
            TimeSort::Asc => a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)),
        });

        for (origin, latest_started_at_ms, list) in groups {
            let active = list.iter().any(|e| e.active);
            let error_count = list.iter().filter(|e| e.has_error()).count();
            let expanded = !collapsed.contains(&origin);
            self.rows.push(HttpDomainRow::Group {
                origin: origin.clone(),
                count: list.len(),
                error_count,
                latest_started_at_ms,
                active,
                expanded,
            });
            if expanded {
                for ex in list {
                    self.rows.push(HttpDomainRow::Exchange(Box::new(ex)));
                }
            }
        }
    }

    pub fn row(&self, ix: usize) -> Option<&HttpDomainRow> {
        self.rows.get(ix)
    }

    pub fn update_now_ms(&mut self, now_ms: i64) {
        self.now_ms = now_ms;
    }
}

impl TableDelegate for HttpDomainTableDelegate {
    fn columns_count(&self, _cx: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _cx: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col_ix: usize, _cx: &App) -> Column {
        self.columns[col_ix].clone()
    }

    fn perform_sort(
        &mut self,
        col_ix: usize,
        sort: ColumnSort,
        window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        if col_ix == 1 {
            let next = TimeSort::from_column_sort(sort);
            self.set_time_sort(next);
            let cb = Rc::clone(&self.on_sort_change);
            cb(next, window, cx);
        }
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
            .child(t!(self.lang, "traffic.empty.http"))
    }

    fn render_tr(
        &mut self,
        row_ix: usize,
        _window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> Stateful<Div> {
        let mut tr = div().id(("http-dom-tr", row_ix));
        if matches!(self.rows.get(row_ix), Some(HttpDomainRow::Group { .. })) {
            let theme = cx.theme();
            let tint = theme
                .foreground
                .opacity(if theme.is_dark() { 0.04 } else { 0.028 });
            tr = tr.bg(tint);
        }
        tr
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

        match row {
            HttpDomainRow::Group {
                origin,
                count,
                error_count,
                latest_started_at_ms,
                active,
                expanded,
            } => match col_ix {
                0 => {
                    let key_clone = origin.clone();
                    let toggle_cb = Rc::clone(&self.on_toggle_group);
                    div()
                        .id(("http-grp-row", row_ix))
                        .w_full()
                        .h_full()
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .overflow_hidden()
                        .on_click(move |_, window, cx| {
                            cx.stop_propagation();
                            toggle_cb(key_clone.clone(), window, cx);
                        })
                        .child(
                            div()
                                .w(px(20.))
                                .h(px(20.))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded(px(4.))
                                .text_color(theme.muted_foreground)
                                .child(
                                    Icon::new(if *expanded {
                                        IconName::ChevronDown
                                    } else {
                                        IconName::ChevronRight
                                    })
                                    .size(px(14.)),
                                ),
                        )
                        .child(
                            div()
                                .id(("http-grp-origin-tip", row_ix))
                                .flex_1()
                                .min_w(px(0.))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .font_family("Menlo")
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.foreground)
                                .full_text_tooltip(origin.clone(), true)
                                .child(origin.clone()),
                        )
                        .child(
                            div()
                                .px_1p5()
                                .rounded(px(4.))
                                .bg(soft_pill_bg(is_dark))
                                .font_family("Menlo")
                                .text_size(px(10.))
                                .text_color(theme.muted_foreground)
                                .flex_shrink_0()
                                .child(count.to_string()),
                        )
                        .when(*error_count > 0, |el| {
                            el.child(render_group_error_count_pill(
                                *error_count,
                                self.lang,
                                is_dark,
                            ))
                        })
                        .into_any_element()
                }
                1 => div()
                    .w_full()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family("Menlo")
                    .text_size(px(11.))
                    .text_color(theme.muted_foreground)
                    .child(fmt_time_ms(*latest_started_at_ms))
                    .into_any_element(),
                3 => div()
                    .w_full()
                    .h_full()
                    .flex()
                    .items_center()
                    .child(render_group_state_badge(
                        ("http-dom-grp-dot", row_ix),
                        *active,
                        *error_count,
                        self.lang,
                        is_dark,
                        theme.muted_foreground,
                    ))
                    .into_any_element(),
                _ => div().w_full().h_full().into_any_element(),
            },
            HttpDomainRow::Exchange(ex) => match col_ix {
                0 => {
                    let display_path = if ex.path.is_empty() && ex.method == "TLS" {
                        t!(self.lang, "traffic.path.tls_handshake_failed").to_string()
                    } else if ex.path.is_empty() && ex.method == "CONNECT" {
                        t!(self.lang, "traffic.path.connect_failed").to_string()
                    } else {
                        ex.path.clone()
                    };
                    let path_color = if ex.error.is_some() {
                        danger_color(is_dark)
                    } else {
                        theme.foreground
                    };
                    let path_tip = if !ex.path.is_empty() {
                        ex.full_url()
                    } else {
                        display_path.clone()
                    };
                    div()
                        .w_full()
                        .pl_5()
                        .flex()
                        .items_center()
                        .gap_2()
                        .overflow_hidden()
                        .child(render_method_badge(&ex.method, ex.kind, is_dark))
                        .child(
                            div()
                                .id(("http-ex-path-tip", row_ix))
                                .flex_1()
                                .min_w(px(0.))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .font_family("Menlo")
                                .text_xs()
                                .text_color(path_color)
                                .full_text_tooltip(path_tip, true)
                                .child(display_path),
                        )
                        .when(ex.rewrite_count > 0, |el| {
                            el.child(
                                div()
                                    .flex_shrink_0()
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded_full()
                                    .bg(theme.primary.opacity(0.14))
                                    .font_family("Menlo")
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.primary)
                                    .child(format!("✎ {}", ex.rewrite_count)),
                            )
                        })
                        .when(ex.body_rewrite_warning, |el| {
                            let amber = warning_color(is_dark);
                            el.child(
                                div()
                                    .flex_shrink_0()
                                    .px_1p5()
                                    .py_0p5()
                                    .rounded_full()
                                    .bg(amber.opacity(0.16))
                                    .font_family("Menlo")
                                    .text_size(px(10.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(amber)
                                    .child("⚠"),
                            )
                        })
                        .into_any_element()
                }
                1 => div()
                    .w_full()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family("Menlo")
                    .text_size(px(11.))
                    .text_color(theme.muted_foreground)
                    .child(fmt_time_ms(ex.started_at_ms))
                    .into_any_element(),
                2 => {
                    let proc_name = ex
                        .process
                        .as_ref()
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| "—".to_string());
                    div()
                        .id(("http-ex-proc-tip", row_ix))
                        .w_full()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .full_text_tooltip(proc_name.clone(), false)
                        .child(proc_name)
                        .into_any_element()
                }
                3 => div()
                    .w_full()
                    .flex()
                    .items_center()
                    .child(render_http_summary_status_badge(
                        ("http-dom-ex-dot", row_ix),
                        ex,
                        self.lang,
                        is_dark,
                        theme.muted_foreground,
                    ))
                    .into_any_element(),
                4 => div()
                    .w_full()
                    .text_right()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family("Menlo")
                    .text_xs()
                    .text_color(theme.foreground)
                    .child(format_byte_size(ex.resp_bytes))
                    .into_any_element(),
                _ => div()
                    .w_full()
                    .text_right()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .font_family("Menlo")
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(fmt_duration(ex.duration_ms(self.now_ms)))
                    .into_any_element(),
            },
        }
    }
}
