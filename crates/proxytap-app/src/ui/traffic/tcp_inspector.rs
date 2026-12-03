use std::collections::HashSet;

use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use proxytap_i18n::{t, tf};
use proxytap_traffic::{TcpConnectionSnapshot, TcpGroupSnapshot, TrafficSource, now_unix_ms};
use proxytap_tray::AppLanguage;

use crate::platform::{format_byte_size, show_hud_toast, write_clipboard};

use super::super::theme::{section_card_bg, soft_border, soft_pill_bg};
use super::super::tooltip::HoverTooltipExt;
use super::kv_panel::{
    KvCardSpec, diagnose_traffic_error, format_headers_text, render_error_banner,
    render_primary_outline_btn, render_primary_solid_btn, render_soft_btn,
};
use super::tables::{fmt_duration, fmt_time_ms, render_conn_state_badge, render_tcp_proto_badge};
use super::{HttpConnFilter, TcpInspectorTab, TcpSelection, TrafficView};

impl TrafficView {
    pub(super) fn render_tcp_inspector(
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
                .child(t!(lang, "traffic.tcp.select_prompt"))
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
                    t!(lang, "traffic.tcp.tab.overview").to_string(),
                ),
                (
                    TcpInspectorTab::RawJson,
                    t!(lang, "traffic.tcp.tab.raw_json").to_string(),
                ),
            ]
        } else {
            vec![
                (
                    TcpInspectorTab::Overview,
                    t!(lang, "traffic.tcp.tab.overview").to_string(),
                ),
                (
                    TcpInspectorTab::Connections,
                    tf!(lang, "traffic.tcp.tab.connections", count = grp.total_count),
                ),
                (
                    TcpInspectorTab::RawJson,
                    t!(lang, "traffic.tcp.tab.raw_json").to_string(),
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
                t!(lang, "traffic.tcp.json_hint").to_string(),
                t!(lang, "traffic.tcp.copy_content").to_string(),
                json_payload,
                t!(lang, "traffic.toast.copied_tcp_json").to_string(),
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
                                    .child({
                                        let conn_target = c.display_target();
                                        div()
                                            .id(("tcp-insp-conn-target-tip", c.conn_id as usize))
                                            .min_w(px(0.))
                                            .font_family("Menlo")
                                            .text_xs()
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .full_text_tooltip(conn_target.clone(), true)
                                            .child(conn_target)
                                    })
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
                    title: t!(lang, "traffic.tcp.section.stats").to_string(),
                    copy_all_label: t!(lang, "traffic.tcp.action.copy_all").to_string(),
                    copy_all_payload: overview_copy,
                    copy_all_toast: t!(lang, "traffic.toast.copied_conn_stats").to_string(),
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
                        title: t!(lang, "traffic.tcp.section.tls").to_string(),
                        copy_all_label: t!(lang, "traffic.tcp.action.copy_tls").to_string(),
                        copy_all_payload: serde_json::to_string_pretty(tls).unwrap_or_default(),
                        copy_all_toast: t!(lang, "traffic.toast.copied_tls").to_string(),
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
                                    .child(if is_group_fallback {
                                        tf!(
                                            lang,
                                            "traffic.tcp.decoded_http_group",
                                            target = target_addr,
                                            count = count
                                        )
                                    } else {
                                        tf!(lang, "traffic.tcp.decoded_http_target", count = count)
                                    }),
                            )
                            .child(
                                render_primary_solid_btn(
                                    "tcp-jump-http",
                                    t!(lang, "traffic.tcp.view_in_http"),
                                    theme,
                                )
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        this.jump_tcp_to_http(flt.clone(), window, cx);
                                    },
                                )),
                            )
                            .into_any_element()
                    });

                let tcp_err_banner: Option<(String, String)> = if let Some(sc) = sel_conn.as_ref() {
                    sc.error
                        .as_ref()
                        .map(|err| (t!(lang, "traffic.tcp.conn_error").to_string(), err.clone()))
                } else if grp.error_count > 0 {
                    grp.connections
                        .iter()
                        .find_map(|c| c.error.as_ref().map(|e| (c.conn_id, e)))
                        .map(|(cid, err)| {
                            let title = tf!(
                                lang,
                                "traffic.tcp.group_error_title",
                                count = grp.error_count,
                                conn_id = cid
                            );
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
                                            .id("tcp-insp-target-addr-tip")
                                            .font_family("Menlo")
                                            .text_sm()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.foreground)
                                            .truncate()
                                            .full_text_tooltip(target_addr.clone(), true)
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
                                                tf!(
                                                    lang,
                                                    "traffic.tcp.conn_badge",
                                                    conn_id = sc.conn_id
                                                )
                                            } else {
                                                tf!(
                                                    lang,
                                                    "traffic.tcp.group_badge",
                                                    count = grp.total_count
                                                )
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
                                            t!(lang, "traffic.tcp.copy_addr"),
                                            26.0,
                                            false,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(move |_this, _, _window, cx| {
                                                write_clipboard(&copy_addr);
                                                show_hud_toast(
                                                    t!(lang, "traffic.toast.copied_addr"),
                                                    cx,
                                                );
                                            }),
                                        ),
                                    )
                                    .child(
                                        render_soft_btn(
                                            "tcp-copy-json",
                                            t!(lang, "traffic.tcp.copy_json"),
                                            26.0,
                                            false,
                                            is_dark,
                                            theme,
                                        )
                                        .on_click(
                                            cx.listener(move |_this, _, _window, cx| {
                                                write_clipboard(&copy_json);
                                                show_hud_toast(
                                                    t!(lang, "traffic.toast.copied_tcp_json_short"),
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
                            .child({
                                let summary = format!(
                                    "{} {header_domains}   ↑ {}   ↓ {}",
                                    t!(lang, "traffic.tcp.host_label"),
                                    format_byte_size(sent_total),
                                    format_byte_size(recv_total),
                                );
                                div()
                                    .id("tcp-insp-domains-tip")
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .font_family("Menlo")
                                    .text_size(px(11.))
                                    .text_color(theme.muted_foreground)
                                    .full_text_tooltip(header_domains.clone(), true)
                                    .child(summary)
                            })
                            .when_some(jump_http_target, |el, (flt, count, is_group_fallback)| {
                                let label = if is_group_fallback {
                                    tf!(lang, "traffic.tcp.jump_group_http", count = count)
                                } else {
                                    tf!(lang, "traffic.tcp.jump_http", count = count)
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
                            .child(t!(lang, "traffic.hint.drag_select")),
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
        TrafficSource::SystemProxy => t!(lang, "traffic.kv.source_system_proxy").to_string(),
        TrafficSource::TransparentProxy => t!(lang, "traffic.kv.source_transparent").to_string(),
    };
    let mut rows = vec![(
        t!(lang, "traffic.kv.dest_ip").to_string(),
        if let Some(ip) = c.dest_ip.as_deref() {
            ip.to_string()
        } else if grp.ip_known {
            grp.group_addr.clone()
        } else {
            t!(lang, "traffic.kv.dest_ip_unknown").to_string()
        },
    )];
    if c.dest_ip.is_none()
        && let Some(ref_ip) = c.dns_reference_ip.as_deref()
    {
        rows.push((
            t!(lang, "traffic.kv.dns_ref_ip").to_string(),
            format!("{ref_ip} ({})", t!(lang, "traffic.kv.dns_ref_note")),
        ));
    }
    rows.extend([
        (
            t!(lang, "traffic.kv.dest_port").to_string(),
            grp.dest_port.to_string(),
        ),
        (t!(lang, "traffic.kv.domains_sni").to_string(), domains_str),
        (
            t!(lang, "traffic.kv.protocol_detect").to_string(),
            super::super::i18n::format_protocol_reason(lang, &c.protocol_reason),
        ),
        (t!(lang, "traffic.kv.source_process").to_string(), proc_str),
        (
            t!(lang, "traffic.kv.egress_route").to_string(),
            c.route.as_str().to_string(),
        ),
        (
            t!(lang, "traffic.kv.capture_source").to_string(),
            source_str,
        ),
        (
            t!(lang, "traffic.kv.sent_traffic").to_string(),
            format!("{} ({} bytes)", format_byte_size(sent_total), sent_total),
        ),
        (
            t!(lang, "traffic.kv.recv_traffic").to_string(),
            format!("{} ({} bytes)", format_byte_size(recv_total), recv_total),
        ),
    ]);
    if let Some(sc) = sel_conn {
        rows.push((
            t!(lang, "traffic.kv.started_time").to_string(),
            format!(
                "{} · {}",
                fmt_time_ms(sc.started_at_ms),
                fmt_duration(sc.duration_ms(now_ms))
            ),
        ));
        if let Some(err) = sc.error.as_deref() {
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
    } else {
        rows.push((
            t!(lang, "traffic.kv.connections").to_string(),
            if grp.error_count > 0 {
                format!(
                    "{} {} / {} {} / {} {}",
                    grp.active_count,
                    t!(lang, "traffic.kv.stat_active"),
                    grp.error_count,
                    t!(lang, "traffic.kv.stat_failed"),
                    grp.total_count,
                    t!(lang, "traffic.kv.stat_total")
                )
            } else {
                format!(
                    "{} {} / {} {}",
                    grp.active_count,
                    t!(lang, "traffic.kv.stat_active"),
                    grp.total_count,
                    t!(lang, "traffic.kv.stat_total")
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
                t!(lang, "traffic.kv.latest_error").to_string(),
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
            t!(lang, "traffic.kv.tls_version").to_string(),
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
            t!(lang, "traffic.kv.alpn").to_string(),
            tls.negotiated_alpn
                .clone()
                .unwrap_or_else(|| "—".to_string()),
        ),
        (
            t!(lang, "traffic.kv.cipher_suite").to_string(),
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
            t!(lang, "traffic.kv.cert_cn").to_string(),
            cert.subject_cn.clone(),
        ));
        tls_rows.push((
            t!(lang, "traffic.kv.issuer").to_string(),
            cert.issuer.clone(),
        ));
        if !cert.sans.is_empty() {
            tls_rows.push(("SAN".to_string(), cert.sans.join(", ")));
        }
        tls_rows.push((
            t!(lang, "traffic.kv.validity").to_string(),
            format!("{} ~ {}", cert.not_before, cert.not_after),
        ));
        tls_rows.push(("SHA-256".to_string(), cert.sha256_fingerprint.clone()));
    } else {
        tls_rows.push((
            t!(lang, "traffic.kv.cert_note_label").to_string(),
            t!(lang, "traffic.kv.cert_tls13_note").to_string(),
        ));
    }
    tls_rows
}
