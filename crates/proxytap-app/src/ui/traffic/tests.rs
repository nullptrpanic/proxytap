use std::collections::HashSet;
use std::sync::Arc;

use proxytap_traffic::{
    HeaderRewriteRecord, HttpExchangeMeta, HttpExchangeSnapshot, HttpKind, TrafficRewriteOp,
    TrafficRoute, TrafficSource,
};
use proxytap_tray::AppLanguage;

use super::kv_panel::{diagnose_traffic_error, match_header_rewrite_annotations};
use super::{
    HttpConnFilter, ResolvedHttpSelection, ensure_zip_extension, resolve_http_selection,
    scroll_offset_is_at_latest, table_scroll_is_at_latest,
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
fn empty_table_is_always_at_latest_even_with_stale_scroll_offsets() {
    // Regression: clearing a scrolled DataTable leaves stale offset/max_offset in gpui
    // because uniform_list is skipped on 0 rows; polling must not freeze live updates.
    assert!(table_scroll_is_at_latest(0, 500.0, 1000.0, true));
    assert!(table_scroll_is_at_latest(0, 0.0, 1000.0, false));
    assert!(!table_scroll_is_at_latest(10, 500.0, 1000.0, true));
    assert!(!table_scroll_is_at_latest(10, 0.0, 1000.0, false));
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
    let zh_down = diagnose_traffic_error(
        "downstream TLS handshake failed for chatgpt.com: tls handshake eof",
        AppLanguage::Zh,
    )
    .expect("downstream TLS error must produce Chinese hint");
    assert!(zh_down.contains("NODE_USE_SYSTEM_CA"));

    let en_up = diagnose_traffic_error(
        "upstream TLS handshake failed for example.com: invalid peer certificate",
        AppLanguage::En,
    )
    .expect("upstream TLS error must produce English hint");
    assert!(en_up.contains("Upstream TLS handshake failed"));

    let ss = diagnose_traffic_error(
        "shadowsocks connect to example.com:443 failed: connection refused",
        AppLanguage::Zh,
    )
    .expect("Shadowsocks failure must produce hint");
    assert!(ss.contains("Shadowsocks"));

    let dns = diagnose_traffic_error(
        "failed to resolve upstream HTTP proxy proxy.local:8080",
        AppLanguage::Zh,
    )
    .expect("upstream proxy / DNS error must produce hint");
    assert!(!dns.is_empty());

    let pure_dns = diagnose_traffic_error(
            "direct connect to nope.invalid:443 failed: failed to lookup address information: nodename nor servname provided",
            AppLanguage::Zh,
        )
        .expect("DNS lookup failure must produce DNS hint");
    assert!(pure_dns.contains("DNS"));

    let refused = diagnose_traffic_error(
        "direct connect to 127.0.0.1:9999 failed: Connection refused (os error 61)",
        AppLanguage::Zh,
    )
    .expect("connection refused must produce hint");
    assert!(refused.contains("拒绝"));

    let timeout = diagnose_traffic_error(
        "upstream HTTP/2 handshake failed: timed out",
        AppLanguage::Zh,
    )
    .expect("upstream HTTP/2 error must produce hint");
    assert!(timeout.contains("HTTP"));

    let reset = diagnose_traffic_error("connection reset by peer", AppLanguage::Zh)
        .expect("connection reset must produce hint");
    assert!(reset.contains("重置"));

    let body = diagnose_traffic_error("response body error: unexpected EOF", AppLanguage::Zh)
        .expect("response body error must produce hint");
    assert!(body.contains("响应体"));

    assert!(diagnose_traffic_error("plain tcp reset", AppLanguage::En).is_none());
}

fn exchange(id: u64) -> HttpExchangeSnapshot {
    let meta = HttpExchangeMeta {
        id,
        conn_id: 1,
        stream_id: None,
        kind: HttpKind::Http,
        method: "GET".to_string(),
        scheme: "https".to_string(),
        host: "example.com".to_string(),
        port: 443,
        path: format!("/item/{id}"),
        protocol: "HTTP/2".to_string(),
        status: Some(200),
        status_text: "OK".to_string(),
        active: false,
        incomplete: false,
        started_at_ms: 1000 + id as i64,
        ttfb_ms: Some(12),
        ended_at_ms: Some(1020 + id as i64),
        req_bytes: 0,
        resp_bytes: 128,
        content_type: Some("application/json".to_string()),
        content_encoding: None,
        route: TrafficRoute::Direct,
        source: TrafficSource::SystemProxy,
        process: None,
        blocked: false,
        error: None,
    };
    HttpExchangeSnapshot {
        meta,
        request_headers: Vec::new(),
        request_body: Vec::new(),
        request_body_truncated: false,
        request_content_encoding: None,
        request_decompressed: false,
        response_headers: Vec::new(),
        response_body: Vec::new(),
        response_body_truncated: false,
        headers_truncated: false,
        response_decompressed: false,
        resp_wire_bytes: 128,
        sse_events: Vec::new(),
        sse_truncated: false,
        ws_frames: Vec::new(),
        ws_truncated: false,
        rewrite: None,
    }
}

#[test]
fn overview_keeps_block_after_rewrite_details_are_shed() {
    let mut ex = exchange(1);
    ex.status = None;
    ex.status_text.clear();
    ex.blocked = true;
    ex.incomplete = true;
    let blocked = proxytap_i18n::t!(AppLanguage::En, "traffic.status.blocked");
    // RequestStarted carries the decision even if ResponseFinished is in the next batch.
    for active in [false, true] {
        ex.active = active;
        let rows =
            super::http_inspector::http_overview_rows(&ex.meta, Some(&ex), AppLanguage::En, 2000);
        let summary = ex.to_summary();
        assert_eq!(
            rows,
            super::http_inspector::http_overview_rows(&summary.meta, None, AppLanguage::En, 2000)
        );
        assert!(rows.iter().any(|(_, v)| v.contains(blocked)), "{rows:?}");
    }
}

#[test]
fn tcp_error_filter_excludes_successful_domain_in_shared_group() {
    use proxytap_traffic::{TrafficConfig, TrafficEvent, store::TrafficStore};
    let mut store = TrafficStore::new(TrafficConfig::default());
    for (conn_id, host) in [(1, "ok.example"), (2, "failed.example")] {
        store.apply(TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: 1,
            dest_host: host.into(),
            dest_ip: Some("192.0.2.1".into()),
            dest_port: 443,
            route: TrafficRoute::Direct,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        store.apply(TrafficEvent::ConnClosed {
            conn_id,
            ended_at_ms: 2,
            error: (conn_id == 2).then(|| "timeout".into()),
        });
    }
    let groups = store.snapshot(1, true, 0).tcp_groups;
    assert_eq!(groups.len(), 1);
    let filter = |q| {
        super::query::filtered_tcp_groups(
            &groups,
            q,
            super::TcpFilter::Errors,
            None,
            super::TimeSort::Desc,
        )
    };
    assert!(filter("ok.example").is_empty());
    let result = filter("failed.example");
    assert_eq!(result[0].domains, ["failed.example"]);
    assert_eq!((result[0].total_count, result[0].error_count), (1, 1));

    // The selection may still have its pre-DNS group key.
    let selected = super::TcpSelection::Conn {
        group_key: "failed.example:443".into(),
        conn_id: 2,
    };
    let (group, conn) = super::query::selected_tcp(&groups, Some(&selected)).unwrap();
    assert_eq!(group.group_key, "192.0.2.1:443");
    assert_eq!(conn.unwrap().conn_id, 2);
    assert_eq!(groups[0].total_count, 2);
}

#[test]
fn resolve_http_selection_falls_back_to_evicted_summary_instead_of_blank() {
    let full_11 = Arc::new(exchange(11));
    let summaries = [exchange(10).to_summary(), full_11.to_summary()];
    // Empty list -> None.
    assert!(resolve_http_selection(Some(10), None, &[]).is_none());

    // Matching full detail -> Full.
    match resolve_http_selection(Some(11), Some(&full_11), &summaries) {
        Some(ResolvedHttpSelection::Full(ex)) => assert_eq!(ex.id, 11),
        other => panic!("expected Full(11), got {other:?}"),
    }

    // Selected row still in frozen table, but evicted from live ring buffer (detail = None)
    // -> EvictedSummary(10) so the inspector renders cached overview + refresh prompt.
    match resolve_http_selection(Some(10), None, &summaries) {
        Some(ResolvedHttpSelection::EvictedSummary(s)) => assert_eq!(s.id, 10),
        other => panic!("expected EvictedSummary(10), got {other:?}"),
    }
}

#[test]
fn ensure_zip_extension_preserves_zip_and_appends_without_clobbering_dots() {
    use std::path::PathBuf;
    assert_eq!(
        ensure_zip_extension(PathBuf::from("/tmp/capture.zip")),
        PathBuf::from("/tmp/capture.zip")
    );
    assert_eq!(
        ensure_zip_extension(PathBuf::from("/tmp/capture.ZIP")),
        PathBuf::from("/tmp/capture.ZIP")
    );
    assert_eq!(
        ensure_zip_extension(PathBuf::from("/tmp/capture")),
        PathBuf::from("/tmp/capture.zip")
    );
    assert_eq!(
        ensure_zip_extension(PathBuf::from("/tmp/capture.2026-12-05")),
        PathBuf::from("/tmp/capture.2026-12-05.zip")
    );
}
