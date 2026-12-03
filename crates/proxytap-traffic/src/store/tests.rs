use super::*;
use crate::budget::*;
use crate::http_action::HttpAction;
use crate::model::{TrafficEvent, TrafficRoute, TrafficSource};
use crate::sse::SseStreamParser;
use flate2::{Compression, write::GzEncoder};
use std::io::Write;

#[allow(clippy::too_many_arguments)]
fn emit_direct_get(
    store: &mut TrafficStore,
    conn_id: u64,
    exchange_id: u64,
    stream_id: Option<u32>,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    protocol: &str,
    timestamp_ms: i64,
) {
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id,
        action: HttpAction::RequestStarted {
            exchange_id,
            stream_id,
            method: "GET".to_string(),
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
            path: path.to_string(),
            protocol: protocol.to_string(),
            headers: vec![("host".to_string(), host.to_string())],
            header_bytes: 32,
            timestamp_ms,
        },
        rewrite: None,
    });
}

#[test]
fn decompresses_gzip_sse_and_counts_body_bytes_cleanly() {
    let mut store = TrafficStore::new(TrafficConfig::default());
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 1000,
        dest_host: "api.example.com".to_string(),
        dest_ip: Some("1.2.3.4".to_string()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    emit_direct_get(
        &mut store,
        1,
        1,
        None,
        "https",
        "api.example.com",
        443,
        "/stream",
        "HTTP/1.1",
        1001,
    );

    let raw_sse = b"data: hello\n\ndata: world\n\n";
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(raw_sse).unwrap();
    let compressed = gz.finish().unwrap();

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseStarted {
            exchange_id: 1,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/1.1".to_string(),
            headers: vec![
                ("content-type".to_string(), "text/event-stream".to_string()),
                ("content-encoding".to_string(), "gzip".to_string()),
                ("content-length".to_string(), compressed.len().to_string()),
            ],
            header_bytes: 64,
            kind: HttpKind::Sse,
            timestamp_ms: 1040,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 1,
            wire_bytes: compressed.len() as u64,
            data: compressed,
            sse_events: Vec::new(),
            sse_truncated: false,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseFinished {
            exchange_id: 1,
            timestamp_ms: 1050,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: false,
            error: None,
        },
        rewrite: None,
    });

    let snap = store.snapshot(1, true, 0);
    assert_eq!(snap.http_exchanges.len(), 1);
    let ex = store.http_exchange(snap.http_exchanges[0].id).unwrap();
    assert!(ex.response_decompressed);
    assert!(!ex.response_body_truncated);
    assert_eq!(ex.resp_bytes, raw_sse.len() as u64);
    assert_eq!(ex.sse_events.len(), 2);
    assert_eq!(ex.sse_events[0].data, "hello");
    assert_eq!(ex.sse_events[1].data, "world");
}

#[test]
fn decompression_exceeding_max_body_bytes_marks_truncated() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_body_bytes: 1024,
        ..TrafficConfig::default()
    });
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 1000,
        dest_host: "example.com".into(),
        dest_ip: Some("93.184.216.34".into()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    emit_direct_get(
        &mut store,
        1,
        1,
        None,
        "https",
        "example.com",
        443,
        "/big",
        "HTTP/1.1",
        1001,
    );

    let big_plain = vec![b'A'; 4096];
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&big_plain).unwrap();
    let compressed = gz.finish().unwrap();
    assert!(compressed.len() < 1024);

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseStarted {
            exchange_id: 1,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/1.1".to_string(),
            headers: vec![
                ("content-encoding".to_string(), "gzip".to_string()),
                ("content-length".to_string(), compressed.len().to_string()),
            ],
            header_bytes: 48,
            kind: HttpKind::Http,
            timestamp_ms: 1040,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 1,
            wire_bytes: compressed.len() as u64,
            data: compressed,
            sse_events: Vec::new(),
            sse_truncated: false,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseFinished {
            exchange_id: 1,
            timestamp_ms: 1050,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: false,
            error: None,
        },
        rewrite: None,
    });

    let id = store.snapshot(1, true, 0).http_exchanges[0].id;
    let ex = store.http_exchange(id).unwrap();
    assert!(ex.response_decompressed);
    assert_eq!(ex.response_body.len(), 1024);
    assert!(ex.response_body_truncated);
}

#[test]
fn sse_event_and_global_payload_budget_are_strictly_bounded() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_body_bytes: 1024,
        max_total_payload_bytes: 2048,
        ..TrafficConfig::default()
    });
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 1000,
        dest_host: "sse.example.com".into(),
        dest_ip: Some("1.2.3.4".into()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    emit_direct_get(
        &mut store,
        1,
        1,
        None,
        "https",
        "sse.example.com",
        443,
        "/sse",
        "HTTP/1.1",
        1001,
    );

    let mut sse_body = Vec::new();
    for _ in 0..400 {
        sse_body.extend_from_slice(b"data: 0123456789abcdef0123456789abcdef\n");
    }
    sse_body.extend_from_slice(b"\n");

    let mut parser = SseStreamParser::with_max_event_bytes(1024);
    let mut events = parser.feed(&sse_body, 1001, 1045);
    events.extend(parser.finish(1001, 1050));

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseStarted {
            exchange_id: 1,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/1.1".to_string(),
            headers: vec![("content-type".to_string(), "text/event-stream".to_string())],
            header_bytes: 48,
            kind: HttpKind::Sse,
            timestamp_ms: 1040,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 1,
            wire_bytes: sse_body.len() as u64,
            data: sse_body,
            sse_events: events,
            sse_truncated: parser.was_truncated(),
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseFinished {
            exchange_id: 1,
            timestamp_ms: 1050,
            sse_events: Vec::new(),
            sse_truncated: parser.was_truncated(),
            aborted: false,
            error: None,
        },
        rewrite: None,
    });

    let id = store.snapshot(1, true, 0).http_exchanges[0].id;
    let ex = store.http_exchange(id).unwrap();
    assert!(ex.sse_truncated);
    assert_eq!(ex.sse_events.len(), 1);
    assert!(ex.sse_events[0].data.len() <= 1024);
}

#[test]
fn clear_preserves_active_connection_for_subsequent_requests() {
    let mut store = TrafficStore::new(TrafficConfig::default());
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 1000,
        dest_host: "example.com".into(),
        dest_ip: Some("1.2.3.4".into()),
        dest_port: 80,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    emit_direct_get(
        &mut store,
        1,
        1,
        None,
        "http",
        "example.com",
        80,
        "/first",
        "HTTP/1.1",
        1001,
    );
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseStarted {
            exchange_id: 1,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/1.1".to_string(),
            headers: vec![("content-length".to_string(), "3".to_string())],
            header_bytes: 32,
            kind: HttpKind::Http,
            timestamp_ms: 1004,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 1,
            data: b"one".to_vec(),
            wire_bytes: 3,
            sse_events: Vec::new(),
            sse_truncated: false,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseFinished {
            exchange_id: 1,
            timestamp_ms: 1005,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: false,
            error: None,
        },
        rewrite: None,
    });
    assert_eq!(store.snapshot(1, true, 0).http_exchanges.len(), 1);

    // Clear history while keep-alive connection remains open.
    store.clear();
    let after_clear = store.snapshot(2, true, 0);
    assert!(after_clear.tcp_groups.is_empty());
    assert!(after_clear.http_exchanges.is_empty());

    // Second request on the same keep-alive connection must unhide TCP conn & capture cleanly.
    emit_direct_get(
        &mut store,
        1,
        2,
        None,
        "http",
        "example.com",
        80,
        "/second",
        "HTTP/1.1",
        1100,
    );
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseStarted {
            exchange_id: 2,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/1.1".to_string(),
            headers: vec![("content-length".to_string(), "3".to_string())],
            header_bytes: 32,
            kind: HttpKind::Http,
            timestamp_ms: 1105,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 2,
            data: b"two".to_vec(),
            wire_bytes: 3,
            sse_events: Vec::new(),
            sse_truncated: false,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseFinished {
            exchange_id: 2,
            timestamp_ms: 1110,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: false,
            error: None,
        },
        rewrite: None,
    });

    let after_second = store.snapshot(3, true, 0);
    assert_eq!(after_second.tcp_groups.len(), 1);
    assert_eq!(after_second.http_exchanges.len(), 1);
    assert_eq!(after_second.http_exchanges[0].path, "/second");
    let ex = store
        .http_exchange(after_second.http_exchanges[0].id)
        .unwrap();
    assert_eq!(ex.response_body, b"two");
}

#[test]
fn closing_connection_before_response_finalizes_pending_http_exchange() {
    let mut store = TrafficStore::new(TrafficConfig::default());
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 1000,
        dest_host: "example.com".into(),
        dest_ip: Some("1.2.3.4".into()),
        dest_port: 80,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    emit_direct_get(
        &mut store,
        1,
        1,
        None,
        "http",
        "example.com",
        80,
        "/never-replied",
        "HTTP/1.1",
        1001,
    );
    store.apply(TrafficEvent::ConnClosed {
        conn_id: 1,
        ended_at_ms: 1050,
        error: Some("connection reset".into()),
    });

    let snap = store.snapshot(1, true, 0);
    assert_eq!(snap.active_tcp_connections, 0);
    assert_eq!(snap.http_exchanges.len(), 1);
    assert!(!snap.http_exchanges[0].active);
    assert!(snap.http_exchanges[0].incomplete);
    assert_eq!(snap.http_exchanges[0].ended_at_ms, Some(1050));
}

#[test]
fn global_payload_budget_sheds_oldest_bodies_while_keeping_summaries() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_body_bytes: 1024,
        max_total_payload_bytes: 1500,
        ..TrafficConfig::default()
    });
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 1000,
        dest_host: "example.com".into(),
        dest_ip: Some("1.2.3.4".into()),
        dest_port: 80,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    for idx in 0..2u64 {
        let eid = idx + 1;
        emit_direct_get(
            &mut store,
            1,
            eid,
            None,
            "http",
            "example.com",
            80,
            &format!("/item{idx}"),
            "HTTP/1.1",
            1001 + idx as i64 * 10,
        );
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 1,
            action: HttpAction::ResponseStarted {
                exchange_id: eid,
                status: 200,
                status_text: "OK".to_string(),
                protocol: "HTTP/1.1".to_string(),
                headers: vec![("content-length".to_string(), "1000".to_string())],
                header_bytes: 32,
                kind: HttpKind::Http,
                timestamp_ms: 1003 + idx as i64 * 10,
            },
            rewrite: None,
        });
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 1,
            action: HttpAction::ResponseBodyChunk {
                exchange_id: eid,
                data: vec![b'X'; 1000],
                wire_bytes: 1000,
                sse_events: Vec::new(),
                sse_truncated: false,
            },
            rewrite: None,
        });
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 1,
            action: HttpAction::ResponseFinished {
                exchange_id: eid,
                timestamp_ms: 1005 + idx as i64 * 10,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: false,
                error: None,
            },
            rewrite: None,
        });
    }

    let snap = store.snapshot(1, true, 0);
    assert_eq!(snap.http_exchanges.len(), 2);
    // Newest exchange (item1) retains its full 1000-byte body; oldest (item0) was shed to stay <= 1500 B.
    let newest = store.http_exchange(snap.http_exchanges[0].id).unwrap();
    let oldest = store.http_exchange(snap.http_exchanges[1].id).unwrap();
    assert_eq!(newest.response_body.len(), 1000);
    assert!(!newest.response_body_truncated);
    assert!(oldest.response_body.is_empty());
    assert!(oldest.response_body_truncated);
    assert!(store.total_retained_payload_bytes <= 1500);
}

#[test]
fn global_payload_budget_bounds_large_headers_and_rewrite_records() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_total_payload_bytes: 20 * 1024,
        ..TrafficConfig::default()
    });
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 42,
        started_at_ms: 1000,
        dest_host: "hdr.example.com".into(),
        dest_ip: Some("1.2.3.4".into()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    // 16 body-less exchanges each carrying ~8 KiB of headers + ~4 KiB rewrite audit data.
    let big_val = "A".repeat(4096);
    for idx in 1..=16u64 {
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 42,
            action: HttpAction::RequestStarted {
                exchange_id: idx,
                stream_id: None,
                method: "GET".into(),
                scheme: "https".into(),
                host: "hdr.example.com".into(),
                port: 443,
                path: format!("/p/{idx}"),
                protocol: "HTTP/2".into(),
                headers: vec![
                    ("cookie".into(), big_val.clone()),
                    ("x-blob".into(), big_val.clone()),
                ],
                header_bytes: 8192,
                timestamp_ms: 1000 + idx as i64 * 10,
            },
            rewrite: Some(Box::new(HttpRewriteSummary {
                matched_rule_name: Some("Rule".into()),
                request_changes: vec![HeaderRewriteRecord {
                    name: "x-big".into(),
                    op: TrafficRewriteOp::Set,
                    value: Some(big_val.clone()),
                    old_value: None,
                }],
                response_changes: Vec::new(),
                ..Default::default()
            })),
        });
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 42,
            action: HttpAction::ResponseStarted {
                exchange_id: idx,
                status: 200,
                status_text: "OK".into(),
                protocol: "HTTP/2".into(),
                headers: vec![("x-resp-blob".into(), big_val.clone())],
                header_bytes: 4096,
                kind: HttpKind::Http,
                timestamp_ms: 1005 + idx as i64 * 10,
            },
            rewrite: None,
        });
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 42,
            action: HttpAction::ResponseFinished {
                exchange_id: idx,
                timestamp_ms: 1009 + idx as i64 * 10,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: false,
                error: None,
            },
            rewrite: None,
        });
    }

    let snap = store.snapshot(1, true, 0);
    // All 16 lightweight summary rows remain visible.
    assert_eq!(snap.http_exchanges.len(), 16);
    // Global retained bytes (headers + rewrites + bodies) stayed within budget.
    let recomputed: usize = store
        .http_exchanges
        .values()
        .map(exchange_payload_bytes)
        .sum();
    assert_eq!(store.total_retained_payload_bytes, recomputed);
    assert!(
        store.total_retained_payload_bytes <= 20 * 1024,
        "retained bytes {} exceeded 20 KiB budget",
        store.total_retained_payload_bytes
    );

    // Newest exchange retains its headers & rewrite; oldest had headers/rewrite shed.
    let newest = store.http_exchange(snap.http_exchanges[0].id).unwrap();
    let oldest = store.http_exchange(snap.http_exchanges[15].id).unwrap();
    assert!(!newest.request_headers.is_empty());
    assert!(newest.rewrite.is_some());
    assert!(oldest.request_headers.is_empty());
    assert!(oldest.response_headers.is_empty());
    assert!(oldest.rewrite.is_none());

    // Single huge header (> 128 KiB) is capped per-side while remaining valid UTF-8.
    let giant = "Z".repeat(MAX_RETAINED_HEADERS_BYTES_PER_SIDE * 2);
    let (capped, truncated) = cap_retained_headers(
        vec![("cookie".into(), giant)],
        MAX_RETAINED_HEADERS_BYTES_PER_SIDE,
    );
    assert!(truncated);
    assert!(header_pairs_bytes(&capped) <= MAX_RETAINED_HEADERS_BYTES_PER_SIDE);
}

#[test]
fn global_payload_budget_bounds_header_derived_metadata_copies() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_total_payload_bytes: 1024,
        ..TrafficConfig::default()
    });
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 99,
        started_at_ms: 1000,
        dest_host: "meta.example.com".into(),
        dest_ip: Some("1.2.3.4".into()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    let huge_ct = format!("text/plain; pad={}", "X".repeat(64 * 1024));
    let huge_ce = format!("identity, {}", "Y".repeat(64 * 1024));
    for idx in 1..=16u64 {
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 99,
            action: HttpAction::RequestStarted {
                exchange_id: idx,
                stream_id: None,
                method: "GET".into(),
                scheme: "https".into(),
                host: "meta.example.com".into(),
                port: 443,
                path: format!("/m/{idx}"),
                protocol: "HTTP/2".into(),
                headers: vec![("host".into(), "meta.example.com".into())],
                header_bytes: 24,
                timestamp_ms: 1000 + idx as i64 * 10,
            },
            rewrite: None,
        });
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 99,
            action: HttpAction::ResponseStarted {
                exchange_id: idx,
                status: 200,
                status_text: "OK".into(),
                protocol: "HTTP/2".into(),
                headers: vec![
                    ("content-type".into(), huge_ct.clone()),
                    ("content-encoding".into(), huge_ce.clone()),
                ],
                header_bytes: 128 * 1024,
                kind: HttpKind::Http,
                timestamp_ms: 1005 + idx as i64 * 10,
            },
            rewrite: None,
        });
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 99,
            action: HttpAction::ResponseFinished {
                exchange_id: idx,
                timestamp_ms: 1009 + idx as i64 * 10,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: false,
                error: None,
            },
            rewrite: None,
        });
    }

    let total_meta: usize = store.http_exchanges.values().map(meta_header_bytes).sum();
    let recomputed: usize = store
        .http_exchanges
        .values()
        .map(exchange_payload_bytes)
        .sum();
    assert_eq!(store.total_retained_payload_bytes, recomputed);
    assert!(
        store.total_retained_payload_bytes <= 1024,
        "total retained {} exceeded 1024 B budget",
        store.total_retained_payload_bytes
    );
    assert!(
        total_meta <= 1024,
        "retained content_type/content_encoding {} exceeded 1024 B budget",
        total_meta
    );

    let snap = store.snapshot(1, true, 0);
    assert_eq!(snap.http_exchanges.len(), 16);
    let newest = store.http_exchange(snap.http_exchanges[0].id).unwrap();
    let oldest = store.http_exchange(snap.http_exchanges[15].id).unwrap();
    assert!(newest.headers_truncated);
    assert!(oldest.headers_truncated);
    assert!(oldest.content_type.is_none());
    assert!(oldest.content_encoding.is_none());
}

#[test]
fn dns_reference_ip_does_not_overwrite_observed_dest_ip_or_ip_grouping() {
    let mut store = TrafficStore::new(TrafficConfig::default());
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 1000,
        dest_host: "cdn.example.com".into(),
        dest_ip: None,
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    store.apply(TrafficEvent::ConnMetaUpdated {
        conn_id: 1,
        dest_ip: None,
        dns_reference_ip: Some("203.0.113.10".into()),
        dest_host: None,
        route: None,
        process: None,
    });

    let snap = store.snapshot(1, true, 0);
    assert_eq!(snap.tcp_groups.len(), 1);
    let grp = &snap.tcp_groups[0];
    assert!(
        !grp.ip_known,
        "DNS reference IP must not mark observed ip_known"
    );
    assert_eq!(grp.group_addr, "cdn.example.com");
    assert_eq!(grp.connections[0].dest_ip, None);
    assert_eq!(
        grp.connections[0].dns_reference_ip.as_deref(),
        Some("203.0.113.10")
    );
}

#[test]
fn clear_preserves_active_http2_connection_for_next_stream() {
    let mut store = TrafficStore::new(TrafficConfig::default());
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 7,
        started_at_ms: 1000,
        dest_host: "h2.example.com".into(),
        dest_ip: Some("1.2.3.4".into()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    emit_direct_get(
        &mut store,
        7,
        1,
        Some(1),
        "https",
        "www.example.com",
        443,
        "/",
        "HTTP/2",
        1001,
    );
    assert_eq!(store.snapshot(1, true, 0).http_exchanges.len(), 1);

    // Clear while HTTP/2 connection remains open.
    store.clear();
    assert!(store.snapshot(2, true, 0).http_exchanges.is_empty());

    // Stream 3 on the same connection must still attach cleanly and unhide the connection.
    emit_direct_get(
        &mut store,
        7,
        2,
        Some(3),
        "https",
        "www.example.com",
        443,
        "/",
        "HTTP/2",
        1100,
    );

    let snap = store.snapshot(3, true, 0);
    assert_eq!(snap.http_exchanges.len(), 1);
    assert_eq!(snap.http_exchanges[0].host, "www.example.com");
    assert_eq!(snap.http_exchanges[0].stream_id, Some(3));
}

#[test]
fn http_direct_action_merges_request_and_response_rewrite_summaries() {
    let mut store = TrafficStore::new(TrafficConfig::default());
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 99,
        started_at_ms: 500,
        dest_host: "api.example.com".to_string(),
        dest_ip: Some("1.2.3.4".to_string()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 99,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: None,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            path: "/v1/items".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: vec![("x-env".to_string(), "staging".to_string())],
            header_bytes: 32,
            timestamp_ms: 510,
        },
        rewrite: Some(Box::new(HttpRewriteSummary {
            matched_rule_name: Some("Debug Rule".to_string()),
            request_changes: vec![HeaderRewriteRecord {
                name: "x-env".to_string(),
                op: TrafficRewriteOp::Set,
                value: Some("staging".to_string()),
                old_value: Some("prod".to_string()),
            }],
            response_changes: Vec::new(),
            ..Default::default()
        })),
    });

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 99,
        action: HttpAction::ResponseStarted {
            exchange_id: 1,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: vec![("access-control-allow-origin".to_string(), "*".to_string())],
            header_bytes: 40,
            kind: HttpKind::Http,
            timestamp_ms: 560,
        },
        rewrite: Some(Box::new(HttpRewriteSummary {
            matched_rule_name: Some("Debug Rule".to_string()),
            request_changes: Vec::new(),
            response_changes: vec![
                HeaderRewriteRecord {
                    name: "access-control-allow-origin".to_string(),
                    op: TrafficRewriteOp::Set,
                    value: Some("*".to_string()),
                    old_value: None,
                },
                HeaderRewriteRecord {
                    name: "content-security-policy".to_string(),
                    op: TrafficRewriteOp::Remove,
                    value: None,
                    old_value: Some("default-src 'self'".to_string()),
                },
            ],
            ..Default::default()
        })),
    });

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 99,
        action: HttpAction::ResponseFinished {
            exchange_id: 1,
            timestamp_ms: 570,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: false,
            error: None,
        },
        rewrite: None,
    });

    let snap = store.snapshot(1, true, 0);
    assert_eq!(snap.http_exchanges.len(), 1);
    assert_eq!(snap.http_exchanges[0].rewrite_count, 3);
    let full = store
        .http_exchange(snap.http_exchanges[0].id)
        .expect("full exchange");
    let rw = full.rewrite.expect("rewrite summary");
    assert_eq!(rw.matched_rule_name.as_deref(), Some("Debug Rule"));
    assert_eq!(rw.request_changes.len(), 1);
    assert_eq!(rw.response_changes.len(), 2);
    assert_eq!(rw.request_changes[0].old_value.as_deref(), Some("prod"));
}

#[test]
fn repeated_clear_bounds_hidden_active_connections_within_max_tcp_connections() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_tcp_connections: 4,
        ..TrafficConfig::default()
    });

    for round in 0..5u64 {
        for i in 0..3u64 {
            let conn_id = round * 10 + i + 1;
            store.apply(TrafficEvent::ConnOpened {
                conn_id,
                started_at_ms: conn_id as i64 * 10,
                dest_host: "example.com".to_string(),
                dest_ip: Some("1.2.3.4".to_string()),
                dest_port: 443,
                route: TrafficRoute::Proxy,
                source: TrafficSource::SystemProxy,
                process: None,
            });
        }
        assert!(
            store.tcp_conns.len() <= 4,
            "total retained tcp_conns exceeded cap: {}",
            store.tcp_conns.len()
        );
        store.clear();
        assert!(
            store.tcp_conns.len() <= 4,
            "hidden tcp_conns exceeded cap after clear: {}",
            store.tcp_conns.len()
        );
    }
}

#[test]
fn conn_bytes_unhide_removes_from_hidden_order_and_tcp_eviction_finalizes_http() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_tcp_connections: 2,
        max_http_exchanges: 8,
        ..TrafficConfig::default()
    });

    // Open conn 1, clear (moving conn 1 into hidden_tcp_order), then unhide via ConnBytes.
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 100,
        dest_host: "live.example".to_string(),
        dest_ip: Some("1.1.1.1".to_string()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    store.clear();
    store.apply(TrafficEvent::ConnBytes {
        conn_id: 1,
        direction: Direction::Outbound,
        bytes: 64,
    });
    assert!(
        !store.hidden_tcp_order.contains(&1),
        "ConnBytes unhide must remove conn from hidden_tcp_order"
    );

    // Attach an active HTTP exchange to conn 1, then open conn 2 & conn 3 to force eviction
    // of conn 1 (max_tcp_connections = 2).
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: None,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "live.example".to_string(),
            port: 443,
            path: "/stream".to_string(),
            protocol: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            header_bytes: 0,
            timestamp_ms: 110,
        },
        rewrite: None,
    });
    for cid in [2u64, 3u64] {
        store.apply(TrafficEvent::ConnOpened {
            conn_id: cid,
            started_at_ms: cid as i64 * 100,
            dest_host: "other.example".to_string(),
            dest_ip: Some("2.2.2.2".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
    }

    // Conn 1 was evicted -> its active HTTP exchange MUST be finalized as incomplete rather
    // than stranded `active = true` forever.
    assert!(!store.tcp_conns.contains_key(&1));
    let snap = store.snapshot(1, true, 0);
    assert_eq!(snap.http_exchanges.len(), 1);
    assert!(!snap.http_exchanges[0].active);
    assert!(snap.http_exchanges[0].incomplete);
}

#[test]
fn evict_http_if_needed_cleans_direct_exchange_ids_without_leaking() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_tcp_connections: 4,
        max_http_exchanges: 3,
        ..TrafficConfig::default()
    });
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 100,
        dest_host: "h2.example.com".to_string(),
        dest_ip: Some("1.1.1.1".to_string()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    // Open 20 active exchanges on a single long-lived connection without ResponseFinished.
    // `max_http_exchanges = 3` forces 17 HTTP evictions; `direct_exchange_ids` and its
    // reverse index must stay bounded at <= 3 instead of leaking all 20 entries.
    for local_id in 1..=20u64 {
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 1,
            action: HttpAction::RequestStarted {
                exchange_id: local_id,
                stream_id: Some(local_id as u32 * 2 + 1),
                method: "GET".to_string(),
                scheme: "https".to_string(),
                host: "h2.example.com".to_string(),
                port: 443,
                path: format!("/req/{local_id}"),
                protocol: "HTTP/2".to_string(),
                headers: Vec::new(),
                header_bytes: 0,
                timestamp_ms: 100 + local_id as i64,
            },
            rewrite: None,
        });
    }

    assert_eq!(store.http_exchanges.len(), 3);
    assert_eq!(
        store.direct_exchange_ids.len(),
        3,
        "evicted exchanges must be removed from direct_exchange_ids"
    );
    assert_eq!(store.direct_exchange_reverse.len(), 3);
    for retained_local in 18..=20u64 {
        assert!(store.direct_exchange_ids.contains_key(&(1, retained_local)));
    }
    assert!(!store.direct_exchange_ids.contains_key(&(1, 1)));
}

#[test]
fn conn_closed_with_error_marks_active_exchange_as_incomplete_with_error() {
    let mut store = TrafficStore::new(TrafficConfig::default());
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 100,
        dest_host: "stream.example".to_string(),
        dest_ip: Some("1.1.1.1".to_string()),
        dest_port: 80,
        route: TrafficRoute::Direct,
        source: TrafficSource::TransparentProxy,
        process: None,
    });
    emit_direct_get(
        &mut store,
        1,
        1,
        None,
        "http",
        "stream.example",
        80,
        "/events",
        "HTTP/1.1",
        105,
    );
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseStarted {
            exchange_id: 1,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/1.1".to_string(),
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
            header_bytes: 36,
            kind: HttpKind::Http,
            timestamp_ms: 110,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 1,
            data: b"partial".to_vec(),
            wire_bytes: 7,
            sse_events: Vec::new(),
            sse_truncated: false,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::ConnClosed {
        conn_id: 1,
        ended_at_ms: 200,
        error: Some("connection reset by peer".to_string()),
    });

    let snap = store.snapshot(1, true, 0);
    assert_eq!(snap.http_exchanges.len(), 1);
    let ex = &snap.http_exchanges[0];
    assert!(!ex.active);
    assert!(
        ex.incomplete,
        "error-closed active exchange must be marked incomplete"
    );
    assert_eq!(ex.error.as_deref(), Some("connection reset by peer"));
}

#[test]
fn evicted_active_tcp_conn_preserves_route_source_and_process_for_subsequent_http_actions() {
    let mut store = TrafficStore::new(TrafficConfig {
        max_tcp_connections: 2,
        ..TrafficConfig::default()
    });
    let proc_info = ProcessInfo {
        pid: Some(4242),
        name: "curl".to_string(),
        detail: None,
    };
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 1,
        started_at_ms: 100,
        dest_host: "direct.internal".to_string(),
        dest_ip: Some("10.0.0.5".to_string()),
        dest_port: 443,
        route: TrafficRoute::Direct,
        source: TrafficSource::TransparentProxy,
        process: Some(proc_info.clone()),
    });
    // Force eviction of active conn 1 by opening 2 newer active connections.
    for cid in [2u64, 3u64] {
        store.apply(TrafficEvent::ConnOpened {
            conn_id: cid,
            started_at_ms: cid as i64 * 100,
            dest_host: "other.example".to_string(),
            dest_ip: Some("2.2.2.2".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
    }
    assert!(!store.tcp_conns.contains_key(&1));

    // New HTTP exchange arrives on evicted still-active conn 1 -> MUST keep Direct/Transparent/curl!
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 1,
        action: HttpAction::RequestStarted {
            exchange_id: 99,
            stream_id: Some(3),
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "direct.internal".to_string(),
            port: 443,
            path: "/after-evict".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: Vec::new(),
            header_bytes: 0,
            timestamp_ms: 400,
        },
        rewrite: None,
    });

    let snap = store.snapshot(2, true, 0);
    let ex = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/after-evict")
        .expect("exchange recorded");
    assert_eq!(ex.route, TrafficRoute::Direct);
    assert_eq!(ex.source, TrafficSource::TransparentProxy);
    assert_eq!(ex.process, Some(proc_info));

    // Closing evicted conn 1 removes tombstone and finalizes the active exchange with error.
    store.apply(TrafficEvent::ConnClosed {
        conn_id: 1,
        ended_at_ms: 500,
        error: Some("upstream closed".to_string()),
    });
    assert!(!store.evicted_conn_meta.contains_key(&1));
    let snap2 = store.snapshot(3, true, 0);
    let ex2 = snap2
        .http_exchanges
        .iter()
        .find(|e| e.path == "/after-evict")
        .unwrap();
    assert!(!ex2.active);
    assert!(ex2.incomplete);
    assert_eq!(ex2.error.as_deref(), Some("upstream closed"));
}

#[test]
fn decompresses_zstd_request_and_response_bodies_and_tracks_json_rewrite_and_block_summaries() {
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    let mut store = TrafficStore::new(TrafficConfig::default());
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 7,
        started_at_ms: 100,
        dest_host: "api.baidu.com".to_string(),
        dest_ip: None,
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    let req_plain = br#"{"user":"alice","age":18}"#;
    let resp_plain = br#"{"location":["shanghai","beijing"],"ok":true}"#;
    let req_zstd = compress_to_vec(&req_plain[..], CompressionLevel::Fastest);
    let resp_zstd = compress_to_vec(&resp_plain[..], CompressionLevel::Fastest);

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 7,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: Some(1),
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "api.baidu.com".to_string(),
            port: 443,
            path: "/v1/profile".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("content-encoding".to_string(), "zstd".to_string()),
            ],
            header_bytes: 64,
            timestamp_ms: 110,
        },
        rewrite: Some(Box::new(HttpRewriteSummary {
            matched_rule_name: Some("Baidu API".to_string()),
            matched_rule_url: Some("https://api.baidu.com/v1/*".to_string()),
            request_body_changes: vec![JsonBodyRewriteRecord {
                path: "age".to_string(),
                op: JsonBodyRewriteOp::Edit,
                status: JsonBodyRewriteStatus::Rejected,
                value_type: Some("number".to_string()),
                old_value: Some("18".to_string()),
                new_value: Some("abc".to_string()),
                reason: Some("type_mismatch".to_string()),
            }],
            ..Default::default()
        })),
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 7,
        action: HttpAction::RequestBodyChunk {
            exchange_id: 1,
            data: req_zstd.clone(),
            wire_bytes: req_zstd.len() as u64,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 7,
        action: HttpAction::RequestFinished { exchange_id: 1 },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 7,
        action: HttpAction::ResponseStarted {
            exchange_id: 1,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("content-encoding".to_string(), "zstd".to_string()),
            ],
            header_bytes: 64,
            kind: HttpKind::Http,
            timestamp_ms: 140,
        },
        rewrite: Some(Box::new(HttpRewriteSummary {
            matched_rule_name: Some("Baidu API".to_string()),
            matched_rule_url: Some("https://api.baidu.com/v1/*".to_string()),
            response_body_changes: vec![JsonBodyRewriteRecord {
                path: "location.[0]".to_string(),
                op: JsonBodyRewriteOp::Edit,
                status: JsonBodyRewriteStatus::Applied,
                value_type: Some("string".to_string()),
                old_value: Some("\"beijing\"".to_string()),
                new_value: Some("\"shanghai\"".to_string()),
                reason: None,
            }],
            ..Default::default()
        })),
    });
    // Request body is decompressed cleanly on RequestFinished!
    let mid = store.http_exchange(1).expect("exchange exists");
    assert!(mid.request_decompressed);
    assert_eq!(mid.request_body, req_plain);
    assert_eq!(mid.request_content_encoding.as_deref(), Some("zstd"));
    // cURL export omits Content-Encoding once request_body was decompressed.
    let curl = mid.to_curl();
    assert!(!curl.to_ascii_lowercase().contains("content-encoding"));
    assert!(curl.contains(r#"--data-raw '{"user":"alice","age":18}'"#));

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 7,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 1,
            data: resp_zstd.clone(),
            wire_bytes: resp_zstd.len() as u64,
            sse_events: Vec::new(),
            sse_truncated: false,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 7,
        action: HttpAction::ResponseFinished {
            exchange_id: 1,
            timestamp_ms: 160,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: false,
            error: None,
        },
        rewrite: None,
    });

    let done = store.http_exchange(1).expect("finished exchange");
    assert!(done.response_decompressed);
    assert_eq!(done.response_body, resp_plain);
    let summary = done.to_summary();
    assert_eq!(summary.rewrite_count, 1);
    assert!(!summary.blocked);
    assert!(summary.body_rewrite_warning);

    // Blocked request records `blocked: true` cleanly in summary.
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 7,
        action: HttpAction::RequestStarted {
            exchange_id: 2,
            stream_id: Some(3),
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "api.baidu.com".to_string(),
            port: 443,
            path: "/track/ping".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: Vec::new(),
            header_bytes: 32,
            timestamp_ms: 200,
        },
        rewrite: Some(Box::new(HttpRewriteSummary {
            matched_rule_name: Some("Baidu API".to_string()),
            matched_rule_url: Some("*://*.baidu.com/track/*".to_string()),
            blocked: true,
            ..Default::default()
        })),
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 7,
        action: HttpAction::ResponseFinished {
            exchange_id: 2,
            timestamp_ms: 201,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: true,
            error: None,
        },
        rewrite: None,
    });
    let blocked_sum = store.http_exchange(2).unwrap().to_summary();
    assert!(blocked_sum.blocked);
    assert!(!blocked_sum.has_network_error());
    assert!(!blocked_sum.has_error());
    assert_eq!(blocked_sum.rewrite_count, 0);

    // Retained payload accounting matches sum of all exchanges exactly.
    let actual_retained: usize = store
        .http_exchanges
        .values()
        .map(exchange_payload_bytes)
        .sum();
    assert_eq!(store.total_retained_payload_bytes, actual_retained);
}

#[test]
fn full_duplex_request_decompression_multiline_encoding_and_blocked_shedding_resilience() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use std::io::Write;

    let mut store = TrafficStore::new(TrafficConfig {
        max_total_payload_bytes: 1024,
        ..TrafficConfig::default()
    });
    store.apply(TrafficEvent::ConnOpened {
        conn_id: 9,
        started_at_ms: 10,
        dest_host: "h2.example.com".to_string(),
        dest_ip: None,
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    // 1. Blocked exchange survives stage-2 payload/rewrite shedding under tight budget.
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: Some(1),
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "h2.example.com".to_string(),
            port: 443,
            path: "/ads".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: vec![("x-pad".to_string(), "a".repeat(200))],
            header_bytes: 220,
            timestamp_ms: 20,
        },
        rewrite: Some(Box::new(HttpRewriteSummary {
            matched_rule_name: Some("Block Ads".to_string()),
            matched_rule_url: Some("*://h2.example.com/ads".to_string()),
            blocked: true,
            ..Default::default()
        })),
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::ResponseFinished {
            exchange_id: 1,
            timestamp_ms: 21,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: true,
            error: None,
        },
        rewrite: None,
    });

    // 2. Full-duplex H2 upload: two zstd frames with ResponseStarted arriving in between,
    //    AND multi-line stacked Content-Encoding (`gzip` + `zstd`) on response.
    let frame1 = compress_to_vec(&br#"{"chunk":1,"#[..], CompressionLevel::Fastest);
    let frame2 = compress_to_vec(&br#""chunk2":2}"#[..], CompressionLevel::Fastest);
    let resp_plain = br#"{"status":"ok"}"#;
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(resp_plain).unwrap();
    let resp_gz = gz.finish().unwrap();
    let resp_stacked = compress_to_vec(resp_gz.as_slice(), CompressionLevel::Fastest);

    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::RequestStarted {
            exchange_id: 2,
            stream_id: Some(3),
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "h2.example.com".to_string(),
            port: 443,
            path: "/upload".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: vec![("content-encoding".to_string(), "zstd".to_string())],
            header_bytes: 64,
            timestamp_ms: 30,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::RequestBodyChunk {
            exchange_id: 2,
            data: frame1.clone(),
            wire_bytes: frame1.len() as u64,
        },
        rewrite: None,
    });
    // Server sends ResponseStarted BEFORE frame2 arrives!
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::ResponseStarted {
            exchange_id: 2,
            status: 200,
            status_text: "OK".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: vec![
                ("content-encoding".to_string(), "gzip".to_string()),
                ("content-encoding".to_string(), "zstd".to_string()),
                ("x-large".to_string(), "b".repeat(800)),
            ],
            header_bytes: 860,
            kind: HttpKind::Http,
            timestamp_ms: 35,
        },
        rewrite: None,
    });
    assert!(
        !store.http_exchange(2).unwrap().request_decompressed,
        "ResponseStarted must not prematurely decompress in-flight request body"
    );
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::RequestBodyChunk {
            exchange_id: 2,
            data: frame2.clone(),
            wire_bytes: frame2.len() as u64,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::RequestFinished { exchange_id: 2 },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 2,
            data: resp_stacked.clone(),
            wire_bytes: resp_stacked.len() as u64,
            sse_events: Vec::new(),
            sse_truncated: false,
        },
        rewrite: None,
    });
    store.apply(TrafficEvent::HttpDirectAction {
        conn_id: 9,
        action: HttpAction::ResponseFinished {
            exchange_id: 2,
            timestamp_ms: 45,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: false,
            error: None,
        },
        rewrite: None,
    });

    // Exchange 1 had its rewrite shed under the 1024-byte budget, yet `blocked` persists!
    let ex1 = store.http_exchange(1).unwrap();
    assert!(ex1.rewrite.is_none(), "expected stage-2 shedding on ex1");
    assert!(
        ex1.to_summary().blocked,
        "blocked flag must survive rewrite shedding"
    );
    assert!(!ex1.to_summary().has_network_error());

    // Exchange 2 decompressed BOTH full-duplex multi-frame zstd request AND multi-line gzip,zstd response!
    let ex2 = store.http_exchange(2).unwrap();
    assert!(ex2.request_decompressed);
    assert_eq!(ex2.request_body, br#"{"chunk":1,"chunk2":2}"#);
    assert!(ex2.response_decompressed);
    assert_eq!(ex2.response_body, resp_plain);
    assert_eq!(ex2.content_encoding.as_deref(), Some("gzip, zstd"));

    let actual_retained: usize = store
        .http_exchanges
        .values()
        .map(exchange_payload_bytes)
        .sum();
    assert_eq!(store.total_retained_payload_bytes, actual_retained);
}
