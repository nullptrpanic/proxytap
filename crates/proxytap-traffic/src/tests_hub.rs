use crate::*;
use std::time::Duration;

#[test]
fn end_to_end_hub_groups_tcp_by_ip_port_and_decodes_http_and_sse() {
    let hub = TrafficHub::new(TrafficConfig::default());
    let rep = hub.reporter();

    let c1 = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id: c1,
        started_at_ms: 1000,
        dest_host: "api.openai.com".into(),
        dest_ip: Some("162.159.140.245".into()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: Some(ProcessInfo {
            pid: Some(42),
            name: "Cursor".into(),
            detail: None,
        }),
    });
    rep.emit(TrafficEvent::ConnBytes {
        conn_id: c1,
        direction: Direction::Outbound,
        bytes: 512,
    });
    rep.emit(TrafficEvent::ConnBytes {
        conn_id: c1,
        direction: Direction::Inbound,
        bytes: 2048,
    });
    rep.emit(TrafficEvent::HttpDirectAction {
        conn_id: c1,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: None,
            method: "GET".into(),
            scheme: "https".into(),
            host: "api.openai.com".into(),
            port: 443,
            path: "/v1/models".into(),
            protocol: "HTTP/1.1".into(),
            headers: vec![("host".into(), "api.openai.com".into())],
            header_bytes: 49,
            timestamp_ms: 1010,
        },
        rewrite: None,
    });
    rep.emit(TrafficEvent::HttpDirectAction {
        conn_id: c1,
        action: HttpAction::ResponseStarted {
            exchange_id: 1,
            status: 200,
            status_text: "OK".into(),
            protocol: "HTTP/1.1".into(),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("content-length".into(), "11".into()),
            ],
            header_bytes: 70,
            kind: HttpKind::Http,
            timestamp_ms: 1050,
        },
        rewrite: None,
    });
    rep.emit(TrafficEvent::HttpDirectAction {
        conn_id: c1,
        action: HttpAction::ResponseBodyChunk {
            exchange_id: 1,
            data: b"{\"ok\":true}".to_vec(),
            wire_bytes: 11,
            sse_events: Vec::new(),
            sse_truncated: false,
        },
        rewrite: None,
    });
    rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
        conn_id: c1,
        action: HttpAction::ResponseFinished {
            exchange_id: 1,
            timestamp_ms: 1055,
            sse_events: Vec::new(),
            sse_truncated: false,
            aborted: false,
            error: None,
        },
        rewrite: None,
    });
    rep.emit_lifecycle(TrafficEvent::ConnClosed {
        conn_id: c1,
        ended_at_ms: 1060,
        error: None,
    });

    let c2 = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id: c2,
        started_at_ms: 1100,
        dest_host: "chatgpt.com".into(),
        dest_ip: Some("162.159.140.245".into()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });

    // Wait briefly for collector thread to drain.
    for _ in 0..40 {
        let snap = hub.snapshot();
        if snap.tcp_groups.len() == 1
            && snap.tcp_groups[0].total_count == 2
            && snap.http_exchanges.len() == 1
            && !snap.http_exchanges[0].active
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let snap = hub.snapshot();
    assert_eq!(snap.tcp_groups.len(), 1);
    assert_eq!(snap.tcp_groups[0].group_key, "162.159.140.245:443");
    assert_eq!(snap.tcp_groups[0].total_count, 2);
    assert_eq!(snap.tcp_groups[0].active_count, 1);
    assert_eq!(snap.http_exchanges.len(), 1);
    let summary = &snap.http_exchanges[0];
    assert_eq!(summary.status, Some(200));
    assert_eq!(
        summary.process.as_ref().map(|p| p.name.as_str()),
        Some("Cursor")
    );
    let detail = hub.http_exchange(summary.id).expect("detail present");
    assert_eq!(detail.response_body, b"{\"ok\":true}");
}

#[test]
fn clear_epoch_drops_queued_pre_clear_events_even_under_channel_saturation() {
    let hub = TrafficHub::new(TrafficConfig {
        channel_capacity: 64,
        ..TrafficConfig::default()
    });
    let rep = hub.reporter();
    for i in 0..500u64 {
        rep.emit(TrafficEvent::ConnOpened {
            conn_id: rep.next_conn_id(),
            started_at_ms: i as i64,
            dest_host: "spam.example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
    }
    // Clear immediately while events are still queued in the channel.
    hub.clear();
    std::thread::sleep(Duration::from_millis(80));
    let snap = hub.snapshot();
    assert_eq!(
        snap.total_tcp_connections, 0,
        "pre-clear queued events must not resurrect after clear()"
    );
}

#[test]
fn lifecycle_finish_and_close_converge_even_when_main_channel_is_saturated() {
    let hub = TrafficHub::new(TrafficConfig {
        channel_capacity: 256,
        ..TrafficConfig::default()
    });
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();

    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms: 1000,
        dest_host: "saturated.example.com".into(),
        dest_ip: Some("1.2.3.4".into()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    rep.emit(TrafficEvent::HttpDirectAction {
        conn_id,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: None,
            method: "GET".into(),
            scheme: "https".into(),
            host: "saturated.example.com".into(),
            port: 443,
            path: "/big".into(),
            protocol: "HTTP/2".into(),
            headers: vec![("host".into(), "saturated.example.com".into())],
            header_bytes: 32,
            timestamp_ms: 1001,
        },
        rewrite: None,
    });

    // Wait until the active exchange is visible in store.
    for _ in 0..40 {
        let snap = hub.snapshot();
        if snap.http_exchanges.len() == 1 && snap.http_exchanges[0].active {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(hub.snapshot().http_exchanges.len(), 1);
    assert!(hub.snapshot().http_exchanges[0].active);

    // Hold `store.write()` to deterministically block the collector thread and saturate the
    // 256-slot main channel, then emit `ResponseStarted`, `ResponseFinished`, and `ConnClosed`
    // via `emit_lifecycle` while the channel is completely full!
    {
        let _block_collector = hub.store.write().unwrap();
        for seq in 0..400u64 {
            rep.emit(TrafficEvent::ConnBytes {
                conn_id,
                direction: Direction::Inbound,
                bytes: 1 + (seq % 16),
            });
        }
        rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseStarted {
                exchange_id: 1,
                status: 200,
                status_text: "OK".into(),
                protocol: "HTTP/2".into(),
                headers: vec![("content-type".into(), "text/plain".into())],
                header_bytes: 24,
                kind: HttpKind::Http,
                timestamp_ms: 1010,
            },
            rewrite: None,
        });
        rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseFinished {
                exchange_id: 1,
                timestamp_ms: 1020,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: false,
                error: None,
            },
            rewrite: None,
        });
        rep.emit_lifecycle(TrafficEvent::ConnClosed {
            conn_id,
            ended_at_ms: 1030,
            error: None,
        });
    }

    // Once the collector resumes, both the exchange and TCP connection MUST converge to
    // finished/closed and flag `incomplete` due to saturation overflow!
    let mut converged = false;
    for _ in 0..50 {
        let snap = hub.snapshot();
        if snap.active_tcp_connections == 0
            && snap.http_exchanges.len() == 1
            && !snap.http_exchanges[0].active
        {
            converged = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let snap = hub.snapshot();
    assert!(
        converged,
        "exchange & connection must converge after channel saturation (snap={snap:?})"
    );
    assert!(snap.dropped_events > 0);
    let detail = hub.http_exchange(snap.http_exchanges[0].id).unwrap();
    assert!(!detail.active);
    assert!(detail.incomplete, "overflowed finish must mark incomplete");
    assert!(detail.response_body_truncated);
    assert_eq!(detail.status, Some(200));
}

#[test]
fn overflow_preserves_response_started_before_finished_and_converges_when_saturated_by_evicted() {
    // A08 + A09 combined regression:
    // 1) `max_http_exchanges = 1`, create 256 evicted exchanges + 1 retained exchange (id 257).
    // 2) Saturate main channel, overflow `ResponseStarted(200)` for exchange 257, then let a
    //    main-channel slot open BEFORE emitting `ResponseFinished` for all 256 evicted + 257.
    // 3) Exchange 257 MUST retain status 200 & headers (no Finish overtaking Start) AND MUST
    //    converge to `active = false, incomplete = true` (never dropped by evicted finishes).
    let hub = TrafficHub::new(TrafficConfig {
        channel_capacity: 256,
        max_http_exchanges: 1,
        ..TrafficConfig::default()
    });
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms: 1000,
        dest_host: "example.com".to_string(),
        dest_ip: Some("1.2.3.4".to_string()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    for eid in 1..=257u64 {
        rep.emit(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::RequestStarted {
                exchange_id: eid,
                stream_id: None,
                method: "GET".to_string(),
                scheme: "https".to_string(),
                host: "example.com".to_string(),
                port: 443,
                path: format!("/r/{eid}"),
                protocol: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                header_bytes: 0,
                timestamp_ms: 1000 + eid as i64,
            },
            rewrite: None,
        });
        // Keep channel from dropping initial RequestStarted events.
        if eid % 64 == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // Wait until exchange 257 is visible in store (and 1..=256 are evicted).
    for _ in 0..80 {
        let snap = hub.snapshot();
        if snap.http_exchanges.len() == 1 && snap.http_exchanges[0].path == "/r/257" {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(hub.snapshot().http_exchanges[0].path, "/r/257");

    // Pause collector via store write lock, saturate main channel, push ResponseStarted(257)
    // into overflow, then push 256 evicted finishes + retained finish(257).
    {
        let _pause = hub.store.write().unwrap();
        for _ in 0..320 {
            rep.emit(TrafficEvent::ConnBytes {
                conn_id,
                direction: Direction::Inbound,
                bytes: 1,
            });
        }
        rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseStarted {
                exchange_id: 257,
                status: 200,
                status_text: "OK".to_string(),
                protocol: "HTTP/1.1".to_string(),
                headers: vec![("x-order-check".to_string(), "ok".to_string())],
                header_bytes: 32,
                kind: HttpKind::Http,
                timestamp_ms: 2000,
            },
            rewrite: None,
        });
        for eid in 1..=257u64 {
            rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseFinished {
                    exchange_id: eid,
                    timestamp_ms: 2100 + eid as i64,
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: false,
                    error: None,
                },
                rewrite: None,
            });
        }
    }

    let mut converged = false;
    for _ in 0..80 {
        let snap = hub.snapshot();
        if snap.http_exchanges.len() == 1 && !snap.http_exchanges[0].active {
            converged = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(converged, "retained exchange 257 must converge to inactive");
    let snap = hub.snapshot();
    let detail = hub.http_exchange(snap.http_exchanges[0].id).unwrap();
    assert_eq!(detail.path, "/r/257");
    assert!(!detail.active);
    assert!(detail.incomplete);
    assert_eq!(
        detail.status,
        Some(200),
        "ResponseFinished must never overtake buffered ResponseStarted"
    );
    assert!(
        detail
            .response_headers
            .iter()
            .any(|(k, v)| k == "x-order-check" && v == "ok")
    );
}

#[test]
fn overflow_rejects_new_try_emit_until_drained_preventing_causality_inversion() {
    let hub = TrafficHub::new(TrafficConfig {
        channel_capacity: 256,
        ..TrafficConfig::default()
    });
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms: 1000,
        dest_host: "order.example.com".to_string(),
        dest_ip: Some("1.2.3.4".to_string()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    for _ in 0..40 {
        if hub.snapshot().total_tcp_connections == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // Pause collector, saturate queue, push `ConnClosed` into `overflow`, then remove one item
    // from `queue` (simulating a concurrent partial drain) while `overflow` is still non-empty.
    // A new `try_emit` (`ConnOpened` / `RequestStarted`) MUST still be rejected rather than
    // jumping into `queue` ahead of `overflow`.
    {
        let _pause = hub.store.write().unwrap();
        for _ in 0..300 {
            let _ = rep.try_emit(TrafficEvent::ConnBytes {
                conn_id,
                direction: Direction::Inbound,
                bytes: 1,
            });
        }
        rep.emit_lifecycle(TrafficEvent::ConnClosed {
            conn_id,
            ended_at_ms: 2000,
            error: None,
        });
        // Even if queue slots free up while overflow is non-empty, `try_emit` must return false.
        {
            let mut st = hub.queue.state.lock().unwrap();
            assert!(!st.overflow.is_empty());
            let _ = st.queue.pop_front();
        }
        let injected_start = rep.try_emit(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::RequestStarted {
                exchange_id: 99,
                stream_id: None,
                method: "GET".to_string(),
                scheme: "https".to_string(),
                host: "order.example.com".to_string(),
                port: 443,
                path: "/must-not-leapfrog".to_string(),
                protocol: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                header_bytes: 0,
                timestamp_ms: 2001,
            },
            rewrite: None,
        });
        assert!(
            !injected_start,
            "try_emit must drop new starts while overflow is non-empty"
        );
    }

    // Once collector resumes, conn_id converges closed and no leapfrogged active exchange exists.
    for _ in 0..50 {
        let snap = hub.snapshot();
        if snap.active_tcp_connections == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let snap = hub.snapshot();
    assert_eq!(snap.active_tcp_connections, 0);
    assert!(snap.http_exchanges.is_empty());
}

#[test]
fn queue_and_overflow_enforce_byte_budget_under_oversized_headers() {
    // Use a tight 64 KiB budget so oversized 1 MiB header events deterministically exercise
    // pre-enqueue header truncation, queue byte backpressure, and overflow header downgrade.
    let hub = TrafficHub::new(TrafficConfig {
        channel_capacity: 512,
        max_total_payload_bytes: 64 * 1024,
        ..TrafficConfig::default()
    });
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms: 1000,
        dest_host: "big-hdr.example.com".to_string(),
        dest_ip: Some("1.2.3.4".to_string()),
        dest_port: 443,
        route: TrafficRoute::Proxy,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    // Seed one small exchange so we can later verify overflow ResponseStarted downgrade.
    rep.emit(TrafficEvent::HttpDirectAction {
        conn_id,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: None,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "big-hdr.example.com".to_string(),
            port: 443,
            path: "/seeded".to_string(),
            protocol: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            header_bytes: 0,
            timestamp_ms: 1001,
        },
        rewrite: None,
    });
    for _ in 0..40 {
        if hub.snapshot().http_exchanges.len() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let one_mib_value = "x".repeat(1024 * 1024);
    {
        let _pause = hub.store.write().unwrap();
        let mut accepted = 0usize;
        for eid in 2..=20u64 {
            if rep.try_emit(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::RequestStarted {
                    exchange_id: eid,
                    stream_id: None,
                    method: "GET".to_string(),
                    scheme: "https".to_string(),
                    host: "big-hdr.example.com".to_string(),
                    port: 443,
                    path: format!("/big/{eid}"),
                    protocol: "HTTP/1.1".to_string(),
                    headers: vec![("x-huge".to_string(), one_mib_value.clone())],
                    header_bytes: one_mib_value.len() as u64,
                    timestamp_ms: 1010 + eid as i64,
                },
                rewrite: None,
            }) {
                accepted += 1;
            }
        }
        // Queue byte budget (64 KiB) must reject events well before 512 slots fill up.
        assert!(
            accepted < 10,
            "byte budget must bound queued oversized events (accepted={accepted})"
        );
        {
            let st = hub.queue.state.lock().unwrap();
            assert!(
                st.queue_bytes <= st.max_queue_bytes,
                "queue_bytes={} exceeded max_queue_bytes={}",
                st.queue_bytes,
                st.max_queue_bytes
            );
        }

        // Emit an oversized ResponseStarted via `emit_lifecycle` — it overflows and exceeds
        // `max_overflow_bytes` (32 KiB), so overflow must downgrade it to minimal headerless
        // metadata while preserving status 200.
        rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseStarted {
                exchange_id: 1,
                status: 200,
                status_text: "OK".to_string(),
                protocol: "HTTP/1.1".to_string(),
                headers: vec![("x-huge-resp".to_string(), one_mib_value.clone())],
                header_bytes: one_mib_value.len() as u64,
                kind: HttpKind::Http,
                timestamp_ms: 2000,
            },
            rewrite: None,
        });
        {
            let st = hub.queue.state.lock().unwrap();
            assert!(
                st.overflow.retained_bytes <= st.overflow.max_overflow_bytes,
                "overflow retained_bytes={} exceeded max_overflow_bytes={}",
                st.overflow.retained_bytes,
                st.overflow.max_overflow_bytes
            );
        }
    }

    let mut saw_status = false;
    for _ in 0..60 {
        let snap = hub.snapshot();
        if snap
            .http_exchanges
            .iter()
            .any(|e| e.path == "/seeded" && e.status == Some(200))
        {
            saw_status = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_status,
        "downgraded overflow ResponseStarted must still deliver status 200"
    );
    let seeded_id = hub
        .snapshot()
        .http_exchanges
        .iter()
        .find(|e| e.path == "/seeded")
        .unwrap()
        .id;
    let detail = hub.http_exchange(seeded_id).unwrap();
    assert_eq!(detail.status, Some(200));
    assert!(
        detail.response_headers.is_empty(),
        "oversized overflow ResponseStarted should have downgraded headers to stay within budget"
    );
}

#[test]
fn live_http_count_tracks_retention_eviction_and_clear() {
    let hub = TrafficHub::new(TrafficConfig {
        max_http_exchanges: 3,
        ..TrafficConfig::default()
    });
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        dest_host: "ring.example.com".to_string(),
        dest_ip: None,
        dest_port: 443,
        started_at_ms: 1000,
        route: TrafficRoute::Direct,
        source: TrafficSource::SystemProxy,
        process: None,
    });
    assert_eq!(hub.live_http_count(), 0);

    for eid in 1..=5u64 {
        rep.emit(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::RequestStarted {
                exchange_id: eid,
                stream_id: None,
                method: "GET".to_string(),
                scheme: "https".to_string(),
                host: "ring.example.com".to_string(),
                port: 443,
                path: format!("/req/{eid}"),
                protocol: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                header_bytes: 0,
                timestamp_ms: 1000 + eid as i64,
            },
            rewrite: None,
        });
        rep.emit(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseFinished {
                exchange_id: eid,
                sse_events: Vec::new(),
                sse_truncated: false,
                error: None,
                aborted: false,
                timestamp_ms: 1010 + eid as i64,
            },
            rewrite: None,
        });
    }

    for _ in 0..60 {
        let snap = hub.snapshot();
        if snap.http_exchanges.iter().any(|e| e.path == "/req/5") {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(hub.live_http_count(), 3);
    assert_eq!(hub.snapshot().http_exchanges.len(), 3);

    hub.clear();
    assert_eq!(hub.live_http_count(), 0);
}
