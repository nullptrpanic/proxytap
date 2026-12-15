use super::body_rewrite::BodyRewriteResult;
use super::exchange::{Exchange, RequestTarget};
use super::http_relay::*;
use super::runtime::*;
use super::telemetry_body::*;
use super::ws_bridge::*;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::header::HeaderValue;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp};
use proxytap_traffic::{TrafficEvent, TrafficRewriteOp, now_unix_ms};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use proxytap_mitm::HeaderRewriteTarget;

fn make_op(op: HeaderRewriteOp, name: &str, value: &str) -> HeaderRewriteAction {
    HeaderRewriteAction {
        id: "t".to_string(),
        enabled: true,
        target: HeaderRewriteTarget::Request,
        op,
        name: name.to_string(),
        value: value.to_string(),
    }
}

#[test]
fn apply_header_rewrites_handles_set_replace_append_remove_and_case_sensitivity() {
    let mut headers = HeaderMap::new();
    headers.insert("x-env", HeaderValue::from_static("prod"));
    headers.insert("x-lgw-os-type", HeaderValue::from_static("2"));
    headers.append("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
    headers.insert("x-fingerprint", HeaderValue::from_static("abc123"));

    let ops = vec![
        make_op(HeaderRewriteOp::Set, "X-Env", "Staging-Canary"),
        make_op(HeaderRewriteOp::Set, "X-New", "FreshValue"),
        // Replace modifies existing header (case-insensitive) and leaves absent header alone.
        make_op(HeaderRewriteOp::Replace, "X-LGW-OS-TYPE", "0"),
        make_op(HeaderRewriteOp::Replace, "X-Absent-Only", "should-not-add"),
        make_op(HeaderRewriteOp::Append, "X-Forwarded-For", "10.0.0.88"),
        make_op(HeaderRewriteOp::Remove, "X-FINGERPRINT", ""),
        // Removing a header that does not exist should not record a noisy DEL change.
        make_op(HeaderRewriteOp::Remove, "X-Not-Present", ""),
    ];

    let changes = apply_header_rewrites(&mut headers, &ops, false, None);
    assert_eq!(headers.get("x-env").unwrap(), "Staging-Canary");
    assert_eq!(headers.get("x-new").unwrap(), "FreshValue");
    assert_eq!(headers.get("x-lgw-os-type").unwrap(), "0");
    assert!(!headers.contains_key("x-absent-only"));
    let xff: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(xff, vec!["1.1.1.1", "10.0.0.88"]);
    assert!(!headers.contains_key("x-fingerprint"));

    assert_eq!(changes.len(), 5);
    assert_eq!(changes[0].op, TrafficRewriteOp::Set);
    assert_eq!(changes[0].old_value.as_deref(), Some("prod"));
    assert_eq!(changes[0].value.as_deref(), Some("Staging-Canary"));

    assert_eq!(changes[1].op, TrafficRewriteOp::Set);
    assert_eq!(changes[1].old_value, None);

    assert_eq!(changes[2].op, TrafficRewriteOp::Replace);
    assert_eq!(changes[2].old_value.as_deref(), Some("2"));
    assert_eq!(changes[2].value.as_deref(), Some("0"));

    assert_eq!(changes[3].op, TrafficRewriteOp::Append);
    assert_eq!(changes[3].value.as_deref(), Some("10.0.0.88"));

    assert_eq!(changes[4].op, TrafficRewriteOp::Remove);
    assert_eq!(changes[4].old_value.as_deref(), Some("abc123"));
    assert_eq!(changes[4].value, None);
}

#[tokio::test]
async fn peek_for_http_buffers_http2_server_settings_preface_without_bailing_to_raw() {
    // Exact 40-byte HTTP/2 server SETTINGS + WINDOW_UPDATE preface sent by Tengine
    // immediately after TLS handshake before receiving client's `PRI * HTTP/2.0`.
    let tengine_preface: Vec<u8> = vec![
        0x00, 0x00, 0x12, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x80,
        0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x04,
        0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0x00, 0x00,
    ];

    let (mut client_w, mut client_r) = tokio::io::duplex(1024);
    let (mut server_w, mut server_r) = tokio::io::duplex(1024);

    // Server writes its HTTP/2 SETTINGS preface FIRST.
    server_w.write_all(&tengine_preface).await.unwrap();
    // Client sends its HTTP/2 preface slightly later.
    let writer = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        client_w.write_all(HTTP2_PREFACE).await.unwrap();
        client_w
    });

    let outcome = peek_for_http(&mut client_r, &mut server_r, true)
        .await
        .expect("peek_for_http");
    let _client_w = writer.await.unwrap();

    match outcome {
        PlainHttpPeekOutcome::PlainHttp2 {
            client_prefix,
            server_prefix,
        } => {
            assert_eq!(client_prefix, HTTP2_PREFACE);
            assert_eq!(server_prefix, tengine_preface);
        }
        _ => panic!("expected PlainHttp2 when upstream sends HTTP/2 SETTINGS preface first"),
    }

    // Non-HTTP server-speaks-first protocol (SMTP 220) must STILL exit immediately to Raw.
    let (_c_w2, mut c_r2) = tokio::io::duplex(1024);
    let (mut s_w2, mut s_r2) = tokio::io::duplex(1024);
    s_w2.write_all(b"220 smtp.example.com ESMTP\r\n")
        .await
        .unwrap();
    let raw_outcome = peek_for_http(&mut c_r2, &mut s_r2, true)
        .await
        .expect("smtp peek");
    match raw_outcome {
        PlainHttpPeekOutcome::Raw {
            client_prefix,
            server_prefix,
        } => {
            assert!(client_prefix.is_empty());
            assert!(server_prefix.starts_with(b"220 smtp"));
        }
        _ => panic!("non-HTTP server-first banner must fall back to Raw"),
    }
}

#[tokio::test]
async fn serve_http2_mitm_handles_large_24kb_headers_and_upstream_goaway_gracefully() {
    use proxytap_mitm::{MitmCaManager, MitmConfig, MitmRule, MitmRuleAction};

    let tmp = std::env::temp_dir().join(format!(
        "proxytap-h2-large-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let ca = Arc::new(MitmCaManager::new(tmp.clone()));
    let cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "r1".to_string(),
            name: "Lark".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*.larkoffice.com".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: vec![
                make_op(HeaderRewriteOp::Replace, "x-lgw-os-type", "0"),
                make_op(HeaderRewriteOp::Replace, "x-not-present", "nope"),
            ],
        }],
        ..MitmConfig::default()
    };
    let mitm = MitmRuntime::new(ca, cfg, "tok".to_string());

    let (client_side, proxy_client_side) = tokio::io::duplex(256 * 1024);
    let (proxy_upstream_side, server_side) = tokio::io::duplex(256 * 1024);

    let big_cookie = "c=".to_string() + &"a".repeat(24 * 1024);
    let big_csp = "default-src 'self' ".to_string() + &"https://cdn.example.com ".repeat(1100);
    assert!(big_cookie.len() > 24 * 1024);
    assert!(big_csp.len() > 24 * 1024);

    let expected_csp = big_csp.clone();
    let (goaway_tx, goaway_rx) = tokio::sync::oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        let svc = service_fn(move |req: Request<Incoming>| {
            let csp = expected_csp.clone();
            async move {
                let cookie_len = req.headers().get("cookie").map(|v| v.len()).unwrap_or(0);
                let os_type = req
                    .headers()
                    .get("x-lgw-os-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("missing")
                    .to_string();
                let absent_present = req.headers().contains_key("x-not-present");
                let body = format!("cookie={cookie_len};os={os_type};absent={absent_present}");
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header("content-security-policy", csp)
                    .body(Full::new(Bytes::from(body)))
                    .unwrap();
                Ok::<_, std::convert::Infallible>(resp)
            }
        });
        let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .max_header_list_size(MAX_HTTP2_HEADER_LIST_SIZE)
            .serve_connection(TokioIo::new(server_side), svc);
        tokio::pin!(conn);
        let mut goaway_rx = goaway_rx;
        let mut shutdown_sent = false;
        loop {
            tokio::select! {
                res = &mut conn => {
                    let _ = res;
                    break;
                }
                _ = &mut goaway_rx, if !shutdown_sent => {
                    shutdown_sent = true;
                    conn.as_mut().graceful_shutdown();
                }
            }
        }
    });

    let relay_task = tokio::spawn(serve_http2_tunnel_with_rewrites(
        proxy_client_side,
        proxy_upstream_side,
        "https",
        "bytedance.larkoffice.com".to_string(),
        443,
        None,
        Vec::new(),
        false,
        Some(mitm),
        None,
        CancellationToken::new(),
    ));

    let (mut sender, client_conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .max_header_list_size(MAX_HTTP2_HEADER_LIST_SIZE)
        .handshake::<_, Full<Bytes>>(TokioIo::new(client_side))
        .await
        .expect("client h2 handshake");
    let client_conn_task = tokio::spawn(client_conn);

    let req = Request::builder()
        .method("GET")
        .uri("https://bytedance.larkoffice.com/wiki/test")
        .header("cookie", big_cookie.clone())
        .header("x-lgw-os-type", "2")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.expect("large h2 request");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("content-security-policy").unwrap().len(),
        big_csp.len()
    );
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        std::str::from_utf8(&body_bytes).unwrap(),
        format!("cookie={};os=0;absent=false", big_cookie.len())
    );

    // Now trigger upstream GOAWAY WITHOUT dropping `sender`; ProxyTap must propagate
    // graceful shutdown to the downstream client connection while `sender` is still held.
    let _ = goaway_tx.send(());

    let client_res = tokio::time::timeout(std::time::Duration::from_secs(3), client_conn_task)
        .await
        .expect("client h2 conn must receive GOAWAY and close cleanly while sender is alive");
    assert!(client_res.is_ok(), "client conn task panicked");
    drop(sender);

    let relay_res = tokio::time::timeout(std::time::Duration::from_secs(3), relay_task)
        .await
        .expect("relay must finish promptly after upstream GOAWAY")
        .expect("relay join");
    assert!(relay_res.is_ok(), "unexpected relay err: {relay_res:?}");
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), upstream_task).await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn classify_http_prefix_supports_webdav_and_rejects_non_http_protocols() {
    assert_eq!(
        classify_http_prefix(b"PROPFIND /dav/ HTTP/1.1\r\nHost: a\r\n\r\n", false),
        HttpPrefixVerdict::Http1
    );
    assert_eq!(
        classify_http_prefix(b"PROPF", false),
        HttpPrefixVerdict::NeedMore
    );
    // Redis inline command starts with `GET ` but does NOT end with `HTTP/1.x\r\n`.
    assert_eq!(
        classify_http_prefix(b"GET mykey\r\n", false),
        HttpPrefixVerdict::NoMatch
    );
    assert_eq!(
        classify_http_prefix(b"CONNECT a:443 HTTP/1.1\r\n", false),
        HttpPrefixVerdict::NoMatch
    );
}

#[test]
fn strip_hop_by_hop_preserves_protected_end_to_end_headers() {
    let mut h = HeaderMap::new();
    h.insert(
        hyper::header::CONNECTION,
        HeaderValue::from_static("content-length, host, authorization, x-custom-hop"),
    );
    h.insert(
        hyper::header::CONTENT_LENGTH,
        HeaderValue::from_static("42"),
    );
    h.insert(hyper::header::HOST, HeaderValue::from_static("example.com"));
    h.insert(
        hyper::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer secret"),
    );
    h.insert("x-custom-hop", HeaderValue::from_static("drop-me"));

    strip_hop_by_hop_headers_preserving_upgrade(&mut h, false);
    assert_eq!(h.get(hyper::header::CONTENT_LENGTH).unwrap(), "42");
    assert_eq!(h.get(hyper::header::HOST).unwrap(), "example.com");
    assert_eq!(
        h.get(hyper::header::AUTHORIZATION).unwrap(),
        "Bearer secret"
    );
    assert!(!h.contains_key("x-custom-hop"));
    assert!(!h.contains_key(hyper::header::CONNECTION));
}

#[tokio::test]
async fn serve_http1_tunnel_propagates_upstream_connection_close_and_revokes_https_rewrites_on_mitm_off()
 {
    use proxytap_mitm::{MitmCaManager, MitmConfig, MitmRule, MitmRuleAction};

    let tmp = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
    let cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "r1".to_string(),
            name: "All".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: vec![make_op(HeaderRewriteOp::Set, "x-injected", "yes")],
        }],
        ..MitmConfig::default()
    };
    let mitm = MitmRuntime::new(ca, cfg.clone(), "tok".to_string());

    // Case 1: Upstream returns `Connection: close` -> proxy MUST forward `Connection: close`
    // to the downstream client so keep-alive pools do not reuse the dead tunnel and hit 502.
    let (mut client_side, proxy_client_side) = tokio::io::duplex(64 * 1024);
    let (proxy_upstream_side, mut server_side) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let n = server_side.read(&mut buf).await.unwrap();
        let req_text = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(req_text.to_ascii_lowercase().contains("x-injected: yes"));
        server_side
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let _ = server_side.shutdown().await;
    });

    let relay_task = tokio::spawn(serve_http1_tunnel_with_rewrites(
        proxy_client_side,
        proxy_upstream_side,
        "https",
        "example.com".to_string(),
        443,
        None,
        Vec::new(),
        false,
        Some(Arc::clone(&mitm)),
        None,
        None,
        CancellationToken::new(),
    ));

    client_side
        .write_all(b"GET /one HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp_bytes = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client_side.read_to_end(&mut resp_bytes),
    )
    .await
    .expect("client must see EOF after upstream Connection: close")
    .unwrap();
    let resp_str = std::str::from_utf8(&resp_bytes).unwrap();
    assert!(resp_str.contains("200 OK"), "resp={resp_str}");
    assert!(
        resp_str.to_ascii_lowercase().contains("connection: close"),
        "proxy must emit Connection: close when upstream closes: {resp_str}"
    );
    let _ = relay_task.await;
    let _ = server_task.await;

    // Case 2: MITM toggled OFF on an already-open HTTPS tunnel MUST immediately stop
    // applying HTTPS header rewrites and close the connection cleanly.
    let mut disabled_cfg = cfg;
    disabled_cfg.enabled = false;
    mitm.update_config(disabled_cfg);

    let (mut client_side2, proxy_client_side2) = tokio::io::duplex(64 * 1024);
    let (proxy_upstream_side2, mut server_side2) = tokio::io::duplex(64 * 1024);
    let server_task2 = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let n = server_side2.read(&mut buf).await.unwrap();
        let req_text = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(
            !req_text.to_ascii_lowercase().contains("x-injected"),
            "HTTPS header rewrite MUST NOT fire once MITM is disabled: {req_text}"
        );
        server_side2
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    });

    let relay_task2 = tokio::spawn(serve_http1_tunnel_with_rewrites(
        proxy_client_side2,
        proxy_upstream_side2,
        "https",
        "example.com".to_string(),
        443,
        None,
        Vec::new(),
        false,
        Some(Arc::clone(&mitm)),
        None,
        None,
        CancellationToken::new(),
    ));

    client_side2
        .write_all(b"GET /after-off HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp2 = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        client_side2.read_to_end(&mut resp2),
    )
    .await
    .expect("revoked HTTPS tunnel must close after response")
    .unwrap();
    let resp2_str = std::str::from_utf8(&resp2).unwrap();
    assert!(
        resp2_str.to_ascii_lowercase().contains("connection: close"),
        "revoked HTTPS tunnel must signal Connection: close: {resp2_str}"
    );
    let _ = relay_task2.await;
    let _ = server_task2.await;
}

#[tokio::test]
async fn peek_for_http_idle_timeout_falls_back_to_raw_without_closing() {
    let (mut client_end, mut proxy_client) = tokio::io::duplex(1024);
    let (mut proxy_upstream, mut server_end) = tokio::io::duplex(1024);

    let outcome = peek_for_http_with_timeout(
        &mut proxy_client,
        &mut proxy_upstream,
        false,
        Duration::from_millis(40),
    )
    .await
    .expect("idle peek must not error");
    assert!(
        matches!(outcome, PlainHttpPeekOutcome::Raw { ref client_prefix, ref server_prefix } if client_prefix.is_empty() && server_prefix.is_empty()),
        "idle timeout on still-open connection must fall back to Raw, not ClosedEmpty"
    );

    // Connection must remain usable after fallback.
    client_end.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    proxy_client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    server_end.write_all(b"pong").await.unwrap();
    proxy_upstream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
}

#[tokio::test]
async fn bridge_upgraded_streams_reaps_half_closed_socket_even_without_telemetry() {
    let (mut client_end, proxy_client) = tokio::io::duplex(1024);
    let (proxy_upstream, _silent_server) = tokio::io::duplex(1024);

    let bridge = tokio::spawn(bridge_upgraded_streams_with_grace(
        proxy_client,
        proxy_upstream,
        Exchange::default(),
        false,
        CancellationToken::new(),
        Duration::from_millis(60),
        None,
    ));

    // Client half-closes write side while server stays silent: bridge MUST reap promptly.
    client_end.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), bridge)
        .await
        .expect("unrecorded upgraded bridge must reap half-closed socket within grace")
        .unwrap();
}

fn begin_test_exchange(
    version: hyper::Version,
    header_bytes: usize,
) -> (Arc<proxytap_traffic::TrafficHub>, Exchange) {
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig {
        max_total_payload_bytes: 16 * 1024,
        ..Default::default()
    });
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms: now_unix_ms(),
        dest_host: "h2.example.com".to_string(),
        dest_ip: None,
        dest_port: 443,
        route: proxytap_traffic::TrafficRoute::Proxy,
        source: proxytap_traffic::TrafficSource::SystemProxy,
        process: None,
    });
    let (req, ()) = Request::builder()
        .version(version)
        .uri("https://h2.example.com/cancel-me")
        .header("x-test", "a".repeat(header_bytes))
        .body(())
        .unwrap()
        .into_parts();
    let telemetry = (conn_id, rep.clone());
    let (exchange, _) = Exchange::begin(
        Some(&telemetry),
        7,
        &req,
        RequestTarget {
            scheme: "https",
            host: "h2.example.com",
            port: 443,
            path: "/cancel-me".into(),
        },
        &Default::default(),
        Vec::new(),
        BodyRewriteResult::passthrough(empty_status_response(StatusCode::OK).into_body(), None),
    );
    (hub, exchange)
}

async fn finished_exchange(
    hub: &proxytap_traffic::TrafficHub,
) -> proxytap_traffic::HttpExchangeSnapshot {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let [ex] = hub.snapshot().http_exchanges.as_slice()
                && !ex.active
            {
                return hub.http_exchange(ex.id).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("exchange still active after its owner was dropped")
}

#[test]
fn rejected_request_start_has_no_telemetry_to_hand_off() {
    // The retained header fits by itself, but the event plus metadata exceeds the byte budget.
    let (hub, exchange) = begin_test_exchange(hyper::Version::HTTP_11, 16 * 1024 - 64);
    assert_eq!(hub.snapshot().dropped_events, 1);
    assert!(exchange.upgrade_telemetry().is_none());
    exchange.bad_gateway("failed".into());
    assert_eq!(hub.snapshot().dropped_events, 1);
}

#[tokio::test]
async fn cancelled_exchange_finishes_after_recording_is_paused() {
    let (hub, exchange) = begin_test_exchange(hyper::Version::HTTP_2, 0);
    hub.set_recording(false);
    drop(exchange);
    assert!(finished_exchange(&hub).await.incomplete);
}

#[tokio::test]
async fn dropping_upgrade_before_first_poll_finishes_the_exchange() {
    let (hub, mut exchange) = begin_test_exchange(hyper::Version::HTTP_11, 0);
    let (parts, body) = empty_status_response(StatusCode::SWITCHING_PROTOCOLS).into_parts();
    let kind = proxytap_traffic::HttpKind::WebSocket;
    let _ = exchange.response_started(
        &parts,
        kind,
        &Default::default(),
        vec![],
        BodyRewriteResult::passthrough(body, None),
        true,
    );
    let (client, upstream) = tokio::io::duplex(128);
    let bridge = bridge_upgraded_streams_with_grace(
        client,
        upstream,
        exchange,
        true,
        CancellationToken::new(),
        Duration::from_secs(1),
        None,
    );
    drop(bridge);
    let ex = finished_exchange(&hub).await;
    assert_eq!(ex.status, Some(101));
    assert!(ex.incomplete && ex.ws_truncated);
}

#[tokio::test]
async fn empty_response_and_gateway_error_keep_their_own_outcome() {
    let (hub, mut exchange) = begin_test_exchange(hyper::Version::HTTP_2, 0);
    let (parts, body) = empty_status_response(StatusCode::NO_CONTENT).into_parts();
    let kind = proxytap_traffic::HttpKind::Http;
    let stream = exchange.response_started(
        &parts,
        kind,
        &Default::default(),
        vec![],
        BodyRewriteResult::passthrough(body, None),
        true,
    );
    drop(exchange.into_response(stream, kind, &parts.headers, None));
    let ex = finished_exchange(&hub).await;
    assert_eq!(ex.status, Some(204));
    assert!(!ex.incomplete && ex.error.is_none());

    let (hub, exchange) = begin_test_exchange(hyper::Version::HTTP_11, 0);
    exchange.bad_gateway("upstream closed".into());
    let ex = finished_exchange(&hub).await;
    assert_eq!(ex.status, Some(502));
    assert_eq!(ex.error.as_deref(), Some("upstream closed"));
}

#[tokio::test]
async fn serve_http2_mitm_rejects_misdirected_host_or_port_with_421_without_forwarding() {
    use proxytap_mitm::{MitmCaManager, MitmConfig, MitmRule, MitmRuleAction};

    let tmp = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
    let cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "r1".to_string(),
            name: "All".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: Vec::new(),
        }],
        ..MitmConfig::default()
    };
    let mitm = MitmRuntime::new(ca, cfg, "tok".to_string());

    let (client_side, proxy_client_side) = tokio::io::duplex(64 * 1024);
    let (proxy_upstream_side, server_side) = tokio::io::duplex(64 * 1024);
    let seen_paths = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    let seen_srv = Arc::clone(&seen_paths);
    let upstream_task = tokio::spawn(async move {
        let svc = service_fn(move |req: Request<Incoming>| {
            let seen = Arc::clone(&seen_srv);
            async move {
                seen.lock().unwrap().push(req.uri().path().to_string());
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("ok"))))
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server_side), svc)
            .await;
    });

    let relay_task = tokio::spawn(serve_http2_tunnel_with_rewrites(
        proxy_client_side,
        proxy_upstream_side,
        "https",
        "a.example.com".to_string(),
        8443,
        None,
        Vec::new(),
        false,
        Some(mitm),
        None,
        CancellationToken::new(),
    ));

    let (mut sender, client_conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(TokioIo::new(client_side))
        .await
        .unwrap();
    let client_task = tokio::spawn(client_conn);

    // 1. Exact matching host & port -> 200 OK.
    let r_ok = Request::builder()
        .method("GET")
        .uri("https://a.example.com:8443/ok")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        sender.send_request(r_ok).await.unwrap().status(),
        StatusCode::OK
    );

    // 2. Coalesced different sibling domain -> 421 Misdirected Request, never forwarded!
    let r_other_host = Request::builder()
        .method("GET")
        .uri("https://b.example.com:8443/cross-domain")
        .header("authorization", "Bearer secret-cookie")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        sender.send_request(r_other_host).await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 3. Same domain, different port (implicit 443 != 8443) -> 421 Misdirected Request!
    let r_other_port = Request::builder()
        .method("GET")
        .uri("https://a.example.com/wrong-port")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        sender.send_request(r_other_port).await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 4. Conflicting Host header alongside :authority -> 421 Misdirected Request!
    let r_conflict_host = Request::builder()
        .method("GET")
        .uri("https://a.example.com:8443/conflict-host")
        .header("host", "evil.example.com:8443")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        sender.send_request(r_conflict_host).await.unwrap().status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    assert_eq!(*seen_paths.lock().unwrap(), vec!["/ok".to_string()]);

    drop(sender);
    let _ = client_task.await;
    let _ = relay_task.await;
    let _ = upstream_task.await;
}

#[tokio::test]
async fn revoking_https_mitm_immediately_stops_plaintext_capture_on_h1_h2_and_inflight_stream() {
    use proxytap_mitm::{MitmCaManager, MitmConfig, MitmRule, MitmRuleAction};
    use tokio::sync::mpsc;

    struct ChannelBody {
        rx: mpsc::Receiver<Bytes>,
    }
    impl Body for ChannelBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(b)) => Poll::Ready(Some(Ok(Frame::data(b)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
    let cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "r1".to_string(),
            name: "All".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: Vec::new(),
        }],
        ..MitmConfig::default()
    };
    let mitm = MitmRuntime::new(ca, cfg, "tok".to_string());

    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms: now_unix_ms(),
        dest_host: "secret.example.com".to_string(),
        dest_ip: None,
        dest_port: 443,
        route: proxytap_traffic::TrafficRoute::Proxy,
        source: proxytap_traffic::TrafficSource::SystemProxy,
        process: None,
    });

    let (client_side, proxy_client_side) = tokio::io::duplex(64 * 1024);
    let (proxy_upstream_side, server_side) = tokio::io::duplex(64 * 1024);

    let (chunk_tx, chunk_rx) = mpsc::channel::<Bytes>(4);
    let chunk_rx = Arc::new(tokio::sync::Mutex::new(Some(chunk_rx)));
    let upstream_task = tokio::spawn(async move {
        let svc = service_fn(move |req: Request<Incoming>| {
            let chunk_rx = Arc::clone(&chunk_rx);
            async move {
                if req.uri().path() == "/stream" {
                    let rx = chunk_rx.lock().await.take().unwrap();
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .body(ChannelBody { rx }.boxed())
                        .unwrap();
                    return Ok::<_, std::convert::Infallible>(resp);
                }
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .body(
                        Full::new(Bytes::from("post-revoke-server-secret"))
                            .map_err(|never| match never {})
                            .boxed(),
                    )
                    .unwrap();
                Ok::<_, std::convert::Infallible>(resp)
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server_side), svc)
            .await;
    });

    let relay_task = tokio::spawn(serve_http2_tunnel_with_rewrites(
        proxy_client_side,
        proxy_upstream_side,
        "https",
        "secret.example.com".to_string(),
        443,
        None,
        Vec::new(),
        false,
        Some(Arc::clone(&mitm)),
        Some((conn_id, rep.clone())),
        CancellationToken::new(),
    ));

    let (mut sender, client_conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(TokioIo::new(client_side))
        .await
        .unwrap();
    let client_task = tokio::spawn(client_conn);

    // 1. Start a streaming HTTPS/2 response while MITM is authorized.
    let r_stream = Request::builder()
        .method("GET")
        .uri("https://secret.example.com/stream")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut resp_stream = sender.send_request(r_stream).await.unwrap();
    assert_eq!(resp_stream.status(), StatusCode::OK);

    // Chunk 1 arrives while authorized -> captured.
    chunk_tx
        .send(Bytes::from_static(b"BEFORE-REVOKE-"))
        .await
        .unwrap();
    let f1 = resp_stream.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(f1.into_data().unwrap().as_ref(), b"BEFORE-REVOKE-");

    // Revoke HTTPS decryption trust mid-stream!
    mitm.set_ca_trusted(false);

    // Chunk 2 arrives AFTER revocation -> forwarded to client, MUST NOT be captured in TrafficHub!
    chunk_tx
        .send(Bytes::from_static(b"SECRET-AFTER-REVOKE"))
        .await
        .unwrap();
    drop(chunk_tx);
    let f2 = resp_stream.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(f2.into_data().unwrap().as_ref(), b"SECRET-AFTER-REVOKE");
    let _ = resp_stream.body_mut().frame().await;

    // 2. Also test an already-open HTTP/1.1 HTTPS connection after revocation:
    //    next request's headers & body MUST NOT be recorded in TrafficHub.
    let (mut h1_client, h1_proxy_client) = tokio::io::duplex(16 * 1024);
    let (h1_proxy_up, h1_server) = tokio::io::duplex(16 * 1024);
    let h1_srv_task = tokio::spawn(async move {
        let svc = service_fn(|_req: Request<Incoming>| async move {
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                "H1-SECRET-RESP",
            ))))
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(h1_server), svc)
            .await;
    });
    let h1_relay_task = tokio::spawn(serve_http1_tunnel_with_rewrites(
        h1_proxy_client,
        h1_proxy_up,
        "https",
        "secret.example.com".to_string(),
        443,
        None,
        Vec::new(),
        false,
        Some(Arc::clone(&mitm)),
        Some((conn_id, rep.clone())),
        None,
        CancellationToken::new(),
    ));
    h1_client
            .write_all(
                b"GET /after-revoke HTTP/1.1\r\nHost: secret.example.com\r\nAuthorization: Bearer H1-SECRET-TOKEN\r\n\r\n",
            )
            .await
            .unwrap();
    let mut h1_out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), h1_client.read_to_end(&mut h1_out)).await;

    tokio::time::sleep(Duration::from_millis(80)).await;
    let snap = hub.snapshot();
    // Verify ZERO post-revoke exchange and ZERO post-revoke chunk content in TrafficHub!
    assert!(
        !snap
            .http_exchanges
            .iter()
            .any(|e| e.path == "/after-revoke"),
        "post-revoke H1 HTTPS request must not be recorded: {:?}",
        snap.http_exchanges
    );
    let stream_ex = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/stream")
        .expect("pre-revoke stream exchange should exist");
    let stream_detail = hub
        .http_exchange(stream_ex.id)
        .expect("detail for stream exchange");
    let resp_body = String::from_utf8_lossy(&stream_detail.response_body);
    assert!(resp_body.contains("BEFORE-REVOKE-"), "body={resp_body}");
    assert!(
        !resp_body.contains("SECRET-AFTER-REVOKE"),
        "post-revoke chunk must NOT be recorded! body={resp_body}"
    );
    assert!(
        stream_ex.incomplete,
        "revoked stream should be marked incomplete"
    );

    drop(sender);
    let _ = tokio::time::timeout(Duration::from_secs(2), client_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), relay_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), upstream_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), h1_relay_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), h1_srv_task).await;
}

#[tokio::test]
async fn peek_preserves_server_banner_when_client_half_closes_immediately() {
    let (mut client, mut proxy_client) = tokio::io::duplex(4096);
    let (mut proxy_up, mut server) = tokio::io::duplex(4096);

    // Client half-closes its write side before sending any bytes; server speaks first.
    client.shutdown().await.unwrap();
    let server_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        server
            .write_all(b"220 banner.example ESMTP\r\n")
            .await
            .unwrap();
        server.shutdown().await.unwrap();
    });

    let peeked = peek_for_http_with_timeout(
        &mut proxy_client,
        &mut proxy_up,
        false,
        Duration::from_millis(200),
    )
    .await
    .expect("peek must succeed");
    match peeked {
        PlainHttpPeekOutcome::Raw {
            client_prefix,
            server_prefix,
        } => {
            assert!(client_prefix.is_empty());
            if !server_prefix.is_empty() {
                proxy_client.write_all(&server_prefix).await.unwrap();
            }
            let _ = tokio::io::copy_bidirectional(&mut proxy_client, &mut proxy_up).await;
        }
        other => panic!("expected Raw so server banner is preserved, got {other:?}"),
    }
    server_task.await.unwrap();

    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"220 banner.example ESMTP\r\n");
}

#[tokio::test]
async fn long_http1_request_line_over_4kb_is_still_detected_for_rewrites() {
    let (mut client, mut proxy_client) = tokio::io::duplex(32 * 1024);
    let (mut proxy_up, _server) = tokio::io::duplex(4096);

    let long_query = "a".repeat(6000);
    let req = format!("GET /search?q={long_query} HTTP/1.1\r\nHost: example.com\r\n\r\n");
    let writer = tokio::spawn(async move {
        client.write_all(req.as_bytes()).await.unwrap();
    });

    let peeked = peek_for_http_with_timeout(
        &mut proxy_client,
        &mut proxy_up,
        false,
        Duration::from_millis(200),
    )
    .await
    .expect("peek must succeed");
    match peeked {
        PlainHttpPeekOutcome::PlainHttp1 { client_prefix } => {
            assert!(client_prefix.len() > 6000);
        }
        other => panic!("expected PlainHttp1 for 6KB request line, got {other:?}"),
    }
    writer.await.unwrap();
}

#[test]
fn evaluate_tunnel_rewrite_fails_closed_for_https_without_mitm_runtime() {
    let flow = build_host_flow_context("secret.example.com", None, &[], false);
    let (https_auth, https_plan) = evaluate_tunnel_rewrite(None, "https", &flow);
    assert!(
        !https_auth,
        "https tunnel with mitm=None must fail closed (unauthorized)"
    );
    assert!(https_plan.is_empty());

    let (http_auth, http_plan) = evaluate_tunnel_rewrite(None, "http", &flow);
    assert!(http_auth, "plaintext http recording tunnel must pass");
    assert!(http_plan.is_empty());
}

#[tokio::test]
async fn serve_http1_tunnel_delivers_delayed_response_to_half_closed_client() {
    let (mut client_side, proxy_client_side) = tokio::io::duplex(64 * 1024);
    let (proxy_upstream_side, mut server_side) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let n = server_side.read(&mut buf).await.unwrap();
        let req_text = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(req_text.starts_with("GET /delayed HTTP/1.1"));
        // Simulate delayed upstream response arriving AFTER client sent FIN on write half.
        tokio::time::sleep(Duration::from_millis(60)).await;
        server_side
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhalf-closed",
            )
            .await
            .unwrap();
        let _ = server_side.shutdown().await;
    });

    let relay_task = tokio::spawn(serve_http1_tunnel_with_rewrites(
        proxy_client_side,
        proxy_upstream_side,
        "http",
        "example.com".to_string(),
        80,
        None,
        Vec::new(),
        false,
        None,
        None,
        None,
        CancellationToken::new(),
    ));

    client_side
        .write_all(b"GET /delayed HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    // Client half-closes its write side immediately while keeping read half open.
    client_side.shutdown().await.unwrap();

    let mut resp_bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        client_side.read_to_end(&mut resp_bytes),
    )
    .await
    .expect("half-closed client must receive delayed response")
    .unwrap();
    let resp_str = std::str::from_utf8(&resp_bytes).unwrap();
    assert!(
        resp_str.contains("200 OK") && resp_str.ends_with("half-closed"),
        "half-closed client response was truncated: {resp_str}"
    );
    let _ = relay_task.await;
    server_task.await.unwrap();
}

#[tokio::test]
async fn serve_http2_tunnel_captures_plaintext_h2c_without_mitm_runtime() {
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms: now_unix_ms(),
        dest_host: "h2c.example.test".to_string(),
        dest_ip: None,
        dest_port: 8080,
        route: proxytap_traffic::TrafficRoute::Direct,
        source: proxytap_traffic::TrafficSource::SystemProxy,
        process: None,
    });

    let (client_side, proxy_client_side) = tokio::io::duplex(64 * 1024);
    let (proxy_upstream_side, server_side) = tokio::io::duplex(64 * 1024);

    let upstream_task = tokio::spawn(async move {
        let svc = service_fn(|req: Request<Incoming>| async move {
            assert_eq!(req.uri().path(), "/grpc.Health/Check");
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("SERVING"))))
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server_side), svc)
            .await;
    });

    let relay_task = tokio::spawn(serve_http2_tunnel_with_rewrites(
        proxy_client_side,
        proxy_upstream_side,
        "http",
        "h2c.example.test".to_string(),
        8080,
        None,
        Vec::new(),
        false,
        None,
        Some((conn_id, rep.clone())),
        CancellationToken::new(),
    ));

    let (mut sender, client_conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(TokioIo::new(client_side))
        .await
        .expect("h2c client handshake");
    let client_task = tokio::spawn(client_conn);

    let req = Request::builder()
        .method("POST")
        .uri("http://h2c.example.test:8080/grpc.Health/Check")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.expect("send h2c request");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"SERVING");

    drop(sender);
    let _ = client_task.await;
    let _ = relay_task.await;
    let _ = upstream_task.await;

    let mut captured = None;
    for _ in 0..40 {
        let snap = hub.snapshot();
        if let Some(ex) = snap.http_exchanges.first()
            && !ex.active
        {
            captured = Some(ex.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ex = captured.expect("plaintext h2c exchange must be captured in TrafficHub");
    assert_eq!(ex.scheme, "http");
    assert_eq!(ex.protocol, "HTTP/2");
    assert_eq!(ex.path, "/grpc.Health/Check");
    assert_eq!(ex.status, Some(200));
}

#[tokio::test]
async fn url_block_drops_h1_with_zero_bytes_and_isolates_h2_blocked_stream_from_siblings() {
    use proxytap_mitm::{
        MitmCaManager, MitmConfig, MitmRule, MitmRuleAction, UrlRewriteRule, UrlRuleAction,
        UrlScheme,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
    let cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "blk".to_string(),
            name: "Block Track".to_string(),
            enabled: true,
            action: MitmRuleAction::Decrypt,
            url_rules: vec![UrlRewriteRule {
                id: "u1".to_string(),
                enabled: true,
                scheme: UrlScheme::Any,
                host: "api.example.test".to_string(),
                path: "/track/*".to_string(),
                action: UrlRuleAction::Block,
                stop_after_match: false,
                header_rewrites: Vec::new(),
                json_rewrites: Vec::new(),
            }],
            ..Default::default()
        }],
        ..MitmConfig::default()
    };
    let mitm = MitmRuntime::new(ca, cfg, "tok".to_string());

    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let rep = hub.reporter();

    // 1. HTTP/1.1 Block: client gets immediate EOF with 0 response bytes; upstream gets 0 requests.
    let h1_upstream_hits = Arc::new(AtomicUsize::new(0));
    let conn_h1 = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id: conn_h1,
        started_at_ms: now_unix_ms(),
        dest_host: "api.example.test".to_string(),
        dest_ip: None,
        dest_port: 443,
        route: proxytap_traffic::TrafficRoute::Direct,
        source: proxytap_traffic::TrafficSource::SystemProxy,
        process: None,
    });
    let (mut h1_client, h1_proxy_c) = tokio::io::duplex(16 * 1024);
    let (h1_proxy_u, h1_server) = tokio::io::duplex(16 * 1024);
    let hits_for_h1 = Arc::clone(&h1_upstream_hits);
    let h1_srv = tokio::spawn(async move {
        let svc = service_fn(move |_req: Request<Incoming>| {
            let hits = Arc::clone(&hits_for_h1);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("LEAK"))))
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(h1_server), svc)
            .await;
    });
    let h1_relay = tokio::spawn(serve_http1_tunnel_with_rewrites(
        h1_proxy_c,
        h1_proxy_u,
        "https",
        "api.example.test".to_string(),
        443,
        None,
        Vec::new(),
        false,
        Some(Arc::clone(&mitm)),
        Some((conn_h1, rep.clone())),
        None,
        CancellationToken::new(),
    ));
    h1_client
        .write_all(b"GET /track/beacon?uid=1 HTTP/1.1\r\nHost: api.example.test\r\n\r\n")
        .await
        .unwrap();
    let mut h1_resp = Vec::new();
    h1_client.read_to_end(&mut h1_resp).await.unwrap();
    assert!(
        h1_resp.is_empty(),
        "blocked H1 request must drop with 0 bytes, got: {:?}",
        String::from_utf8_lossy(&h1_resp)
    );
    assert_eq!(h1_upstream_hits.load(Ordering::SeqCst), 0);
    assert!(h1_relay.await.unwrap().is_ok());
    drop(h1_srv);

    // 2. HTTP/2 Block: `/track/event` resets ONLY its stream; sibling `/ok` succeeds on SAME H2 conn.
    let h2_blocked_hits = Arc::new(AtomicUsize::new(0));
    let conn_h2 = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id: conn_h2,
        started_at_ms: now_unix_ms(),
        dest_host: "api.example.test".to_string(),
        dest_ip: None,
        dest_port: 443,
        route: proxytap_traffic::TrafficRoute::Direct,
        source: proxytap_traffic::TrafficSource::SystemProxy,
        process: None,
    });
    let (h2_client, h2_proxy_c) = tokio::io::duplex(64 * 1024);
    let (h2_proxy_u, h2_server) = tokio::io::duplex(64 * 1024);
    let hits_for_h2 = Arc::clone(&h2_blocked_hits);
    let h2_srv = tokio::spawn(async move {
        let svc = service_fn(move |req: Request<Incoming>| {
            let hits = Arc::clone(&hits_for_h2);
            async move {
                if req.uri().path().starts_with("/track/") {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from("H2-OK"))))
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(h2_server), svc)
            .await;
    });
    let h2_relay = tokio::spawn(serve_http2_tunnel_with_rewrites(
        h2_proxy_c,
        h2_proxy_u,
        "https",
        "api.example.test".to_string(),
        443,
        None,
        Vec::new(),
        false,
        Some(Arc::clone(&mitm)),
        Some((conn_h2, rep.clone())),
        CancellationToken::new(),
    ));
    let (mut h2_sender, h2_conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(TokioIo::new(h2_client))
        .await
        .unwrap();
    let h2_client_task = tokio::spawn(h2_conn);

    let blocked_req = Request::builder()
        .method("POST")
        .uri("https://api.example.test/track/event")
        .body(Full::new(Bytes::from("{}")))
        .unwrap();
    let blocked_res = h2_sender.send_request(blocked_req).await;
    assert!(
        blocked_res.is_err(),
        "blocked H2 stream must reset with error"
    );
    assert_eq!(h2_blocked_hits.load(Ordering::SeqCst), 0);

    // Sibling stream on the SAME H2 connection must still succeed with 200 OK!
    let ok_req = Request::builder()
        .method("GET")
        .uri("https://api.example.test/ok")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_resp = h2_sender
        .send_request(ok_req)
        .await
        .expect("sibling H2 stream must remain alive after blocked stream reset");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body = ok_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(ok_body.as_ref(), b"H2-OK");

    drop(h2_sender);
    let _ = h2_client_task.await;
    let _ = h2_relay.await;
    let _ = h2_srv.await;

    tokio::time::sleep(Duration::from_millis(60)).await;
    let snap = hub.snapshot();
    let blocked_entries: Vec<_> = snap.http_exchanges.iter().filter(|e| e.blocked).collect();
    assert_eq!(
        blocked_entries.len(),
        2,
        "both H1 and H2 blocked exchanges must be recorded with blocked=true: {:?}",
        snap.http_exchanges
    );
    let detail = hub.http_exchange(blocked_entries[0].id).unwrap();
    assert_eq!(
        detail
            .rewrite
            .as_ref()
            .and_then(|r| r.matched_rule_url.as_deref()),
        Some("*://api.example.test/track/*")
    );
}

#[tokio::test]
async fn json_body_rewrite_handles_zstd_request_gzip_response_type_coercion_and_4mib_overflow() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use proxytap_mitm::{
        JsonBodyRewriteAction, JsonRewriteOp, MitmCaManager, MitmConfig, MitmRule, MitmRuleAction,
        UrlRewriteRule, UrlRuleAction, UrlScheme,
    };
    use proxytap_traffic::JsonBodyRewriteStatus;
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use std::io::Write as _;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::sync::mpsc;

    let tmp = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
    let cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "json-rule".to_string(),
            name: "JSON Suite".to_string(),
            enabled: true,
            action: MitmRuleAction::Decrypt,
            url_rules: vec![UrlRewriteRule {
                id: "u-json".to_string(),
                enabled: true,
                scheme: UrlScheme::Https,
                host: "json.example.test".to_string(),
                path: "/api/*".to_string(),
                action: UrlRuleAction::Rewrite,
                stop_after_match: false,
                header_rewrites: Vec::new(),
                json_rewrites: vec![
                    // Request JSON rewrites
                    JsonBodyRewriteAction {
                        id: "jq1".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: JsonRewriteOp::Edit,
                        path: "user.id".to_string(),
                        // Original is string "42" -> coerced to string "999"
                        value: "999".to_string(),
                    },
                    JsonBodyRewriteAction {
                        id: "jq2".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: JsonRewriteOp::Edit,
                        path: "user.age".to_string(),
                        // Original is number 18 -> non-numeric "oops" must be rejected!
                        value: "oops".to_string(),
                    },
                    // Response JSON rewrites
                    JsonBodyRewriteAction {
                        id: "jr1".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Response,
                        op: JsonRewriteOp::Edit,
                        path: "location.[1].city".to_string(),
                        value: "Hangzhou".to_string(),
                    },
                    JsonBodyRewriteAction {
                        id: "jr2".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Response,
                        op: JsonRewriteOp::Add,
                        path: "debug".to_string(),
                        value: "true".to_string(),
                    },
                    JsonBodyRewriteAction {
                        id: "jr3".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Response,
                        op: JsonRewriteOp::Delete,
                        path: "secret".to_string(),
                        value: String::new(),
                    },
                ],
            }],
            ..Default::default()
        }],
        ..MitmConfig::default()
    };
    let mitm = MitmRuntime::new(ca, cfg, "tok".to_string());
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let rep = hub.reporter();
    let conn_id = rep.next_conn_id();
    rep.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms: now_unix_ms(),
        dest_host: "json.example.test".to_string(),
        dest_ip: None,
        dest_port: 443,
        route: proxytap_traffic::TrafficRoute::Direct,
        source: proxytap_traffic::TrafficSource::SystemProxy,
        process: None,
    });

    let (client_side, proxy_client_side) = tokio::io::duplex(256 * 1024);
    let (proxy_upstream_side, server_side) = tokio::io::duplex(256 * 1024);

    // Build a >4 MiB valid JSON payload to test seamless streaming overflow passthrough!
    let huge_val = "x".repeat(4 * 1024 * 1024 + 4096);
    let huge_json = format!(r#"{{"blob":"{huge_val}","secret":"keep"}}"#);
    let huge_json_expected = huge_json.clone();

    let upstream_received_req =
        Arc::new(tokio::sync::Mutex::new(None::<(Option<String>, Vec<u8>)>));
    let upstream_received_clone = Arc::clone(&upstream_received_req);
    let upstream_task = tokio::spawn(async move {
        let svc = service_fn(move |req: Request<Incoming>| {
            let received = Arc::clone(&upstream_received_clone);
            let huge = huge_json.clone();
            async move {
                if req.uri().path() == "/api/huge" {
                    // Stream huge JSON in multiple chunks without Content-Length so we exercise
                    // mid-stream `PrefixedHyperBody` overflow fallback!
                    let (tx, rx) = mpsc::channel::<Bytes>(8);
                    tokio::spawn(async move {
                        let bytes = Bytes::from(huge);
                        for chunk in bytes.chunks(128 * 1024) {
                            if tx.send(Bytes::copy_from_slice(chunk)).await.is_err() {
                                break;
                            }
                        }
                    });
                    struct StreamBody {
                        rx: mpsc::Receiver<Bytes>,
                    }
                    impl hyper::body::Body for StreamBody {
                        type Data = Bytes;
                        type Error = hyper::Error;
                        fn poll_frame(
                            mut self: Pin<&mut Self>,
                            cx: &mut Context<'_>,
                        ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>>
                        {
                            match self.rx.poll_recv(cx) {
                                Poll::Ready(Some(b)) => {
                                    Poll::Ready(Some(Ok(hyper::body::Frame::data(b))))
                                }
                                Poll::Ready(None) => Poll::Ready(None),
                                Poll::Pending => Poll::Pending,
                            }
                        }
                    }
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(StreamBody { rx }.boxed())
                        .unwrap();
                    return Ok::<_, std::convert::Infallible>(resp);
                }

                let ce = req
                    .headers()
                    .get("content-encoding")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                *received.lock().await = Some((ce, body));

                // Respond with gzip-compressed JSON.
                let plain =
                    br#"{"location":[{"city":"Beijing"},{"city":"Shanghai"}],"secret":"top"}"#;
                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                enc.write_all(plain).unwrap();
                let gz = enc.finish().unwrap();
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json; charset=utf-8")
                    .header("content-encoding", "gzip")
                    .body(
                        Full::new(Bytes::from(gz))
                            .map_err(|never| match never {})
                            .boxed(),
                    )
                    .unwrap();
                Ok::<_, std::convert::Infallible>(resp)
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server_side), svc)
            .await;
    });

    let relay_task = tokio::spawn(serve_http2_tunnel_with_rewrites(
        proxy_client_side,
        proxy_upstream_side,
        "https",
        "json.example.test".to_string(),
        443,
        None,
        Vec::new(),
        false,
        Some(Arc::clone(&mitm)),
        Some((conn_id, rep.clone())),
        CancellationToken::new(),
    ));

    let (mut sender, client_conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(TokioIo::new(client_side))
        .await
        .unwrap();
    let client_task = tokio::spawn(client_conn);

    // 1. Send zstd-compressed JSON request; receive gzip-compressed JSON response rewritten in place.
    let req_plain = br#"{"user":{"id":"42","age":18}}"#;
    let req_zstd = compress_to_vec(&req_plain[..], CompressionLevel::Fastest);
    let req = Request::builder()
        .method("POST")
        .uri("https://json.example.test/api/profile")
        .header("content-type", "application/json")
        .header("content-encoding", "zstd")
        .body(Full::new(Bytes::from(req_zstd)))
        .unwrap();
    let resp = sender.send_request(req).await.expect("send profile req");
    assert_eq!(resp.status(), StatusCode::OK);
    // Rewritten response must have Content-Encoding removed!
    assert!(resp.headers().get("content-encoding").is_none());
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let resp_json: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(resp_json["location"][1]["city"], "Hangzhou");
    assert_eq!(resp_json["debug"], true);
    assert!(resp_json.get("secret").is_none());

    // Verify upstream received rewritten decompressed JSON request (user.id coerced to string "999",
    // user.age kept as original number 18 because "oops" was rejected).
    let (up_ce, up_body) = upstream_received_req.lock().await.clone().unwrap();
    assert!(
        up_ce.is_none(),
        "rewritten zstd request must clear Content-Encoding"
    );
    let up_json: serde_json::Value = serde_json::from_slice(&up_body).unwrap();
    assert_eq!(up_json["user"]["id"], serde_json::json!("999"));
    assert_eq!(up_json["user"]["age"], serde_json::json!(18));

    // 2. Request >4 MiB streamed JSON -> must seamlessly passthrough ALL bytes intact without error!
    let huge_req = Request::builder()
        .method("GET")
        .uri("https://json.example.test/api/huge")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let huge_resp = sender.send_request(huge_req).await.expect("send huge req");
    assert_eq!(huge_resp.status(), StatusCode::OK);
    let huge_bytes = huge_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(huge_bytes.len(), huge_json_expected.len());
    assert_eq!(huge_bytes.as_ref(), huge_json_expected.as_bytes());

    drop(sender);
    let _ = client_task.await;
    let _ = relay_task.await;
    let _ = upstream_task.await;

    tokio::time::sleep(Duration::from_millis(80)).await;
    let snap = hub.snapshot();
    let profile_sum = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/api/profile")
        .expect("profile exchange recorded");
    assert!(
        profile_sum.body_rewrite_warning,
        "rejected age coercion must flag warning"
    );
    assert_eq!(profile_sum.rewrite_count, 4); // 1 req applied + 3 resp applied
    let profile_detail = hub.http_exchange(profile_sum.id).unwrap();
    let rw = profile_detail.rewrite.as_ref().unwrap();
    assert_eq!(rw.request_body_changes.len(), 2);
    assert_eq!(
        rw.request_body_changes[0].status,
        JsonBodyRewriteStatus::Applied
    );
    assert_eq!(
        rw.request_body_changes[1].status,
        JsonBodyRewriteStatus::Rejected
    );
    assert_eq!(rw.response_body_changes.len(), 3);

    let huge_sum = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/api/huge")
        .expect("huge exchange recorded");
    assert!(
        huge_sum.body_rewrite_warning,
        "overflow skip must flag warning"
    );
    let huge_detail = hub.http_exchange(huge_sum.id).unwrap();
    assert_eq!(
        huge_detail
            .rewrite
            .as_ref()
            .and_then(|r| r.response_body_skip_reason.as_deref()),
        Some(super::body_rewrite::SKIP_REASON_BODY_TOO_LARGE)
    );
}

#[tokio::test]
async fn h1_https_misdirected_host_returns_421_and_mid_body_revocation_suppresses_rewrite_and_telemetry()
 {
    use proxytap_mitm::{
        HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget, JsonBodyRewriteAction,
        JsonRewriteOp, MitmCaManager, MitmConfig, MitmRule, MitmRuleAction, UrlRewriteRule,
        UrlRuleAction, UrlScheme,
    };
    use proxytap_traffic::{TrafficConfig, TrafficHub, TrafficRoute, TrafficSource};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let _ = ca.ensure_ca().unwrap();

    let cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "c1".to_string(),
            name: "API JSON".to_string(),
            enabled: true,
            action: MitmRuleAction::Decrypt,
            url_rules: vec![UrlRewriteRule {
                id: "u1".to_string(),
                enabled: true,
                scheme: UrlScheme::Https,
                host: "api.example.com".to_string(),
                path: "/*".to_string(),
                action: UrlRuleAction::Rewrite,
                stop_after_match: false,
                header_rewrites: vec![
                    HeaderRewriteAction {
                        id: "h-req".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: HeaderRewriteOp::Set,
                        name: "X-Injected-Req".to_string(),
                        value: "1".to_string(),
                    },
                    HeaderRewriteAction {
                        id: "h-resp".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Response,
                        op: HeaderRewriteOp::Set,
                        name: "X-Injected-Resp".to_string(),
                        value: "1".to_string(),
                    },
                ],
                json_rewrites: vec![
                    JsonBodyRewriteAction {
                        id: "j-req".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: JsonRewriteOp::Edit,
                        path: "name".to_string(),
                        value: "rewritten".to_string(),
                    },
                    JsonBodyRewriteAction {
                        id: "j-resp".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Response,
                        op: JsonRewriteOp::Edit,
                        path: "val".to_string(),
                        value: "rewritten".to_string(),
                    },
                ],
            }],
            ..Default::default()
        }],
        rules_initialized: true,
    };

    // Part A: Spoofed `Host: spoof.apple.com` on HTTPS H1 tunnel to `api.example.com:443`
    // MUST return 421 Misdirected Request without ever touching upstream!
    {
        let mitm = MitmRuntime::new(Arc::clone(&ca), cfg.clone(), "tok".to_string());
        let (c_client, c_proxy) = tokio::io::duplex(64 * 1024);
        let (u_proxy, mut u_server) = tokio::io::duplex(64 * 1024);
        let up_hits = Arc::new(AtomicU64::new(0));
        let up_hits_srv = Arc::clone(&up_hits);
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok(n) = u_server.read(&mut buf).await
                && n > 0
            {
                up_hits_srv.fetch_add(1, Ordering::SeqCst);
            }
        });
        let relay_task = tokio::spawn(serve_http1_tunnel_with_rewrites(
            c_proxy,
            u_proxy,
            "https",
            "api.example.com".to_string(),
            443,
            None,
            Vec::new(),
            false,
            Some(mitm),
            None,
            None,
            CancellationToken::new(),
        ));
        let mut client = c_client;
        client
            .write_all(
                b"GET /secret HTTP/1.1\r\nHost: spoof.apple.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 421"),
            "expected 421 Misdirected Request, got: {resp_str}"
        );
        drop(client);
        let _ = relay_task.await;
        up_task.abort();
        assert_eq!(up_hits.load(Ordering::SeqCst), 0);
    }

    // Part B: Mid-request-body MITM revocation suppresses request JSON/header rewrite AND telemetry!
    {
        let mitm = MitmRuntime::new(Arc::clone(&ca), cfg.clone(), "tok".to_string());
        let hub = TrafficHub::new(TrafficConfig::default());
        hub.set_recording(true);
        let reporter = hub.reporter();
        let conn_id = reporter.next_conn_id();
        reporter.emit(proxytap_traffic::TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: 1,
            dest_host: "api.example.com".to_string(),
            dest_ip: None,
            dest_port: 443,
            route: TrafficRoute::Direct,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        let (c_client, c_proxy) = tokio::io::duplex(64 * 1024);
        let (u_proxy, u_server) = tokio::io::duplex(64 * 1024);
        let captured = Arc::new(tokio::sync::Mutex::new((String::new(), false)));
        let cap_srv = Arc::clone(&captured);
        let up_task = tokio::spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(u_server),
                    service_fn(move |req: Request<Incoming>| {
                        let cap_srv = Arc::clone(&cap_srv);
                        async move {
                            let has_injected = req.headers().contains_key("x-injected-req");
                            let bytes = req.collect().await.unwrap().to_bytes();
                            *cap_srv.lock().await =
                                (String::from_utf8_lossy(&bytes).into_owned(), has_injected);
                            Ok::<_, hyper::Error>(hyper::Response::new(Full::new(
                                Bytes::from_static(b"{\"val\":\"orig\"}"),
                            )))
                        }
                    }),
                )
                .await;
        });
        let relay_task = tokio::spawn(serve_http1_tunnel_with_rewrites(
            c_proxy,
            u_proxy,
            "https",
            "api.example.com".to_string(),
            443,
            None,
            Vec::new(),
            false,
            Some(Arc::clone(&mitm)),
            Some((conn_id, reporter)),
            None,
            CancellationToken::new(),
        ));

        let mut client = c_client;
        // Send chunk 1 of JSON body, pause, revoke MITM, then send chunk 2!
        client
            .write_all(
                b"POST /update HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"name\":\r\n",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut disabled_cfg = cfg.clone();
        disabled_cfg.enabled = false;
        mitm.update_config(disabled_cfg);
        tokio::time::sleep(Duration::from_millis(20)).await;
        client
            .write_all(b"6\r\n\"old\"}\r\n0\r\n\r\n")
            .await
            .unwrap();
        let mut resp_buf = Vec::new();
        client.read_to_end(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(resp_str.contains("{\"val\":\"orig\"}"), "resp: {resp_str}");
        assert!(!resp_str.to_ascii_lowercase().contains("x-injected-resp"));
        drop(client);
        let _ = relay_task.await;
        let _ = up_task.await;

        let (up_body, has_injected_req) = captured.lock().await.clone();
        assert_eq!(
            up_body, r#"{"name":"old"}"#,
            "revoked mid-body must not rewrite"
        );
        assert!(
            !has_injected_req,
            "revoked mid-body must not inject req header"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            hub.snapshot().http_exchanges.is_empty(),
            "revoked mid-request-body must emit ZERO plaintext HTTP telemetry"
        );
    }
}

#[tokio::test]
async fn json_body_rewrite_preserves_huge_numbers_skips_206_strips_etag_and_streams_non_json_text_early()
 {
    use proxytap_mitm::{
        JsonBodyRewriteAction, JsonRewriteOp, MitmCaManager, MitmConfig, MitmRule, MitmRuleAction,
        UrlRewriteRule, UrlRuleAction, UrlScheme,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let _ = ca.ensure_ca().unwrap();

    let cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "c1".to_string(),
            name: "JSON".to_string(),
            enabled: true,
            action: MitmRuleAction::Decrypt,
            url_rules: vec![UrlRewriteRule {
                id: "u1".to_string(),
                enabled: true,
                scheme: UrlScheme::Http,
                host: "api.local".to_string(),
                path: "/*".to_string(),
                action: UrlRuleAction::Rewrite,
                stop_after_match: false,
                header_rewrites: Vec::new(),
                json_rewrites: vec![
                    JsonBodyRewriteAction {
                        id: "j-req".to_string(),
                        enabled: true,
                        target: proxytap_mitm::HeaderRewriteTarget::Request,
                        op: JsonRewriteOp::Edit,
                        path: "name".to_string(),
                        value: "patched".to_string(),
                    },
                    JsonBodyRewriteAction {
                        id: "j-resp".to_string(),
                        enabled: true,
                        target: proxytap_mitm::HeaderRewriteTarget::Response,
                        op: JsonRewriteOp::Edit,
                        path: "name".to_string(),
                        value: "patched".to_string(),
                    },
                ],
            }],
            ..Default::default()
        }],
        rules_initialized: true,
    };
    let mitm = MitmRuntime::new(ca, cfg, "tok".to_string());

    // 1. Huge integer + high-precision decimal preserved in BOTH request and response, ETag &
    //    Content-Digest stripped on modified response, and 206 Partial Content skipped!
    {
        let (c_client, c_proxy) = tokio::io::duplex(64 * 1024);
        let (u_proxy, u_server) = tokio::io::duplex(64 * 1024);
        let seen_req = Arc::new(tokio::sync::Mutex::new(String::new()));
        let seen_req_srv = Arc::clone(&seen_req);
        let up_task = tokio::spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(u_server),
                    service_fn(move |req: Request<Incoming>| {
                        let seen_req_srv = Arc::clone(&seen_req_srv);
                        async move {
                            let path = req.uri().path().to_string();
                            let bytes = req.collect().await.unwrap().to_bytes();
                            if path == "/precision" {
                                *seen_req_srv.lock().await =
                                    String::from_utf8_lossy(&bytes).into_owned();
                                let resp = hyper::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .header("etag", "\"orig-etag\"")
                                    .header("content-digest", "sha-256=:abc:")
                                    .body(Full::new(Bytes::from_static(
                                        br#"{"id":18446744073709551617,"dec":0.12345678901234567890123456789,"name":"orig"}"#,
                                    )))
                                    .unwrap();
                                Ok::<_, hyper::Error>(resp)
                            } else {
                                let resp = hyper::Response::builder()
                                    .status(206)
                                    .header("content-type", "application/json")
                                    .header("content-range", "bytes 0-14/100")
                                    .body(Full::new(Bytes::from_static(br#"{"name":"orig"}"#)))
                                    .unwrap();
                                Ok::<_, hyper::Error>(resp)
                            }
                        }
                    }),
                )
                .await;
        });

        let relay_task = tokio::spawn(serve_http1_tunnel_with_rewrites(
            c_proxy,
            u_proxy,
            "http",
            "api.local".to_string(),
            80,
            None,
            Vec::new(),
            false,
            Some(Arc::clone(&mitm)),
            None,
            None,
            CancellationToken::new(),
        ));

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(c_client))
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        let req_payload =
            r#"{"id":18446744073709551617,"dec":0.12345678901234567890123456789,"name":"orig"}"#;
        let resp = sender
            .send_request(
                Request::builder()
                    .method("POST")
                    .uri("/precision")
                    .header("host", "api.local")
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(req_payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(!resp.headers().contains_key("etag"));
        assert!(!resp.headers().contains_key("content-digest"));
        let resp_body =
            String::from_utf8_lossy(&resp.collect().await.unwrap().to_bytes()).into_owned();
        assert!(
            resp_body.contains("18446744073709551617"),
            "resp: {resp_body}"
        );
        assert!(
            resp_body.contains("0.12345678901234567890123456789"),
            "resp: {resp_body}"
        );
        assert!(
            resp_body.contains("\"name\":\"patched\""),
            "resp: {resp_body}"
        );

        let req_seen = seen_req.lock().await.clone();
        assert!(req_seen.contains("18446744073709551617"), "req: {req_seen}");
        assert!(
            req_seen.contains("0.12345678901234567890123456789"),
            "req: {req_seen}"
        );
        assert!(req_seen.contains("\"name\":\"patched\""), "req: {req_seen}");

        // 206 Partial Content must NOT be rewritten.
        let r206 = sender
            .send_request(
                Request::builder()
                    .method("GET")
                    .uri("/partial")
                    .header("host", "api.local")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r206.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            r206.headers().get("content-range").unwrap(),
            "bytes 0-14/100"
        );
        let b206 = r206.collect().await.unwrap().to_bytes();
        assert_eq!(&b206[..], br#"{"name":"orig"}"#);

        drop(sender);
        let _ = conn_task.await;
        let _ = relay_task.await;
        let _ = up_task.await;
    }

    // 2. Uncompressed chunked `text/plain` stream delivers first chunk immediately WITHOUT waiting
    //    for EOF (early-stream non-JSON sniff bail-out).
    {
        let (c_client, c_proxy) = tokio::io::duplex(64 * 1024);
        let (u_proxy, mut u_server) = tokio::io::duplex(64 * 1024);
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let up_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let _ = u_server.read(&mut req_buf).await;
            u_server
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\na\r\nhello log\n\r\n",
                )
                .await
                .unwrap();
            let _ = release_rx.await;
            let _ = u_server.write_all(b"0\r\n\r\n").await;
        });
        let relay_task = tokio::spawn(serve_http1_tunnel_with_rewrites(
            c_proxy,
            u_proxy,
            "http",
            "api.local".to_string(),
            80,
            None,
            Vec::new(),
            false,
            Some(mitm),
            None,
            None,
            CancellationToken::new(),
        ));

        let mut client = c_client;
        client
            .write_all(b"GET /logs HTTP/1.1\r\nHost: api.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut received = Vec::new();
        let mut chunk = [0u8; 256];
        let got_first = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = client.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&chunk[..n]);
                if String::from_utf8_lossy(&received).contains("hello log\n") {
                    break;
                }
            }
        })
        .await;
        assert!(
            got_first.is_ok(),
            "text/plain stream must flush first non-JSON chunk immediately without waiting for EOF"
        );
        let _ = release_tx.send(());
        drop(client);
        let _ = relay_task.await;
        let _ = up_task.await;
    }
}

#[tokio::test]
async fn plain_http_blocked_and_502_register_pending_process_backfill() {
    use super::plain_http::{PlainClientProcess, serve_plain_http_connection};
    use crate::dns_resolve::RemoteDnsCache;
    use proxytap_mitm::{
        MitmCaManager, MitmConfig, MitmRule, MitmRuleAction, UrlRewriteRule, UrlRuleAction,
        UrlScheme,
    };
    use proxytap_traffic::{ProcessInfo, TrafficConfig, TrafficHub};
    use shadowsocks::config::Mode;
    use shadowsocks_service::local::context::ServiceContext;
    use shadowsocks_service::local::loadbalancing::PingBalancerBuilder;
    use std::net::SocketAddr;
    use std::sync::Mutex;

    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let cfg = MitmConfig {
        enabled: false,
        rules_initialized: true,
        rules: vec![MitmRule {
            id: "r-blk".to_string(),
            name: "Block Ads".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: Vec::new(),
            action: MitmRuleAction::Decrypt,
            header_rewrites: Vec::new(),
            url_rules: vec![UrlRewriteRule {
                id: "u-blk".to_string(),
                enabled: true,
                scheme: UrlScheme::Http,
                host: "blocked.local".to_string(),
                path: "*".to_string(),
                action: UrlRuleAction::Block,
                stop_after_match: true,
                header_rewrites: Vec::new(),
                json_rewrites: Vec::new(),
            }],
        }],
    };
    let mitm = MitmRuntime::new(ca, cfg, "tok".to_string());
    let ss_ctx = Arc::new(ServiceContext::new());
    let balancer = PingBalancerBuilder::new(Arc::clone(&ss_ctx), Mode::TcpOnly)
        .build()
        .await
        .unwrap();
    let dns_cache = RemoteDnsCache::new();
    let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let local: SocketAddr = "127.0.0.1:1087".parse().unwrap();

    // Case 1: Pre-dial blocked plain HTTP request while process lookup is still Pending.
    {
        let hub = TrafficHub::new(TrafficConfig::default());
        hub.set_recording(true);
        let reporter = hub.reporter();
        let tracker = Arc::new(Mutex::new(PlainClientProcess::Pending(Vec::new())));
        let (mut client, proxy_side) = tokio::io::duplex(16 * 1024);

        let srv = tokio::spawn(serve_plain_http_connection(
            proxy_side,
            peer,
            local,
            Arc::clone(&ss_ctx),
            balancer.clone(),
            Some(Arc::clone(&mitm)),
            reporter.clone(),
            Arc::clone(&dns_cache),
            Arc::clone(&tracker),
            CancellationToken::new(),
        ));

        client
            .write_all(b"GET http://blocked.local/ad HTTP/1.1\r\nHost: blocked.local\r\n\r\n")
            .await
            .unwrap();
        let mut sink = Vec::new();
        let _ = client.read_to_end(&mut sink).await;
        let _ = srv.await;

        let pending_ids = match &*tracker.lock().unwrap() {
            PlainClientProcess::Pending(ids) => ids.clone(),
            _ => Vec::new(),
        };
        assert_eq!(
            pending_ids.len(),
            1,
            "blocked plain HTTP request must register conn_id in Pending process tracker"
        );
        let proc_info = ProcessInfo {
            pid: Some(7777),
            name: "curl".to_string(),
            detail: Some("/usr/bin/curl".to_string()),
        };
        reporter.emit(TrafficEvent::ConnMetaUpdated {
            conn_id: pending_ids[0],
            dest_ip: None,
            dns_reference_ip: None,
            dest_host: None,
            route: None,
            process: Some(proc_info.clone()),
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = hub.snapshot();
        assert_eq!(snap.http_exchanges.len(), 1);
        assert_eq!(snap.http_exchanges[0].process, Some(proc_info));
    }

    // Case 2: Plain HTTP 502 upstream connect failure while process lookup is still Pending.
    {
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let hub = TrafficHub::new(TrafficConfig::default());
        hub.set_recording(true);
        let reporter = hub.reporter();
        let tracker = Arc::new(Mutex::new(PlainClientProcess::Pending(Vec::new())));
        let (mut client, proxy_side) = tokio::io::duplex(16 * 1024);

        let srv = tokio::spawn(serve_plain_http_connection(
            proxy_side,
            peer,
            local,
            Arc::clone(&ss_ctx),
            balancer.clone(),
            Some(Arc::clone(&mitm)),
            reporter.clone(),
            Arc::clone(&dns_cache),
            Arc::clone(&tracker),
            CancellationToken::new(),
        ));

        let req = format!(
            "GET http://127.0.0.1:{closed_port}/health HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp_bytes = Vec::new();
        let _ = client.read_to_end(&mut resp_bytes).await;
        let _ = srv.await;
        assert!(
            String::from_utf8_lossy(&resp_bytes).contains("502 Bad Gateway"),
            "expected 502 response, got {}",
            String::from_utf8_lossy(&resp_bytes)
        );

        let pending_ids = match &*tracker.lock().unwrap() {
            PlainClientProcess::Pending(ids) => ids.clone(),
            _ => Vec::new(),
        };
        assert_eq!(
            pending_ids.len(),
            1,
            "502 plain HTTP request must register conn_id in Pending process tracker"
        );
        let proc_info = ProcessInfo {
            pid: Some(8888),
            name: "curl".to_string(),
            detail: Some("/usr/bin/curl".to_string()),
        };
        reporter.emit(TrafficEvent::ConnMetaUpdated {
            conn_id: pending_ids[0],
            dest_ip: None,
            dns_reference_ip: None,
            dest_host: None,
            route: None,
            process: Some(proc_info.clone()),
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = hub.snapshot();
        assert_eq!(snap.http_exchanges.len(), 1);
        assert_eq!(snap.http_exchanges[0].process, Some(proc_info));
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn system_proxy_plain_http_enforces_app_filter_via_libproc() {
    use proxytap_mitm::{
        MitmCaManager, MitmConfig, MitmRule, MitmRuleAction, UrlRewriteRule, UrlRuleAction,
        UrlScheme,
    };

    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        let (mut tcp, _) = origin.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let _ = tcp.read(&mut buf).await;
        tcp.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-plain",
        )
        .await
        .unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let make_cfg = |app_pattern: &str| MitmConfig {
        enabled: false,
        rules_initialized: true,
        rules: vec![MitmRule {
            id: "plain-app-block".to_string(),
            name: "Block Specific App".to_string(),
            enabled: true,
            apps: vec![app_pattern.to_string()],
            hosts: Vec::new(),
            action: MitmRuleAction::Decrypt,
            header_rewrites: Vec::new(),
            url_rules: vec![UrlRewriteRule {
                id: "u1".to_string(),
                enabled: true,
                scheme: UrlScheme::Http,
                host: "127.0.0.1".to_string(),
                path: "*".to_string(),
                action: UrlRuleAction::Block,
                stop_after_match: true,
                header_rewrites: Vec::new(),
                json_rewrites: Vec::new(),
            }],
        }],
    };
    let mitm = MitmRuntime::new(ca, make_cfg("DefinitelyNotThisProcess"), "tok".to_string());
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(Arc::clone(&mitm)),
    )
    .await
    .expect("start proxy");

    // 1. Non-matching app: MUST NOT be blocked by the app-scoped plain HTTP Block rule.
    {
        let mut conn = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let req = format!(
            "GET http://127.0.0.1:{origin_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        conn.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.contains("200 OK") && text.contains("hello-plain"),
            "non-matching app must pass through plain HTTP rule, got: {text:?}"
        );
    }

    // 2. Matching current test binary: MUST be blocked with zero HTTP response bytes.
    let own_exe = std::env::current_exe().unwrap();
    let own_name = own_exe.file_name().unwrap().to_string_lossy().to_string();
    mitm.update_config(make_cfg(&own_name));
    {
        let mut conn = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let req = format!(
            "GET http://127.0.0.1:{origin_port}/blocked HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = conn.read_to_end(&mut resp).await;
        assert!(
            resp.is_empty(),
            "matching app must be blocked with zero response bytes, got: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }

    origin_task.await.unwrap();
    proxy.shutdown().await;
}
