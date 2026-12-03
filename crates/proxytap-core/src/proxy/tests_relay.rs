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
use proxytap_traffic::{HttpAction, TrafficEvent, TrafficRewriteOp, now_unix_ms};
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
        None,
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

#[tokio::test]
async fn exchange_finish_guard_emits_aborted_finish_when_dropped_before_disarm() {
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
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
    assert!(rep.try_emit(TrafficEvent::HttpDirectAction {
        conn_id,
        action: HttpAction::RequestStarted {
            exchange_id: 7,
            stream_id: None,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "h2.example.com".to_string(),
            port: 443,
            path: "/cancel-me".to_string(),
            protocol: "HTTP/2".to_string(),
            headers: Vec::new(),
            header_bytes: 0,
            timestamp_ms: now_unix_ms(),
        },
        rewrite: None,
    }));
    {
        let _guard = ExchangeFinishGuard::new(conn_id, 7, rep.clone());
        // Simulates Hyper dropping an HTTP/2 service future upon RST_STREAM before response headers.
    }
    let mut finalized = false;
    for _ in 0..40 {
        let snap = hub.snapshot();
        if let Some(ex) = snap.http_exchanges.first()
            && !ex.active
            && ex.incomplete
        {
            finalized = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        finalized,
        "dropping ExchangeFinishGuard must finalize exchange as aborted/incomplete"
    );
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
