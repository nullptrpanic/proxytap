use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::HeaderValue;
use hyper::service::service_fn;
use hyper::{Request, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxytap_logger::{LoggerEntry, debug, warn};
use proxytap_mitm::{BlockedConnectMatch, is_valid_header_name_token};
use proxytap_traffic::{HttpKind, TrafficReporter, now_unix_ms};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{Mutex, Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::traffic_tap::ConnTelemetryGuard;

use super::body_rewrite::{MAX_JSON_REWRITE_BODY_BYTES, maybe_rewrite_json_body};
use super::runtime::MitmRuntime;
use super::telemetry_body::{
    ExchangeFinishGuard, LiveAuthGate, MAX_HTTP1_HEADER_BUF_SIZE, MAX_HTTP1_HEADERS, ProxyBody,
    RelayServiceError, TelemetryBody, apply_header_rewrites, build_host_flow_context,
    classify_response_kind, emit_blocked_request_action, emit_request_started_action,
    emit_response_started_action, empty_status_response, estimate_header_bytes,
    estimate_header_pair_bytes, has_content_encoding, headers_to_pairs,
    host_from_header_or_default, is_blocked_service_error, is_upgrade_request,
    response_signals_connection_close, strip_hop_by_hop_headers_preserving_upgrade,
    strip_http2_forbidden_headers,
};
use super::ws_bridge::bridge_upgraded_websocket;

pub(crate) const MAX_HTTP2_HEADER_LIST_SIZE: u32 = 1024 * 1024;
const MAX_HTTP2_CONCURRENT_STREAMS: u32 = 256;
const MAX_HTTP2_SERVER_PREFACE_PEEK: usize = 16 * 1024;
const MAX_HTTP1_REQUEST_LINE_PEEK: usize = 16 * 1024;
const PEEK_IO_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const BLOCK_INSPECT_TIMEOUT: Duration = Duration::from_secs(5);
const BLOCK_H2_DRAIN_WINDOW: Duration = Duration::from_millis(120);
const BLOCK_H2_GOAWAY_GRACE: Duration = Duration::from_millis(80);
const MAX_BLOCKED_H2_STREAMS: u32 = 32;
pub(crate) const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

enum Http2ServerPrefaceVerdict {
    Http2Settings,
    NeedMore,
    NotHttp2,
}

/// Checks whether bytes received from an HTTP/2 upstream start with an RFC 9113 §3.4 server
/// connection preface (`SETTINGS` frame: type `0x04` at byte 3, stream ID `0` at bytes 5..9).
fn classify_http2_server_preface(bytes: &[u8]) -> Http2ServerPrefaceVerdict {
    if bytes.is_empty() {
        return Http2ServerPrefaceVerdict::NeedMore;
    }
    // Initial HTTP/2 SETTINGS frames are tiny (≤511 bytes); reject ASCII banners (SSH, SMTP, etc.)
    // immediately on the very first byte instead of waiting for 4+ bytes.
    if bytes[0] != 0 || (bytes.len() >= 2 && bytes[1] > 0x01) {
        return Http2ServerPrefaceVerdict::NotHttp2;
    }
    if bytes.len() >= 4 && bytes[3] != 0x04 {
        return Http2ServerPrefaceVerdict::NotHttp2;
    }
    if bytes.len() < 9 {
        return Http2ServerPrefaceVerdict::NeedMore;
    }
    if bytes[3] == 0x04 && (bytes[5] & 0x7f) == 0 && bytes[6] == 0 && bytes[7] == 0 && bytes[8] == 0
    {
        Http2ServerPrefaceVerdict::Http2Settings
    } else {
        Http2ServerPrefaceVerdict::NotHttp2
    }
}

/// Evaluates tunnel authorization, linearizable `policy_epoch`, and live URL request policy
/// (Block, Header & JSON Body rewrites) for both HTTP/1.1 and HTTP/2. Always fails closed when
/// `scheme == "https"` and no `MitmRuntime` is supplied.
pub(crate) fn evaluate_tunnel_policy(
    mitm: Option<&MitmRuntime>,
    scheme: &str,
    flow: &proxytap_mitm::MitmFlowContext,
    path_and_query: &str,
) -> (bool, u64, proxytap_mitm::HttpRequestPolicy) {
    match mitm {
        Some(rt) if scheme == "https" => rt.evaluate_https_request_policy(flow, path_and_query),
        Some(rt) => (
            true,
            0,
            rt.plan_http_request_policy(flow, scheme, path_and_query),
        ),
        None if scheme == "https" => (false, 0, proxytap_mitm::HttpRequestPolicy::default()),
        None => (true, 0, proxytap_mitm::HttpRequestPolicy::default()),
    }
}

#[cfg(test)]
pub(crate) fn evaluate_tunnel_rewrite(
    mitm: Option<&MitmRuntime>,
    scheme: &str,
    flow: &proxytap_mitm::MitmFlowContext,
) -> (bool, proxytap_mitm::HeaderRewritePlan) {
    let (ok, _epoch, plan) = evaluate_tunnel_policy(mitm, scheme, flow, "/");
    (ok, plan)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpPrefixVerdict {
    Http1,
    Http2,
    NeedMore,
    NoMatch,
}

pub(crate) fn classify_http_prefix(bytes: &[u8], allow_http2: bool) -> HttpPrefixVerdict {
    if bytes.is_empty() {
        return HttpPrefixVerdict::NeedMore;
    }
    if allow_http2 {
        if bytes.starts_with(HTTP2_PREFACE) {
            return HttpPrefixVerdict::Http2;
        }
        if bytes.len() < HTTP2_PREFACE.len() && HTTP2_PREFACE.starts_with(bytes) {
            return HttpPrefixVerdict::NeedMore;
        }
    }

    // Validate full RFC 9110 HTTP/1.x request line `<tchar-method> <target> HTTP/1.[01]\r\n`
    // so WebDAV methods (PROPFIND, COPY, MKCOL, MOVE, ...) are supported while non-HTTP
    // inline protocols (e.g. Redis `GET key\r\n`) cleanly fall back to raw relay.
    let mut first_space = None;
    let mut line_end = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            line_end = Some(i);
            break;
        }
        if b == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
                return HttpPrefixVerdict::NoMatch;
            }
            continue;
        }
        if b < 0x20 || b == 0x7f {
            return HttpPrefixVerdict::NoMatch;
        }
        if first_space.is_none() {
            if b == b' ' {
                if i == 0 || i > 32 {
                    return HttpPrefixVerdict::NoMatch;
                }
                first_space = Some(i);
            } else {
                // Method token characters must be RFC 9110 tchars; bail on the very first
                // invalid byte (e.g. TLS 0x16 or binary protocols).
                let ch = [b];
                let ok_tchar =
                    std::str::from_utf8(&ch).is_ok_and(is_valid_header_name_token) && i < 32;
                if !ok_tchar {
                    return HttpPrefixVerdict::NoMatch;
                }
            }
        }
    }

    let Some(lf_idx) = line_end else {
        return if bytes.len() >= MAX_HTTP1_REQUEST_LINE_PEEK {
            HttpPrefixVerdict::NoMatch
        } else {
            HttpPrefixVerdict::NeedMore
        };
    };

    let raw_line = &bytes[..lf_idx];
    let trimmed_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
    let Ok(line_str) = std::str::from_utf8(trimmed_line) else {
        return HttpPrefixVerdict::NoMatch;
    };
    let mut parts = line_str.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return HttpPrefixVerdict::NoMatch;
    };
    if method.is_empty()
        || method.len() > 32
        || !is_valid_header_name_token(method)
        || method.eq_ignore_ascii_case("CONNECT")
        || method == "PRI"
        || target.is_empty()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return HttpPrefixVerdict::NoMatch;
    }
    HttpPrefixVerdict::Http1
}

#[derive(Debug)]
pub enum PlainHttpPeekOutcome {
    PlainHttp1 {
        client_prefix: Vec<u8>,
    },
    PlainHttp2 {
        client_prefix: Vec<u8>,
        server_prefix: Vec<u8>,
    },
    Raw {
        client_prefix: Vec<u8>,
        server_prefix: Vec<u8>,
    },
    ClosedEmpty,
}

/// Races initial client bytes against initial upstream bytes:
/// - Server-speaks-first non-HTTP protocols (SSH, SMTP, MySQL, IMAP) exit immediately to raw relay.
/// - When `allow_http2` is true, an upstream HTTP/2 server connection preface (`SETTINGS` frame,
///   which real servers like Tengine/nginx send right after TLS handshake before receiving client
///   bytes) is buffered into `server_prefix` instead of prematurely bailing to raw relay.
/// - Non-HTTP client bytes (TLS `0x16`, Redis inline, binary protocols) exit to raw relay.
/// - Valid HTTP/1.x request lines return `PlainHttp1`; HTTP/2 preface (when `allow_http2`) returns `PlainHttp2`.
pub async fn peek_for_http<C, U>(
    client: &mut C,
    upstream: &mut U,
    allow_http2: bool,
) -> Result<PlainHttpPeekOutcome, String>
where
    C: AsyncRead + Unpin,
    U: AsyncRead + Unpin,
{
    peek_for_http_with_timeout(client, upstream, allow_http2, PEEK_IO_TIMEOUT).await
}

pub(crate) async fn peek_for_http_with_timeout<C, U>(
    client: &mut C,
    upstream: &mut U,
    allow_http2: bool,
    timeout: Duration,
) -> Result<PlainHttpPeekOutcome, String>
where
    C: AsyncRead + Unpin,
    U: AsyncRead + Unpin,
{
    let max_peek = MAX_HTTP1_REQUEST_LINE_PEEK;
    let mut client_prefix = Vec::with_capacity(256);
    let mut server_prefix = Vec::new();
    let mut server_preface_confirmed = false;
    let mut server_closed = false;
    let mut c_buf = [0u8; 512];
    let mut s_buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let want = (max_peek - client_prefix.len()).min(c_buf.len());
        if want == 0 {
            return Ok(PlainHttpPeekOutcome::Raw {
                client_prefix,
                server_prefix,
            });
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                // Keep still-open idle connections (pre-warmed pools, long-idle tunnels) alive by
                // falling back to raw bidirectional relay instead of tearing them down.
                return Ok(PlainHttpPeekOutcome::Raw {
                    client_prefix,
                    server_prefix,
                });
            }
            c_res = client.read(&mut c_buf[..want]) => {
                match c_res {
                    Ok(0) => {
                        if server_closed && client_prefix.is_empty() && server_prefix.is_empty() {
                            return Ok(PlainHttpPeekOutcome::ClosedEmpty);
                        }
                        // Preserve half-closed streams (e.g. client sends FIN immediately while
                        // waiting to read a server banner/response) by falling back to raw relay.
                        return Ok(PlainHttpPeekOutcome::Raw {
                            client_prefix,
                            server_prefix,
                        });
                    }
                    Ok(n) => {
                        client_prefix.extend_from_slice(&c_buf[..n]);
                        match classify_http_prefix(&client_prefix, allow_http2) {
                            HttpPrefixVerdict::Http1 => {
                                if server_prefix.is_empty() {
                                    return Ok(PlainHttpPeekOutcome::PlainHttp1 { client_prefix });
                                }
                                return Ok(PlainHttpPeekOutcome::Raw {
                                    client_prefix,
                                    server_prefix,
                                });
                            }
                            HttpPrefixVerdict::Http2 => {
                                return Ok(PlainHttpPeekOutcome::PlainHttp2 {
                                    client_prefix,
                                    server_prefix,
                                });
                            }
                            HttpPrefixVerdict::NoMatch => {
                                return Ok(PlainHttpPeekOutcome::Raw {
                                    client_prefix,
                                    server_prefix,
                                });
                            }
                            HttpPrefixVerdict::NeedMore => {
                                if client_prefix.len() >= max_peek {
                                    return Ok(PlainHttpPeekOutcome::Raw {
                                        client_prefix,
                                        server_prefix,
                                    });
                                }
                            }
                        }
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
            s_res = upstream.read(&mut s_buf), if !server_preface_confirmed && !server_closed => {
                match s_res {
                    Ok(0) => {
                        server_closed = true;
                        if !allow_http2 {
                            return Ok(PlainHttpPeekOutcome::Raw {
                                client_prefix,
                                server_prefix,
                            });
                        }
                        if !server_prefix.is_empty() {
                            return Ok(PlainHttpPeekOutcome::Raw {
                                client_prefix,
                                server_prefix,
                            });
                        }
                    }
                    Ok(n) => {
                        server_prefix.extend_from_slice(&s_buf[..n]);
                        if !allow_http2 {
                            return Ok(PlainHttpPeekOutcome::Raw {
                                client_prefix,
                                server_prefix,
                            });
                        }
                        match classify_http2_server_preface(&server_prefix) {
                            Http2ServerPrefaceVerdict::Http2Settings => {
                                // Upstream sent valid HTTP/2 SETTINGS preface; keep waiting for client preface.
                                server_preface_confirmed = true;
                            }
                            Http2ServerPrefaceVerdict::NeedMore => {
                                if server_prefix.len() >= MAX_HTTP2_SERVER_PREFACE_PEEK {
                                    return Ok(PlainHttpPeekOutcome::Raw {
                                        client_prefix,
                                        server_prefix,
                                    });
                                }
                            }
                            Http2ServerPrefaceVerdict::NotHttp2 => {
                                return Ok(PlainHttpPeekOutcome::Raw {
                                    client_prefix,
                                    server_prefix,
                                });
                            }
                        }
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
    }
}

/// Relays an HTTP/1.1 connection (either MITM-decrypted HTTPS or plaintext HTTP inside CONNECT /
/// Transparent Proxy) while applying live Header Rewrites per request and emitting exact
/// post-rewrite `TrafficEvent::HttpDirectAction` telemetry.
#[allow(clippy::too_many_arguments)]
pub async fn serve_http1_tunnel_with_rewrites<C, U>(
    client_stream: C,
    upstream_stream: U,
    scheme: &'static str,
    default_host: String,
    default_port: u16,
    conn_remote_ip: Option<String>,
    app_identities: Vec<String>,
    enforce_app_filter: bool,
    mitm: Option<Arc<MitmRuntime>>,
    telemetry: Option<(u64, TrafficReporter)>,
    conn_guard: Option<Arc<ConnTelemetryGuard>>,
    conn_cancel: CancellationToken,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, upstream_conn) = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .max_buf_size(MAX_HTTP1_HEADER_BUF_SIZE)
        .max_headers(MAX_HTTP1_HEADERS)
        .handshake::<_, ProxyBody>(TokioIo::new(upstream_stream))
        .await
        .map_err(|e| format!("upstream HTTP/1.1 handshake failed: {e}"))?;

    let (upstream_closed_tx, mut upstream_closed_rx) = watch::channel(false);
    {
        let closed_tx = upstream_closed_tx.clone();
        let target_for_log = format!("{default_host}:{default_port}");
        let upstream_cancel = conn_cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = upstream_cancel.cancelled() => {}
                res = upstream_conn.with_upgrades() => {
                    if let Err(err) = res {
                        let entry = LoggerEntry::new()
                            .with_entry("target", target_for_log)
                            .with_entry("error", err.to_string());
                        debug!(
                            entry = entry,
                            "upstream HTTP/1.1 connection ended with error"
                        );
                    }
                }
            }
            let _ = closed_tx.send(true);
        });
    }

    let sender = Arc::new(Mutex::new(sender));
    let next_ex_id = Arc::new(AtomicU64::new(1));
    let app_identities = Arc::new(app_identities);
    let default_host_norm = Arc::new(normalize_authority_host(&default_host));
    let default_host = Arc::new(default_host);
    let conn_remote_ip = Arc::new(conn_remote_ip);
    let conn_flow_for_watch = build_host_flow_context(
        &default_host,
        conn_remote_ip.as_deref(),
        &app_identities,
        enforce_app_filter,
    );
    let mut policy_rx = mitm.as_ref().map(|m| m.subscribe_policy_changes());
    let mitm_for_watch = mitm.clone();

    let svc = {
        let upstream_closed_tx = upstream_closed_tx.clone();
        let svc_cancel = conn_cancel.clone();
        service_fn(move |mut req: Request<Incoming>| {
            let sender = Arc::clone(&sender);
            let next_ex_id = Arc::clone(&next_ex_id);
            let app_identities = Arc::clone(&app_identities);
            let default_host_norm = Arc::clone(&default_host_norm);
            let default_host = Arc::clone(&default_host);
            let conn_remote_ip = Arc::clone(&conn_remote_ip);
            let mitm = mitm.clone();
            let telemetry = telemetry.clone();
            let conn_guard = conn_guard.clone();
            let upstream_closed_tx = upstream_closed_tx.clone();
            let req_cancel = svc_cancel.clone();

            async move {
                let (req_host, req_port) =
                    host_from_header_or_default(req.headers(), &default_host, default_port);
                // On decrypted HTTPS HTTP/1.1 tunnels, verify `Host` (and optional absolute URI
                // authority) matches the authenticated TLS tunnel peer BEFORE policy evaluation so
                // a spoofed `Host` header cannot bypass URL Block/Rewrite rules or audit logging.
                if scheme == "https" {
                    let uri_auth_mismatch = req.uri().authority().is_some_and(|auth| {
                        let u_host = normalize_authority_host(auth.host());
                        let u_port = auth.port_u16().unwrap_or(default_port);
                        u_host != *default_host_norm || u_port != default_port
                    });
                    if uri_auth_mismatch
                        || normalize_authority_host(&req_host) != *default_host_norm
                        || req_port != default_port
                    {
                        return Ok::<_, RelayServiceError>(empty_status_response(
                            StatusCode::MISDIRECTED_REQUEST,
                        ));
                    }
                }
                let origin_path = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string());
                let req_method = req.method().clone();
                let flow = build_host_flow_context(
                    &req_host,
                    conn_remote_ip.as_deref(),
                    &app_identities,
                    enforce_app_filter,
                );
                let (https_authorized, policy_epoch, plan) =
                    evaluate_tunnel_policy(mitm.as_deref(), scheme, &flow, &origin_path);
                if !https_authorized {
                    let _ = upstream_closed_tx.send(true);
                }

                // Construct `LiveAuthGate` BEFORE awaiting any request body frames, pinned to the
                // linearizable `policy_epoch` captured alongside `evaluate_tunnel_policy`.
                let auth_gate = if scheme == "https" && https_authorized {
                    mitm.as_ref().map(|rt| {
                        Arc::new(LiveAuthGate::with_epoch(
                            Arc::clone(rt),
                            flow.clone(),
                            true,
                            policy_epoch,
                        ))
                    })
                } else {
                    None
                };

                if https_authorized && plan.blocked {
                    let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
                    emit_blocked_request_action(
                        telemetry.as_ref(),
                        exchange_id,
                        req_method.as_str(),
                        scheme,
                        &req_host,
                        req_port,
                        origin_path,
                        "HTTP/1.1",
                        headers_to_pairs(req.headers()),
                        estimate_header_bytes(req.headers()),
                        plan.matched_rule_name.clone(),
                        plan.matched_url_rule_pattern.clone(),
                    );
                    return Err(RelayServiceError::BlockedByRule);
                }

                let is_upgrade = is_upgrade_request(req.headers());
                let client_upgrade = if is_upgrade {
                    Some(hyper::upgrade::on(&mut req))
                } else {
                    None
                };

                strip_hop_by_hop_headers_preserving_upgrade(req.headers_mut(), is_upgrade);

                let (mut req_parts, req_incoming) = req.into_parts();
                let (req_body_stream, req_body_changes, req_body_skip_reason) =
                    if https_authorized && !is_upgrade && plan.has_request_json_rewrites() {
                        let rw = maybe_rewrite_json_body(
                            &mut req_parts.headers,
                            req_incoming,
                            &plan.request_json_ops,
                            MAX_JSON_REWRITE_BODY_BYTES,
                            None,
                            false,
                            auth_gate.as_deref(),
                        )
                        .await;
                        (rw.body, rw.records, rw.skip_reason)
                    } else {
                        (req_incoming.boxed(), Vec::new(), None)
                    };

                // Re-check authorization after awaiting request body so mid-body revocation
                // suppresses request header rewrites and all plaintext telemetry.
                let req_still_authorized =
                    https_authorized && auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                if !req_still_authorized {
                    let _ = upstream_closed_tx.send(true);
                }

                let req_changes = if req_still_authorized {
                    apply_header_rewrites(&mut req_parts.headers, &plan.request_ops, false, None)
                } else {
                    Vec::new()
                };

                let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
                let started_at_ms = now_unix_ms();

                let recorded_started = if req_still_authorized
                    && telemetry.as_ref().is_some_and(|(_, r)| r.is_recording())
                {
                    emit_request_started_action(
                        telemetry.as_ref(),
                        exchange_id,
                        req_method.as_str(),
                        scheme,
                        &req_host,
                        req_port,
                        origin_path,
                        "HTTP/1.1",
                        headers_to_pairs(&req_parts.headers),
                        estimate_header_bytes(&req_parts.headers),
                        started_at_ms,
                        plan.matched_rule_name.clone(),
                        plan.matched_url_rule_pattern.clone(),
                        req_changes,
                        req_body_changes,
                        req_body_skip_reason,
                    )
                } else {
                    false
                };

                let mut finish_guard = if recorded_started {
                    telemetry
                        .as_ref()
                        .map(|(cid, rep)| ExchangeFinishGuard::new(*cid, exchange_id, rep.clone()))
                } else {
                    None
                };

                let body_gap = Arc::new(AtomicBool::new(false));
                let out_req_body = match telemetry.as_ref() {
                    Some((conn_id, reporter)) => TelemetryBody::request(
                        req_body_stream,
                        *conn_id,
                        exchange_id,
                        reporter.clone(),
                        recorded_started,
                        Arc::clone(&body_gap),
                        auth_gate.clone(),
                    ),
                    None => req_body_stream,
                };
                let out_req = Request::from_parts(req_parts, out_req_body);

                let resp_res = {
                    let mut guard = sender.lock().await;
                    if let Err(err) = guard.ready().await {
                        Err(format!("upstream HTTP/1.1 connection closed: {err}"))
                    } else {
                        guard.send_request(out_req).await.map_err(|e| e.to_string())
                    }
                };

                let mut resp = match resp_res {
                    Ok(r) => r,
                    Err(err) => {
                        let entry = LoggerEntry::new()
                            .with_entry("target", format!("{req_host}:{req_port}"))
                            .with_entry("error", err.clone());
                        warn!(entry = entry, "MITM HTTP/1.1 upstream request failed (502)");
                        let _ = upstream_closed_tx.send(true);
                        if let Some(g) = finish_guard.take() {
                            g.finish_with_status_and_error(502, "Bad Gateway", "HTTP/1.1", err);
                        }
                        let mut bad_gw = empty_status_response(StatusCode::BAD_GATEWAY);
                        bad_gw
                            .headers_mut()
                            .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
                        return Ok::<_, RelayServiceError>(bad_gw);
                    }
                };

                let is_101 = resp.status() == StatusCode::SWITCHING_PROTOCOLS;
                let upstream_closing =
                    !is_101 && response_signals_connection_close(resp.version(), resp.headers());
                let upstream_upgrade = if is_101 {
                    Some(hyper::upgrade::on(&mut resp))
                } else {
                    None
                };

                let still_authorized_before_resp =
                    req_still_authorized && auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                strip_hop_by_hop_headers_preserving_upgrade(resp.headers_mut(), is_101);
                resp.headers_mut().remove(hyper::header::TRANSFER_ENCODING);

                let kind = classify_response_kind(resp.status(), resp.headers());
                let (mut resp_parts, resp_incoming) = resp.into_parts();
                let (resp_body_stream, resp_body_changes, resp_body_skip_reason) =
                    if still_authorized_before_resp
                        && !is_101
                        && kind != HttpKind::Sse
                        && req_method != hyper::Method::HEAD
                        && plan.has_response_json_rewrites()
                    {
                        let rw = maybe_rewrite_json_body(
                            &mut resp_parts.headers,
                            resp_incoming,
                            &plan.response_json_ops,
                            MAX_JSON_REWRITE_BODY_BYTES,
                            Some(resp_parts.status),
                            false,
                            auth_gate.as_deref(),
                        )
                        .await;
                        (rw.body, rw.records, rw.skip_reason)
                    } else {
                        (resp_incoming.boxed(), Vec::new(), None)
                    };

                let still_authorized = still_authorized_before_resp
                    && auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                let resp_changes = if still_authorized {
                    apply_header_rewrites(&mut resp_parts.headers, &plan.response_ops, false, None)
                } else {
                    Vec::new()
                };
                if upstream_closing || (!is_101 && !still_authorized) {
                    resp_parts
                        .headers
                        .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
                    let _ = upstream_closed_tx.send(true);
                }
                let compressed = has_content_encoding(&resp_parts.headers);

                let record_response = recorded_started && still_authorized;
                if record_response {
                    let proto = if kind == HttpKind::WebSocket {
                        "WebSocket"
                    } else {
                        "HTTP/1.1"
                    };
                    emit_response_started_action(
                        telemetry.as_ref(),
                        exchange_id,
                        resp_parts.status,
                        proto,
                        &resp_parts.headers,
                        kind,
                        plan.matched_rule_name.clone(),
                        plan.matched_url_rule_pattern.clone(),
                        resp_changes,
                        resp_body_changes,
                        resp_body_skip_reason,
                    );
                }

                if is_101 && let (Some(c_up), Some(u_up)) = (client_upgrade, upstream_upgrade) {
                    if record_response {
                        if let Some(g) = finish_guard.as_mut() {
                            g.disarm();
                        }
                    } else {
                        drop(finish_guard.take());
                    }
                    let ws_tel = if record_response {
                        telemetry
                            .as_ref()
                            .map(|(cid, rep)| (*cid, exchange_id, rep.clone()))
                    } else {
                        None
                    };
                    tokio::spawn(bridge_upgraded_websocket(
                        c_up,
                        u_up,
                        ws_tel,
                        conn_guard,
                        kind == HttpKind::WebSocket,
                        req_cancel,
                        auth_gate,
                    ));
                    return Ok(hyper::Response::from_parts(resp_parts, resp_body_stream));
                }

                if record_response {
                    if let Some(g) = finish_guard.as_mut() {
                        g.disarm();
                    }
                } else {
                    drop(finish_guard.take());
                }
                let final_resp_body = match telemetry.as_ref() {
                    Some((conn_id, reporter)) if record_response => TelemetryBody::response(
                        resp_body_stream,
                        *conn_id,
                        exchange_id,
                        reporter.clone(),
                        started_at_ms,
                        kind,
                        compressed,
                        true,
                        body_gap,
                        auth_gate,
                    ),
                    _ => resp_body_stream,
                };
                Ok(hyper::Response::from_parts(resp_parts, final_resp_body))
            }
        })
    };

    let server_conn = hyper::server::conn::http1::Builder::new()
        .half_close(true)
        .preserve_header_case(true)
        .auto_date_header(false)
        .max_buf_size(MAX_HTTP1_HEADER_BUF_SIZE)
        .max_headers(MAX_HTTP1_HEADERS)
        .serve_connection(TokioIo::new(client_stream), svc)
        .with_upgrades();
    tokio::pin!(server_conn);

    let mut shutdown_initiated = false;
    let res = loop {
        tokio::select! {
            res = &mut server_conn => break res,
            _ = upstream_closed_rx.wait_for(|&closed| closed), if !shutdown_initiated => {
                shutdown_initiated = true;
                server_conn.as_mut().graceful_shutdown();
            }
            changed = async {
                match policy_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            }, if scheme == "https" && !shutdown_initiated && policy_rx.is_some() => {
                if changed.is_ok()
                    && mitm_for_watch
                        .as_deref()
                        .is_some_and(|rt| !rt.should_decrypt(&conn_flow_for_watch))
                {
                    shutdown_initiated = true;
                    server_conn.as_mut().graceful_shutdown();
                }
            }
        }
    };
    match res {
        Ok(()) => Ok(()),
        Err(e) if is_benign_hyper_close(&e, shutdown_initiated) => Ok(()),
        Err(e) => Err(format_error_chain(&e)),
    }
}

fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(src) = cur {
        out.push_str(": ");
        out.push_str(&src.to_string());
        cur = src.source();
    }
    out
}

fn is_benign_hyper_close(err: &hyper::Error, shutdown_initiated: bool) -> bool {
    if err.is_closed()
        || err.is_incomplete_message()
        || err.is_canceled()
        || is_blocked_service_error(err)
    {
        return true;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::NotConnected
            )
        {
            return true;
        }
        cur = e.source();
    }
    if shutdown_initiated {
        let chain = format_error_chain(err).to_ascii_lowercase();
        if chain.contains("broken pipe")
            || chain.contains("unexpected eof")
            || chain.contains("connection reset")
            || chain.contains("close_notify")
            || chain.contains("goaway")
            || chain.contains("not a result of an error")
        {
            return true;
        }
    }
    false
}

fn normalize_authority_host(raw: &str) -> String {
    raw.trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Extracts `(host, port)` from an incoming HTTP/2 request before user rewrites and validates
/// that `:scheme` matches `expected_scheme` and that `:authority` and `Host` agree when both exist.
fn extract_and_validate_h2_authority(
    req: &Request<Incoming>,
    expected_scheme: &str,
    default_host: &str,
    default_port: u16,
) -> Option<(String, u16)> {
    if let Some(scheme) = req.uri().scheme_str()
        && !scheme.eq_ignore_ascii_case(expected_scheme)
    {
        return None;
    }
    let default_scheme_port = if expected_scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let from_uri = req.uri().authority().map(|auth| {
        (
            auth.host().to_string(),
            auth.port_u16().unwrap_or(default_scheme_port),
        )
    });
    let from_host_hdr = if req.headers().contains_key(hyper::header::HOST) {
        Some(host_from_header_or_default(
            req.headers(),
            default_host,
            default_scheme_port,
        ))
    } else {
        None
    };

    match (from_uri, from_host_hdr) {
        (Some((u_host, u_port)), Some((h_host, h_port))) => {
            if normalize_authority_host(&u_host) != normalize_authority_host(&h_host)
                || u_port != h_port
            {
                return None;
            }
            Some((u_host, u_port))
        }
        (Some(pair), None) | (None, Some(pair)) => Some(pair),
        (None, None) => Some((default_host.to_string(), default_port)),
    }
}

/// Relays an HTTP/2 tunnel connection (MITM-decrypted `https` or plaintext `h2c` `http`) with
/// concurrent multiplexed streams, streaming bodies (SSE-friendly), optional live Header Rewrites,
/// and exact post-rewrite `HttpDirectAction` telemetry.
#[allow(clippy::too_many_arguments)]
pub async fn serve_http2_tunnel_with_rewrites<C, U>(
    client_stream: C,
    upstream_stream: U,
    scheme: &'static str,
    default_host: String,
    default_port: u16,
    conn_remote_ip: Option<String>,
    app_identities: Vec<String>,
    enforce_app_filter: bool,
    mitm: Option<Arc<MitmRuntime>>,
    telemetry: Option<(u64, TrafficReporter)>,
    conn_cancel: CancellationToken,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, upstream_conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(true)
        .max_header_list_size(MAX_HTTP2_HEADER_LIST_SIZE)
        .handshake::<_, ProxyBody>(TokioIo::new(upstream_stream))
        .await
        .map_err(|e| format!("upstream HTTP/2 handshake failed: {e}"))?;

    let (upstream_closed_tx, mut upstream_closed_rx) = watch::channel(false);
    {
        let closed_tx = upstream_closed_tx.clone();
        let target_for_log = format!("{default_host}:{default_port}");
        tokio::spawn(async move {
            tokio::select! {
                _ = conn_cancel.cancelled() => {}
                res = upstream_conn => {
                    if let Err(err) = res {
                        let entry = LoggerEntry::new()
                            .with_entry("target", target_for_log)
                            .with_entry("error", err.to_string());
                        debug!(entry = entry, "upstream HTTP/2 connection ended with error");
                    }
                }
            }
            let _ = closed_tx.send(true);
        });
    }

    let next_ex_id = Arc::new(AtomicU64::new(1));
    let app_identities = Arc::new(app_identities);
    let default_host_norm = Arc::new(normalize_authority_host(&default_host));
    let default_host = Arc::new(default_host);
    let conn_remote_ip = Arc::new(conn_remote_ip);
    let conn_flow_for_watch = build_host_flow_context(
        &default_host,
        conn_remote_ip.as_deref(),
        &app_identities,
        enforce_app_filter,
    );
    let mut policy_rx = mitm.as_ref().map(|m| m.subscribe_policy_changes());
    let mitm_for_watch = mitm.clone();
    let default_scheme_port = if scheme == "https" { 443 } else { 80 };

    let svc = {
        let upstream_closed_tx = upstream_closed_tx.clone();
        service_fn(move |mut req: Request<Incoming>| {
            let mut sender = sender.clone();
            let next_ex_id = Arc::clone(&next_ex_id);
            let app_identities = Arc::clone(&app_identities);
            let default_host = Arc::clone(&default_host);
            let default_host_norm = Arc::clone(&default_host_norm);
            let conn_remote_ip = Arc::clone(&conn_remote_ip);
            let mitm = mitm.clone();
            let telemetry = telemetry.clone();
            let upstream_closed_tx = upstream_closed_tx.clone();

            async move {
                // Verify incoming HTTP/2 stream authority against the authenticated tunnel peer
                // BEFORE user header rewrites or forwarding. Reject coalesced/misdirected
                // cross-origin or cross-port requests with 421 Misdirected Request (RFC 9110).
                let Some((req_host, req_port)) =
                    extract_and_validate_h2_authority(&req, scheme, &default_host, default_port)
                else {
                    return Ok::<_, RelayServiceError>(empty_status_response(
                        StatusCode::MISDIRECTED_REQUEST,
                    ));
                };
                if normalize_authority_host(&req_host) != *default_host_norm
                    || req_port != default_port
                {
                    return Ok::<_, RelayServiceError>(empty_status_response(
                        StatusCode::MISDIRECTED_REQUEST,
                    ));
                }

                let origin_path = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string());
                let req_method = req.method().clone();
                let flow = build_host_flow_context(
                    &req_host,
                    conn_remote_ip.as_deref(),
                    &app_identities,
                    enforce_app_filter,
                );
                let (https_authorized, policy_epoch, plan) =
                    evaluate_tunnel_policy(mitm.as_deref(), scheme, &flow, &origin_path);
                if !https_authorized {
                    let _ = upstream_closed_tx.send(true);
                }

                let auth_gate = if scheme == "https" && https_authorized {
                    mitm.as_ref().map(|rt| {
                        Arc::new(LiveAuthGate::with_epoch(
                            Arc::clone(rt),
                            flow.clone(),
                            true,
                            policy_epoch,
                        ))
                    })
                } else {
                    None
                };

                if https_authorized && plan.blocked {
                    let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
                    let mut pairs = Vec::with_capacity(req.headers().len() + 1);
                    if let Some(auth) = req.uri().authority()
                        && !req.headers().contains_key(hyper::header::HOST)
                    {
                        pairs.push(("host".to_string(), auth.as_str().to_string()));
                    }
                    pairs.extend(headers_to_pairs(req.headers()));
                    let header_bytes = estimate_header_pair_bytes(&pairs);
                    emit_blocked_request_action(
                        telemetry.as_ref(),
                        exchange_id,
                        req_method.as_str(),
                        scheme,
                        &req_host,
                        req_port,
                        origin_path,
                        "HTTP/2",
                        pairs,
                        header_bytes,
                        plan.matched_rule_name.clone(),
                        plan.matched_url_rule_pattern.clone(),
                    );
                    return Err(RelayServiceError::BlockedByRule);
                }

                strip_http2_forbidden_headers(req.headers_mut());

                // Ensure HTTP/2 request URI has scheme + authority for `hyper` client.
                if req.uri().scheme().is_none() || req.uri().authority().is_none() {
                    let formatted_host = if req_host.contains(':') && !req_host.starts_with('[') {
                        format!("[{req_host}]")
                    } else {
                        req_host.clone()
                    };
                    let auth_str = if req_port == default_scheme_port {
                        formatted_host
                    } else {
                        format!("{formatted_host}:{req_port}")
                    };
                    if let Ok(full_uri) =
                        format!("{scheme}://{auth_str}{origin_path}").parse::<Uri>()
                    {
                        *req.uri_mut() = full_uri;
                    }
                }

                let (mut req_parts, req_incoming) = req.into_parts();
                let (req_body_stream, req_body_changes, req_body_skip_reason) =
                    if https_authorized && plan.has_request_json_rewrites() {
                        let rw = maybe_rewrite_json_body(
                            &mut req_parts.headers,
                            req_incoming,
                            &plan.request_json_ops,
                            MAX_JSON_REWRITE_BODY_BYTES,
                            None,
                            true,
                            auth_gate.as_deref(),
                        )
                        .await;
                        (rw.body, rw.records, rw.skip_reason)
                    } else {
                        (req_incoming.boxed(), Vec::new(), None)
                    };

                let req_still_authorized =
                    https_authorized && auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                if !req_still_authorized {
                    let _ = upstream_closed_tx.send(true);
                }

                let req_changes = if req_still_authorized {
                    apply_header_rewrites(
                        &mut req_parts.headers,
                        &plan.request_ops,
                        true,
                        Some(&mut req_parts.uri),
                    )
                } else {
                    Vec::new()
                };

                let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
                let started_at_ms = now_unix_ms();

                let recorded_started = if req_still_authorized
                    && telemetry.as_ref().is_some_and(|(_, r)| r.is_recording())
                {
                    let mut pairs = Vec::with_capacity(req_parts.headers.len() + 1);
                    if let Some(auth) = req_parts.uri.authority()
                        && !req_parts.headers.contains_key(hyper::header::HOST)
                    {
                        pairs.push(("host".to_string(), auth.as_str().to_string()));
                    }
                    pairs.extend(headers_to_pairs(&req_parts.headers));
                    let header_bytes = estimate_header_pair_bytes(&pairs);
                    emit_request_started_action(
                        telemetry.as_ref(),
                        exchange_id,
                        req_method.as_str(),
                        scheme,
                        &req_host,
                        req_port,
                        origin_path,
                        "HTTP/2",
                        pairs,
                        header_bytes,
                        started_at_ms,
                        plan.matched_rule_name.clone(),
                        plan.matched_url_rule_pattern.clone(),
                        req_changes,
                        req_body_changes,
                        req_body_skip_reason,
                    )
                } else {
                    false
                };

                // Guarantees `ResponseFinished { aborted: true }` even if Hyper drops this service
                // future upon an HTTP/2 `RST_STREAM` before upstream response headers arrive.
                let mut finish_guard = if recorded_started {
                    telemetry
                        .as_ref()
                        .map(|(cid, rep)| ExchangeFinishGuard::new(*cid, exchange_id, rep.clone()))
                } else {
                    None
                };

                let body_gap = Arc::new(AtomicBool::new(false));
                let out_req_body = match telemetry.as_ref() {
                    Some((conn_id, reporter)) => TelemetryBody::request(
                        req_body_stream,
                        *conn_id,
                        exchange_id,
                        reporter.clone(),
                        recorded_started,
                        Arc::clone(&body_gap),
                        auth_gate.clone(),
                    ),
                    None => req_body_stream,
                };
                let out_req = Request::from_parts(req_parts, out_req_body);

                let resp_res = if let Err(err) = sender.ready().await {
                    Err(format!("upstream HTTP/2 connection closed: {err}"))
                } else {
                    sender
                        .send_request(out_req)
                        .await
                        .map_err(|e| e.to_string())
                };

                let mut resp = match resp_res {
                    Ok(r) => r,
                    Err(err) => {
                        let entry = LoggerEntry::new()
                            .with_entry("target", format!("{req_host}:{req_port}"))
                            .with_entry("error", err.clone());
                        warn!(entry = entry, "MITM HTTP/2 upstream request failed (502)");
                        if sender.is_closed() {
                            let _ = upstream_closed_tx.send(true);
                        }
                        if let Some(g) = finish_guard.take() {
                            g.finish_with_status_and_error(502, "Bad Gateway", "HTTP/2", err);
                        }
                        return Ok::<_, RelayServiceError>(empty_status_response(
                            StatusCode::BAD_GATEWAY,
                        ));
                    }
                };

                let still_authorized_before_resp =
                    req_still_authorized && auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                if !still_authorized_before_resp {
                    let _ = upstream_closed_tx.send(true);
                }

                strip_http2_forbidden_headers(resp.headers_mut());

                let kind = classify_response_kind(resp.status(), resp.headers());
                let (mut resp_parts, resp_incoming) = resp.into_parts();
                let (resp_body_stream, resp_body_changes, resp_body_skip_reason) =
                    if still_authorized_before_resp
                        && kind != HttpKind::Sse
                        && req_method != hyper::Method::HEAD
                        && plan.has_response_json_rewrites()
                    {
                        let rw = maybe_rewrite_json_body(
                            &mut resp_parts.headers,
                            resp_incoming,
                            &plan.response_json_ops,
                            MAX_JSON_REWRITE_BODY_BYTES,
                            Some(resp_parts.status),
                            true,
                            auth_gate.as_deref(),
                        )
                        .await;
                        (rw.body, rw.records, rw.skip_reason)
                    } else {
                        (resp_incoming.boxed(), Vec::new(), None)
                    };

                let still_authorized = still_authorized_before_resp
                    && auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                if !still_authorized {
                    let _ = upstream_closed_tx.send(true);
                }
                let resp_changes = if still_authorized {
                    apply_header_rewrites(&mut resp_parts.headers, &plan.response_ops, true, None)
                } else {
                    Vec::new()
                };
                let compressed = has_content_encoding(&resp_parts.headers);

                let record_response = recorded_started && still_authorized;
                if record_response {
                    emit_response_started_action(
                        telemetry.as_ref(),
                        exchange_id,
                        resp_parts.status,
                        "HTTP/2",
                        &resp_parts.headers,
                        kind,
                        plan.matched_rule_name.clone(),
                        plan.matched_url_rule_pattern.clone(),
                        resp_changes,
                        resp_body_changes,
                        resp_body_skip_reason,
                    );
                }

                if record_response {
                    if let Some(g) = finish_guard.as_mut() {
                        g.disarm();
                    }
                } else {
                    drop(finish_guard.take());
                }
                let final_resp_body = match telemetry.as_ref() {
                    Some((conn_id, reporter)) if record_response => TelemetryBody::response(
                        resp_body_stream,
                        *conn_id,
                        exchange_id,
                        reporter.clone(),
                        started_at_ms,
                        kind,
                        compressed,
                        true,
                        body_gap,
                        auth_gate,
                    ),
                    _ => resp_body_stream,
                };
                Ok(hyper::Response::from_parts(resp_parts, final_resp_body))
            }
        })
    };

    let server_conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(true)
        .auto_date_header(false)
        .max_header_list_size(MAX_HTTP2_HEADER_LIST_SIZE)
        .max_concurrent_streams(MAX_HTTP2_CONCURRENT_STREAMS)
        .serve_connection(TokioIo::new(client_stream), svc);
    tokio::pin!(server_conn);

    let mut shutdown_initiated = false;
    let res = loop {
        tokio::select! {
            res = &mut server_conn => break res,
            _ = upstream_closed_rx.wait_for(|&closed| closed), if !shutdown_initiated => {
                shutdown_initiated = true;
                server_conn.as_mut().graceful_shutdown();
            }
            changed = async {
                match policy_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            }, if scheme == "https" && !shutdown_initiated && policy_rx.is_some() => {
                if changed.is_ok()
                    && mitm_for_watch
                        .as_deref()
                        .is_some_and(|rt| !rt.should_decrypt(&conn_flow_for_watch))
                {
                    shutdown_initiated = true;
                    server_conn.as_mut().graceful_shutdown();
                }
            }
        }
    };
    match res {
        Ok(()) => Ok(()),
        Err(e) if is_benign_hyper_close(&e, shutdown_initiated) => Ok(()),
        Err(e) => Err(format_error_chain(&e)),
    }
}

/// Result of locally peeking client bytes on a blocked connection (with zero upstream socket).
#[derive(Debug)]
pub(crate) enum LocalHttpPeekOutcome {
    Http1(Vec<u8>),
    Http2(Vec<u8>),
    ClosedEmpty,
    NonHttp,
}

/// Outcome of a local-only HTTP/1.x or HTTP/2 block sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockedSinkOutcome {
    /// Logged >= 1 real HTTP request.
    LoggedHttp,
    /// Client closed cleanly without sending any HTTP request (e.g. idle preconnect).
    ClosedIdle,
    /// Non-HTTP error or timeout before receiving a valid HTTP request.
    FallbackConnect,
}

/// Peeks initial client bytes locally without any upstream socket to distinguish HTTP/1.x,
/// HTTP/2 (`PRI * HTTP/2.0`), clean empty EOF, or non-HTTP binary protocols within a tight timeout.
pub(crate) async fn peek_client_http_local<C>(
    client: &mut C,
    timeout: Duration,
    cancel: &CancellationToken,
) -> LocalHttpPeekOutcome
where
    C: AsyncRead + Unpin,
{
    let mut prefix = Vec::with_capacity(256);
    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let want = (MAX_HTTP1_REQUEST_LINE_PEEK - prefix.len()).min(buf.len());
        if want == 0 {
            return LocalHttpPeekOutcome::NonHttp;
        }
        tokio::select! {
            _ = cancel.cancelled() => return LocalHttpPeekOutcome::ClosedEmpty,
            _ = tokio::time::sleep_until(deadline) => return LocalHttpPeekOutcome::NonHttp,
            res = client.read(&mut buf[..want]) => {
                match res {
                    Ok(0) => {
                        return if prefix.is_empty() {
                            LocalHttpPeekOutcome::ClosedEmpty
                        } else {
                            LocalHttpPeekOutcome::NonHttp
                        };
                    }
                    Err(_) => return LocalHttpPeekOutcome::NonHttp,
                    Ok(n) => {
                        prefix.extend_from_slice(&buf[..n]);
                        match classify_http_prefix(&prefix, true) {
                            HttpPrefixVerdict::Http1 => return LocalHttpPeekOutcome::Http1(prefix),
                            HttpPrefixVerdict::Http2 => return LocalHttpPeekOutcome::Http2(prefix),
                            HttpPrefixVerdict::NoMatch => return LocalHttpPeekOutcome::NonHttp,
                            HttpPrefixVerdict::NeedMore => {}
                        }
                    }
                }
            }
        }
    }
}

/// Local-only HTTP/1.x sink for whole-host `*` Block rules: reads the client's real HTTP method,
/// path, and request headers without dialing upstream, logs the blocked request to Traffic
/// Dashboard, and immediately aborts the TCP connection with zero HTTP response bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_blocked_http1_sink<C>(
    client_stream: C,
    scheme: &'static str,
    default_host: String,
    default_port: u16,
    blocked: &BlockedConnectMatch,
    telemetry: (u64, TrafficReporter),
    conn_cancel: CancellationToken,
) -> BlockedSinkOutcome
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let logged_any = Arc::new(AtomicBool::new(false));
    let next_ex_id = Arc::new(AtomicU64::new(1));
    let default_host = Arc::new(default_host);
    let card_name = Arc::new(blocked.card_name.clone());
    let rule_url = Arc::new(blocked.rule_url.clone());

    let svc = {
        let logged_any = Arc::clone(&logged_any);
        let next_ex_id = Arc::clone(&next_ex_id);
        let default_host = Arc::clone(&default_host);
        let card_name = Arc::clone(&card_name);
        let rule_url = Arc::clone(&rule_url);
        service_fn(move |req: Request<Incoming>| {
            let logged_any = Arc::clone(&logged_any);
            let next_ex_id = Arc::clone(&next_ex_id);
            let default_host = Arc::clone(&default_host);
            let card_name = Arc::clone(&card_name);
            let rule_url = Arc::clone(&rule_url);
            let telemetry = telemetry.clone();
            async move {
                let (req_host, req_port) = if scheme == "https" {
                    (default_host.as_str().to_string(), default_port)
                } else {
                    host_from_header_or_default(req.headers(), &default_host, default_port)
                };
                let origin_path = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string());
                let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
                emit_blocked_request_action(
                    Some(&telemetry),
                    exchange_id,
                    req.method().as_str(),
                    scheme,
                    &req_host,
                    req_port,
                    origin_path,
                    "HTTP/1.1",
                    headers_to_pairs(req.headers()),
                    estimate_header_bytes(req.headers()),
                    Some(card_name.as_str().to_string()),
                    Some(rule_url.as_str().to_string()),
                );
                logged_any.store(true, Ordering::Release);
                Err::<hyper::Response<ProxyBody>, RelayServiceError>(
                    RelayServiceError::BlockedByRule,
                )
            }
        })
    };

    let server_conn = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .max_buf_size(MAX_HTTP1_HEADER_BUF_SIZE)
        .max_headers(MAX_HTTP1_HEADERS)
        .serve_connection(TokioIo::new(client_stream), svc);

    let clean_idle = tokio::select! {
        _ = conn_cancel.cancelled() => true,
        _ = tokio::time::sleep(BLOCK_INSPECT_TIMEOUT) => false,
        res = server_conn => match res {
            Ok(()) => true,
            Err(ref e) => is_benign_hyper_close(e, false),
        },
    };

    if logged_any.load(Ordering::Acquire) {
        BlockedSinkOutcome::LoggedHttp
    } else if clean_idle {
        BlockedSinkOutcome::ClosedIdle
    } else {
        BlockedSinkOutcome::FallbackConnect
    }
}

/// Local-only HTTP/2 sink for whole-host `*` Block rules: reads the client's real HTTP/2
/// request(s) without dialing upstream, logs each as blocked, immediately resets each stream
/// (`RST_STREAM`) with zero HTTP response bytes, and closes the connection after a brief drain
/// window so initial multiplexed requests in the same burst are captured cleanly.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_blocked_http2_sink<C>(
    client_stream: C,
    scheme: &'static str,
    default_host: String,
    default_port: u16,
    blocked: &BlockedConnectMatch,
    telemetry: (u64, TrafficReporter),
    conn_cancel: CancellationToken,
) -> BlockedSinkOutcome
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let blocked_count = Arc::new(AtomicUsize::new(0));
    let next_ex_id = Arc::new(AtomicU64::new(1));
    let first_blocked = Arc::new(Notify::new());
    let cap_hit = Arc::new(Notify::new());
    let default_host = Arc::new(default_host);
    let card_name = Arc::new(blocked.card_name.clone());
    let rule_url = Arc::new(blocked.rule_url.clone());

    let svc = {
        let blocked_count = Arc::clone(&blocked_count);
        let next_ex_id = Arc::clone(&next_ex_id);
        let first_blocked = Arc::clone(&first_blocked);
        let cap_hit = Arc::clone(&cap_hit);
        let default_host = Arc::clone(&default_host);
        let card_name = Arc::clone(&card_name);
        let rule_url = Arc::clone(&rule_url);
        service_fn(move |req: Request<Incoming>| {
            let blocked_count = Arc::clone(&blocked_count);
            let next_ex_id = Arc::clone(&next_ex_id);
            let first_blocked = Arc::clone(&first_blocked);
            let cap_hit = Arc::clone(&cap_hit);
            let default_host = Arc::clone(&default_host);
            let card_name = Arc::clone(&card_name);
            let rule_url = Arc::clone(&rule_url);
            let telemetry = telemetry.clone();
            async move {
                let (req_host, req_port) = if scheme == "https" {
                    (default_host.as_str().to_string(), default_port)
                } else {
                    extract_and_validate_h2_authority(&req, scheme, &default_host, default_port)
                        .unwrap_or_else(|| (default_host.as_str().to_string(), default_port))
                };
                let origin_path = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string());
                let mut pairs = Vec::with_capacity(req.headers().len() + 1);
                if let Some(auth) = req.uri().authority()
                    && !req.headers().contains_key(hyper::header::HOST)
                {
                    pairs.push(("host".to_string(), auth.as_str().to_string()));
                }
                pairs.extend(headers_to_pairs(req.headers()));
                let header_bytes = estimate_header_pair_bytes(&pairs);
                let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
                emit_blocked_request_action(
                    Some(&telemetry),
                    exchange_id,
                    req.method().as_str(),
                    scheme,
                    &req_host,
                    req_port,
                    origin_path,
                    "HTTP/2",
                    pairs,
                    header_bytes,
                    Some(card_name.as_str().to_string()),
                    Some(rule_url.as_str().to_string()),
                );
                let prev = blocked_count.fetch_add(1, Ordering::AcqRel);
                if prev == 0 {
                    first_blocked.notify_one();
                }
                if prev + 1 >= MAX_BLOCKED_H2_STREAMS as usize {
                    cap_hit.notify_one();
                }
                Err::<hyper::Response<ProxyBody>, RelayServiceError>(
                    RelayServiceError::BlockedByRule,
                )
            }
        })
    };

    let server_conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .adaptive_window(true)
        .auto_date_header(false)
        .max_header_list_size(MAX_HTTP2_HEADER_LIST_SIZE)
        .max_concurrent_streams(MAX_BLOCKED_H2_STREAMS)
        .serve_connection(TokioIo::new(client_stream), svc);
    tokio::pin!(server_conn);

    let hard_deadline = tokio::time::Instant::now() + BLOCK_INSPECT_TIMEOUT;
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    let mut shutdown_initiated = false;
    let mut clean_idle = false;

    loop {
        let next_deadline = drain_deadline
            .map(|d| d.min(hard_deadline))
            .unwrap_or(hard_deadline);
        tokio::select! {
            _ = conn_cancel.cancelled() => {
                clean_idle = true;
                break;
            }
            res = &mut server_conn => {
                clean_idle = match res {
                    Ok(()) => true,
                    Err(ref e) => is_benign_hyper_close(e, shutdown_initiated),
                };
                break;
            }
            _ = first_blocked.notified(), if drain_deadline.is_none() && !shutdown_initiated => {
                drain_deadline = Some(tokio::time::Instant::now() + BLOCK_H2_DRAIN_WINDOW);
            }
            _ = cap_hit.notified(), if !shutdown_initiated => {
                shutdown_initiated = true;
                server_conn.as_mut().graceful_shutdown();
                drain_deadline = Some(tokio::time::Instant::now() + BLOCK_H2_GOAWAY_GRACE);
            }
            _ = tokio::time::sleep_until(next_deadline) => {
                if !shutdown_initiated && drain_deadline.is_some() {
                    shutdown_initiated = true;
                    server_conn.as_mut().graceful_shutdown();
                    drain_deadline = Some(tokio::time::Instant::now() + BLOCK_H2_GOAWAY_GRACE);
                } else {
                    break;
                }
            }
        }
    }

    if blocked_count.load(Ordering::Acquire) > 0 {
        BlockedSinkOutcome::LoggedHttp
    } else if clean_idle {
        BlockedSinkOutcome::ClosedIdle
    } else {
        BlockedSinkOutcome::FallbackConnect
    }
}
