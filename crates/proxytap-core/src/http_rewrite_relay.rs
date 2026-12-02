use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxytap_logger::{LoggerEntry, debug, warn};
use proxytap_mitm::{
    HeaderRewriteAction, HeaderRewriteOp, MitmFlowContext, is_valid_header_name_token,
    validate_header_action,
};
use proxytap_traffic::{
    Direction, HeaderRewriteRecord, HttpAction, HttpKind, HttpRewriteSummary, SseStreamParser,
    TrafficEvent, TrafficReporter, TrafficRewriteOp, WebSocketDecoder, now_unix_ms,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;

use crate::mitm_proxy::MitmRuntime;
use crate::traffic_tap::ConnTelemetryGuard;

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;
pub type ProxyResponse = Response<ProxyBody>;

const MAX_WS_FRAME_PAYLOAD: usize = 256 * 1024;
const MAX_SSE_EVENT_BYTES: usize = 2 * 1024 * 1024;
/// Generous HTTP/2 header list limit (1 MiB) so sites with large SSO/session cookies or CSP
/// headers (e.g. corporate Lark/Feishu Wiki) never trip hyper's 16 KiB default with a 502.
const MAX_HTTP2_HEADER_LIST_SIZE: u32 = 1024 * 1024;
const MAX_HTTP2_CONCURRENT_STREAMS: u32 = 256;
const MAX_HTTP2_SERVER_PREFACE_PEEK: usize = 16 * 1024;
const MAX_HTTP1_REQUEST_LINE_PEEK: usize = 16 * 1024;
const PEEK_IO_TIMEOUT: Duration = Duration::from_secs(15);
const WS_HALF_CLOSE_GRACE: Duration = Duration::from_secs(15);
pub(crate) const MAX_HTTP1_HEADER_BUF_SIZE: usize = 512 * 1024;
pub(crate) const MAX_HTTP1_HEADERS: usize = 256;

const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Http2ServerPrefaceVerdict {
    Http2Settings,
    NeedMore,
    NotHttp2,
}

/// Checks whether bytes received from an ALPN `h2` upstream start with an RFC 9113 §3.4 server
/// connection preface (`SETTINGS` frame: type `0x04` at byte 3, stream ID `0` at bytes 5..9).
fn classify_http2_server_preface(bytes: &[u8]) -> Http2ServerPrefaceVerdict {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpPrefixVerdict {
    Http1,
    Http2,
    NeedMore,
    NoMatch,
}

fn classify_http_prefix(bytes: &[u8], allow_http2: bool) -> HttpPrefixVerdict {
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

pub async fn peek_for_http_with_timeout<C, U>(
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

/// Applies ordered ModHeader-style rewrite operations to an HTTP/1.1 or HTTP/2 `HeaderMap`
/// (and `:authority` on HTTP/2 requests when `Host` is rewritten) and returns exact change records.
pub fn apply_header_rewrites(
    headers: &mut HeaderMap,
    ops: &[HeaderRewriteAction],
    is_http2: bool,
    mut uri: Option<&mut Uri>,
) -> Vec<HeaderRewriteRecord> {
    let mut changes = Vec::new();

    for op in ops {
        if !op.enabled || validate_header_action(op).is_err() {
            continue;
        }
        let trimmed_name = op.name.trim();

        // Special handling for `Host` on HTTP/2 requests (`:authority` pseudo-header).
        if is_http2
            && trimmed_name.eq_ignore_ascii_case("host")
            && let Some(req_uri) = uri.as_deref_mut()
        {
            match op.op {
                HeaderRewriteOp::Set | HeaderRewriteOp::Replace => {
                    let old_val =
                        req_uri
                            .authority()
                            .map(|a| a.as_str().to_string())
                            .or_else(|| {
                                headers
                                    .get(hyper::header::HOST)
                                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                            });
                    if op.op == HeaderRewriteOp::Replace && old_val.is_none() {
                        continue;
                    }
                    if let Ok(new_auth) = op.value.parse::<hyper::http::uri::Authority>() {
                        let mut parts = req_uri.clone().into_parts();
                        parts.authority = Some(new_auth);
                        if parts.scheme.is_none() {
                            parts.scheme = Some(hyper::http::uri::Scheme::HTTPS);
                        }
                        if parts.path_and_query.is_none() {
                            parts.path_and_query =
                                Some(hyper::http::uri::PathAndQuery::from_static("/"));
                        }
                        if let Ok(rebuilt) = Uri::from_parts(parts) {
                            *req_uri = rebuilt;
                            headers.remove(hyper::header::HOST);
                            changes.push(HeaderRewriteRecord {
                                name: trimmed_name.to_string(),
                                op: if op.op == HeaderRewriteOp::Replace {
                                    TrafficRewriteOp::Replace
                                } else {
                                    TrafficRewriteOp::Set
                                },
                                value: Some(op.value.clone()),
                                old_value: old_val,
                            });
                        }
                    }
                }
                HeaderRewriteOp::Remove => {
                    let prev = collect_header_values(headers, &hyper::header::HOST);
                    if !prev.is_empty() {
                        headers.remove(hyper::header::HOST);
                        changes.push(HeaderRewriteRecord {
                            name: trimmed_name.to_string(),
                            op: TrafficRewriteOp::Remove,
                            value: None,
                            old_value: Some(prev.join(", ")),
                        });
                    }
                }
                HeaderRewriteOp::Append => {}
            }
            continue;
        }

        let Ok(name) = HeaderName::from_bytes(trimmed_name.as_bytes()) else {
            continue;
        };

        match op.op {
            HeaderRewriteOp::Set => {
                let Ok(val) = HeaderValue::from_str(&op.value) else {
                    continue;
                };
                let prev = collect_header_values(headers, &name);
                let old_value = if prev.is_empty() {
                    None
                } else {
                    Some(prev.join(", "))
                };
                headers.insert(name, val);
                changes.push(HeaderRewriteRecord {
                    name: trimmed_name.to_string(),
                    op: TrafficRewriteOp::Set,
                    value: Some(op.value.clone()),
                    old_value,
                });
            }
            HeaderRewriteOp::Replace => {
                let prev = collect_header_values(headers, &name);
                if !prev.is_empty()
                    && let Ok(val) = HeaderValue::from_str(&op.value)
                {
                    headers.insert(name, val);
                    changes.push(HeaderRewriteRecord {
                        name: trimmed_name.to_string(),
                        op: TrafficRewriteOp::Replace,
                        value: Some(op.value.clone()),
                        old_value: Some(prev.join(", ")),
                    });
                }
            }
            HeaderRewriteOp::Append => {
                let Ok(val) = HeaderValue::from_str(&op.value) else {
                    continue;
                };
                headers.append(name, val);
                changes.push(HeaderRewriteRecord {
                    name: trimmed_name.to_string(),
                    op: TrafficRewriteOp::Append,
                    value: Some(op.value.clone()),
                    old_value: None,
                });
            }
            HeaderRewriteOp::Remove => {
                let prev = collect_header_values(headers, &name);
                if !prev.is_empty() {
                    headers.remove(&name);
                    changes.push(HeaderRewriteRecord {
                        name: trimmed_name.to_string(),
                        op: TrafficRewriteOp::Remove,
                        value: None,
                        old_value: Some(prev.join(", ")),
                    });
                }
            }
        }
    }

    changes
}

fn collect_header_values(headers: &HeaderMap, name: &HeaderName) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect()
}

pub fn empty_status_response(status: StatusCode) -> ProxyResponse {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("valid status response")
}

pub fn headers_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

pub fn estimate_header_bytes(headers: &HeaderMap) -> u64 {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().len() + 2 + v.len() + 2) as u64)
        .sum()
}

pub fn estimate_header_pair_bytes(pairs: &[(String, String)]) -> u64 {
    pairs
        .iter()
        .map(|(k, v)| (k.len() + 2 + v.len() + 2) as u64)
        .sum()
}

pub fn is_upgrade_request(headers: &HeaderMap) -> bool {
    headers.contains_key(hyper::header::UPGRADE)
        && headers
            .get_all(hyper::header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|s| {
                s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            })
}

/// Returns `true` when an upstream HTTP/1.x response signals that the connection will close
/// after this message (explicit `Connection: close`, or HTTP/1.0 without `Connection: keep-alive`).
pub fn response_signals_connection_close(version: Version, headers: &HeaderMap) -> bool {
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    for val in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for tok in s.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("close") {
                    saw_close = true;
                } else if t.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    saw_close || (version == Version::HTTP_10 && !saw_keep_alive)
}

/// End-to-end semantic / framing headers that must never be deleted solely because an untrusted
/// peer listed them in a `Connection:` header.
fn is_protected_end_to_end_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "content-type"
            | "content-encoding"
            | "authorization"
            | "cookie"
            | "set-cookie"
            | "location"
            | "origin"
            | "referer"
    )
}

pub fn strip_hop_by_hop_headers_preserving_upgrade(
    headers: &mut HeaderMap,
    preserve_upgrade: bool,
) {
    let saved_upgrade = if preserve_upgrade {
        headers.get(hyper::header::UPGRADE).cloned()
    } else {
        None
    };

    let extra_names: Vec<HeaderName> = headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|tok| HeaderName::from_bytes(tok.trim().as_bytes()).ok())
        .collect();
    for name in extra_names {
        if (preserve_upgrade && name == hyper::header::UPGRADE)
            || is_protected_end_to_end_header(&name)
        {
            continue;
        }
        headers.remove(&name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "upgrade",
    ] {
        headers.remove(name);
    }

    if let Some(upg) = saved_upgrade {
        headers.insert(hyper::header::UPGRADE, upg);
        headers.insert(
            hyper::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
    }
}

pub fn strip_http2_forbidden_headers(headers: &mut HeaderMap) {
    let extra_names: Vec<HeaderName> = headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|tok| HeaderName::from_bytes(tok.trim().as_bytes()).ok())
        .collect();
    for name in extra_names {
        if is_protected_end_to_end_header(&name) {
            continue;
        }
        headers.remove(&name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    // RFC 9113 §8.2.2: `te` is only permitted with value `trailers`.
    if let Some(te) = headers.get(hyper::header::TE)
        && te
            .to_str()
            .is_ok_and(|s| !s.trim().eq_ignore_ascii_case("trailers"))
    {
        headers.remove(hyper::header::TE);
    }
}

pub fn classify_response_kind(status: StatusCode, headers: &HeaderMap) -> HttpKind {
    if status == StatusCode::SWITCHING_PROTOCOLS
        && headers
            .get(hyper::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
    {
        return HttpKind::WebSocket;
    }
    let is_sse = headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
    if is_sse {
        HttpKind::Sse
    } else {
        HttpKind::Http
    }
}

fn has_content_encoding(headers: &HeaderMap) -> bool {
    headers
        .get(hyper::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let trimmed = v.trim();
            !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity")
        })
}

/// Lock-free fast-path authorization checker for in-flight HTTPS MITM body and WebSocket capture.
/// Avoids acquiring `MitmRuntime`'s `RwLock` unless the policy epoch actually changed.
pub struct LiveAuthGate {
    mitm: Arc<MitmRuntime>,
    flow: MitmFlowContext,
    last_epoch: AtomicU64,
    authorized: AtomicBool,
}

impl LiveAuthGate {
    pub fn new(mitm: Arc<MitmRuntime>, flow: MitmFlowContext, initial_authorized: bool) -> Self {
        let epoch = mitm.policy_epoch();
        Self {
            mitm,
            flow,
            last_epoch: AtomicU64::new(epoch),
            authorized: AtomicBool::new(initial_authorized),
        }
    }

    pub fn is_authorized(&self) -> bool {
        let cur = self.mitm.policy_epoch();
        if cur == self.last_epoch.load(Ordering::Acquire) {
            return self.authorized.load(Ordering::Acquire);
        }
        let ok = self.mitm.should_decrypt(&self.flow);
        self.authorized.store(ok, Ordering::Release);
        self.last_epoch.store(cur, Ordering::Release);
        ok
    }
}

/// Producer-side body copy cap matching `TrafficConfig::default().max_body_bytes` plus 1 byte
/// so `TrafficStore` still flips `*_body_truncated` accurately while large streams allocate
/// zero payload copies after the 2 MiB capture window.
const MAX_TELEMETRY_BODY_CAPTURE_BYTES: usize = 2 * 1024 * 1024 + 1;

/// Streaming body wrapper that forwards every `hyper::body::Incoming` frame untouched while
/// emitting bounded, non-blocking `TrafficEvent::HttpDirectAction` chunks and live SSE events.
pub struct TelemetryBody {
    inner: Incoming,
    conn_id: u64,
    exchange_id: u64,
    reporter: TrafficReporter,
    is_response: bool,
    started_at_ms: i64,
    sse: Option<SseStreamParser>,
    captured_body_bytes: usize,
    body_gap: bool,
    shared_gap: Arc<AtomicBool>,
    auth_gate: Option<Arc<LiveAuthGate>>,
    body_error: Option<String>,
    finished: bool,
}

impl TelemetryBody {
    pub fn request(
        inner: Incoming,
        conn_id: u64,
        exchange_id: u64,
        reporter: TrafficReporter,
        recorded_started: bool,
        shared_gap: Arc<AtomicBool>,
        auth_gate: Option<Arc<LiveAuthGate>>,
    ) -> ProxyBody {
        if !recorded_started {
            return inner.boxed();
        }
        Self {
            inner,
            conn_id,
            exchange_id,
            reporter,
            is_response: false,
            started_at_ms: 0,
            sse: None,
            captured_body_bytes: 0,
            body_gap: false,
            shared_gap,
            auth_gate,
            body_error: None,
            finished: false,
        }
        .boxed()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn response(
        inner: Incoming,
        conn_id: u64,
        exchange_id: u64,
        reporter: TrafficReporter,
        started_at_ms: i64,
        kind: HttpKind,
        compressed: bool,
        recorded_started: bool,
        shared_gap: Arc<AtomicBool>,
        auth_gate: Option<Arc<LiveAuthGate>>,
    ) -> ProxyBody {
        if !recorded_started {
            return inner.boxed();
        }
        // If upstream already marked END_STREAM on headers (e.g., 204/304/HEAD/302 with empty
        // body), emit clean EOF immediately and pass `inner` untouched so hyper sends END_STREAM
        // directly on the response HEADERS frame without injecting a spurious `content-length: 0`.
        if inner.is_end_stream() {
            reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseFinished {
                    exchange_id,
                    timestamp_ms: now_unix_ms(),
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: shared_gap.load(Ordering::Acquire),
                    error: None,
                },
                rewrite: None,
            });
            return inner.boxed();
        }
        let sse = (kind == HttpKind::Sse && !compressed)
            .then(|| SseStreamParser::with_max_event_bytes(MAX_SSE_EVENT_BYTES));
        Self {
            inner,
            conn_id,
            exchange_id,
            reporter,
            is_response: true,
            started_at_ms,
            sse,
            captured_body_bytes: 0,
            body_gap: false,
            shared_gap,
            auth_gate,
            body_error: None,
            finished: false,
        }
        .boxed()
    }

    fn emit_finish(&mut self, aborted: bool) {
        if !self.is_response || self.finished {
            return;
        }
        self.finished = true;
        let now = now_unix_ms();
        let req_gap = self.shared_gap.load(Ordering::Acquire);
        let (sse_events, sse_truncated) = match self.sse.as_mut() {
            Some(parser) => {
                let evts = parser.finish(self.started_at_ms, now);
                (evts, parser.was_truncated())
            }
            None => (Vec::new(), self.body_gap),
        };
        let error = self
            .body_error
            .take()
            .or_else(|| aborted.then(|| "response stream closed before completion".to_string()));
        self.reporter
            .emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id: self.conn_id,
                action: HttpAction::ResponseFinished {
                    exchange_id: self.exchange_id,
                    timestamp_ms: now,
                    sse_events,
                    sse_truncated: sse_truncated || self.body_gap,
                    aborted: aborted || self.body_gap || req_gap,
                    error,
                },
                rewrite: None,
            });
    }
}

impl Body for TelemetryBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let res = Pin::new(&mut self.inner).poll_frame(cx);
        match &res {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && !data.is_empty()
                    && !self.body_gap
                {
                    let auth_ok = self.auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                    if !self.reporter.is_recording() || !auth_ok {
                        // Recording paused or HTTPS MITM authorization revoked mid-body:
                        // immediately stop capturing chunks or SSE; `emit_finish` marks incomplete.
                        self.body_gap = true;
                        self.shared_gap.store(true, Ordering::Release);
                        self.sse = None;
                    } else if self.is_response {
                        let now = now_unix_ms();
                        let started = self.started_at_ms;
                        let (sse_events, sse_truncated) = match self.sse.as_mut() {
                            Some(parser) => {
                                let evts = parser.feed(data, started, now);
                                (evts, parser.was_truncated())
                            }
                            None => (Vec::new(), false),
                        };
                        let rem = MAX_TELEMETRY_BODY_CAPTURE_BYTES
                            .saturating_sub(self.captured_body_bytes);
                        let captured = if rem > 0 {
                            let take = data.len().min(rem);
                            self.captured_body_bytes += take;
                            data[..take].to_vec()
                        } else {
                            Vec::new()
                        };
                        if !self.reporter.try_emit(TrafficEvent::HttpDirectAction {
                            conn_id: self.conn_id,
                            action: HttpAction::ResponseBodyChunk {
                                exchange_id: self.exchange_id,
                                data: captured,
                                wire_bytes: data.len() as u64,
                                sse_events,
                                sse_truncated,
                            },
                            rewrite: None,
                        }) {
                            self.body_gap = true;
                            self.shared_gap.store(true, Ordering::Release);
                            self.sse = None;
                        }
                    } else {
                        let rem = MAX_TELEMETRY_BODY_CAPTURE_BYTES
                            .saturating_sub(self.captured_body_bytes);
                        let captured = if rem > 0 {
                            let take = data.len().min(rem);
                            self.captured_body_bytes += take;
                            data[..take].to_vec()
                        } else {
                            Vec::new()
                        };
                        if !self.reporter.try_emit(TrafficEvent::HttpDirectAction {
                            conn_id: self.conn_id,
                            action: HttpAction::RequestBodyChunk {
                                exchange_id: self.exchange_id,
                                data: captured,
                                wire_bytes: data.len() as u64,
                            },
                            rewrite: None,
                        }) {
                            self.body_gap = true;
                            self.shared_gap.store(true, Ordering::Release);
                        }
                    }
                }
            }
            Poll::Ready(None) => {
                self.emit_finish(false);
            }
            Poll::Ready(Some(Err(err))) => {
                self.body_error = Some(format!("body stream error: {err}"));
                self.emit_finish(true);
            }
            Poll::Pending => {}
        }
        res
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for TelemetryBody {
    fn drop(&mut self) {
        let aborted = !self.inner.is_end_stream();
        self.emit_finish(aborted);
    }
}

pub fn build_host_flow_context(
    host: &str,
    conn_remote_ip: Option<&str>,
    app_identities: &[String],
    enforce_app_filter: bool,
) -> MitmFlowContext {
    let trimmed = host.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let (hostname, remote_ip) = if stripped.parse::<IpAddr>().is_ok() {
        (None, Some(stripped.to_string()))
    } else {
        (
            Some(stripped.to_string()),
            conn_remote_ip
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        )
    };
    MitmFlowContext {
        pid: None,
        verified_self_component: false,
        app_identities: app_identities.to_vec(),
        hostname,
        remote_ip,
        enforce_app_filter,
    }
}

fn host_from_header_or_default(
    headers: &HeaderMap,
    default_host: &str,
    default_port: u16,
) -> (String, u16) {
    if let Some(val) = headers.get(hyper::header::HOST)
        && let Ok(s) = val.to_str()
    {
        let trimmed = s.trim();
        if let Some(rest) = trimmed.strip_prefix('[')
            && let Some((ipv6, after)) = rest.split_once(']')
        {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (ipv6.to_string(), port);
        }
        if let Some((h, p_str)) = trimmed.rsplit_once(':')
            && !h.contains(':')
            && let Ok(p) = p_str.parse::<u16>()
        {
            return (h.to_string(), p);
        }
        if !trimmed.is_empty() {
            return (trimmed.to_string(), default_port);
        }
    }
    (default_host.to_string(), default_port)
}

/// RAII guard that emits `HttpAction::ResponseFinished { aborted: true }` if a service future
/// (e.g. HTTP/2 `RST_STREAM` before upstream response headers arrive) is dropped after
/// `RequestStarted` was emitted and before ownership transfers to `TelemetryBody::response` or
/// `bridge_upgraded_websocket`.
pub struct ExchangeFinishGuard {
    inner: Option<(u64, u64, TrafficReporter)>,
    error: Option<String>,
}

impl ExchangeFinishGuard {
    pub fn new(conn_id: u64, exchange_id: u64, reporter: TrafficReporter) -> Self {
        Self {
            inner: Some((conn_id, exchange_id, reporter)),
            error: None,
        }
    }

    pub fn disarm(&mut self) {
        self.inner = None;
    }

    /// Emits a synthetic proxy error response (`status` such as `502 Bad Gateway`) together with
    /// the exact failure reason and disarms the guard.
    pub fn finish_with_status_and_error(
        mut self,
        status: u16,
        status_text: &str,
        protocol: &str,
        error: String,
    ) {
        if let Some((conn_id, exchange_id, reporter)) = self.inner.take() {
            let now = now_unix_ms();
            reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseStarted {
                    exchange_id,
                    status,
                    status_text: status_text.to_string(),
                    protocol: protocol.to_string(),
                    headers: Vec::new(),
                    header_bytes: 0,
                    kind: HttpKind::Http,
                    timestamp_ms: now,
                },
                rewrite: None,
            });
            reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseFinished {
                    exchange_id,
                    timestamp_ms: now,
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: true,
                    error: Some(error),
                },
                rewrite: None,
            });
        }
    }
}

impl Drop for ExchangeFinishGuard {
    fn drop(&mut self) {
        if let Some((conn_id, exchange_id, reporter)) = self.inner.take() {
            let error = self
                .error
                .take()
                .or_else(|| Some("request aborted before upstream response".to_string()));
            reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseFinished {
                    exchange_id,
                    timestamp_ms: now_unix_ms(),
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: true,
                    error,
                },
                rewrite: None,
            });
        }
    }
}

pub async fn bridge_upgraded_websocket(
    client_upgrade: hyper::upgrade::OnUpgrade,
    upstream_upgrade: hyper::upgrade::OnUpgrade,
    telemetry: Option<(u64, u64, TrafficReporter)>,
    conn_guard: Option<Arc<ConnTelemetryGuard>>,
    is_websocket: bool,
    conn_cancel: CancellationToken,
    auth_gate: Option<Arc<LiveAuthGate>>,
) {
    // Hold `_conn_guard` for the full lifetime of the upgraded tunnel so `ConnClosed` is not
    // emitted prematurely when hyper finishes the HTTP 101 handoff.
    let _conn_guard = conn_guard;
    let upgraded = tokio::select! {
        _ = conn_cancel.cancelled() => None,
        pair = async { tokio::join!(client_upgrade, upstream_upgrade) } => match pair {
            (Ok(c), Ok(u)) => Some((c, u)),
            _ => None,
        },
    };
    let Some((client_io, upstream_io)) = upgraded else {
        if let Some((conn_id, exchange_id, reporter)) = telemetry {
            reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseFinished {
                    exchange_id,
                    timestamp_ms: now_unix_ms(),
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: true,
                    error: Some("WebSocket upgrade failed or cancelled".to_string()),
                },
                rewrite: None,
            });
        }
        return;
    };

    let client = TokioIo::new(client_io);
    let upstream = TokioIo::new(upstream_io);
    bridge_upgraded_streams_with_grace(
        client,
        upstream,
        telemetry,
        is_websocket,
        conn_cancel,
        WS_HALF_CLOSE_GRACE,
        auth_gate,
    )
    .await;
}

async fn bridge_upgraded_streams_with_grace<C, U>(
    client: C,
    upstream: U,
    telemetry: Option<(u64, u64, TrafficReporter)>,
    is_websocket: bool,
    conn_cancel: CancellationToken,
    half_close_grace: Duration,
    auth_gate: Option<Arc<LiveAuthGate>>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let ws_telemetry = telemetry
        .as_ref()
        .filter(|_| is_websocket)
        .map(|(cid, eid, rep)| (*cid, *eid, rep.clone()));
    let decoder = ws_telemetry
        .as_ref()
        .map(|_| Arc::new(std::sync::Mutex::new(WebSocketDecoder::default())));
    let ws_gap = Arc::new(AtomicBool::new(false));

    let dec_c2s = decoder.clone();
    let tel_c2s = ws_telemetry.clone();
    let gap_c2s = Arc::clone(&ws_gap);
    let auth_c2s = auth_gate.clone();
    let c2s = async move {
        let mut buf = [0u8; 8192];
        let mut capture_gap = false;
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                let _ = uw.shutdown().await;
                break;
            }
            if !capture_gap
                && let (Some((conn_id, exchange_id, rep_c2s)), Some(dec_c2s)) =
                    (tel_c2s.as_ref(), dec_c2s.as_ref())
            {
                let auth_ok = auth_c2s.as_ref().is_none_or(|g| g.is_authorized());
                if !rep_c2s.is_recording() || !auth_ok {
                    // Recording paused or HTTPS MITM revoked mid-session: stop capturing frames
                    // immediately so no unauthorized plaintext is recorded and framing never desyncs.
                    capture_gap = true;
                    gap_c2s.store(true, Ordering::Release);
                } else if let Ok(mut d) = dec_c2s.lock() {
                    let frames = d.feed(
                        Direction::Outbound,
                        &buf[..n],
                        now_unix_ms(),
                        MAX_WS_FRAME_PAYLOAD,
                    );
                    if !frames.is_empty()
                        && !rep_c2s.try_emit(TrafficEvent::HttpDirectAction {
                            conn_id: *conn_id,
                            action: HttpAction::WsFrames {
                                exchange_id: *exchange_id,
                                frames,
                            },
                            rewrite: None,
                        })
                    {
                        capture_gap = true;
                        gap_c2s.store(true, Ordering::Release);
                    }
                }
            }
            uw.write_all(&buf[..n]).await?;
        }
        Ok::<_, std::io::Error>(())
    };

    let dec_s2c = decoder;
    let tel_s2c = ws_telemetry;
    let gap_s2c = Arc::clone(&ws_gap);
    let auth_s2c = auth_gate;
    let s2c = async move {
        let mut buf = [0u8; 8192];
        let mut capture_gap = false;
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = cw.shutdown().await;
                break;
            }
            if !capture_gap
                && let (Some((conn_id, exchange_id, rep_s2c)), Some(dec_s2c)) =
                    (tel_s2c.as_ref(), dec_s2c.as_ref())
            {
                let auth_ok = auth_s2c.as_ref().is_none_or(|g| g.is_authorized());
                if !rep_s2c.is_recording() || !auth_ok {
                    capture_gap = true;
                    gap_s2c.store(true, Ordering::Release);
                } else if let Ok(mut d) = dec_s2c.lock() {
                    let frames = d.feed(
                        Direction::Inbound,
                        &buf[..n],
                        now_unix_ms(),
                        MAX_WS_FRAME_PAYLOAD,
                    );
                    if !frames.is_empty()
                        && !rep_s2c.try_emit(TrafficEvent::HttpDirectAction {
                            conn_id: *conn_id,
                            action: HttpAction::WsFrames {
                                exchange_id: *exchange_id,
                                frames,
                            },
                            rewrite: None,
                        })
                    {
                        capture_gap = true;
                        gap_s2c.store(true, Ordering::Release);
                    }
                }
            }
            cw.write_all(&buf[..n]).await?;
        }
        Ok::<_, std::io::Error>(())
    };

    tokio::pin!(c2s);
    tokio::pin!(s2c);

    // Apply bounded half-close reaping uniformly across ALL upgraded bridges (including when
    // recording is paused / `telemetry == None` or for non-WS 101 upgrades) so a half-closed
    // socket with a silent peer never leaks tasks or FDs.
    let aborted = tokio::select! {
        _ = conn_cancel.cancelled() => true,
        r1 = &mut c2s => match r1 {
            Ok(()) => tokio::select! {
                _ = conn_cancel.cancelled() => true,
                drain = tokio::time::timeout(half_close_grace, &mut s2c) => {
                    !matches!(drain, Ok(Ok(())))
                }
            },
            Err(_) => true,
        },
        r2 = &mut s2c => match r2 {
            Ok(()) => tokio::select! {
                _ = conn_cancel.cancelled() => true,
                drain = tokio::time::timeout(half_close_grace, &mut c2s) => {
                    !matches!(drain, Ok(Ok(())))
                }
            },
            Err(_) => true,
        },
    };

    if let Some((conn_id, exchange_id, reporter)) = telemetry {
        reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseFinished {
                exchange_id,
                timestamp_ms: now_unix_ms(),
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: aborted || ws_gap.load(Ordering::Acquire),
                error: aborted.then(|| "upgraded tunnel closed abnormally".to_string()),
            },
            rewrite: None,
        });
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
    mitm: Arc<MitmRuntime>,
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
    let default_host = Arc::new(default_host);
    let conn_remote_ip = Arc::new(conn_remote_ip);
    let conn_flow_for_watch = build_host_flow_context(
        &default_host,
        conn_remote_ip.as_deref(),
        &app_identities,
        enforce_app_filter,
    );
    let mut policy_rx = mitm.subscribe_policy_changes();
    let mitm_for_watch = Arc::clone(&mitm);

    let svc = {
        let upstream_closed_tx = upstream_closed_tx.clone();
        let svc_cancel = conn_cancel.clone();
        service_fn(move |mut req: Request<Incoming>| {
            let sender = Arc::clone(&sender);
            let next_ex_id = Arc::clone(&next_ex_id);
            let app_identities = Arc::clone(&app_identities);
            let default_host = Arc::clone(&default_host);
            let conn_remote_ip = Arc::clone(&conn_remote_ip);
            let mitm = Arc::clone(&mitm);
            let telemetry = telemetry.clone();
            let conn_guard = conn_guard.clone();
            let upstream_closed_tx = upstream_closed_tx.clone();
            let req_cancel = svc_cancel.clone();

            async move {
                let (req_host, req_port) =
                    host_from_header_or_default(req.headers(), &default_host, default_port);
                let flow = build_host_flow_context(
                    &req_host,
                    conn_remote_ip.as_deref(),
                    &app_identities,
                    enforce_app_filter,
                );
                let (https_authorized, plan) = if scheme == "https" {
                    mitm.evaluate_https_rewrite(&flow)
                } else {
                    (true, mitm.plan_header_rewrite(&flow))
                };
                if !https_authorized {
                    let _ = upstream_closed_tx.send(true);
                }

                let is_upgrade = is_upgrade_request(req.headers());
                let client_upgrade = if is_upgrade {
                    Some(hyper::upgrade::on(&mut req))
                } else {
                    None
                };

                strip_hop_by_hop_headers_preserving_upgrade(req.headers_mut(), is_upgrade);
                let req_changes = if https_authorized {
                    apply_header_rewrites(req.headers_mut(), &plan.request_ops, false, None)
                } else {
                    Vec::new()
                };

                let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
                let started_at_ms = now_unix_ms();

                let mut recorded_started = false;
                if https_authorized
                    && let Some((conn_id, reporter)) = telemetry.as_ref()
                    && reporter.is_recording()
                {
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str().to_string())
                        .unwrap_or_else(|| "/".to_string());
                    let req_rewrite = if req_changes.is_empty() {
                        None
                    } else {
                        Some(HttpRewriteSummary {
                            matched_rule_name: plan.matched_rule_name.clone(),
                            request_changes: req_changes,
                            response_changes: Vec::new(),
                        })
                    };
                    recorded_started = reporter.try_emit(TrafficEvent::HttpDirectAction {
                        conn_id: *conn_id,
                        action: HttpAction::RequestStarted {
                            exchange_id,
                            stream_id: None,
                            method: req.method().as_str().to_string(),
                            scheme: scheme.to_string(),
                            host: req_host.clone(),
                            port: req_port,
                            path,
                            protocol: "HTTP/1.1".to_string(),
                            headers: headers_to_pairs(req.headers()),
                            header_bytes: estimate_header_bytes(req.headers()),
                            timestamp_ms: started_at_ms,
                        },
                        rewrite: req_rewrite,
                    });
                }

                let auth_gate = (scheme == "https" && https_authorized)
                    .then(|| Arc::new(LiveAuthGate::new(Arc::clone(&mitm), flow, true)));

                let mut finish_guard = if recorded_started {
                    telemetry
                        .as_ref()
                        .map(|(cid, rep)| ExchangeFinishGuard::new(*cid, exchange_id, rep.clone()))
                } else {
                    None
                };

                let body_gap = Arc::new(AtomicBool::new(false));
                let out_req = match telemetry.as_ref() {
                    Some((conn_id, reporter)) => req.map(|body| {
                        TelemetryBody::request(
                            body,
                            *conn_id,
                            exchange_id,
                            reporter.clone(),
                            recorded_started,
                            Arc::clone(&body_gap),
                            auth_gate.clone(),
                        )
                    }),
                    None => req.map(|body| body.boxed()),
                };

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
                        return Ok::<_, std::convert::Infallible>(bad_gw);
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

                let still_authorized =
                    https_authorized && auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                strip_hop_by_hop_headers_preserving_upgrade(resp.headers_mut(), is_101);
                resp.headers_mut().remove(hyper::header::TRANSFER_ENCODING);
                let resp_changes = if still_authorized {
                    apply_header_rewrites(resp.headers_mut(), &plan.response_ops, false, None)
                } else {
                    Vec::new()
                };
                if upstream_closing || (!is_101 && !still_authorized) {
                    resp.headers_mut()
                        .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
                    let _ = upstream_closed_tx.send(true);
                }

                let kind = classify_response_kind(resp.status(), resp.headers());
                let compressed = has_content_encoding(resp.headers());

                let record_response = recorded_started && still_authorized;
                if record_response && let Some((conn_id, reporter)) = telemetry.as_ref() {
                    let resp_rewrite = if resp_changes.is_empty() {
                        None
                    } else {
                        Some(HttpRewriteSummary {
                            matched_rule_name: plan.matched_rule_name.clone(),
                            request_changes: Vec::new(),
                            response_changes: resp_changes,
                        })
                    };
                    reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                        conn_id: *conn_id,
                        action: HttpAction::ResponseStarted {
                            exchange_id,
                            status: resp.status().as_u16(),
                            status_text: resp.status().canonical_reason().unwrap_or("").to_string(),
                            protocol: if kind == HttpKind::WebSocket {
                                "WebSocket".to_string()
                            } else {
                                "HTTP/1.1".to_string()
                            },
                            headers: headers_to_pairs(resp.headers()),
                            header_bytes: estimate_header_bytes(resp.headers()),
                            kind,
                            timestamp_ms: now_unix_ms(),
                        },
                        rewrite: resp_rewrite,
                    });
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
                    return Ok(resp.map(|body| body.boxed()));
                }

                if record_response {
                    if let Some(g) = finish_guard.as_mut() {
                        g.disarm();
                    }
                } else {
                    drop(finish_guard.take());
                }
                let out_resp = match telemetry.as_ref() {
                    Some((conn_id, reporter)) if record_response => resp.map(|body| {
                        TelemetryBody::response(
                            body,
                            *conn_id,
                            exchange_id,
                            reporter.clone(),
                            started_at_ms,
                            kind,
                            compressed,
                            true,
                            body_gap,
                            auth_gate,
                        )
                    }),
                    _ => resp.map(|body| body.boxed()),
                };
                Ok(out_resp)
            }
        })
    };

    let server_conn = hyper::server::conn::http1::Builder::new()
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
            changed = policy_rx.changed(), if scheme == "https" && !shutdown_initiated => {
                if changed.is_ok() && !mitm_for_watch.should_decrypt(&conn_flow_for_watch) {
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
    if err.is_closed() || err.is_incomplete_message() || err.is_canceled() {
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
/// that if both `:authority` and `Host` are present they refer to the same origin.
fn extract_and_validate_h2_authority(
    req: &Request<Incoming>,
    default_host: &str,
    default_port: u16,
) -> Option<(String, u16)> {
    if let Some(scheme) = req.uri().scheme_str()
        && !scheme.eq_ignore_ascii_case("https")
    {
        return None;
    }
    let from_uri = req
        .uri()
        .authority()
        .map(|auth| (auth.host().to_string(), auth.port_u16().unwrap_or(443)));
    let from_host_hdr = if req.headers().contains_key(hyper::header::HOST) {
        Some(host_from_header_or_default(
            req.headers(),
            default_host,
            443,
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

/// Relays a MITM-decrypted HTTP/2 connection with concurrent multiplexed streams, streaming
/// bodies (SSE-friendly), live Header Rewrites, and exact post-rewrite `HttpDirectAction` telemetry.
#[allow(clippy::too_many_arguments)]
pub async fn serve_http2_mitm_with_rewrites<C, U>(
    client_stream: C,
    upstream_stream: U,
    default_host: String,
    default_port: u16,
    conn_remote_ip: Option<String>,
    app_identities: Vec<String>,
    enforce_app_filter: bool,
    mitm: Arc<MitmRuntime>,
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
    let mut policy_rx = mitm.subscribe_policy_changes();
    let mitm_for_watch = Arc::clone(&mitm);

    let svc = {
        let upstream_closed_tx = upstream_closed_tx.clone();
        service_fn(move |mut req: Request<Incoming>| {
            let mut sender = sender.clone();
            let next_ex_id = Arc::clone(&next_ex_id);
            let app_identities = Arc::clone(&app_identities);
            let default_host = Arc::clone(&default_host);
            let default_host_norm = Arc::clone(&default_host_norm);
            let conn_remote_ip = Arc::clone(&conn_remote_ip);
            let mitm = Arc::clone(&mitm);
            let telemetry = telemetry.clone();
            let upstream_closed_tx = upstream_closed_tx.clone();

            async move {
                // Verify incoming HTTP/2 stream authority against the authenticated upstream TLS
                // peer BEFORE user header rewrites or forwarding. Reject coalesced/misdirected
                // cross-origin or cross-port requests with 421 Misdirected Request (RFC 9110).
                let Some((req_host, req_port)) =
                    extract_and_validate_h2_authority(&req, &default_host, default_port)
                else {
                    return Ok::<_, std::convert::Infallible>(empty_status_response(
                        StatusCode::MISDIRECTED_REQUEST,
                    ));
                };
                if normalize_authority_host(&req_host) != *default_host_norm
                    || req_port != default_port
                {
                    return Ok::<_, std::convert::Infallible>(empty_status_response(
                        StatusCode::MISDIRECTED_REQUEST,
                    ));
                }

                let flow = build_host_flow_context(
                    &req_host,
                    conn_remote_ip.as_deref(),
                    &app_identities,
                    enforce_app_filter,
                );
                let (https_authorized, plan) = mitm.evaluate_https_rewrite(&flow);
                if !https_authorized {
                    let _ = upstream_closed_tx.send(true);
                }

                strip_http2_forbidden_headers(req.headers_mut());

                // Ensure HTTP/2 request URI has scheme + authority for `hyper` client.
                if req.uri().scheme().is_none() || req.uri().authority().is_none() {
                    let formatted_host = if req_host.contains(':') && !req_host.starts_with('[') {
                        format!("[{req_host}]")
                    } else {
                        req_host.clone()
                    };
                    let auth_str = if req_port == 443 {
                        formatted_host
                    } else {
                        format!("{formatted_host}:{req_port}")
                    };
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str())
                        .unwrap_or("/");
                    if let Ok(full_uri) = format!("https://{auth_str}{path}").parse::<Uri>() {
                        *req.uri_mut() = full_uri;
                    }
                }

                let req_changes = if https_authorized {
                    let (mut parts, body) = req.into_parts();
                    let changes = apply_header_rewrites(
                        &mut parts.headers,
                        &plan.request_ops,
                        true,
                        Some(&mut parts.uri),
                    );
                    req = Request::from_parts(parts, body);
                    changes
                } else {
                    Vec::new()
                };

                let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
                let started_at_ms = now_unix_ms();

                let mut recorded_started = false;
                if https_authorized
                    && let Some((conn_id, reporter)) = telemetry.as_ref()
                    && reporter.is_recording()
                {
                    let path = req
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
                    let req_rewrite = if req_changes.is_empty() {
                        None
                    } else {
                        Some(HttpRewriteSummary {
                            matched_rule_name: plan.matched_rule_name.clone(),
                            request_changes: req_changes,
                            response_changes: Vec::new(),
                        })
                    };
                    recorded_started = reporter.try_emit(TrafficEvent::HttpDirectAction {
                        conn_id: *conn_id,
                        action: HttpAction::RequestStarted {
                            exchange_id,
                            stream_id: None,
                            method: req.method().as_str().to_string(),
                            scheme: "https".to_string(),
                            // Keep `host`/`port` aligned with the actual dialed upstream target
                            // (matching HTTP/1.1); any rewritten `:authority`/`Host` is preserved
                            // in `headers` and `rewrite`.
                            host: req_host.clone(),
                            port: req_port,
                            path,
                            protocol: "HTTP/2".to_string(),
                            headers: pairs,
                            header_bytes,
                            timestamp_ms: started_at_ms,
                        },
                        rewrite: req_rewrite,
                    });
                }

                let auth_gate = https_authorized
                    .then(|| Arc::new(LiveAuthGate::new(Arc::clone(&mitm), flow, true)));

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
                let out_req = match telemetry.as_ref() {
                    Some((conn_id, reporter)) => req.map(|body| {
                        TelemetryBody::request(
                            body,
                            *conn_id,
                            exchange_id,
                            reporter.clone(),
                            recorded_started,
                            Arc::clone(&body_gap),
                            auth_gate.clone(),
                        )
                    }),
                    None => req.map(|body| body.boxed()),
                };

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
                        return Ok::<_, std::convert::Infallible>(empty_status_response(
                            StatusCode::BAD_GATEWAY,
                        ));
                    }
                };

                let still_authorized =
                    https_authorized && auth_gate.as_ref().is_none_or(|g| g.is_authorized());
                if !still_authorized {
                    let _ = upstream_closed_tx.send(true);
                }

                strip_http2_forbidden_headers(resp.headers_mut());
                let resp_changes = if still_authorized {
                    apply_header_rewrites(resp.headers_mut(), &plan.response_ops, true, None)
                } else {
                    Vec::new()
                };

                let kind = classify_response_kind(resp.status(), resp.headers());
                let compressed = has_content_encoding(resp.headers());

                let record_response = recorded_started && still_authorized;
                if record_response && let Some((conn_id, reporter)) = telemetry.as_ref() {
                    let resp_rewrite = if resp_changes.is_empty() {
                        None
                    } else {
                        Some(HttpRewriteSummary {
                            matched_rule_name: plan.matched_rule_name.clone(),
                            request_changes: Vec::new(),
                            response_changes: resp_changes,
                        })
                    };
                    reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                        conn_id: *conn_id,
                        action: HttpAction::ResponseStarted {
                            exchange_id,
                            status: resp.status().as_u16(),
                            status_text: resp.status().canonical_reason().unwrap_or("").to_string(),
                            protocol: "HTTP/2".to_string(),
                            headers: headers_to_pairs(resp.headers()),
                            header_bytes: estimate_header_bytes(resp.headers()),
                            kind,
                            timestamp_ms: now_unix_ms(),
                        },
                        rewrite: resp_rewrite,
                    });
                }

                if record_response {
                    if let Some(g) = finish_guard.as_mut() {
                        g.disarm();
                    }
                } else {
                    drop(finish_guard.take());
                }
                let out_resp = match telemetry.as_ref() {
                    Some((conn_id, reporter)) if record_response => resp.map(|body| {
                        TelemetryBody::response(
                            body,
                            *conn_id,
                            exchange_id,
                            reporter.clone(),
                            started_at_ms,
                            kind,
                            compressed,
                            true,
                            body_gap,
                            auth_gate,
                        )
                    }),
                    _ => resp.map(|body| body.boxed()),
                };
                Ok(out_resp)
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
            changed = policy_rx.changed(), if !shutdown_initiated => {
                if changed.is_ok() && !mitm_for_watch.should_decrypt(&conn_flow_for_watch) {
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

#[cfg(test)]
mod tests {
    use super::*;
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
            0x00, 0x00, 0x12, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
            0x80, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0x00,
            0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0xff, 0x00, 0x00,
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

        let relay_task = tokio::spawn(serve_http2_mitm_with_rewrites(
            proxy_client_side,
            proxy_upstream_side,
            "bytedance.larkoffice.com".to_string(),
            443,
            None,
            Vec::new(),
            false,
            mitm,
            None,
            CancellationToken::new(),
        ));

        let (mut sender, client_conn) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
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
            Arc::clone(&mitm),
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
            Arc::clone(&mitm),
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

        let relay_task = tokio::spawn(serve_http2_mitm_with_rewrites(
            proxy_client_side,
            proxy_upstream_side,
            "a.example.com".to_string(),
            8443,
            None,
            Vec::new(),
            false,
            mitm,
            None,
            CancellationToken::new(),
        ));

        let (mut sender, client_conn) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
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
    async fn revoking_https_mitm_immediately_stops_plaintext_capture_on_h1_h2_and_inflight_stream()
    {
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

        let relay_task = tokio::spawn(serve_http2_mitm_with_rewrites(
            proxy_client_side,
            proxy_upstream_side,
            "secret.example.com".to_string(),
            443,
            None,
            Vec::new(),
            false,
            Arc::clone(&mitm),
            Some((conn_id, rep.clone())),
            CancellationToken::new(),
        ));

        let (mut sender, client_conn) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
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
            Arc::clone(&mitm),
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
        let _ =
            tokio::time::timeout(Duration::from_secs(2), h1_client.read_to_end(&mut h1_out)).await;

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
}
