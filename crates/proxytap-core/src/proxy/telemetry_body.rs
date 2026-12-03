use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Response, StatusCode, Uri, Version};
use proxytap_mitm::{
    HeaderRewriteAction, HeaderRewriteOp, MitmFlowContext, validate_header_action,
};
use proxytap_traffic::{
    HeaderRewriteRecord, HttpAction, HttpKind, HttpRewriteSummary, JsonBodyRewriteRecord,
    SseStreamParser, TrafficEvent, TrafficReporter, TrafficRewriteOp, now_unix_ms,
};

use super::runtime::MitmRuntime;

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;
pub type ProxyResponse = Response<ProxyBody>;

/// Service error returned from Hyper `service_fn` when a URL rule blocks a request.
/// - On HTTP/1.1, Hyper drops the TCP connection immediately without sending an HTTP response.
/// - On HTTP/2, Hyper sends `RST_STREAM` for the blocked stream only, leaving sibling streams intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayServiceError {
    BlockedByRule,
}

impl std::fmt::Display for RelayServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BlockedByRule => f.write_str("blocked by URL rule"),
        }
    }
}

impl std::error::Error for RelayServiceError {}

/// Returns `true` when `err` originated from `RelayServiceError::BlockedByRule`.
pub fn is_blocked_service_error(err: &hyper::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.downcast_ref::<RelayServiceError>().is_some() {
            return true;
        }
        cur = e.source();
    }
    false
}

const MAX_SSE_EVENT_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_HTTP1_HEADER_BUF_SIZE: usize = 512 * 1024;
pub(crate) const MAX_HTTP1_HEADERS: usize = 256;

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

pub(crate) fn has_content_encoding(headers: &HeaderMap) -> bool {
    headers
        .get_all(hyper::header::CONTENT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            let trimmed = v.trim();
            !trimmed.is_empty() && !proxytap_traffic::decompress::is_identity_encoding(trimmed)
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
    pub fn with_epoch(
        mitm: Arc<MitmRuntime>,
        flow: MitmFlowContext,
        initial_authorized: bool,
        initial_epoch: u64,
    ) -> Self {
        Self {
            mitm,
            flow,
            last_epoch: AtomicU64::new(initial_epoch),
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

/// Streaming body wrapper that forwards every frame untouched while emitting bounded,
/// non-blocking `TrafficEvent::HttpDirectAction` chunks and live SSE events.
pub struct TelemetryBody<B: Body<Data = Bytes, Error = hyper::Error> + Unpin = Incoming> {
    inner: B,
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

impl<B> TelemetryBody<B>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Unpin + Send + Sync + 'static,
{
    pub fn request(
        inner: B,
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
        inner: B,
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
}

impl<B: Body<Data = Bytes, Error = hyper::Error> + Unpin> TelemetryBody<B> {
    fn emit_finish(&mut self, aborted: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        if !self.is_response {
            if !aborted
                && !self.body_gap
                && self.reporter.is_recording()
                && self.auth_gate.as_ref().is_none_or(|g| g.is_authorized())
            {
                let _ = self.reporter.try_emit(TrafficEvent::HttpDirectAction {
                    conn_id: self.conn_id,
                    action: HttpAction::RequestFinished {
                        exchange_id: self.exchange_id,
                    },
                    rewrite: None,
                });
            }
            return;
        }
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

impl<B: Body<Data = Bytes, Error = hyper::Error> + Unpin> Body for TelemetryBody<B> {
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

impl<B: Body<Data = Bytes, Error = hyper::Error> + Unpin> Drop for TelemetryBody<B> {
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

pub(crate) fn host_from_header_or_default(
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

/// Shared helper emitting `HttpAction::RequestStarted` with optional post-rewrite summary.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_request_started_action(
    telemetry: Option<&(u64, TrafficReporter)>,
    exchange_id: u64,
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path: String,
    protocol: &str,
    headers: Vec<(String, String)>,
    header_bytes: u64,
    started_at_ms: i64,
    matched_rule_name: Option<String>,
    matched_rule_url: Option<String>,
    request_changes: Vec<HeaderRewriteRecord>,
    request_body_changes: Vec<JsonBodyRewriteRecord>,
    request_body_skip_reason: Option<String>,
) -> bool {
    let Some((conn_id, reporter)) = telemetry else {
        return false;
    };
    if !reporter.is_recording() {
        return false;
    }
    let summary = HttpRewriteSummary {
        matched_rule_name,
        matched_rule_url,
        blocked: false,
        request_changes,
        response_changes: Vec::new(),
        request_body_changes,
        response_body_changes: Vec::new(),
        request_body_skip_reason,
        response_body_skip_reason: None,
    };
    let rewrite = (!summary.is_empty()).then(|| Box::new(summary));
    reporter.try_emit(TrafficEvent::HttpDirectAction {
        conn_id: *conn_id,
        action: HttpAction::RequestStarted {
            exchange_id,
            stream_id: None,
            method: method.to_string(),
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
            path,
            protocol: protocol.to_string(),
            headers,
            header_bytes,
            timestamp_ms: started_at_ms,
        },
        rewrite,
    })
}

/// Emits a complete blocked request lifecycle (`RequestStarted` with `blocked = true` +
/// `ResponseFinished`) without touching upstream.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_blocked_request_action(
    telemetry: Option<&(u64, TrafficReporter)>,
    exchange_id: u64,
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path: String,
    protocol: &str,
    headers: Vec<(String, String)>,
    header_bytes: u64,
    matched_rule_name: Option<String>,
    matched_rule_url: Option<String>,
) {
    let Some((conn_id, reporter)) = telemetry else {
        return;
    };
    if !reporter.is_recording() {
        return;
    }
    let now = now_unix_ms();
    let started = reporter.try_emit(TrafficEvent::HttpDirectAction {
        conn_id: *conn_id,
        action: HttpAction::RequestStarted {
            exchange_id,
            stream_id: None,
            method: method.to_string(),
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
            path,
            protocol: protocol.to_string(),
            headers,
            header_bytes,
            timestamp_ms: now,
        },
        rewrite: Some(Box::new(HttpRewriteSummary {
            matched_rule_name,
            matched_rule_url,
            blocked: true,
            ..Default::default()
        })),
    });
    if started {
        reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id: *conn_id,
            action: HttpAction::ResponseFinished {
                exchange_id,
                timestamp_ms: now,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: true,
                error: None,
            },
            rewrite: None,
        });
    }
}

/// Shared helper emitting `HttpAction::ResponseStarted` with optional post-rewrite summary.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_response_started_action(
    telemetry: Option<&(u64, TrafficReporter)>,
    exchange_id: u64,
    status: StatusCode,
    protocol: &str,
    headers: &HeaderMap,
    kind: HttpKind,
    matched_rule_name: Option<String>,
    matched_rule_url: Option<String>,
    response_changes: Vec<HeaderRewriteRecord>,
    response_body_changes: Vec<JsonBodyRewriteRecord>,
    response_body_skip_reason: Option<String>,
) {
    let Some((conn_id, reporter)) = telemetry else {
        return;
    };
    let summary = HttpRewriteSummary {
        matched_rule_name,
        matched_rule_url,
        blocked: false,
        request_changes: Vec::new(),
        response_changes,
        request_body_changes: Vec::new(),
        response_body_changes,
        request_body_skip_reason: None,
        response_body_skip_reason,
    };
    let rewrite = (!summary.is_empty()).then(|| Box::new(summary));
    reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
        conn_id: *conn_id,
        action: HttpAction::ResponseStarted {
            exchange_id,
            status: status.as_u16(),
            status_text: status.canonical_reason().unwrap_or("").to_string(),
            protocol: protocol.to_string(),
            headers: headers_to_pairs(headers),
            header_bytes: estimate_header_bytes(headers),
            kind,
            timestamp_ms: now_unix_ms(),
        },
        rewrite,
    });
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
