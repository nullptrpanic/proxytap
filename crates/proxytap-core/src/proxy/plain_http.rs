use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::HeaderValue;
use hyper::service::service_fn;
use hyper::{Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use proxytap_logger::{LoggerEntry, warn};
use proxytap_mitm::net_match::is_builtin_bypass_host;
use proxytap_traffic::{
    HttpAction, HttpKind, TrafficEvent, TrafficReporter, TrafficRoute, TrafficSource, now_unix_ms,
};
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::loadbalancing::PingBalancer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::dns_resolve::RemoteDnsCache;
use crate::process::{ResolvedLocalProcess, resolve_local_tcp_process_with_identities};
use crate::traffic_tap::{ConnTelemetryGuard, MeteredTapStream};

use super::body_rewrite::{MAX_JSON_REWRITE_BODY_BYTES, maybe_rewrite_json_body};
use super::connect::{
    SELF_LOOP_DIAL_ERR, UpstreamDialMode, is_self_proxy_host, literal_or_loopback_ip,
    parse_authority_with_default,
};
use super::dial::{connect_direct_candidates, connect_upstream_tcp, resolve_direct_candidates};
use super::runtime::MitmRuntime;
use super::telemetry_body::{
    ExchangeFinishGuard, MAX_HTTP1_HEADER_BUF_SIZE, MAX_HTTP1_HEADERS, ProxyBody, ProxyResponse,
    RelayServiceError, TelemetryBody, apply_header_rewrites, build_host_flow_context,
    classify_response_kind, emit_blocked_request_action, emit_request_started_action,
    emit_response_started_action, empty_status_response, estimate_header_bytes,
    has_content_encoding, headers_to_pairs, is_blocked_service_error, is_upgrade_request,
    strip_hop_by_hop_headers_preserving_upgrade,
};
use super::tls_mitm::{LOCAL_PROCESS_RESOLVE_SEM, resolve_local_process_with_identities_async};
use super::ws_bridge::bridge_upgraded_websocket;

const MAX_PENDING_PROC_CONNS: usize = 64;

pub(crate) enum PlainClientProcess {
    NotStarted,
    Pending(Vec<u64>),
    Resolved(ResolvedLocalProcess),
    Unavailable,
}

async fn resolve_plain_app_identities(
    tracker: &Arc<Mutex<PlainClientProcess>>,
    peer_addr: SocketAddr,
    local_port: u16,
    mitm_runtime: Option<&Arc<MitmRuntime>>,
    traffic_reporter: &TrafficReporter,
) -> Vec<String> {
    if !mitm_runtime.is_some_and(|rt| rt.has_enabled_app_filters()) {
        return Vec::new();
    }
    if let Ok(guard) = tracker.lock() {
        match &*guard {
            PlainClientProcess::Resolved(r) => return r.identities.clone(),
            PlainClientProcess::Unavailable => return Vec::new(),
            PlainClientProcess::NotStarted | PlainClientProcess::Pending(_) => {}
        }
    }
    match resolve_local_process_with_identities_async(peer_addr, local_port).await {
        Some(resolved) => {
            let ids = resolved.identities.clone();
            let info = resolved.info.clone();
            let pending = tracker
                .lock()
                .ok()
                .map(|mut guard| {
                    match std::mem::replace(&mut *guard, PlainClientProcess::Resolved(resolved)) {
                        PlainClientProcess::Pending(conns) => conns,
                        _ => Vec::new(),
                    }
                })
                .unwrap_or_default();
            for conn_id in pending {
                traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                    conn_id,
                    dest_ip: None,
                    dns_reference_ip: None,
                    dest_host: None,
                    route: None,
                    process: Some(info.clone()),
                });
            }
            ids
        }
        None => {
            if let Ok(mut guard) = tracker.lock()
                && !matches!(*guard, PlainClientProcess::Resolved(_))
            {
                *guard = PlainClientProcess::Unavailable;
            }
            Vec::new()
        }
    }
}

/// Emits `ConnOpened` and registers `conn_id` for deferred `ConnMetaUpdated` backfill if the
/// async `libproc` lookup has not finished yet (emitting `ConnOpened` first preserves queue order).
#[allow(clippy::too_many_arguments)]
fn emit_plain_conn_opened(
    traffic_reporter: &TrafficReporter,
    tracker: &Arc<Mutex<PlainClientProcess>>,
    conn_id: u64,
    started_at_ms: i64,
    dest_host: String,
    dest_ip: Option<String>,
    dest_port: u16,
    route: TrafficRoute,
    peer_addr: SocketAddr,
    local_port: u16,
) {
    let process = tracker.lock().ok().and_then(|g| match &*g {
        PlainClientProcess::Resolved(r) => Some(r.info.clone()),
        _ => None,
    });
    let needs_backfill = process.is_none();
    traffic_reporter.emit(TrafficEvent::ConnOpened {
        conn_id,
        started_at_ms,
        dest_host,
        dest_ip,
        dest_port,
        route,
        source: TrafficSource::SystemProxy,
        process,
    });
    if !needs_backfill {
        return;
    }

    let need_spawn = tracker
        .lock()
        .is_ok_and(|g| matches!(*g, PlainClientProcess::NotStarted));
    if need_spawn {
        spawn_plain_client_proc_lookup(
            Arc::clone(tracker),
            peer_addr,
            local_port,
            traffic_reporter.clone(),
        );
    }
    let late_resolved = tracker.lock().ok().and_then(|mut g| match &mut *g {
        PlainClientProcess::Resolved(r) => Some(r.info.clone()),
        PlainClientProcess::Pending(conns) => {
            if conns.len() < MAX_PENDING_PROC_CONNS {
                conns.push(conn_id);
            }
            None
        }
        PlainClientProcess::Unavailable | PlainClientProcess::NotStarted => None,
    });
    if let Some(p) = late_resolved {
        traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
            conn_id,
            dest_ip: None,
            dns_reference_ip: None,
            dest_host: None,
            route: None,
            process: Some(p),
        });
    }
}

pub(crate) fn spawn_plain_client_proc_lookup(
    tracker: Arc<Mutex<PlainClientProcess>>,
    peer_addr: SocketAddr,
    local_http_port: u16,
    proc_reporter: TrafficReporter,
) {
    let should_spawn = if let Ok(mut guard) = tracker.lock() {
        if matches!(*guard, PlainClientProcess::NotStarted) {
            *guard = PlainClientProcess::Pending(Vec::new());
            true
        } else {
            false
        }
    } else {
        false
    };
    if !should_spawn {
        return;
    }
    tokio::spawn(async move {
        let Ok(_permit) = LOCAL_PROCESS_RESOLVE_SEM.acquire().await else {
            return;
        };
        let resolved = tokio::task::spawn_blocking(move || {
            resolve_local_tcp_process_with_identities(peer_addr, local_http_port)
        })
        .await
        .ok()
        .flatten();
        match resolved {
            Some(r) => {
                let info = r.info.clone();
                let pending = if let Ok(mut guard) = tracker.lock() {
                    let prev = std::mem::replace(&mut *guard, PlainClientProcess::Resolved(r));
                    match prev {
                        PlainClientProcess::Pending(conns) => conns,
                        _ => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                for conn_id in pending {
                    proc_reporter.emit(TrafficEvent::ConnMetaUpdated {
                        conn_id,
                        dest_ip: None,
                        dns_reference_ip: None,
                        dest_host: None,
                        route: None,
                        process: Some(info.clone()),
                    });
                }
            }
            None => {
                // Explicitly transition to `Unavailable` and release any queued conn IDs so LAN
                // clients or unresolvable sockets never accumulate `pending_conns` unboundedly.
                if let Ok(mut guard) = tracker.lock()
                    && !matches!(*guard, PlainClientProcess::Resolved(_))
                {
                    *guard = PlainClientProcess::Unavailable;
                }
            }
        }
    });
}

/// Keeps `ConnTelemetryGuard` alive until AFTER `inner` (`TelemetryBody`) finishes and drops,
/// guaranteeing `ResponseFinished` always precedes `ConnClosed` on per-request upstream sockets.
struct GuardedBody<B> {
    inner: B,
    _guard: Option<Arc<ConnTelemetryGuard>>,
}

impl<B: hyper::body::Body + Unpin> hyper::body::Body for GuardedBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Serves a plaintext HTTP/1.1 proxy connection with per-request routing (direct for loopback
/// and PAC-direct targets, Shadowsocks for proxy targets), per-upstream TCP telemetry records,
/// live Header Rewriting (even when MITM is disabled), WebSocket upgrades, and exact post-rewrite
/// streaming telemetry.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_plain_http_connection<S>(
    client_stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    ss_context: Arc<ServiceContext>,
    ss_balancer: PingBalancer,
    mitm_runtime: Option<Arc<MitmRuntime>>,
    traffic_reporter: TrafficReporter,
    dns_cache: Arc<RemoteDnsCache>,
    proc_tracker: Arc<Mutex<PlainClientProcess>>,
    conn_cancel: CancellationToken,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let next_ex_id = Arc::new(AtomicU64::new(1));
    let svc = service_fn(move |req: Request<Incoming>| {
        let ss_context = Arc::clone(&ss_context);
        let ss_balancer = ss_balancer.clone();
        let mitm_runtime = mitm_runtime.clone();
        let traffic_reporter = traffic_reporter.clone();
        let dns_cache = Arc::clone(&dns_cache);
        let proc_tracker = Arc::clone(&proc_tracker);
        let next_ex_id = Arc::clone(&next_ex_id);
        let req_cancel = conn_cancel.clone();
        async move {
            let exchange_id = next_ex_id.fetch_add(1, Ordering::Relaxed);
            forward_single_plain_http_request(
                req,
                exchange_id,
                peer_addr,
                local_addr,
                ss_context,
                ss_balancer,
                mitm_runtime,
                traffic_reporter,
                dns_cache,
                proc_tracker,
                req_cancel,
            )
            .await
        }
    });

    match hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .auto_date_header(false)
        .max_buf_size(MAX_HTTP1_HEADER_BUF_SIZE)
        .max_headers(MAX_HTTP1_HEADERS)
        .serve_connection(TokioIo::new(client_stream), svc)
        .with_upgrades()
        .await
    {
        Ok(()) => Ok(()),
        Err(e) if is_blocked_service_error(&e) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn extract_hyper_http_target(req: &Request<Incoming>) -> Option<(String, u16, String)> {
    let uri = req.uri();
    if let Some(scheme) = uri.scheme_str()
        && !scheme.eq_ignore_ascii_case("http")
    {
        return None;
    }
    if let Some(auth) = uri.authority() {
        let host = auth.host().to_string();
        let port = auth.port_u16().unwrap_or(80);
        // Strip any `userinfo@` component so upstream `Host:` strictly contains `host[:port]`
        // (RFC 9110 §7.2) and never leaks credentials into Host headers.
        let formatted_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let clean_authority = match auth.port_u16() {
            Some(explicit_port) => format!("{formatted_host}:{explicit_port}"),
            None => formatted_host,
        };
        return Some((host, port, clean_authority));
    }
    if let Some(host_val) = req.headers().get(hyper::header::HOST)
        && let Ok(host_str) = host_val.to_str()
        && let Some((host, port)) = parse_authority_with_default(host_str, 80)
    {
        return Some((host, port, host_str.trim().to_string()));
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn forward_single_plain_http_request(
    mut req: Request<Incoming>,
    exchange_id: u64,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    ss_context: Arc<ServiceContext>,
    ss_balancer: PingBalancer,
    mitm_runtime: Option<Arc<MitmRuntime>>,
    traffic_reporter: TrafficReporter,
    dns_cache: Arc<RemoteDnsCache>,
    proc_tracker: Arc<Mutex<PlainClientProcess>>,
    conn_cancel: CancellationToken,
) -> Result<ProxyResponse, RelayServiceError> {
    if req.method() == hyper::Method::CONNECT {
        return Ok(empty_status_response(StatusCode::METHOD_NOT_ALLOWED));
    }
    // Fail closed before dialing: non-CONNECT proxy entry only forwards plaintext `http://`.
    // Rejecting `https://` (or any other explicit scheme) prevents leaking HTTPS headers/bodies
    // over a cleartext TCP socket.
    if let Some(scheme) = req.uri().scheme_str()
        && !scheme.eq_ignore_ascii_case("http")
    {
        return Ok(empty_status_response(StatusCode::NOT_IMPLEMENTED));
    }
    let Some((host, port, authority_str)) = extract_hyper_http_target(&req) else {
        return Ok(empty_status_response(StatusCode::BAD_REQUEST));
    };

    // Guard against connecting back to ProxyTap's own HTTP proxy listener (including LAN IP when
    // listening on `0.0.0.0`, `[::]`, or a specific local interface address).
    if is_self_proxy_host(&host, port, local_addr) {
        return Ok(empty_status_response(StatusCode::FORBIDDEN));
    }

    let origin_path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let req_method = req.method().clone();

    let dial_direct = mitm_runtime.as_ref().map_or_else(
        || is_builtin_bypass_host(&host),
        |rt| rt.should_route_direct(&host),
    );
    let dial_mode = if dial_direct {
        UpstreamDialMode::Direct
    } else {
        UpstreamDialMode::Shadowsocks
    };
    let route = if dial_direct {
        TrafficRoute::Direct
    } else {
        TrafficRoute::Proxy
    };

    // Evaluate hostname/IP-literal URL rules BEFORE dialing upstream so blocked requests never
    // touch the upstream server. If an earlier enabled IP/CIDR rule could override or block once
    // DNS resolves locally, resolve DNS first and evaluate against the exact target IP before
    // initiating any TCP SYN.
    let app_identities = resolve_plain_app_identities(
        &proc_tracker,
        peer_addr,
        local_addr.port(),
        mitm_runtime.as_ref(),
        &traffic_reporter,
    )
    .await;

    let can_resolve_ip_locally =
        matches!(dial_mode, UpstreamDialMode::Direct) || ss_balancer.is_empty();
    let (pre_dial_plan, needs_ip_resolution) = mitm_runtime
        .as_ref()
        .map(|rt| {
            let literal_ip = literal_or_loopback_ip(&host);
            let flow = build_host_flow_context(&host, literal_ip.as_deref(), &app_identities, true);
            rt.plan_http_request_policy_pre_resolve(&flow, "http", &origin_path)
        })
        .unwrap_or_default();
    if pre_dial_plan.blocked && !(needs_ip_resolution && can_resolve_ip_locally) {
        if traffic_reporter.is_recording() {
            let req_conn_id = traffic_reporter.next_conn_id();
            let now = now_unix_ms();
            emit_plain_conn_opened(
                &traffic_reporter,
                &proc_tracker,
                req_conn_id,
                now,
                host.clone(),
                literal_or_loopback_ip(&host),
                port,
                route,
                peer_addr,
                local_addr.port(),
            );
            let tel = (req_conn_id, traffic_reporter.clone());
            emit_blocked_request_action(
                Some(&tel),
                exchange_id,
                req_method.as_str(),
                "http",
                &host,
                port,
                origin_path,
                "HTTP/1.1",
                headers_to_pairs(req.headers()),
                estimate_header_bytes(req.headers()),
                pre_dial_plan.matched_rule_name,
                pre_dial_plan.matched_url_rule_pattern,
            );
            traffic_reporter.emit_lifecycle(TrafficEvent::ConnClosed {
                conn_id: req_conn_id,
                ended_at_ms: now,
                error: None,
            });
        }
        return Err(RelayServiceError::BlockedByRule);
    }

    let connect_result = if needs_ip_resolution && can_resolve_ip_locally {
        match resolve_direct_candidates(&host, port, local_addr).await {
            Ok(candidates) if !candidates.is_empty() => {
                let mut allowed_addrs = Vec::with_capacity(candidates.len());
                let mut first_blocked: Option<(Option<String>, Option<String>, String)> = None;
                if let Some(rt) = mitm_runtime.as_ref() {
                    for sock in candidates {
                        let ip_str = sock.ip().to_string();
                        let flow =
                            build_host_flow_context(&host, Some(&ip_str), &app_identities, true);
                        let pol = rt.plan_http_request_policy(&flow, "http", &origin_path);
                        if pol.blocked {
                            if first_blocked.is_none() {
                                first_blocked = Some((
                                    pol.matched_rule_name,
                                    pol.matched_url_rule_pattern,
                                    ip_str,
                                ));
                            }
                        } else {
                            allowed_addrs.push(sock);
                        }
                    }
                } else {
                    allowed_addrs = candidates;
                }
                if allowed_addrs.is_empty()
                    && let Some((rule_name, rule_url, blocked_ip)) = first_blocked
                {
                    if traffic_reporter.is_recording() {
                        let req_conn_id = traffic_reporter.next_conn_id();
                        let now = now_unix_ms();
                        emit_plain_conn_opened(
                            &traffic_reporter,
                            &proc_tracker,
                            req_conn_id,
                            now,
                            host.clone(),
                            Some(blocked_ip),
                            port,
                            route,
                            peer_addr,
                            local_addr.port(),
                        );
                        let tel = (req_conn_id, traffic_reporter.clone());
                        emit_blocked_request_action(
                            Some(&tel),
                            exchange_id,
                            req_method.as_str(),
                            "http",
                            &host,
                            port,
                            origin_path,
                            "HTTP/1.1",
                            headers_to_pairs(req.headers()),
                            estimate_header_bytes(req.headers()),
                            rule_name,
                            rule_url,
                        );
                        traffic_reporter.emit_lifecycle(TrafficEvent::ConnClosed {
                            conn_id: req_conn_id,
                            ended_at_ms: now,
                            error: None,
                        });
                    }
                    return Err(RelayServiceError::BlockedByRule);
                }
                connect_direct_candidates(Arc::clone(&ss_context), &host, port, allowed_addrs).await
            }
            Ok(_) => {
                connect_upstream_tcp(
                    Arc::clone(&ss_context),
                    &ss_balancer,
                    &host,
                    port,
                    &dial_mode,
                    local_addr,
                )
                .await
            }
            Err(err) => Err(err),
        }
    } else {
        connect_upstream_tcp(
            Arc::clone(&ss_context),
            &ss_balancer,
            &host,
            port,
            &dial_mode,
            local_addr,
        )
        .await
    };

    let (upstream, resolved_ip) = match connect_result {
        Ok(pair) => pair,
        Err(err) if err == SELF_LOOP_DIAL_ERR => {
            return Ok(empty_status_response(StatusCode::FORBIDDEN));
        }
        Err(err) => {
            let entry = LoggerEntry::new()
                .with_entry("target", format!("{host}:{port}"))
                .with_entry("error", err.clone());
            warn!(
                entry = entry,
                "plain HTTP proxy upstream connect failed (502)"
            );
            if traffic_reporter.is_recording() {
                let req_conn_id = traffic_reporter.next_conn_id();
                let now = now_unix_ms();
                emit_plain_conn_opened(
                    &traffic_reporter,
                    &proc_tracker,
                    req_conn_id,
                    now,
                    host.clone(),
                    literal_or_loopback_ip(&host),
                    port,
                    route,
                    peer_addr,
                    local_addr.port(),
                );
                let started = traffic_reporter.try_emit(TrafficEvent::HttpDirectAction {
                    conn_id: req_conn_id,
                    action: HttpAction::RequestStarted {
                        exchange_id,
                        stream_id: None,
                        method: req_method.as_str().to_string(),
                        scheme: "http".to_string(),
                        host: host.clone(),
                        port,
                        path: origin_path,
                        protocol: "HTTP/1.1".to_string(),
                        headers: headers_to_pairs(req.headers()),
                        header_bytes: estimate_header_bytes(req.headers()),
                        timestamp_ms: now,
                    },
                    rewrite: None,
                });
                if started {
                    traffic_reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                        conn_id: req_conn_id,
                        action: HttpAction::ResponseStarted {
                            exchange_id,
                            status: 502,
                            status_text: "Bad Gateway".to_string(),
                            protocol: "HTTP/1.1".to_string(),
                            headers: Vec::new(),
                            header_bytes: 0,
                            kind: HttpKind::Http,
                            timestamp_ms: now,
                        },
                        rewrite: None,
                    });
                    traffic_reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                        conn_id: req_conn_id,
                        action: HttpAction::ResponseFinished {
                            exchange_id,
                            timestamp_ms: now,
                            sse_events: Vec::new(),
                            sse_truncated: false,
                            aborted: true,
                            error: Some(err.clone()),
                        },
                        rewrite: None,
                    });
                }
                traffic_reporter.emit_lifecycle(TrafficEvent::ConnClosed {
                    conn_id: req_conn_id,
                    ended_at_ms: now,
                    error: Some(err),
                });
            }
            return Ok(empty_status_response(StatusCode::BAD_GATEWAY));
        }
    };

    // Open a dedicated TCP telemetry record for THIS real upstream connection so cross-target
    // keep-alive requests never mix a new target's IP with an earlier target's port or bytes.
    let (telemetry, conn_guard) = if traffic_reporter.is_recording() {
        let req_conn_id = traffic_reporter.next_conn_id();
        let initial_ip = resolved_ip
            .clone()
            .or_else(|| literal_or_loopback_ip(&host));
        emit_plain_conn_opened(
            &traffic_reporter,
            &proc_tracker,
            req_conn_id,
            now_unix_ms(),
            host.clone(),
            initial_ip.clone(),
            port,
            route,
            peer_addr,
            local_addr.port(),
        );
        if initial_ip.is_none() && !dial_direct {
            dns_cache.resolve_in_background(
                host.clone(),
                req_conn_id,
                Arc::clone(&ss_context),
                ss_balancer.clone(),
                traffic_reporter.clone(),
                conn_cancel.clone(),
            );
        }
        (
            Some((req_conn_id, traffic_reporter.clone())),
            Some(Arc::new(ConnTelemetryGuard::new(
                req_conn_id,
                traffic_reporter.clone(),
            ))),
        )
    } else {
        (None, None)
    };

    // Rewrite absolute-form proxy URI (`http://host:port/path?q`) to origin-form (`/path?q`).
    if let Ok(origin_uri) = origin_path.parse::<Uri>() {
        *req.uri_mut() = origin_uri;
    }

    let plan = mitm_runtime
        .as_ref()
        .map(|rt| {
            let flow =
                build_host_flow_context(&host, resolved_ip.as_deref(), &app_identities, true);
            rt.plan_http_request_policy(&flow, "http", &origin_path)
        })
        .unwrap_or_default();
    if plan.blocked {
        emit_blocked_request_action(
            telemetry.as_ref(),
            exchange_id,
            req_method.as_str(),
            "http",
            &host,
            port,
            origin_path,
            "HTTP/1.1",
            headers_to_pairs(req.headers()),
            estimate_header_bytes(req.headers()),
            plan.matched_rule_name,
            plan.matched_url_rule_pattern,
        );
        drop(upstream);
        return Err(RelayServiceError::BlockedByRule);
    }

    let is_upgrade = is_upgrade_request(req.headers());
    let client_upgrade = if is_upgrade {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    strip_hop_by_hop_headers_preserving_upgrade(req.headers_mut(), is_upgrade);
    // Normalize `Host` to match the dialed request-target authority before applying user rewrites
    // so a conflicting client-supplied `Host` header cannot desynchronize routing and rewrites.
    if let Ok(val) = HeaderValue::from_str(&authority_str) {
        req.headers_mut().insert(hyper::header::HOST, val);
    }

    let (mut req_parts, req_incoming) = req.into_parts();
    let (req_body_stream, req_body_changes, req_body_skip_reason) =
        if !is_upgrade && plan.has_request_json_rewrites() {
            let rw = maybe_rewrite_json_body(
                &mut req_parts.headers,
                req_incoming,
                &plan.request_json_ops,
                MAX_JSON_REWRITE_BODY_BYTES,
                None,
                false,
                None,
            )
            .await;
            (rw.body, rw.records, rw.skip_reason)
        } else {
            (req_incoming.boxed(), Vec::new(), None)
        };
    let req_changes = apply_header_rewrites(&mut req_parts.headers, &plan.request_ops, false, None);
    let started_at_ms = now_unix_ms();

    let recorded_started = if telemetry.as_ref().is_some_and(|(_, r)| r.is_recording()) {
        emit_request_started_action(
            telemetry.as_ref(),
            exchange_id,
            req_method.as_str(),
            "http",
            &host,
            port,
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

    let metered_upstream = match telemetry.as_ref() {
        Some((conn_id, reporter)) => {
            MeteredTapStream::upstream_bytes_only(upstream, *conn_id, reporter.clone(), true)
        }
        None => MeteredTapStream::upstream_bytes_only(upstream, 0, TrafficReporter::noop(), false),
    };

    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .max_buf_size(MAX_HTTP1_HEADER_BUF_SIZE)
        .max_headers(MAX_HTTP1_HEADERS)
        .handshake::<_, ProxyBody>(TokioIo::new(metered_upstream))
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let err_str = err.to_string();
            let entry = LoggerEntry::new()
                .with_entry("target", format!("{host}:{port}"))
                .with_entry("error", err_str.clone());
            warn!(
                entry = entry,
                "plain HTTP proxy upstream handshake failed (502)"
            );
            if let Some(g) = conn_guard.as_ref() {
                g.set_error(err_str.clone());
            }
            if let Some(g) = finish_guard.take() {
                g.finish_with_status_and_error(502, "Bad Gateway", "HTTP/1.1", err_str);
            }
            return Ok(empty_status_response(StatusCode::BAD_GATEWAY));
        }
    };

    let upstream_cancel = conn_cancel.clone();
    let driver_guard = conn_guard.clone();
    tokio::spawn(async move {
        let guard = driver_guard;
        tokio::select! {
            _ = upstream_cancel.cancelled() => {}
            _ = conn.with_upgrades() => {}
        }
        drop(guard);
    });

    let body_gap = Arc::new(AtomicBool::new(false));
    let out_req_body = match telemetry.as_ref() {
        Some((conn_id, reporter)) => TelemetryBody::request(
            req_body_stream,
            *conn_id,
            exchange_id,
            reporter.clone(),
            recorded_started,
            Arc::clone(&body_gap),
            None,
        ),
        None => req_body_stream,
    };
    let out_req = Request::from_parts(req_parts, out_req_body);

    match sender.send_request(out_req).await {
        Ok(mut resp) => {
            let is_101 = resp.status() == StatusCode::SWITCHING_PROTOCOLS;
            let upstream_upgrade = if is_101 {
                Some(hyper::upgrade::on(&mut resp))
            } else {
                None
            };

            strip_hop_by_hop_headers_preserving_upgrade(resp.headers_mut(), is_101);
            // Let hyper server manage transfer-encoding framing on the proxy <-> client hop.
            resp.headers_mut().remove(hyper::header::TRANSFER_ENCODING);

            let kind = classify_response_kind(resp.status(), resp.headers());
            let (mut resp_parts, resp_incoming) = resp.into_parts();
            let (resp_body_stream, resp_body_changes, resp_body_skip_reason) = if !is_101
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
                    None,
                )
                .await;
                (rw.body, rw.records, rw.skip_reason)
            } else {
                (resp_incoming.boxed(), Vec::new(), None)
            };
            let resp_changes =
                apply_header_rewrites(&mut resp_parts.headers, &plan.response_ops, false, None);
            let compressed = has_content_encoding(&resp_parts.headers);

            if recorded_started {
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
                if let Some(g) = finish_guard.as_mut() {
                    g.disarm();
                }
                let ws_tel = if recorded_started {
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
                    conn_cancel,
                    None,
                ));
                return Ok(hyper::Response::from_parts(resp_parts, resp_body_stream));
            }

            if let Some(g) = finish_guard.as_mut() {
                g.disarm();
            }
            let final_resp_body = match telemetry.as_ref() {
                Some((conn_id, reporter)) => {
                    let inner = TelemetryBody::response(
                        resp_body_stream,
                        *conn_id,
                        exchange_id,
                        reporter.clone(),
                        started_at_ms,
                        kind,
                        compressed,
                        recorded_started,
                        body_gap,
                        None,
                    );
                    GuardedBody {
                        inner,
                        _guard: conn_guard,
                    }
                    .boxed()
                }
                None => resp_body_stream,
            };
            Ok(hyper::Response::from_parts(resp_parts, final_resp_body))
        }
        Err(err) => {
            let err_str = err.to_string();
            let entry = LoggerEntry::new()
                .with_entry("target", format!("{host}:{port}"))
                .with_entry("error", err_str.clone());
            warn!(
                entry = entry,
                "plain HTTP proxy upstream request failed (502)"
            );
            if let Some(g) = conn_guard.as_ref() {
                g.set_error(err_str.clone());
            }
            if let Some(g) = finish_guard.take() {
                g.finish_with_status_and_error(502, "Bad Gateway", "HTTP/1.1", err_str);
            }
            Ok(empty_status_response(StatusCode::BAD_GATEWAY))
        }
    }
}
