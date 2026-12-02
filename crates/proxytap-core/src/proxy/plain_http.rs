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
use proxytap_traffic::{
    HttpAction, HttpKind, ProcessInfo, TrafficEvent, TrafficReporter, TrafficRoute, TrafficSource,
    now_unix_ms,
};
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::loadbalancing::PingBalancer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::dns_resolve::RemoteDnsCache;
use crate::process::resolve_local_tcp_process;
use crate::traffic_tap::{ConnTelemetryGuard, MeteredTapStream};

use super::connect::{
    SELF_LOOP_DIAL_ERR, UpstreamDialMode, is_loopback_host, is_self_proxy_host,
    literal_or_loopback_ip, parse_authority_with_default,
};
use super::dial::connect_upstream_tcp;
use super::runtime::MitmRuntime;
use super::telemetry_body::{
    ExchangeFinishGuard, MAX_HTTP1_HEADER_BUF_SIZE, MAX_HTTP1_HEADERS, ProxyBody, ProxyResponse,
    TelemetryBody, apply_header_rewrites, build_host_flow_context, classify_response_kind,
    emit_request_started_action, emit_response_started_action, empty_status_response,
    estimate_header_bytes, has_content_encoding, headers_to_pairs, is_upgrade_request,
    strip_hop_by_hop_headers_preserving_upgrade,
};
use super::tls_mitm::LOCAL_PROCESS_RESOLVE_SEM;
use super::ws_bridge::bridge_upgraded_websocket;

const MAX_PENDING_PROC_CONNS: usize = 64;

pub(crate) enum PlainClientProcess {
    NotStarted,
    Pending(Vec<u64>),
    Resolved(ProcessInfo),
    Unavailable,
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
        let proc_info = tokio::task::spawn_blocking(move || {
            resolve_local_tcp_process(peer_addr, local_http_port)
        })
        .await
        .ok()
        .flatten();
        match proc_info {
            Some(p) => {
                let pending = if let Ok(mut guard) = tracker.lock() {
                    let prev =
                        std::mem::replace(&mut *guard, PlainClientProcess::Resolved(p.clone()));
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
                        process: Some(p.clone()),
                    });
                }
            }
            None => {
                // Explicitly transition to `Unavailable` and release any queued conn IDs so LAN
                // clients or unresolvable sockets never accumulate `pending_conns` unboundedly.
                if let Ok(mut guard) = tracker.lock() {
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
            Ok::<_, std::convert::Infallible>(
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
                .await,
            )
        }
    });

    hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .auto_date_header(false)
        .max_buf_size(MAX_HTTP1_HEADER_BUF_SIZE)
        .max_headers(MAX_HTTP1_HEADERS)
        .serve_connection(TokioIo::new(client_stream), svc)
        .with_upgrades()
        .await
        .map_err(|e| e.to_string())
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
) -> ProxyResponse {
    if req.method() == hyper::Method::CONNECT {
        return empty_status_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    // Fail closed before dialing: non-CONNECT proxy entry only forwards plaintext `http://`.
    // Rejecting `https://` (or any other explicit scheme) prevents leaking HTTPS headers/bodies
    // over a cleartext TCP socket.
    if let Some(scheme) = req.uri().scheme_str()
        && !scheme.eq_ignore_ascii_case("http")
    {
        return empty_status_response(StatusCode::NOT_IMPLEMENTED);
    }
    let Some((host, port, authority_str)) = extract_hyper_http_target(&req) else {
        return empty_status_response(StatusCode::BAD_REQUEST);
    };

    // Guard against connecting back to ProxyTap's own HTTP proxy listener (including LAN IP when
    // listening on `0.0.0.0`, `[::]`, or a specific local interface address).
    if is_self_proxy_host(&host, port, local_addr) {
        return empty_status_response(StatusCode::FORBIDDEN);
    }

    let dial_direct = mitm_runtime.as_ref().map_or_else(
        || is_loopback_host(&host),
        |rt| rt.should_pac_dial_direct(&host),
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
    let (upstream, resolved_ip) = match connect_upstream_tcp(
        Arc::clone(&ss_context),
        &ss_balancer,
        &host,
        port,
        &dial_mode,
        local_addr,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) if err == SELF_LOOP_DIAL_ERR => {
            return empty_status_response(StatusCode::FORBIDDEN);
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
                let origin_path = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string());
                let process = proc_tracker.lock().ok().and_then(|g| match &*g {
                    PlainClientProcess::Resolved(p) => Some(p.clone()),
                    _ => None,
                });
                traffic_reporter.emit(TrafficEvent::ConnOpened {
                    conn_id: req_conn_id,
                    started_at_ms: now,
                    dest_host: host.clone(),
                    dest_ip: literal_or_loopback_ip(&host),
                    dest_port: port,
                    route,
                    source: TrafficSource::SystemProxy,
                    process,
                });
                let started = traffic_reporter.try_emit(TrafficEvent::HttpDirectAction {
                    conn_id: req_conn_id,
                    action: HttpAction::RequestStarted {
                        exchange_id,
                        stream_id: None,
                        method: req.method().as_str().to_string(),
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
            return empty_status_response(StatusCode::BAD_GATEWAY);
        }
    };

    // Open a dedicated TCP telemetry record for THIS real upstream connection so cross-target
    // keep-alive requests never mix a new target's IP with an earlier target's port or bytes.
    let (telemetry, conn_guard) = if traffic_reporter.is_recording() {
        let req_conn_id = traffic_reporter.next_conn_id();
        let initial_ip = resolved_ip
            .clone()
            .or_else(|| literal_or_loopback_ip(&host));
        let mut need_lazy_proc_lookup = false;
        let process = if let Ok(mut guard) = proc_tracker.lock() {
            match &mut *guard {
                PlainClientProcess::Resolved(p) => Some(p.clone()),
                PlainClientProcess::Pending(conns) => {
                    if conns.len() < MAX_PENDING_PROC_CONNS {
                        conns.push(req_conn_id);
                    }
                    None
                }
                PlainClientProcess::Unavailable => None,
                PlainClientProcess::NotStarted => {
                    need_lazy_proc_lookup = true;
                    None
                }
            }
        } else {
            None
        };
        if need_lazy_proc_lookup {
            spawn_plain_client_proc_lookup(
                Arc::clone(&proc_tracker),
                peer_addr,
                local_addr.port(),
                traffic_reporter.clone(),
            );
            if let Ok(mut guard) = proc_tracker.lock()
                && let PlainClientProcess::Pending(conns) = &mut *guard
                && conns.len() < MAX_PENDING_PROC_CONNS
            {
                conns.push(req_conn_id);
            }
        }
        traffic_reporter.emit(TrafficEvent::ConnOpened {
            conn_id: req_conn_id,
            started_at_ms: now_unix_ms(),
            dest_host: host.clone(),
            dest_ip: initial_ip.clone(),
            dest_port: port,
            route,
            source: TrafficSource::SystemProxy,
            process,
        });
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
    let origin_path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    if let Ok(origin_uri) = origin_path.parse::<Uri>() {
        *req.uri_mut() = origin_uri;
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

    let plan = mitm_runtime
        .as_ref()
        .map(|rt| {
            let flow = build_host_flow_context(&host, resolved_ip.as_deref(), &[], false);
            rt.plan_header_rewrite(&flow)
        })
        .unwrap_or_default();

    let req_changes = apply_header_rewrites(req.headers_mut(), &plan.request_ops, false, None);
    let started_at_ms = now_unix_ms();

    let recorded_started = if telemetry.as_ref().is_some_and(|(_, r)| r.is_recording()) {
        emit_request_started_action(
            telemetry.as_ref(),
            exchange_id,
            req.method().as_str(),
            "http",
            &host,
            port,
            origin_path,
            "HTTP/1.1",
            headers_to_pairs(req.headers()),
            estimate_header_bytes(req.headers()),
            started_at_ms,
            plan.matched_rule_name.clone(),
            req_changes,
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
            return empty_status_response(StatusCode::BAD_GATEWAY);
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
    let out_req = match telemetry.as_ref() {
        Some((conn_id, reporter)) => req.map(|body| {
            TelemetryBody::request(
                body,
                *conn_id,
                exchange_id,
                reporter.clone(),
                recorded_started,
                Arc::clone(&body_gap),
                None,
            )
        }),
        None => req.map(|body| body.boxed()),
    };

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
            let resp_changes =
                apply_header_rewrites(resp.headers_mut(), &plan.response_ops, false, None);

            let kind = classify_response_kind(resp.status(), resp.headers());
            let compressed = has_content_encoding(resp.headers());

            if recorded_started {
                let proto = if kind == HttpKind::WebSocket {
                    "WebSocket"
                } else {
                    "HTTP/1.1"
                };
                emit_response_started_action(
                    telemetry.as_ref(),
                    exchange_id,
                    resp.status(),
                    proto,
                    resp.headers(),
                    kind,
                    plan.matched_rule_name.clone(),
                    resp_changes,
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
                return resp.map(|body| body.boxed());
            }

            if let Some(g) = finish_guard.as_mut() {
                g.disarm();
            }
            match telemetry.as_ref() {
                Some((conn_id, reporter)) => resp.map(|body| {
                    let inner = TelemetryBody::response(
                        body,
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
                }),
                None => resp.map(|body| body.boxed()),
            }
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
            empty_status_response(StatusCode::BAD_GATEWAY)
        }
    }
}
