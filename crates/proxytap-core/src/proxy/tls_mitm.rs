use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use proxytap_logger::{LoggerEntry, debug, warn};
use proxytap_mitm::MitmFlowContext;
use proxytap_mitm::net_match::strip_brackets;
use proxytap_traffic::protocol::parse_tls_client_hello;
use proxytap_traffic::{
    HttpAction, HttpKind, TrafficEvent, TrafficReporter, TrafficRoute, TrafficSource, now_unix_ms,
};
use rustls::pki_types::ServerName;
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::loadbalancing::PingBalancer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::dns_resolve::RemoteDnsCache;
use crate::process::{process_from_transparent_identities, resolve_local_tcp_process};
use crate::traffic_tap::{ClientHelloWireTap, ConnTelemetryGuard, MeteredTapStream};

use super::connect::{
    MAX_CONNECT_HEADER_BYTES, ParsedConnect, SELF_LOOP_DIAL_ERR, UpstreamDialMode,
    build_flow_context, could_be_connect_prefix, find_header_end, is_loopback_host,
    is_self_proxy_host, literal_or_loopback_ip, parse_connect_request,
};
use super::dial::{
    PrefixedStream, UpstreamStream, connect_upstream_tcp, is_benign_close_msg, is_benign_tls_close,
    read_tls_client_hello_record,
};
use super::http_relay::{
    PlainHttpPeekOutcome, peek_for_http, serve_http1_tunnel_with_rewrites,
    serve_http2_tunnel_with_rewrites,
};
use super::plain_http::{
    PlainClientProcess, serve_plain_http_connection, spawn_plain_client_proc_lookup,
};
use super::runtime::{HEADER_READ_TIMEOUT, MitmRuntime, TLS_HANDSHAKE_TIMEOUT};

/// Caps concurrent `libproc` local-process lookups so bursts of connections cannot
/// saturate the blocking thread pool or delay CONNECT/TLS handshakes.
pub(crate) static LOCAL_PROCESS_RESOLVE_SEM: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(4);

fn spawn_detached_process_lookup(
    peer_addr: SocketAddr,
    local_http_port: u16,
    conn_id: u64,
    traffic_reporter: TrafficReporter,
) {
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
        if let Some(p) = proc_info {
            traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                conn_id,
                dest_ip: None,
                dns_reference_ip: None,
                dest_host: None,
                route: None,
                process: Some(p),
            });
        }
    });
}

struct EstablishedConnect<S> {
    conn_id: u64,
    telemetry_guard: Option<Arc<ConnTelemetryGuard>>,
    client_tunnel: PrefixedStream<S>,
    upstream_tcp: UpstreamStream,
    effective_remote_ip: Option<String>,
}

enum ClientHelloProbe<S> {
    ClosedEmpty,
    NonTlsFallback {
        client_stream: PrefixedStream<PrefixedStream<S>>,
        server_first_bytes: Option<Vec<u8>>,
    },
    TlsStream(PrefixedStream<PrefixedStream<S>>),
}

struct CompletedMitmHandshake<S> {
    client_tls:
        ServerTlsStream<ClientHelloWireTap<PrefixedStream<PrefixedStream<PrefixedStream<S>>>>>,
    upstream_tls: ClientTlsStream<UpstreamStream>,
    effective_host: String,
    cert_cn: String,
    negotiated_alpn: Option<Vec<u8>>,
}

/// Serves an accepted local HTTP proxy TCP connection, performing live TLS MITM decryption
/// for matching `CONNECT` tunnels, emitting non-blocking telemetry to `traffic_reporter`,
/// and delegating plaintext/fallback HTTP traffic cleanly.
#[allow(clippy::too_many_arguments)]
pub async fn serve_http_or_mitm_connection<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    ss_context: Arc<ServiceContext>,
    ss_balancer: PingBalancer,
    mitm_runtime: Option<Arc<MitmRuntime>>,
    traffic_reporter: TrafficReporter,
    dns_cache: Arc<RemoteDnsCache>,
    conn_cancel: CancellationToken,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let local_http_port = local_addr.port();
    let recording = traffic_reporter.is_recording();

    // Always inspect initial request line/headers so the CONNECT 403 self-loop guard,
    // Transparent Proxy `X-ProxyTap-Route: direct`/`upstream` headers, and plaintext
    // keep-alive rewrite hot-apply are never bypassed even when MITM and recording are off.
    let (mut head_buf, is_connect_candidate, header_end) =
        match read_initial_request_head(&mut stream).await? {
            Some(res) => res,
            None => return Ok(()),
        };

    // Plaintext HTTP (non-CONNECT): per-request HTTP/1.1 proxy forwarding so keep-alive
    // connections route every request independently (loopback direct vs Shadowsocks),
    // hot-apply newly added header rewrite rules, record exact per-upstream TCP endpoints,
    // and stream arbitrary binary bodies safely.
    if !is_connect_candidate {
        let proc_tracker = Arc::new(Mutex::new(PlainClientProcess::NotStarted));
        if traffic_reporter.is_recording() {
            spawn_plain_client_proc_lookup(
                Arc::clone(&proc_tracker),
                peer_addr,
                local_http_port,
                traffic_reporter.clone(),
            );
        }

        let prefixed = PrefixedStream::new(head_buf, stream);
        return serve_plain_http_connection(
            prefixed,
            peer_addr,
            local_addr,
            ss_context,
            ss_balancer,
            mitm_runtime,
            traffic_reporter,
            dns_cache,
            proc_tracker,
            conn_cancel,
        )
        .await;
    }

    let expected_token = mitm_runtime
        .as_ref()
        .map(|rt| rt.internal_token())
        .unwrap_or("");
    let Some(header_end) = header_end else {
        return reject_connect(
            &mut stream,
            b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
    };
    let Some(parsed) = parse_connect_request(&head_buf[..header_end], expected_token) else {
        return reject_connect(
            &mut stream,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
    };

    // Guard against connecting back to ProxyTap's own HTTP proxy listener (loopback, specific LAN
    // listen IP, or any local interface IP when listening on wildcard `0.0.0.0` / `[::]`).
    let target_is_self = is_self_proxy_host(&parsed.host, parsed.port, local_addr);
    let upstream_is_self = parsed
        .upstream_proxy
        .as_ref()
        .is_some_and(|p| is_self_proxy_host(&p.host, p.port, local_addr));
    if target_is_self || upstream_is_self {
        return reject_connect(
            &mut stream,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
    }

    let flow_ctx = build_flow_context(&parsed);
    let should_decrypt = mitm_runtime
        .as_ref()
        .is_some_and(|rt| rt.is_enabled() && rt.should_decrypt(&flow_ctx));
    let dial_mode = select_connect_dial_mode(&parsed, should_decrypt, mitm_runtime.as_deref());

    let leftover = head_buf.split_off(parsed.header_end);
    let established = establish_connect_tunnel(
        stream,
        leftover,
        &parsed,
        should_decrypt,
        &dial_mode,
        peer_addr,
        local_addr,
        ss_context,
        &ss_balancer,
        recording,
        &traffic_reporter,
        &dns_cache,
        &conn_cancel,
    )
    .await?;

    if !should_decrypt {
        let res = relay_non_tls_connect_tunnel(
            established.client_tunnel,
            established.upstream_tcp,
            &parsed,
            established.effective_remote_ip,
            mitm_runtime,
            established.conn_id,
            recording,
            traffic_reporter,
            established.telemetry_guard.clone(),
            conn_cancel,
        )
        .await;
        if let Err(ref err) = res
            && let Some(g) = established.telemetry_guard.as_ref()
        {
            g.set_error(err.clone());
        }
        return res;
    }

    let mitm = mitm_runtime.expect("should_decrypt implies mitm_runtime is Some");
    run_mitm_connect_tunnel(
        established,
        &parsed,
        matches!(dial_mode, UpstreamDialMode::Direct),
        mitm,
        recording,
        traffic_reporter,
        conn_cancel,
    )
    .await
}

async fn read_initial_request_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Option<(Vec<u8>, bool, Option<usize>)>, String> {
    let mut head_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let mut is_connect_candidate = true;
    let header_end = loop {
        let n = match tokio::time::timeout(HEADER_READ_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("timed out reading HTTP proxy request headers".to_string()),
        };
        head_buf.extend_from_slice(&tmp[..n]);

        if is_connect_candidate && !could_be_connect_prefix(&head_buf) {
            is_connect_candidate = false;
        }
        if let Some(pos) = find_header_end(&head_buf) {
            break Some(pos);
        }
        if head_buf.len() >= MAX_CONNECT_HEADER_BYTES {
            break None;
        }
    };
    Ok(Some((head_buf, is_connect_candidate, header_end)))
}

async fn reject_connect<S: AsyncWrite + Unpin>(
    stream: &mut S,
    response: &[u8],
) -> Result<(), String> {
    let _ = stream.write_all(response).await;
    let _ = stream.shutdown().await;
    Ok(())
}

fn select_connect_dial_mode(
    parsed: &ParsedConnect,
    should_decrypt: bool,
    mitm_runtime: Option<&MitmRuntime>,
) -> UpstreamDialMode {
    if let Some(custom_proxy) = parsed.upstream_proxy.clone() {
        UpstreamDialMode::HttpProxy(custom_proxy)
    } else if parsed.from_transparent {
        if parsed.transparent_direct || is_loopback_host(&parsed.host) {
            UpstreamDialMode::Direct
        } else {
            UpstreamDialMode::Shadowsocks
        }
    } else if should_decrypt {
        if mitm_runtime.is_some_and(|rt| rt.should_pac_dial_direct(&parsed.host)) {
            UpstreamDialMode::Direct
        } else {
            UpstreamDialMode::Shadowsocks
        }
    } else if is_loopback_host(&parsed.host) {
        UpstreamDialMode::Direct
    } else {
        UpstreamDialMode::Shadowsocks
    }
}

/// Shared CONNECT setup for both pass-through and MITM tunnels: emits `ConnOpened`, connects
/// upstream TCP BEFORE responding `200 Connection Established` (preventing server-speaks-first
/// deadlocks and returning clean 403/502 on dial failure), updates resolved IP / background DNS,
/// and returns the ready client & upstream streams.
#[allow(clippy::too_many_arguments)]
async fn establish_connect_tunnel<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    leftover: Vec<u8>,
    parsed: &ParsedConnect,
    should_decrypt: bool,
    dial_mode: &UpstreamDialMode,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    ss_context: Arc<ServiceContext>,
    ss_balancer: &PingBalancer,
    recording: bool,
    traffic_reporter: &TrafficReporter,
    dns_cache: &Arc<RemoteDnsCache>,
    conn_cancel: &CancellationToken,
) -> Result<EstablishedConnect<S>, String> {
    let dial_direct = matches!(dial_mode, UpstreamDialMode::Direct);
    let conn_remote_ip = parsed
        .remote_ip
        .clone()
        .or_else(|| literal_or_loopback_ip(&parsed.host));
    let conn_id = traffic_reporter.next_conn_id();
    let initial_dest_ip = conn_remote_ip.clone();

    let telemetry_guard = if recording {
        let process = if parsed.from_transparent {
            process_from_transparent_identities(&parsed.app_identities)
        } else {
            None
        };
        let source = if parsed.from_transparent {
            TrafficSource::TransparentProxy
        } else {
            TrafficSource::SystemProxy
        };
        traffic_reporter.emit(TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: now_unix_ms(),
            dest_host: parsed.host.clone(),
            dest_ip: initial_dest_ip.clone(),
            dest_port: parsed.port,
            route: if dial_direct {
                TrafficRoute::Direct
            } else {
                TrafficRoute::Proxy
            },
            source,
            process,
        });
        if !parsed.from_transparent {
            spawn_detached_process_lookup(
                peer_addr,
                local_addr.port(),
                conn_id,
                traffic_reporter.clone(),
            );
        }
        Some(Arc::new(ConnTelemetryGuard::new(
            conn_id,
            traffic_reporter.clone(),
        )))
    } else {
        None
    };

    // For authenticated transparent-direct flows, dial the original destination IP captured
    // by the Network Extension rather than re-resolving the hostname (preserving split-DNS,
    // /etc/hosts, and pinned backends), while keeping `parsed.host` for Host/SNI/telemetry.
    let dial_host = if parsed.from_transparent && parsed.transparent_direct {
        parsed.remote_ip.as_deref().unwrap_or(&parsed.host)
    } else {
        &parsed.host
    };
    let (upstream_tcp, resolved_ip) = match connect_upstream_tcp(
        Arc::clone(&ss_context),
        ss_balancer,
        dial_host,
        parsed.port,
        dial_mode,
        local_addr,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            if let Some(g) = telemetry_guard.as_ref() {
                g.set_error(err.clone());
            }
            let (status, status_text, status_line): (u16, &str, &[u8]) =
                if err == SELF_LOOP_DIAL_ERR {
                    (
                        403,
                        "Forbidden",
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                } else {
                    (
                    502,
                    "Bad Gateway",
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                };
            let entry = LoggerEntry::new()
                .with_entry("target", format!("{}:{}", parsed.host, parsed.port))
                .with_entry("status", status)
                .with_entry("error", err.clone());
            warn!(entry = entry, "CONNECT upstream dial failed");
            if recording
                && traffic_reporter.is_recording()
                && (should_decrypt || matches!(parsed.port, 80 | 443 | 8080 | 8443))
            {
                emit_failed_connect_exchange(
                    traffic_reporter,
                    conn_id,
                    &parsed.host,
                    parsed.port,
                    status,
                    status_text,
                    &err,
                );
            }
            let _ = stream.write_all(status_line).await;
            return Err(err);
        }
    };

    if recording && resolved_ip.is_some() {
        traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
            conn_id,
            dest_ip: resolved_ip.clone(),
            dns_reference_ip: None,
            dest_host: None,
            route: None,
            process: None,
        });
    }
    if recording
        && initial_dest_ip.is_none()
        && resolved_ip.is_none()
        && matches!(dial_mode, UpstreamDialMode::Shadowsocks)
    {
        dns_cache.resolve_in_background(
            parsed.host.clone(),
            conn_id,
            ss_context,
            ss_balancer.clone(),
            traffic_reporter.clone(),
            conn_cancel.clone(),
        );
    }

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| format!("write CONNECT 200 failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush CONNECT 200 failed: {e}"))?;

    Ok(EstablishedConnect {
        conn_id,
        telemetry_guard,
        client_tunnel: PrefixedStream::new(leftover, stream),
        upstream_tcp,
        effective_remote_ip: conn_remote_ip.or(resolved_ip),
    })
}

/// Probes the first two client bytes racing against upstream bytes:
/// - Server speaks first (SMTP 220, SSH, MySQL, IMAP) -> raw TCP passthrough.
/// - Client speaks non-TLS bytes -> plain HTTP rewrite / raw TCP fallback.
/// - Client opens with TLS Handshake (`0x16 0x03`) -> proceed to MITM TLS.
async fn probe_tls_client_hello<S: AsyncRead + AsyncWrite + Unpin>(
    mut tunnel: PrefixedStream<S>,
    upstream_tcp: &mut UpstreamStream,
    telemetry_guard: Option<&Arc<ConnTelemetryGuard>>,
) -> Result<ClientHelloProbe<S>, String> {
    let mut client_peek = [0u8; 2];
    let mut client_peek_len = 0usize;
    let mut server_first_bytes: Option<Vec<u8>> = None;
    let mut probe_fallback_to_raw = false;
    let sniff_deadline = tokio::time::Instant::now() + HEADER_READ_TIMEOUT;

    while client_peek_len < 2 {
        let mut server_buf = [0u8; 4096];
        tokio::select! {
            _ = tokio::time::sleep_until(sniff_deadline) => {
                probe_fallback_to_raw = true;
                break;
            }
            c_res = tunnel.read(&mut client_peek[client_peek_len..]) => {
                match c_res {
                    Ok(0) => {
                        if client_peek_len == 0 {
                            return Ok(ClientHelloProbe::ClosedEmpty);
                        }
                        probe_fallback_to_raw = true;
                        break;
                    }
                    Ok(n) => {
                        client_peek_len += n;
                        if client_peek[0] != 0x16
                            || (client_peek_len >= 2 && client_peek[1] != 0x03)
                        {
                            probe_fallback_to_raw = true;
                            break;
                        }
                    }
                    Err(e) => {
                        let err = e.to_string();
                        if is_benign_close_msg(&err) {
                            return Ok(ClientHelloProbe::ClosedEmpty);
                        }
                        if let Some(g) = telemetry_guard {
                            g.set_error(err.clone());
                        }
                        return Err(err);
                    }
                }
            }
            s_res = upstream_tcp.read(&mut server_buf) => {
                match s_res {
                    Ok(0) => {
                        if client_peek_len == 0 {
                            return Ok(ClientHelloProbe::ClosedEmpty);
                        }
                        probe_fallback_to_raw = true;
                        break;
                    }
                    Ok(n) => {
                        server_first_bytes = Some(server_buf[..n].to_vec());
                        probe_fallback_to_raw = true;
                        break;
                    }
                    Err(e) => {
                        let err = e.to_string();
                        if is_benign_close_msg(&err) {
                            return Ok(ClientHelloProbe::ClosedEmpty);
                        }
                        if let Some(g) = telemetry_guard {
                            g.set_error(err.clone());
                        }
                        return Err(err);
                    }
                }
            }
        }
    }

    let client_stream = PrefixedStream::new(client_peek[..client_peek_len].to_vec(), tunnel);
    if probe_fallback_to_raw {
        Ok(ClientHelloProbe::NonTlsFallback {
            client_stream,
            server_first_bytes,
        })
    } else {
        Ok(ClientHelloProbe::TlsStream(client_stream))
    }
}

async fn run_mitm_connect_tunnel<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut established: EstablishedConnect<S>,
    parsed: &ParsedConnect,
    dial_direct: bool,
    mitm: Arc<MitmRuntime>,
    recording: bool,
    traffic_reporter: TrafficReporter,
    conn_cancel: CancellationToken,
) -> Result<(), String> {
    let mut client_stream = match probe_tls_client_hello(
        established.client_tunnel,
        &mut established.upstream_tcp,
        established.telemetry_guard.as_ref(),
    )
    .await?
    {
        ClientHelloProbe::ClosedEmpty => return Ok(()),
        ClientHelloProbe::NonTlsFallback {
            client_stream,
            server_first_bytes,
        } => {
            let res = if let Some(srv_bytes) = server_first_bytes {
                let upstream = PrefixedStream::new(srv_bytes, established.upstream_tcp);
                copy_bidirectional_wire_only(
                    client_stream,
                    upstream,
                    recording,
                    established.conn_id,
                    traffic_reporter,
                )
                .await
            } else {
                relay_non_tls_connect_tunnel(
                    client_stream,
                    established.upstream_tcp,
                    parsed,
                    established.effective_remote_ip,
                    Some(mitm),
                    established.conn_id,
                    recording,
                    traffic_reporter,
                    established.telemetry_guard.clone(),
                    conn_cancel,
                )
                .await
            };
            if let Err(ref err) = res {
                if let Some(g) = established.telemetry_guard.as_ref() {
                    g.set_error(err.clone());
                }
                let entry = LoggerEntry::new()
                    .with_entry("target", format!("{}:{}", parsed.host, parsed.port))
                    .with_entry("error", err.clone());
                warn!(entry = entry, "MITM non-TLS fallback relay failed");
            }
            return res;
        }
        ClientHelloProbe::TlsStream(s) => s,
    };

    // Pre-read the first TLS ClientHello record so we can inspect the real SNI and re-check
    // MITM rules BEFORE committing to TLS decryption (preventing `CONNECT <IP>:443` from
    // bypassing domain-level `Bypass` rules such as Apple certificate pinning hosts).
    let ch_bytes = match read_tls_client_hello_record(&mut client_stream).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let entry = LoggerEntry::new()
                .with_entry("target", format!("{}:{}", parsed.host, parsed.port))
                .with_entry("error", err.clone());
            warn!(entry = entry, "MITM TLS ClientHello read failed");
            if let Some(g) = established.telemetry_guard.as_ref() {
                g.set_error(err.clone());
            }
            if recording && traffic_reporter.is_recording() {
                emit_failed_tls_exchange(
                    &traffic_reporter,
                    established.conn_id,
                    &parsed.host,
                    parsed.port,
                    &err,
                );
            }
            return Err(err);
        }
    };
    let sniffed_sni = parse_tls_client_hello(&ch_bytes)
        .and_then(|ch_info| ch_info.sni)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(sni) = sniffed_sni.as_deref() {
        let sni_flow = MitmFlowContext {
            pid: None,
            verified_self_component: false,
            app_identities: parsed.app_identities.clone(),
            hostname: Some(sni.to_string()),
            remote_ip: established.effective_remote_ip.clone(),
            enforce_app_filter: parsed.from_transparent,
        };
        if !mitm.should_decrypt(&sni_flow) {
            if recording && sni != parsed.host {
                traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                    conn_id: established.conn_id,
                    dest_ip: None,
                    dns_reference_ip: None,
                    dest_host: Some(sni.to_string()),
                    route: None,
                    process: None,
                });
            }
            let replayed_client = PrefixedStream::new(ch_bytes, client_stream);
            let res = copy_bidirectional_wire_only(
                replayed_client,
                established.upstream_tcp,
                recording,
                established.conn_id,
                traffic_reporter,
            )
            .await;
            if let Err(ref err) = res
                && let Some(g) = established.telemetry_guard.as_ref()
            {
                g.set_error(err.clone());
            }
            return res;
        }
    }

    let client_stream = PrefixedStream::new(ch_bytes, client_stream);
    let completed = match perform_mitm_tls_handshake(
        client_stream,
        established.upstream_tcp,
        &parsed.host,
        &mitm,
        recording,
        established.conn_id,
        &traffic_reporter,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            // Never swallow post-ClientHello TLS handshake failures (e.g. client rejecting
            // our MITM root CA via `UnknownCA`, `tls handshake eof`, or TCP `RST`): record
            // on the TCP connection, log a warning, and surface a failed `TLS` row in the
            // HTTP view so certificate-trust / pinning rejections are immediately visible.
            let fail_host = sniffed_sni.as_deref().unwrap_or(&parsed.host).to_string();
            let entry = LoggerEntry::new()
                .with_entry("target", format!("{fail_host}:{}", parsed.port))
                .with_entry("error", err.clone());
            warn!(entry = entry, "MITM TLS handshake failed");
            if let Some(g) = established.telemetry_guard.as_ref() {
                g.set_error(err.clone());
            }
            if recording && traffic_reporter.is_recording() {
                emit_failed_tls_exchange(
                    &traffic_reporter,
                    established.conn_id,
                    &fail_host,
                    parsed.port,
                    &err,
                );
            }
            return Err(err);
        }
    };

    let alpn_str = completed
        .negotiated_alpn
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("none")
        .to_string();
    let route_str = if dial_direct { "direct" } else { "proxy" };
    let entry = LoggerEntry::new()
        .with_entry(
            "target",
            format!("{}:{}", completed.effective_host, parsed.port),
        )
        .with_entry("cert_cn", completed.cert_cn)
        .with_entry("alpn", alpn_str)
        .with_entry("route", route_str);
    debug!(entry = entry, "MITM TLS session established");

    let effective_host = completed.effective_host;
    let relay_res = dispatch_mitm_alpn_relay(
        completed.client_tls,
        completed.upstream_tls,
        completed.negotiated_alpn.as_deref(),
        &effective_host,
        parsed,
        established.effective_remote_ip,
        mitm,
        established.conn_id,
        recording,
        &traffic_reporter,
        established.telemetry_guard.clone(),
        conn_cancel,
    )
    .await;

    match relay_res {
        Ok(()) => Ok(()),
        Err(err) if !err.starts_with("upstream HTTP/") && is_benign_close_msg(&err) => Ok(()),
        Err(err) => {
            if let Some(g) = established.telemetry_guard.as_ref() {
                g.set_error(err.clone());
            }
            let entry = LoggerEntry::new()
                .with_entry("target", format!("{effective_host}:{}", parsed.port))
                .with_entry("error", err.clone());
            if err.starts_with("upstream HTTP/") {
                warn!(entry = entry, "MITM upstream HTTP handshake failed");
                if recording && traffic_reporter.is_recording() {
                    emit_failed_connect_exchange(
                        &traffic_reporter,
                        established.conn_id,
                        &effective_host,
                        parsed.port,
                        502,
                        "Bad Gateway",
                        &err,
                    );
                }
            } else {
                debug!(entry = entry, "MITM TLS relay ended with error");
            }
            Err(err)
        }
    }
}

async fn perform_mitm_tls_handshake<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    client_stream: PrefixedStream<PrefixedStream<PrefixedStream<S>>>,
    upstream_tcp: UpstreamStream,
    parsed_host: &str,
    mitm: &Arc<MitmRuntime>,
    recording: bool,
    conn_id: u64,
    traffic_reporter: &TrafficReporter,
) -> Result<CompletedMitmHandshake<S>, String> {
    let hello_reporter = if recording {
        traffic_reporter.clone()
    } else {
        TrafficReporter::noop()
    };
    let tapped_hello = ClientHelloWireTap::new(client_stream, conn_id, hello_reporter);
    let start_handshake = tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tapped_hello),
    )
    .await
    .map_err(|_| "client TLS ClientHello timed out".to_string())?
    .map_err(|e| format!("client TLS ClientHello failed: {e}"))?;

    let client_hello = start_handshake.client_hello();
    let sni = client_hello.server_name().map(str::to_string);
    let has_sni = sni.as_deref().is_some_and(|s| !s.trim().is_empty());
    let offered_alpns: Vec<Vec<u8>> = client_hello
        .alpn()
        .map(|iter| iter.map(|p| p.to_vec()).collect())
        .unwrap_or_default();

    let effective_host = sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(parsed_host)
        .to_string();

    if recording && effective_host != parsed_host {
        traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
            conn_id,
            dest_ip: None,
            dns_reference_ip: None,
            dest_host: Some(effective_host.clone()),
            route: None,
            process: None,
        });
    }

    let server_name = ServerName::try_from(strip_brackets(&effective_host).to_string())
        .map_err(|e| format!("invalid TLS server name `{effective_host}`: {e}"))?;
    let upstream_client_cfg = mitm
        .build_upstream_client_config(&offered_alpns)
        .map_err(|e| e.to_string())?;
    let connector = TlsConnector::from(Arc::new(upstream_client_cfg));

    let upstream_tls = tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        connector.connect(server_name, upstream_tcp),
    )
    .await
    .map_err(|_| format!("upstream TLS handshake timed out for {effective_host}"))?
    .map_err(|e| format!("upstream TLS handshake failed for {effective_host}: {e}"))?;

    let negotiated_alpn = upstream_tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());

    // Resolve downstream leaf key AFTER upstream TLS verification succeeds so failed upstream
    // handshakes never pollute the leaf cache and the leaf always matches the latest `ca_generation`.
    // Cache hits stay lock-only (no `spawn_blocking`); cold misses take <0.5 ms with CachedRootCa.
    let resolved_key = match mitm.get_cached_downstream_key(&effective_host) {
        Some(hit) => hit,
        None => {
            let mitm_for_cert = Arc::clone(mitm);
            let host_for_cert = effective_host.clone();
            tokio::task::spawn_blocking(move || {
                mitm_for_cert.resolve_downstream_key(&host_for_cert)
            })
            .await
            .map_err(|e| format!("MITM leaf cert task failed: {e}"))?
            .map_err(|e| e.to_string())?
        }
    };
    let (server_cfg, cert_cn) = mitm
        .build_downstream_server_config_with_key(resolved_key, negotiated_alpn.as_deref(), has_sni)
        .map_err(|e| e.to_string())?;

    let client_tls = tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        start_handshake.into_stream(server_cfg),
    )
    .await
    .map_err(|_| format!("downstream TLS handshake timed out for {effective_host}"))?
    .map_err(|e| format!("downstream TLS handshake failed for {effective_host}: {e}"))?;

    Ok(CompletedMitmHandshake {
        client_tls,
        upstream_tls,
        effective_host,
        cert_cn,
        negotiated_alpn,
    })
}

/// Dispatches a decrypted MITM TLS stream directly to HTTP/2 or HTTP/1.1 when ALPN already
/// negotiated the protocol, or peeks when ALPN was not negotiated.
#[allow(clippy::too_many_arguments)]
async fn dispatch_mitm_alpn_relay<C, U>(
    mut client_tls: C,
    mut upstream_tls: U,
    negotiated_alpn: Option<&[u8]>,
    effective_host: &str,
    parsed: &ParsedConnect,
    effective_remote_ip: Option<String>,
    mitm: Arc<MitmRuntime>,
    conn_id: u64,
    recording: bool,
    traffic_reporter: &TrafficReporter,
    telemetry_guard: Option<Arc<ConnTelemetryGuard>>,
    conn_cancel: CancellationToken,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match negotiated_alpn {
        Some(b"h2") => {
            serve_h2_maybe_metered(
                client_tls,
                upstream_tls,
                "https",
                effective_host.to_string(),
                parsed,
                effective_remote_ip,
                Some(mitm),
                conn_id,
                recording,
                false,
                traffic_reporter,
                conn_cancel,
            )
            .await
        }
        Some(b"http/1.1") => {
            serve_h1_maybe_metered(
                client_tls,
                upstream_tls,
                "https",
                effective_host.to_string(),
                parsed,
                effective_remote_ip,
                Some(mitm),
                conn_id,
                recording,
                false,
                traffic_reporter,
                telemetry_guard,
                conn_cancel,
            )
            .await
        }
        _ => match peek_for_http(&mut client_tls, &mut upstream_tls, true).await {
            Err(err) => Err(err),
            Ok(PlainHttpPeekOutcome::ClosedEmpty) => Ok(()),
            Ok(PlainHttpPeekOutcome::PlainHttp2 {
                client_prefix,
                server_prefix,
            }) => {
                serve_h2_maybe_metered(
                    PrefixedStream::new(client_prefix, client_tls),
                    PrefixedStream::new(server_prefix, upstream_tls),
                    "https",
                    effective_host.to_string(),
                    parsed,
                    effective_remote_ip,
                    Some(mitm),
                    conn_id,
                    recording,
                    false,
                    traffic_reporter,
                    conn_cancel,
                )
                .await
            }
            Ok(PlainHttpPeekOutcome::PlainHttp1 { client_prefix }) => {
                serve_h1_maybe_metered(
                    PrefixedStream::new(client_prefix, client_tls),
                    upstream_tls,
                    "https",
                    effective_host.to_string(),
                    parsed,
                    effective_remote_ip,
                    Some(mitm),
                    conn_id,
                    recording,
                    false,
                    traffic_reporter,
                    telemetry_guard,
                    conn_cancel,
                )
                .await
            }
            Ok(PlainHttpPeekOutcome::Raw {
                client_prefix,
                server_prefix,
            }) => {
                let mut c = PrefixedStream::new(client_prefix, client_tls);
                let mut u = PrefixedStream::new(server_prefix, upstream_tls);
                let io_res = if recording {
                    let mut tapped =
                        MeteredTapStream::bytes_only(c, conn_id, traffic_reporter.clone(), false);
                    tokio::io::copy_bidirectional(&mut tapped, &mut u).await
                } else {
                    tokio::io::copy_bidirectional(&mut c, &mut u).await
                };
                match io_res {
                    Ok(_) => Ok(()),
                    Err(err) if is_benign_tls_close(&err) => Ok(()),
                    Err(err) => Err(err.to_string()),
                }
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_h2_maybe_metered<C, U>(
    client: C,
    upstream: U,
    scheme: &'static str,
    effective_host: String,
    parsed: &ParsedConnect,
    effective_remote_ip: Option<String>,
    mitm: Option<Arc<MitmRuntime>>,
    conn_id: u64,
    recording: bool,
    plaintext_wire: bool,
    traffic_reporter: &TrafficReporter,
    conn_cancel: CancellationToken,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if recording {
        let tel = Some((conn_id, traffic_reporter.clone()));
        let metered =
            MeteredTapStream::bytes_only(client, conn_id, traffic_reporter.clone(), plaintext_wire);
        serve_http2_tunnel_with_rewrites(
            metered,
            upstream,
            scheme,
            effective_host,
            parsed.port,
            effective_remote_ip,
            parsed.app_identities.clone(),
            parsed.from_transparent,
            mitm,
            tel,
            conn_cancel,
        )
        .await
    } else {
        serve_http2_tunnel_with_rewrites(
            client,
            upstream,
            scheme,
            effective_host,
            parsed.port,
            effective_remote_ip,
            parsed.app_identities.clone(),
            parsed.from_transparent,
            mitm,
            None,
            conn_cancel,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_h1_maybe_metered<C, U>(
    client: C,
    upstream: U,
    scheme: &'static str,
    effective_host: String,
    parsed: &ParsedConnect,
    effective_remote_ip: Option<String>,
    mitm: Option<Arc<MitmRuntime>>,
    conn_id: u64,
    recording: bool,
    plaintext_wire: bool,
    traffic_reporter: &TrafficReporter,
    telemetry_guard: Option<Arc<ConnTelemetryGuard>>,
    conn_cancel: CancellationToken,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if recording {
        let tel = Some((conn_id, traffic_reporter.clone()));
        let metered =
            MeteredTapStream::bytes_only(client, conn_id, traffic_reporter.clone(), plaintext_wire);
        serve_http1_tunnel_with_rewrites(
            metered,
            upstream,
            scheme,
            effective_host,
            parsed.port,
            effective_remote_ip,
            parsed.app_identities.clone(),
            parsed.from_transparent,
            mitm,
            tel,
            telemetry_guard,
            conn_cancel,
        )
        .await
    } else {
        serve_http1_tunnel_with_rewrites(
            client,
            upstream,
            scheme,
            effective_host,
            parsed.port,
            effective_remote_ip,
            parsed.app_identities.clone(),
            parsed.from_transparent,
            mitm,
            None,
            None,
            conn_cancel,
        )
        .await
    }
}

async fn copy_bidirectional_wire_only<C, U>(
    mut client: C,
    mut upstream: U,
    recording: bool,
    conn_id: u64,
    traffic_reporter: TrafficReporter,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let io_res = if recording {
        let mut metered = MeteredTapStream::wire_only(client, conn_id, traffic_reporter);
        tokio::io::copy_bidirectional(&mut metered, &mut upstream).await
    } else {
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await
    };
    match io_res {
        Ok(_) => Ok(()),
        Err(err) if is_benign_tls_close(&err) => Ok(()),
        Err(err) => Err(err.to_string()),
    }
}

fn emit_failed_tls_exchange(
    traffic_reporter: &TrafficReporter,
    conn_id: u64,
    host: &str,
    port: u16,
    err: &str,
) {
    let now = now_unix_ms();
    let started = traffic_reporter.try_emit(TrafficEvent::HttpDirectAction {
        conn_id,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: None,
            method: "TLS".to_string(),
            scheme: "https".to_string(),
            host: host.to_string(),
            port,
            path: String::new(),
            protocol: "TLS".to_string(),
            headers: Vec::new(),
            header_bytes: 0,
            timestamp_ms: now,
        },
        rewrite: None,
    });
    if started {
        traffic_reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseFinished {
                exchange_id: 1,
                timestamp_ms: now,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: true,
                error: Some(err.to_string()),
            },
            rewrite: None,
        });
    }
}

fn emit_failed_connect_exchange(
    traffic_reporter: &TrafficReporter,
    conn_id: u64,
    host: &str,
    port: u16,
    status: u16,
    status_text: &str,
    err: &str,
) {
    let now = now_unix_ms();
    let scheme = if port == 80 || port == 8080 {
        "http"
    } else {
        "https"
    };
    let started = traffic_reporter.try_emit(TrafficEvent::HttpDirectAction {
        conn_id,
        action: HttpAction::RequestStarted {
            exchange_id: 1,
            stream_id: None,
            method: "CONNECT".to_string(),
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
            path: String::new(),
            protocol: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            header_bytes: 0,
            timestamp_ms: now,
        },
        rewrite: None,
    });
    if started {
        traffic_reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseStarted {
                exchange_id: 1,
                status,
                status_text: status_text.to_string(),
                protocol: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                header_bytes: 0,
                kind: HttpKind::Http,
                timestamp_ms: now,
            },
            rewrite: None,
        });
        traffic_reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseFinished {
                exchange_id: 1,
                timestamp_ms: now,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: true,
                error: Some(err.to_string()),
            },
            rewrite: None,
        });
    }
}

/// Relays a non-TLS CONNECT tunnel (either MITM-off / bypassed CONNECT, or a MITM-enabled
/// non-TLS fallback such as transparent port-80 HTTP). When `rewrite_mitm` is `Some`, peeks the
/// first client bytes against upstream bytes to detect plaintext HTTP/1.x and apply live Header
/// Rewrites; non-HTTP or server-speaks-first protocols fall through immediately to raw TCP relay.
#[allow(clippy::too_many_arguments)]
async fn relay_non_tls_connect_tunnel<C, U>(
    mut client: C,
    mut upstream: U,
    parsed: &ParsedConnect,
    conn_remote_ip: Option<String>,
    rewrite_mitm: Option<Arc<MitmRuntime>>,
    conn_id: u64,
    recording: bool,
    traffic_reporter: TrafficReporter,
    conn_guard: Option<Arc<ConnTelemetryGuard>>,
    conn_cancel: CancellationToken,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if rewrite_mitm.is_some() || recording {
        match peek_for_http(&mut client, &mut upstream, true).await {
            Err(err) if is_benign_close_msg(&err) => return Ok(()),
            Err(err) => return Err(err),
            Ok(PlainHttpPeekOutcome::ClosedEmpty) => return Ok(()),
            Ok(PlainHttpPeekOutcome::PlainHttp1 { client_prefix }) => {
                let res = serve_h1_maybe_metered(
                    PrefixedStream::new(client_prefix, client),
                    upstream,
                    "http",
                    parsed.host.clone(),
                    parsed,
                    conn_remote_ip,
                    rewrite_mitm,
                    conn_id,
                    recording,
                    true,
                    &traffic_reporter,
                    conn_guard,
                    conn_cancel,
                )
                .await;
                return match res {
                    Ok(()) => Ok(()),
                    Err(err) if is_benign_close_msg(&err) => Ok(()),
                    Err(err) => Err(err),
                };
            }
            Ok(PlainHttpPeekOutcome::PlainHttp2 {
                client_prefix,
                server_prefix,
            }) => {
                let res = serve_h2_maybe_metered(
                    PrefixedStream::new(client_prefix, client),
                    PrefixedStream::new(server_prefix, upstream),
                    "http",
                    parsed.host.clone(),
                    parsed,
                    conn_remote_ip,
                    rewrite_mitm,
                    conn_id,
                    recording,
                    true,
                    &traffic_reporter,
                    conn_cancel,
                )
                .await;
                return match res {
                    Ok(()) => Ok(()),
                    Err(err) if is_benign_close_msg(&err) => Ok(()),
                    Err(err) => Err(err),
                };
            }
            Ok(PlainHttpPeekOutcome::Raw {
                client_prefix,
                server_prefix,
            }) => {
                return copy_bidirectional_wire_only(
                    PrefixedStream::new(client_prefix, client),
                    PrefixedStream::new(server_prefix, upstream),
                    recording,
                    conn_id,
                    traffic_reporter,
                )
                .await;
            }
        }
    }

    copy_bidirectional_wire_only(client, upstream, recording, conn_id, traffic_reporter).await
}
