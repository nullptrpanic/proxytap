use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use proxytap_logger::{LoggerEntry, debug, warn};
use proxytap_mitm::{MitmCaManager, MitmConfig, MitmFlowContext, evaluate_mitm};
use proxytap_traffic::{
    PlaintextProtocol, TrafficEvent, TrafficReporter, TrafficRoute, TrafficSource, now_unix_ms,
};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use shadowsocks::relay::socks5::Address;
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::http::HttpConnectionHandler;
use shadowsocks_service::local::loadbalancing::PingBalancer;
use shadowsocks_service::local::net::AutoProxyClientStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::lookup_host;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::dns_resolve::RemoteDnsCache;
use crate::pac::CompiledRules;
use crate::process::{process_from_transparent_identities, resolve_local_tcp_process};
use crate::traffic_tap::{
    ClientHelloWireTap, ConnTelemetryGuard, MeteredTapStream, extract_plain_http_target,
};

pub const INTERNAL_TOKEN_HEADER: &str = "x-proxytap-token";
pub const INTERNAL_APP_HEADER: &str = "x-proxytap-app";
pub const INTERNAL_ROUTE_HEADER: &str = "x-proxytap-route";

const MAX_CONNECT_HEADER_BYTES: usize = 8 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CERTIFIED_KEY_CACHE: usize = 512;

/// Controls whether non-transparent (System Proxy / PAC) MITM connections dial upstream
/// via Shadowsocks or directly when PAC split-tunneling is active.
#[derive(Debug, Clone, Default)]
pub enum MitmPacRoutePolicy {
    /// Always route upstream via Shadowsocks (Global mode or explicit proxy).
    #[default]
    AlwaysProxy,
    /// In PAC mode, route matching PAC proxy domains via Shadowsocks and direct domains directly
    /// so MITM-intercepted China/LAN sites never lose split-tunneling speed.
    PacSplit {
        proxy_domains: HashSet<String>,
        direct_domains: HashSet<String>,
    },
}

impl MitmPacRoutePolicy {
    pub fn from_compiled_rules(rules: &CompiledRules) -> Self {
        Self::PacSplit {
            proxy_domains: rules.proxy_domains.iter().cloned().collect(),
            direct_domains: rules.direct_domains.iter().cloned().collect(),
        }
    }

    /// Returns `true` if `host` should dial upstream directly instead of via Shadowsocks.
    pub fn should_dial_direct(&self, host: &str) -> bool {
        if is_loopback_host(host) {
            return true;
        }
        let Self::PacSplit {
            proxy_domains,
            direct_domains,
        } = self
        else {
            return false;
        };

        let norm = normalize_host(host);
        if norm.is_empty() || !norm.contains('.') || norm.parse::<IpAddr>().is_ok() {
            return true;
        }
        let mut candidate: &str = &norm;
        loop {
            if direct_domains.contains(candidate) {
                return true;
            }
            if proxy_domains.contains(candidate) {
                return false;
            }
            let Some((_, rest)) = candidate.split_once('.') else {
                return true;
            };
            candidate = rest;
        }
    }
}

struct CachedCertifiedKey {
    ca_fingerprint: String,
    common_name: String,
    expires_at_unix: i64,
    key: Arc<CertifiedKey>,
}

/// Shared runtime state for the TLS MITM data plane.
pub struct MitmRuntime {
    ca: Arc<MitmCaManager>,
    config: RwLock<MitmConfig>,
    pac_policy: RwLock<MitmPacRoutePolicy>,
    internal_token: String,
    upstream_roots: Arc<RootCertStore>,
    cert_cache: Mutex<HashMap<String, CachedCertifiedKey>>,
}

impl MitmRuntime {
    pub fn new(
        ca: Arc<MitmCaManager>,
        initial_config: MitmConfig,
        internal_token: String,
    ) -> Arc<Self> {
        let upstream_roots = Arc::new(build_upstream_root_store());
        Arc::new(Self {
            ca,
            config: RwLock::new(initial_config),
            pac_policy: RwLock::new(MitmPacRoutePolicy::AlwaysProxy),
            internal_token,
            upstream_roots,
            cert_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn with_extra_upstream_roots(
        ca: Arc<MitmCaManager>,
        initial_config: MitmConfig,
        internal_token: String,
        extra_roots_der: Vec<Vec<u8>>,
    ) -> Arc<Self> {
        let mut roots = build_upstream_root_store();
        for der in extra_roots_der {
            let _ = roots.add(CertificateDer::from(der));
        }
        Arc::new(Self {
            ca,
            config: RwLock::new(initial_config),
            pac_policy: RwLock::new(MitmPacRoutePolicy::AlwaysProxy),
            internal_token,
            upstream_roots: Arc::new(roots),
            cert_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn internal_token(&self) -> &str {
        &self.internal_token
    }

    pub fn is_enabled(&self) -> bool {
        self.config.read().map(|c| c.enabled).unwrap_or(false)
    }

    pub fn update_config(&self, config: MitmConfig) {
        if let Ok(mut guard) = self.config.write() {
            *guard = config;
        }
    }

    pub fn update_pac_policy(&self, policy: MitmPacRoutePolicy) {
        if let Ok(mut guard) = self.pac_policy.write() {
            *guard = policy;
        }
    }

    pub fn should_decrypt(&self, flow: &MitmFlowContext) -> bool {
        let Ok(cfg) = self.config.read() else {
            return false;
        };
        evaluate_mitm(&cfg, flow, 0).decrypt
    }

    fn should_pac_dial_direct(&self, host: &str) -> bool {
        self.pac_policy
            .read()
            .map(|p| p.should_dial_direct(host))
            .unwrap_or_else(|_| is_loopback_host(host))
    }

    fn build_upstream_client_config(&self, offered_alpns: &[Vec<u8>]) -> io::Result<ClientConfig> {
        let provider = Arc::new(ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(format!("rustls client versions: {e}")))?
            .with_root_certificates(Arc::clone(&self.upstream_roots))
            .with_no_client_auth();
        // Forward client ALPN list (capped for safety) so h2/http1.1 match upstream cleanly.
        let alpns: Vec<Vec<u8>> = offered_alpns
            .iter()
            .filter(|p| !p.is_empty() && p.len() <= 64)
            .take(8)
            .cloned()
            .collect();
        if !alpns.is_empty() {
            cfg.alpn_protocols = alpns;
        }
        Ok(cfg)
    }

    fn build_downstream_server_config(
        &self,
        host: &str,
        negotiated_alpn: Option<&[u8]>,
    ) -> io::Result<(Arc<ServerConfig>, String)> {
        let bundle = self
            .ca
            .issue_leaf_cert(host)
            .map_err(|e| io::Error::other(format!("MITM leaf cert issue failed: {e}")))?;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let (certified_key, common_name) = {
            let cached = self.cert_cache.lock().ok().and_then(|c| {
                c.get(&bundle.cache_key)
                    .filter(|entry| {
                        entry.ca_fingerprint == bundle.ca_fingerprint
                            && entry.expires_at_unix > now_unix + 60
                    })
                    .map(|entry| (Arc::clone(&entry.key), entry.common_name.clone()))
            });

            if let Some(hit) = cached {
                hit
            } else {
                let provider = ring::default_provider();
                let key_der = PrivateKeyDer::try_from(bundle.key_der.clone())
                    .map_err(|e| io::Error::other(format!("invalid leaf private key: {e}")))?;
                let signing_key = provider
                    .key_provider
                    .load_private_key(key_der)
                    .map_err(|e| io::Error::other(format!("load leaf private key failed: {e}")))?;
                let cert_chain = vec![CertificateDer::from(bundle.cert_der.clone())];
                let certified = Arc::new(CertifiedKey::new(cert_chain, signing_key));
                let cn = bundle.common_name.clone();

                if let Ok(mut cache) = self.cert_cache.lock() {
                    if cache.len() >= MAX_CERTIFIED_KEY_CACHE {
                        cache.retain(|_, v| v.expires_at_unix > now_unix + 60);
                        if cache.len() >= MAX_CERTIFIED_KEY_CACHE {
                            cache.clear();
                        }
                    }
                    cache.insert(
                        bundle.cache_key.clone(),
                        CachedCertifiedKey {
                            ca_fingerprint: bundle.ca_fingerprint.clone(),
                            common_name: cn.clone(),
                            expires_at_unix: bundle.expires_at_unix,
                            key: Arc::clone(&certified),
                        },
                    );
                }
                (certified, cn)
            }
        };

        let provider = Arc::new(ring::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(format!("rustls server versions: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(certified_key)));

        if let Some(alpn) = negotiated_alpn {
            server_cfg.alpn_protocols = vec![alpn.to_vec()];
        }

        Ok((Arc::new(server_cfg), common_name))
    }
}

#[derive(Debug)]
struct SingleCertResolver(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn build_upstream_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    roots
}

/// Async stream wrapper that replays already-read prefix bytes before reading from `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                self.prefix.clear();
                self.prefix.shrink_to_fit();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ParsedConnect {
    host: String,
    port: u16,
    from_transparent: bool,
    app_identities: Vec<String>,
    transparent_direct: bool,
    header_end: usize,
}

/// Serves an accepted local HTTP proxy TCP connection, performing live TLS MITM decryption
/// for matching `CONNECT` tunnels, emitting non-blocking telemetry to `traffic_reporter`,
/// and delegating plaintext/fallback HTTP traffic cleanly.
#[allow(clippy::too_many_arguments)]
pub async fn serve_http_or_mitm_connection<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    local_http_port: u16,
    conn_handler: HttpConnectionHandler,
    ss_context: Arc<ServiceContext>,
    ss_balancer: PingBalancer,
    mitm_runtime: Option<Arc<MitmRuntime>>,
    traffic_reporter: TrafficReporter,
    dns_cache: Arc<RemoteDnsCache>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mitm_enabled = mitm_runtime.as_ref().is_some_and(|rt| rt.is_enabled());
    let recording = traffic_reporter.is_recording();

    // Fast path when both MITM and traffic recording are inactive.
    if !mitm_enabled && !recording {
        return conn_handler
            .serve_connection(stream, peer_addr)
            .await
            .map_err(|e| e.to_string());
    }

    // Read initial bytes to classify `CONNECT ` vs plaintext HTTP (`GET http://...`).
    let mut head_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let mut is_connect_candidate = true;
    let header_end = loop {
        let n = match tokio::time::timeout(HEADER_READ_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Ok(()),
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

    // Plaintext HTTP (non-CONNECT): per-request HTTP/1.1 proxy forwarding so keep-alive
    // connections route every request independently (loopback direct vs Shadowsocks) and stream
    // arbitrary binary request/response bodies safely.
    if !is_connect_candidate {
        let plain_target = extract_plain_http_target(&head_buf);
        let (initial_host, initial_port) = plain_target
            .clone()
            .unwrap_or_else(|| ("unknown".to_string(), 80));

        let mut _guard = None;
        let conn_id_opt = if recording {
            let dest_ip = literal_or_loopback_ip(&initial_host)
                .or_else(|| dns_cache.get_cached(&initial_host));
            let conn_id = traffic_reporter.next_conn_id();
            let route = if is_loopback_host(&initial_host) {
                TrafficRoute::Direct
            } else {
                TrafficRoute::Proxy
            };
            let process = tokio::task::spawn_blocking(move || {
                resolve_local_tcp_process(peer_addr, local_http_port)
            })
            .await
            .ok()
            .flatten();
            let host_for_dns = initial_host.clone();
            let needs_bg_dns = dest_ip.is_none() && !is_loopback_host(&host_for_dns);
            traffic_reporter.emit(TrafficEvent::ConnOpened {
                conn_id,
                started_at_ms: now_unix_ms(),
                dest_host: initial_host,
                dest_ip,
                dest_port: initial_port,
                route,
                source: TrafficSource::SystemProxy,
                process,
            });
            if needs_bg_dns {
                dns_cache.resolve_in_background(
                    host_for_dns,
                    conn_id,
                    Arc::clone(&ss_context),
                    ss_balancer.clone(),
                    traffic_reporter.clone(),
                );
            }
            _guard = Some(ConnTelemetryGuard::new(conn_id, traffic_reporter.clone()));
            Some(conn_id)
        } else {
            None
        };

        let prefixed = PrefixedStream::new(head_buf, stream);
        let serve_res = if let Some(conn_id) = conn_id_opt {
            let metered = MeteredTapStream::plaintext(
                prefixed,
                conn_id,
                traffic_reporter.clone(),
                PlaintextProtocol::Http1,
                "http",
                true,
            );
            serve_plain_http_connection(
                metered,
                local_http_port,
                ss_context,
                ss_balancer,
                Some((conn_id, traffic_reporter.clone())),
            )
            .await
        } else {
            serve_plain_http_connection(prefixed, local_http_port, ss_context, ss_balancer, None)
                .await
        };

        return match serve_res {
            Ok(()) => Ok(()),
            Err(err) => {
                if let Some(g) = _guard.as_mut() {
                    g.set_error(err.clone());
                }
                Err(err)
            }
        };
    }

    let expected_token = mitm_runtime
        .as_ref()
        .map(|rt| rt.internal_token())
        .unwrap_or("");
    let Some(header_end) = header_end else {
        let prefixed = PrefixedStream::new(head_buf, stream);
        return conn_handler
            .serve_connection(prefixed, peer_addr)
            .await
            .map_err(|e| e.to_string());
    };
    let Some(parsed) = parse_connect_request(&head_buf[..header_end], expected_token) else {
        let prefixed = PrefixedStream::new(head_buf, stream);
        return conn_handler
            .serve_connection(prefixed, peer_addr)
            .await
            .map_err(|e| e.to_string());
    };

    // Guard against connecting back to ProxyTap's own HTTP proxy port.
    if is_loopback_host(&parsed.host) && parsed.port == local_http_port {
        let _ = stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    let flow_ctx = build_flow_context(&parsed);
    let should_decrypt = mitm_runtime
        .as_ref()
        .is_some_and(|rt| rt.is_enabled() && rt.should_decrypt(&flow_ctx));

    let dial_direct = if parsed.from_transparent {
        parsed.transparent_direct || is_loopback_host(&parsed.host)
    } else if should_decrypt {
        mitm_runtime
            .as_ref()
            .is_some_and(|rt| rt.should_pac_dial_direct(&parsed.host))
    } else {
        is_loopback_host(&parsed.host)
    };

    // Pass-through CONNECT (MITM off or bypassed by MITM rules).
    if !should_decrypt {
        if !recording && !parsed.transparent_direct {
            let prefixed = PrefixedStream::new(head_buf, stream);
            return conn_handler
                .serve_connection(prefixed, peer_addr)
                .await
                .map_err(|e| e.to_string());
        }

        let conn_id = traffic_reporter.next_conn_id();
        let initial_dest_ip =
            literal_or_loopback_ip(&parsed.host).or_else(|| dns_cache.get_cached(&parsed.host));
        let mut proc_task = None;
        let mut telemetry_guard = if recording {
            let process = if parsed.from_transparent {
                process_from_transparent_identities(&parsed.app_identities)
            } else {
                proc_task = Some(tokio::task::spawn_blocking(move || {
                    resolve_local_tcp_process(peer_addr, local_http_port)
                }));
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
            Some(ConnTelemetryGuard::new(conn_id, traffic_reporter.clone()))
        } else {
            None
        };

        let upstream_fut = connect_upstream_tcp(
            Arc::clone(&ss_context),
            &ss_balancer,
            &parsed.host,
            parsed.port,
            dial_direct,
        );
        let (upstream_res, proc_info) = match proc_task.take() {
            Some(handle) => {
                let (u, p) = tokio::join!(upstream_fut, handle);
                (u, p.ok().flatten())
            }
            None => (upstream_fut.await, None),
        };
        let (mut upstream, resolved_ip) = match upstream_res {
            Ok(v) => v,
            Err(err) => {
                if recording && let Some(p) = proc_info {
                    traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                        conn_id,
                        dest_ip: None,
                        dest_host: None,
                        route: None,
                        process: Some(p),
                    });
                }
                if let Some(g) = telemetry_guard.as_mut() {
                    g.set_error(err.clone());
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Err(err);
            }
        };

        if recording && (resolved_ip.is_some() || proc_info.is_some()) {
            traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                conn_id,
                dest_ip: resolved_ip.clone(),
                dest_host: None,
                route: None,
                process: proc_info,
            });
        }
        if recording && initial_dest_ip.is_none() && resolved_ip.is_none() && !dial_direct {
            dns_cache.resolve_in_background(
                parsed.host.clone(),
                conn_id,
                Arc::clone(&ss_context),
                ss_balancer.clone(),
                traffic_reporter.clone(),
            );
        }

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;

        let leftover = head_buf.split_off(parsed.header_end);
        let client = PrefixedStream::new(leftover, stream);
        let res = if recording {
            let mut metered = MeteredTapStream::wire_only(client, conn_id, traffic_reporter);
            tokio::io::copy_bidirectional(&mut metered, &mut upstream).await
        } else {
            let mut client = client;
            tokio::io::copy_bidirectional(&mut client, &mut upstream).await
        };

        match res {
            Ok(_) => Ok(()),
            Err(err) if is_benign_tls_close(&err) => Ok(()),
            Err(err) => {
                if let Some(g) = telemetry_guard.as_mut() {
                    g.set_error(err.to_string());
                }
                Err(err.to_string())
            }
        }
    } else {
        // MITM-decrypted CONNECT path.
        let mitm = mitm_runtime.expect("should_decrypt implies mitm_runtime is Some");
        let conn_id = traffic_reporter.next_conn_id();
        let initial_dest_ip =
            literal_or_loopback_ip(&parsed.host).or_else(|| dns_cache.get_cached(&parsed.host));
        let mut proc_task = None;
        let mut telemetry_guard = if recording {
            let process = if parsed.from_transparent {
                process_from_transparent_identities(&parsed.app_identities)
            } else {
                proc_task = Some(tokio::task::spawn_blocking(move || {
                    resolve_local_tcp_process(peer_addr, local_http_port)
                }));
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
            Some(ConnTelemetryGuard::new(conn_id, traffic_reporter.clone()))
        } else {
            None
        };

        // Connect upstream TCP BEFORE probing protocol bytes so server-speaks-first protocols
        // (SMTP 220, SSH, MySQL, IMAP) never deadlock waiting for client bytes, and unreachable
        // upstreams cleanly return 502 Bad Gateway.
        let upstream_fut = connect_upstream_tcp(
            Arc::clone(&ss_context),
            &ss_balancer,
            &parsed.host,
            parsed.port,
            dial_direct,
        );
        let (upstream_res, proc_info) = match proc_task.take() {
            Some(handle) => {
                let (u, p) = tokio::join!(upstream_fut, handle);
                (u, p.ok().flatten())
            }
            None => (upstream_fut.await, None),
        };
        let (mut upstream_tcp, resolved_ip) = match upstream_res {
            Ok(v) => v,
            Err(err) => {
                if recording && let Some(p) = proc_info {
                    traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                        conn_id,
                        dest_ip: None,
                        dest_host: None,
                        route: None,
                        process: Some(p),
                    });
                }
                if let Some(g) = telemetry_guard.as_mut() {
                    g.set_error(err.clone());
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Err(err);
            }
        };

        if recording && (resolved_ip.is_some() || proc_info.is_some()) {
            traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                conn_id,
                dest_ip: resolved_ip.clone(),
                dest_host: None,
                route: None,
                process: proc_info,
            });
        }
        if recording && initial_dest_ip.is_none() && resolved_ip.is_none() && !dial_direct {
            dns_cache.resolve_in_background(
                parsed.host.clone(),
                conn_id,
                Arc::clone(&ss_context),
                ss_balancer.clone(),
                traffic_reporter.clone(),
            );
        }

        // Establish the CONNECT tunnel to the client now that upstream TCP is ready.
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| format!("write CONNECT 200 failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("flush CONNECT 200 failed: {e}"))?;

        let leftover = head_buf.split_off(parsed.header_end);
        let mut tunnel = PrefixedStream::new(leftover, stream);

        // Race the initial bytes from BOTH client and server:
        // - If the server speaks first (SMTP 220, SSH, MySQL, IMAP), immediately relay raw TCP.
        // - If the client speaks first with non-TLS bytes, immediately relay raw TCP.
        // - Only when client opens with TLS Handshake (`0x16 0x03`) do we proceed with TLS MITM.
        let mut client_peek = [0u8; 2];
        let mut client_peek_len = 0usize;
        let mut server_first_bytes: Option<Vec<u8>> = None;
        let mut probe_fallback_to_raw = false;

        while client_peek_len < 2 {
            let mut server_buf = [0u8; 4096];
            tokio::select! {
                c_res = tunnel.read(&mut client_peek[client_peek_len..]) => {
                    match c_res {
                        Ok(0) => {
                            if client_peek_len == 0 {
                                return Ok(());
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
                        Err(e) => return Err(e.to_string()),
                    }
                }
                s_res = upstream_tcp.read(&mut server_buf) => {
                    match s_res {
                        Ok(0) => {
                            if client_peek_len == 0 {
                                return Ok(());
                            }
                            probe_fallback_to_raw = true;
                            break;
                        }
                        Ok(n) => {
                            server_first_bytes = Some(server_buf[..n].to_vec());
                            probe_fallback_to_raw = true;
                            break;
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
            }
        }

        let client_stream = PrefixedStream::new(client_peek[..client_peek_len].to_vec(), tunnel);

        if probe_fallback_to_raw {
            let mut upstream =
                PrefixedStream::new(server_first_bytes.unwrap_or_default(), upstream_tcp);
            let res = if recording {
                let mut metered =
                    MeteredTapStream::wire_only(client_stream, conn_id, traffic_reporter);
                tokio::io::copy_bidirectional(&mut metered, &mut upstream).await
            } else {
                let mut client_stream = client_stream;
                tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await
            };
            return match res {
                Ok(_) => Ok(()),
                Err(err) if is_benign_tls_close(&err) => Ok(()),
                Err(err) => {
                    if let Some(g) = telemetry_guard.as_mut() {
                        g.set_error(err.to_string());
                    }
                    let entry = LoggerEntry::new()
                        .with_entry("target", format!("{}:{}", parsed.host, parsed.port))
                        .with_error(&err);
                    warn!(entry = entry, "MITM non-TLS fallback relay failed");
                    Err(err.to_string())
                }
            };
        }

        // Perform live TLS MITM over the already-connected upstream TCP socket:
        // capture raw ClientHello wire bytes -> upstream TLS (matching ALPN) -> mint 1-day
        // wildcard leaf cert -> downstream TLS -> bidirectional plaintext bridge.
        let tapped_hello =
            ClientHelloWireTap::new(client_stream, conn_id, traffic_reporter.clone());
        let start_handshake = tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tapped_hello),
        )
        .await
        .map_err(|_| "client TLS ClientHello timed out".to_string())?
        .map_err(|e| format!("client TLS ClientHello failed: {e}"))?;

        let client_hello = start_handshake.client_hello();
        let sni = client_hello.server_name().map(str::to_string);
        let offered_alpns: Vec<Vec<u8>> = client_hello
            .alpn()
            .map(|iter| iter.map(|p| p.to_vec()).collect())
            .unwrap_or_default();

        let effective_host = sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&parsed.host)
            .to_string();

        if recording && effective_host != parsed.host {
            traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                conn_id,
                dest_ip: None,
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
        let mut upstream_tls = tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            connector.connect(server_name, upstream_tcp),
        )
        .await
        .map_err(|_| format!("upstream TLS handshake timed out for {effective_host}"))?
        .map_err(|e| format!("upstream TLS handshake failed for {effective_host}: {e}"))?;

        let negotiated_alpn = upstream_tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());

        let (server_cfg, cert_cn) = mitm
            .build_downstream_server_config(&effective_host, negotiated_alpn.as_deref())
            .map_err(|e| e.to_string())?;

        let client_tls = tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            start_handshake.into_stream(server_cfg),
        )
        .await
        .map_err(|_| format!("downstream TLS handshake timed out for {effective_host}"))?
        .map_err(|e| format!("downstream TLS handshake failed for {effective_host}: {e}"))?;

        let alpn_str = negotiated_alpn
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("none")
            .to_string();
        let route_str = if dial_direct { "direct" } else { "proxy" };
        let entry = LoggerEntry::new()
            .with_entry("target", format!("{effective_host}:{}", parsed.port))
            .with_entry("cert_cn", cert_cn)
            .with_entry("alpn", alpn_str)
            .with_entry("route", route_str);
        debug!(entry = entry, "MITM TLS session established");

        let plaintext_proto = if negotiated_alpn.as_deref() == Some(b"h2") {
            PlaintextProtocol::Http2
        } else {
            PlaintextProtocol::Http1
        };

        let relay_res = if recording {
            let mut tapped_client = MeteredTapStream::plaintext(
                client_tls,
                conn_id,
                traffic_reporter,
                plaintext_proto,
                "https",
                false,
            );
            tokio::io::copy_bidirectional(&mut tapped_client, &mut upstream_tls).await
        } else {
            let mut client_tls = client_tls;
            tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls).await
        };

        match relay_res {
            Ok(_) => Ok(()),
            Err(err) => {
                if is_benign_tls_close(&err) {
                    Ok(())
                } else {
                    if let Some(g) = telemetry_guard.as_mut() {
                        g.set_error(err.to_string());
                    }
                    let entry = LoggerEntry::new()
                        .with_entry("target", format!("{effective_host}:{}", parsed.port))
                        .with_error(&err);
                    debug!(entry = entry, "MITM TLS relay ended with error");
                    Err(err.to_string())
                }
            }
        }
    }
}

fn literal_or_loopback_ip(host: &str) -> Option<String> {
    let stripped = strip_brackets(host.trim());
    if stripped.parse::<IpAddr>().is_ok() {
        return Some(stripped.to_string());
    }
    if stripped.eq_ignore_ascii_case("localhost") {
        return Some("127.0.0.1".to_string());
    }
    None
}

async fn connect_upstream_tcp(
    ss_context: Arc<ServiceContext>,
    ss_balancer: &PingBalancer,
    host: &str,
    port: u16,
    dial_direct: bool,
) -> Result<(AutoProxyClientStream, Option<String>), String> {
    let stripped = strip_brackets(host.trim());
    if dial_direct || ss_balancer.is_empty() {
        let (addr, resolved_ip) = if let Ok(ip) = stripped.parse::<IpAddr>() {
            (
                Address::SocketAddress(SocketAddr::new(ip, port)),
                Some(ip.to_string()),
            )
        } else if let Ok(mut iter) = lookup_host((stripped, port)).await
            && let Some(sock) = iter.next()
        {
            (Address::SocketAddress(sock), Some(sock.ip().to_string()))
        } else {
            (build_socks_address(host, port), None)
        };
        let stream = AutoProxyClientStream::connect_bypassed(ss_context, &addr)
            .await
            .map_err(|e| format!("direct connect to {host}:{port} failed: {e}"))?;
        Ok((stream, resolved_ip))
    } else {
        let addr = build_socks_address(host, port);
        let literal_ip = stripped.parse::<IpAddr>().ok().map(|ip| ip.to_string());
        let server = ss_balancer.best_tcp_server();
        let stream = AutoProxyClientStream::connect_with_opts(
            ss_context,
            server.as_ref(),
            &addr,
            server.connect_opts_ref(),
        )
        .await
        .map_err(|e| format!("shadowsocks connect to {host}:{port} failed: {e}"))?;
        Ok((stream, literal_ip))
    }
}

fn build_socks_address(host: &str, port: u16) -> Address {
    let stripped = strip_brackets(host.trim());
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        Address::SocketAddress(SocketAddr::new(ip, port))
    } else {
        Address::DomainNameAddress(stripped.to_string(), port)
    }
}

fn build_flow_context(parsed: &ParsedConnect) -> MitmFlowContext {
    let stripped = strip_brackets(&parsed.host);
    let (hostname, remote_ip) = if stripped.parse::<IpAddr>().is_ok() {
        (None, Some(stripped.to_string()))
    } else {
        (Some(parsed.host.clone()), None)
    };
    MitmFlowContext {
        pid: None,
        app_identities: parsed.app_identities.clone(),
        hostname,
        remote_ip,
        enforce_app_filter: parsed.from_transparent,
    }
}

fn could_be_connect_prefix(buf: &[u8]) -> bool {
    const PREFIX: &[u8] = b"CONNECT ";
    let check_len = buf.len().min(PREFIX.len());
    buf[..check_len]
        .iter()
        .zip(&PREFIX[..check_len])
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Serves a plaintext HTTP/1.1 proxy connection with per-request routing (direct for loopback
/// targets, Shadowsocks for remote targets) and binary-safe streaming bodies.
async fn serve_plain_http_connection<S>(
    client_stream: S,
    local_http_port: u16,
    ss_context: Arc<ServiceContext>,
    ss_balancer: PingBalancer,
    telemetry: Option<(u64, TrafficReporter)>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: Request<Incoming>| {
        let ss_context = Arc::clone(&ss_context);
        let ss_balancer = ss_balancer.clone();
        let telemetry = telemetry.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                forward_single_plain_http_request(
                    req,
                    local_http_port,
                    ss_context,
                    ss_balancer,
                    telemetry,
                )
                .await,
            )
        }
    });

    hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(client_stream), svc)
        .await
        .map_err(|e| e.to_string())
}

type ProxyResponse = Response<BoxBody<Bytes, hyper::Error>>;

fn empty_status_response(status: StatusCode) -> ProxyResponse {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("valid status response")
}

fn extract_hyper_http_target(req: &Request<Incoming>) -> Option<(String, u16, String)> {
    let uri = req.uri();
    if let Some(auth) = uri.authority() {
        let default_port = if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        };
        let host = auth.host().to_string();
        let port = auth.port_u16().unwrap_or(default_port);
        return Some((host, port, auth.as_str().to_string()));
    }
    if let Some(host_val) = req.headers().get(hyper::header::HOST)
        && let Ok(host_str) = host_val.to_str()
        && let Some((host, port)) = parse_authority_with_default(host_str, 80)
    {
        return Some((host, port, host_str.trim().to_string()));
    }
    None
}

fn parse_authority_with_default(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((ipv6.to_string(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Some((host.to_string(), port));
    }
    Some((trimmed.to_string(), default_port))
}

fn strip_hop_by_hop_headers(headers: &mut hyper::HeaderMap) {
    // Remove any header names listed inside `Connection: ...` per RFC 9110 §7.6.1.
    let extra_names: Vec<HeaderName> = headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|tok| HeaderName::from_bytes(tok.trim().as_bytes()).ok())
        .collect();
    for name in extra_names {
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
}

async fn forward_single_plain_http_request(
    mut req: Request<Incoming>,
    local_http_port: u16,
    ss_context: Arc<ServiceContext>,
    ss_balancer: PingBalancer,
    telemetry: Option<(u64, TrafficReporter)>,
) -> ProxyResponse {
    if req.method() == hyper::Method::CONNECT {
        return empty_status_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Some((host, port, authority_str)) = extract_hyper_http_target(&req) else {
        return empty_status_response(StatusCode::BAD_REQUEST);
    };

    // Guard against connecting back to ProxyTap's own HTTP proxy port.
    if is_loopback_host(&host) && port == local_http_port {
        return empty_status_response(StatusCode::FORBIDDEN);
    }

    let dial_direct = is_loopback_host(&host);
    let (upstream, resolved_ip) =
        match connect_upstream_tcp(ss_context, &ss_balancer, &host, port, dial_direct).await {
            Ok(pair) => pair,
            Err(_) => return empty_status_response(StatusCode::BAD_GATEWAY),
        };

    if let (Some((conn_id, reporter)), Some(ip)) = (telemetry, resolved_ip) {
        reporter.emit(TrafficEvent::ConnMetaUpdated {
            conn_id,
            dest_ip: Some(ip),
            dest_host: None,
            route: None,
            process: None,
        });
    }

    // Rewrite absolute-form proxy URI (`http://host:port/path?q`) to origin-form (`/path?q`).
    let origin_path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    if let Ok(origin_uri) = origin_path.parse::<Uri>() {
        *req.uri_mut() = origin_uri;
    }

    strip_hop_by_hop_headers(req.headers_mut());
    if !req.headers().contains_key(hyper::header::HOST)
        && let Ok(val) = HeaderValue::from_str(&authority_str)
    {
        req.headers_mut().insert(hyper::header::HOST, val);
    }

    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .handshake(TokioIo::new(upstream))
        .await
    {
        Ok(pair) => pair,
        Err(_) => return empty_status_response(StatusCode::BAD_GATEWAY),
    };

    tokio::spawn(async move {
        let _ = conn.await;
    });

    match sender.send_request(req).await {
        Ok(mut resp) => {
            strip_hop_by_hop_headers(resp.headers_mut());
            // Let hyper server manage transfer-encoding framing on the proxy <-> client hop.
            resp.headers_mut().remove(hyper::header::TRANSFER_ENCODING);
            resp.map(|body| body.boxed())
        }
        Err(_) => empty_status_response(StatusCode::BAD_GATEWAY),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_connect_request(raw_headers: &[u8], expected_token: &str) -> Option<ParsedConnect> {
    let text = std::str::from_utf8(raw_headers).ok()?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    if !method.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let authority = parts.next()?;
    let (host, port) = parse_authority(authority)?;

    let mut token_match = false;
    let mut raw_apps: Option<String> = None;
    let mut raw_route: Option<String> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim();
        let val = val.trim();
        if key.eq_ignore_ascii_case(INTERNAL_TOKEN_HEADER) {
            token_match = !expected_token.is_empty() && val == expected_token;
        } else if key.eq_ignore_ascii_case(INTERNAL_APP_HEADER) {
            raw_apps = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_ROUTE_HEADER) {
            raw_route = Some(val.to_string());
        }
    }

    let (from_transparent, app_identities, transparent_direct) = if token_match {
        let apps = raw_apps
            .unwrap_or_default()
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let direct = raw_route
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case("direct"));
        (true, apps, direct)
    } else {
        (false, Vec::new(), false)
    };

    Some(ParsedConnect {
        host,
        port,
        from_transparent,
        app_identities,
        transparent_direct,
        header_end: raw_headers.len(),
    })
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        if port == 0 || ip.is_empty() {
            return None;
        }
        return Some((ip.to_string(), port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 || host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

fn strip_brackets(raw: &str) -> &str {
    raw.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
}

fn normalize_host(raw: &str) -> String {
    strip_brackets(raw.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_loopback_host(raw: &str) -> bool {
    let norm = normalize_host(raw);
    if norm == "localhost" || norm.ends_with(".localhost") {
        return true;
    }
    norm.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_benign_tls_close(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    ) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("close_notify")
        || msg.contains("unexpected eof")
        || msg.contains("broken pipe")
        || msg.contains("connection reset")
        || msg.contains("local proxy stopped")
        || msg.contains("half-closed tunnel idle timeout")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxytap_mitm::{MitmRule, MitmRuleAction};
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, SanType};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn parse_connect_authenticates_internal_transparent_headers() {
        let raw = b"CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\nX-ProxyTap-Token: secret123\r\nX-ProxyTap-App: curl|/usr/bin/curl\r\nX-ProxyTap-Route: direct\r\n\r\n";
        let ok = parse_connect_request(raw, "secret123").expect("valid connect");
        assert_eq!(ok.host, "www.google.com");
        assert_eq!(ok.port, 443);
        assert!(ok.from_transparent);
        assert!(ok.transparent_direct);
        assert_eq!(ok.app_identities, vec!["curl", "/usr/bin/curl"]);

        // Spoofed headers with wrong token must be ignored.
        let spoofed = parse_connect_request(raw, "other").expect("valid connect");
        assert!(!spoofed.from_transparent);
        assert!(!spoofed.transparent_direct);
        assert!(spoofed.app_identities.is_empty());
    }

    #[tokio::test]
    async fn live_tls_mitm_decrypts_and_re_signs_with_local_root_ca_and_preserves_alpn() {
        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };

        // Start a local origin HTTPS server on 127.0.0.1 with its own separate origin certificate.
        let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_params = CertificateParams::default();
        origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let origin_cert = origin_params.self_signed(&origin_key).unwrap();
        let origin_cert_der = origin_cert.der().as_ref().to_vec();
        let origin_key_der = origin_key.serialize_der();

        let provider = Arc::new(ring::default_provider());
        let mut origin_tls_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(origin_cert_der.clone())],
                PrivateKeyDer::try_from(origin_key_der).unwrap(),
            )
            .unwrap();
        origin_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let mut tls = origin_acceptor.accept(tcp).await.unwrap();
            let mut req_buf = [0u8; 64];
            let n = tls.read(&mut req_buf).await.unwrap();
            assert_eq!(&req_buf[..n], b"PING-MITM");
            tls.write_all(b"PONG-MITM").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        // Start our local HTTP proxy with MITM enabled for 127.0.0.1 (trusting origin_cert_der on upstream).
        let mitm_cfg = MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "all".to_string(),
                name: "All".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
            }],
            ..MitmConfig::default()
        };
        let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
            mitm_ca,
            mitm_cfg,
            "test-token".to_string(),
            vec![origin_cert_der],
        );

        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1, // unused because 127.0.0.1 dials direct!
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            tokio_util::sync::CancellationToken::new(),
            Some(mitm_runtime),
        )
        .await
        .expect("start proxy with MITM");

        // Connect as a TLS client via HTTP CONNECT to our proxy, trusting ONLY our ProxyTap MITM Root CA.
        let mut proxy_conn = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        proxy_conn.write_all(connect_req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = proxy_conn.read(&mut resp).await.unwrap();
        assert!(
            std::str::from_utf8(&resp[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        let mut client_roots = RootCertStore::empty();
        client_roots.add(mitm_ca_der).unwrap();
        let mut client_tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(client_roots)
            .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_tls_cfg));
        let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut client_tls = connector.connect(server_name, proxy_conn).await.unwrap();

        // Verify negotiated ALPN was preserved end-to-end (`h2`) AND leaf cert was signed by ProxyTap Root CA.
        assert_eq!(client_tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        assert!(
            client_tls
                .get_ref()
                .1
                .peer_certificates()
                .is_some_and(|c| !c.is_empty())
        );

        client_tls.write_all(b"PING-MITM").await.unwrap();
        client_tls.flush().await.unwrap();
        let mut reply = Vec::new();
        client_tls.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"PONG-MITM");

        origin_task.await.unwrap();
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn live_traffic_telemetry_records_mitm_https_sse_passthrough_and_plaintext_http() {
        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };

        // Origin HTTPS server serving 3 connections:
        // 1) GET /hello (JSON, MITM ON)
        // 2) POST /v1/chat/completions (chunked SSE, MITM ON)
        // 3) GET /secret (HTTPS pass-through, MITM OFF)
        let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_params = CertificateParams::default();
        origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let origin_cert = origin_params.self_signed(&origin_key).unwrap();
        let origin_cert_der = origin_cert.der().as_ref().to_vec();
        let origin_key_der = origin_key.serialize_der();

        let provider = Arc::new(ring::default_provider());
        let mut origin_tls_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(origin_cert_der.clone())],
                PrivateKeyDer::try_from(origin_key_der).unwrap(),
            )
            .unwrap();
        origin_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_addr = https_listener.local_addr().unwrap();
        let https_task = tokio::spawn(async move {
            for idx in 0..3 {
                let (tcp, _) = https_listener.accept().await.unwrap();
                let mut tls = origin_acceptor.accept(tcp).await.unwrap();
                let mut req_buf = [0u8; 1024];
                let _ = tls.read(&mut req_buf).await.unwrap();
                match idx {
                    0 => {
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: application/json\r\n",
                            "Content-Length: 17\r\n",
                            "Connection: close\r\n\r\n",
                            "{\"ok\":true,\"n\":1}"
                        );
                        tls.write_all(resp.as_bytes()).await.unwrap();
                    }
                    1 => {
                        let head = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/event-stream\r\n",
                            "Transfer-Encoding: chunked\r\n",
                            "Connection: close\r\n\r\n"
                        );
                        tls.write_all(head.as_bytes()).await.unwrap();
                        tls.flush().await.unwrap();
                        let chunk1 = "data: {\"delta\":\"hi\"}\n\n";
                        let c1 = format!("{:x}\r\n{}\r\n", chunk1.len(), chunk1);
                        tls.write_all(c1.as_bytes()).await.unwrap();
                        tls.flush().await.unwrap();
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        let chunk2 = "data: [DONE]\n\n";
                        let c2 = format!("{:x}\r\n{}\r\n0\r\n\r\n", chunk2.len(), chunk2);
                        tls.write_all(c2.as_bytes()).await.unwrap();
                    }
                    _ => {
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/plain\r\n",
                            "Content-Length: 6\r\n",
                            "Connection: close\r\n\r\n",
                            "secret"
                        );
                        tls.write_all(resp.as_bytes()).await.unwrap();
                    }
                }
                tls.shutdown().await.unwrap();
            }
        });

        // Plaintext HTTP origin server for Flow 4 (MITM OFF).
        let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();
        let plain_task = tokio::spawn(async move {
            let (mut tcp, _) = plain_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = tcp.read(&mut req_buf).await.unwrap();
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/plain\r\n",
                "Content-Length: 8\r\n",
                "Connection: close\r\n\r\n",
                "plain-ok"
            );
            tcp.write_all(resp.as_bytes()).await.unwrap();
            tcp.shutdown().await.unwrap();
        });

        let mitm_cfg = MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "all".to_string(),
                name: "All".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
            }],
            ..MitmConfig::default()
        };
        let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
            mitm_ca,
            mitm_cfg.clone(),
            "test-token".to_string(),
            vec![origin_cert_der.clone()],
        );

        let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
        let reporter = hub.reporter();

        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            tokio_util::sync::CancellationToken::new(),
            Some(mitm_runtime.clone()),
            reporter,
        )
        .await
        .expect("start proxy with MITM and traffic");

        // Helper to run CONNECT + TLS exchange with a given root CA.
        let run_connect =
            |root_der: CertificateDer<'static>,
             req_bytes: &'static [u8],
             proxy_addr: std::net::SocketAddr,
             target_port: u16,
             provider: Arc<rustls::crypto::CryptoProvider>| async move {
                let mut conn = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
                let connect = format!(
                    "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
                );
                conn.write_all(connect.as_bytes()).await.unwrap();
                let mut resp = [0u8; 64];
                let n = conn.read(&mut resp).await.unwrap();
                assert!(
                    std::str::from_utf8(&resp[..n])
                        .unwrap()
                        .starts_with("HTTP/1.1 200")
                );
                let mut roots = RootCertStore::empty();
                roots.add(root_der).unwrap();
                let mut cfg = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
                let connector = TlsConnector::from(Arc::new(cfg));
                let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
                let mut tls = connector.connect(server_name, conn).await.unwrap();
                tls.write_all(req_bytes).await.unwrap();
                tls.flush().await.unwrap();
                let mut out = Vec::new();
                tls.read_to_end(&mut out).await.unwrap();
                out
            };

        // Flow 1: MITM ON HTTPS GET /hello
        let out1 = run_connect(
            mitm_ca_der.clone(),
            b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            proxy.local_addr(),
            https_addr.port(),
            Arc::clone(&provider),
        )
        .await;
        assert!(String::from_utf8_lossy(&out1).contains("{\"ok\":true,\"n\":1}"));

        // Flow 2: MITM ON HTTPS SSE POST /v1/chat/completions
        let out2 = run_connect(
            mitm_ca_der,
            b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            proxy.local_addr(),
            https_addr.port(),
            Arc::clone(&provider),
        )
        .await;
        let out2_str = String::from_utf8_lossy(&out2);
        assert!(out2_str.contains("data: {\"delta\":\"hi\"}"));
        assert!(out2_str.contains("data: [DONE]"));

        // Toggle MITM OFF live without restarting proxy.
        let mut disabled_cfg = mitm_cfg;
        disabled_cfg.enabled = false;
        mitm_runtime.update_config(disabled_cfg);

        // Flow 3: MITM OFF HTTPS pass-through (client trusts origin cert directly).
        let out3 = run_connect(
            CertificateDer::from(origin_cert_der),
            b"GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            proxy.local_addr(),
            https_addr.port(),
            Arc::clone(&provider),
        )
        .await;
        assert!(String::from_utf8_lossy(&out3).contains("secret"));

        // Flow 4: MITM OFF plaintext HTTP
        {
            let mut conn = tokio::net::TcpStream::connect(proxy.local_addr())
                .await
                .unwrap();
            let req = format!(
                "GET http://127.0.0.1:{}/plain HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                plain_addr.port(),
                plain_addr.port()
            );
            conn.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            conn.read_to_end(&mut out).await.unwrap();
            assert!(String::from_utf8_lossy(&out).contains("plain-ok"));
        }

        https_task.await.unwrap();
        plain_task.await.unwrap();

        // Give the background TrafficHub collector thread a moment to drain all final events.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let snap = loop {
            let s = hub.snapshot();
            let total_conns: usize = s.tcp_groups.iter().map(|g| g.connections.len()).sum();
            if total_conns >= 4
                && s.http_exchanges.len() >= 3
                && s.tcp_groups
                    .iter()
                    .all(|g| g.connections.iter().all(|c| !c.active))
            {
                break s;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for TrafficHub snapshot; got total_conns={total_conns}, http_exchanges={}",
                s.http_exchanges.len()
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };

        // 1) TCP groups: 3 connections to https_addr, 1 connection to plain_addr.
        let https_group = snap
            .tcp_groups
            .iter()
            .find(|g| g.dest_port == https_addr.port())
            .expect("https tcp group present");
        assert_eq!(https_group.connections.len(), 3);
        for conn in &https_group.connections {
            assert!(conn.sent_bytes > 0 && conn.recv_bytes > 0);
            assert!(
                conn.tls.is_some(),
                "both MITM and pass-through TLS connections should capture passive ClientHello"
            );
            #[cfg(target_os = "macos")]
            assert_eq!(
                conn.process.as_ref().and_then(|p| p.pid),
                Some(std::process::id()),
                "macOS libproc should attribute loopback client socket to this test process"
            );
        }

        let plain_group = snap
            .tcp_groups
            .iter()
            .find(|g| g.dest_port == plain_addr.port())
            .expect("plain tcp group present");
        assert_eq!(plain_group.connections.len(), 1);

        // 2) HTTP exchanges: EXACTLY 3 (MITM /hello, MITM /v1/chat/completions SSE, plaintext /plain).
        // Pass-through HTTPS `/secret` must NOT appear in HTTP!
        assert_eq!(snap.http_exchanges.len(), 3);
        assert!(
            !snap.http_exchanges.iter().any(|e| e.path == "/secret"),
            "pass-through HTTPS must stay TCP-only"
        );

        let hello_sum = snap
            .http_exchanges
            .iter()
            .find(|e| e.path == "/hello")
            .expect("MITM /hello recorded");
        assert_eq!(hello_sum.scheme, "https");
        assert_eq!(hello_sum.status, Some(200));
        let hello = hub.http_exchange(hello_sum.id).expect("hello detail");
        assert_eq!(hello.response_body, br#"{"ok":true,"n":1}"#);

        let sse_sum = snap
            .http_exchanges
            .iter()
            .find(|e| e.path == "/v1/chat/completions")
            .expect("MITM SSE recorded");
        assert_eq!(sse_sum.kind, proxytap_traffic::HttpKind::Sse);
        let sse = hub.http_exchange(sse_sum.id).expect("sse detail");
        assert_eq!(sse.sse_events.len(), 2);
        assert_eq!(sse.sse_events[0].data, r#"{"delta":"hi"}"#);
        assert_eq!(sse.sse_events[1].data, "[DONE]");

        let plain_sum = snap
            .http_exchanges
            .iter()
            .find(|e| e.path == "/plain")
            .expect("plaintext HTTP recorded even with MITM OFF");
        assert_eq!(plain_sum.scheme, "http");
        assert_eq!(plain_sum.status, Some(200));
        let plain = hub.http_exchange(plain_sum.id).expect("plain detail");
        assert_eq!(plain.response_body, b"plain-ok");

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn keepalive_plain_http_routes_each_request_independently_and_handles_binary_body() {
        // Two distinct local HTTP services A and B.
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let task_a = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener_a.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(|req: Request<Incoming>| async move {
                                let path = req.uri().path().to_string();
                                let body_bytes = req.collect().await.unwrap().to_bytes();
                                let mut out = format!("service-A:{path}:").into_bytes();
                                out.extend_from_slice(&body_bytes);
                                Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(out))))
                            }),
                        )
                        .await;
                });
            }
        });

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let task_b = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener_b.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(|req: Request<Incoming>| async move {
                                let body = format!("service-B:{}", req.uri().path());
                                Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(body))))
                            }),
                        )
                        .await;
                });
            }
        });

        let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            tokio_util::sync::CancellationToken::new(),
            None,
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        // Open ONE keep-alive TCP connection to the proxy and issue:
        // 1) POST to Service A with raw non-UTF-8 binary body (0xFF) merged into the first write!
        // 2) GET to Service B (different port!) on the exact same proxy socket!
        let mut conn = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let mut req1 = format!(
            "POST http://127.0.0.1:{}/upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n",
            addr_a.port(),
            addr_a.port()
        )
        .into_bytes();
        req1.extend_from_slice(&[0xff, 0x00]);
        conn.write_all(&req1).await.unwrap();
        conn.flush().await.unwrap();

        let mut buf1 = vec![0u8; 512];
        let n1 = conn.read(&mut buf1).await.unwrap();
        let r1 = &buf1[..n1];
        assert!(
            r1.starts_with(b"HTTP/1.1 200"),
            "expected 200 for binary upload, got {:?}",
            String::from_utf8_lossy(r1)
        );
        assert!(
            r1.windows(b"service-A:/upload:\xff\x00".len())
                .any(|w| w == b"service-A:/upload:\xff\x00"),
            "binary body should reach Service A intact"
        );

        let req2 = format!(
            "GET http://127.0.0.1:{}/other HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr_b.port(),
            addr_b.port()
        );
        conn.write_all(req2.as_bytes()).await.unwrap();
        conn.flush().await.unwrap();

        let mut buf2 = Vec::new();
        conn.read_to_end(&mut buf2).await.unwrap();
        let r2 = String::from_utf8_lossy(&buf2);
        assert!(
            r2.starts_with("HTTP/1.1 200") && r2.contains("service-B:/other"),
            "second keep-alive request must route to Service B, got: {r2}"
        );

        proxy.shutdown().await;
        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn mitm_connect_does_not_block_server_speaks_first_protocols() {
        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let _ = mitm_ca.ensure_ca().expect("ensure MITM CA");

        // Start a local SMTP-style server that immediately sends a 220 banner before reading anything.
        let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp_addr = smtp_listener.local_addr().unwrap();
        let smtp_task = tokio::spawn(async move {
            let (mut sock, _) = smtp_listener.accept().await.unwrap();
            sock.write_all(b"220 smtp.local ESMTP ready\r\n")
                .await
                .unwrap();
            sock.flush().await.unwrap();
            let mut cmd = [0u8; 64];
            let n = sock.read(&mut cmd).await.unwrap();
            assert_eq!(&cmd[..n], b"QUIT\r\n");
            sock.write_all(b"221 Bye\r\n").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        // MITM is ENABLED with catch-all `*` rule!
        let mitm_cfg = MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "all".to_string(),
                name: "All".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
            }],
            ..MitmConfig::default()
        };
        let mitm_runtime = MitmRuntime::new(mitm_ca, mitm_cfg, "test-token".to_string());
        let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());

        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            tokio_util::sync::CancellationToken::new(),
            Some(mitm_runtime),
            hub.reporter(),
        )
        .await
        .expect("start proxy with MITM");

        let mut client = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let connect = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            smtp_addr.port(),
            smtp_addr.port()
        );
        client.write_all(connect.as_bytes()).await.unwrap();

        let mut hdr = [0u8; 64];
        let n = client.read(&mut hdr).await.unwrap();
        assert!(
            std::str::from_utf8(&hdr[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        // Client waits for server-first 220 banner (must arrive quickly, never deadlock!).
        let mut banner = [0u8; 64];
        let bn = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut banner))
            .await
            .expect("server-first banner must not time out under MITM")
            .unwrap();
        assert_eq!(&banner[..bn], b"220 smtp.local ESMTP ready\r\n");

        client.write_all(b"QUIT\r\n").await.unwrap();
        let mut bye = Vec::new();
        client.read_to_end(&mut bye).await.unwrap();
        assert_eq!(bye, b"221 Bye\r\n");

        smtp_task.await.unwrap();
        proxy.shutdown().await;
    }
}
