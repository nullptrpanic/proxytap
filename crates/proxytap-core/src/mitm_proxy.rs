use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::HeaderValue;
use hyper::service::service_fn;
use hyper::{Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use proxytap_logger::{LoggerEntry, debug, warn};
use proxytap_mitm::{
    HeaderRewritePlan, MitmCaManager, MitmConfig, MitmFlowContext, evaluate_header_rewrite,
    evaluate_mitm,
};
use proxytap_traffic::protocol::parse_tls_client_hello;
use proxytap_traffic::{
    HttpAction, HttpKind, HttpRewriteSummary, ProcessInfo, TrafficEvent, TrafficReporter,
    TrafficRoute, TrafficSource, now_unix_ms,
};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ServerConfig};
use shadowsocks::relay::socks5::Address;
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::http::HttpConnectionHandler;
use shadowsocks_service::local::loadbalancing::PingBalancer;
use shadowsocks_service::local::net::AutoProxyClientStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::dns_resolve::RemoteDnsCache;
use crate::http_rewrite_relay::{
    ExchangeFinishGuard, MAX_HTTP1_HEADER_BUF_SIZE, MAX_HTTP1_HEADERS, PlainHttpPeekOutcome,
    ProxyBody, ProxyResponse, TelemetryBody, apply_header_rewrites, bridge_upgraded_websocket,
    build_host_flow_context, classify_response_kind, empty_status_response, estimate_header_bytes,
    headers_to_pairs, is_upgrade_request, peek_for_http, serve_http1_tunnel_with_rewrites,
    serve_http2_mitm_with_rewrites, strip_hop_by_hop_headers_preserving_upgrade,
};
use crate::process::{process_from_transparent_identities, resolve_local_tcp_process};
use crate::traffic_tap::{ClientHelloWireTap, ConnTelemetryGuard, MeteredTapStream};

pub const INTERNAL_TOKEN_HEADER: &str = "x-proxytap-token";
pub const INTERNAL_APP_HEADER: &str = "x-proxytap-app";
pub const INTERNAL_ROUTE_HEADER: &str = "x-proxytap-route";
pub const INTERNAL_UPSTREAM_HEADER: &str = "x-proxytap-upstream";
pub const INTERNAL_UPSTREAM_AUTH_HEADER: &str = "x-proxytap-upstream-auth";
pub const INTERNAL_REMOTE_IP_HEADER: &str = "x-proxytap-remote-ip";

const MAX_CONNECT_HEADER_BYTES: usize = 8 * 1024;
const MAX_TLS_CLIENT_HELLO_RECORD_BYTES: usize = 18_432;
const MAX_TLS_CLIENT_HELLO_TOTAL_BYTES: usize = 64 * 1024;
const SELF_LOOP_DIAL_ERR: &str = "blocked self-loop dial to local ProxyTap listener";
/// Caps concurrent macOS `proc_listpids` + `proc_pidinfo` scans so connection bursts never
/// saturate the blocking thread pool or delay CONNECT/TLS handshakes.
static LOCAL_PROCESS_RESOLVE_SEM: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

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
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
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
    ca_trusted: AtomicBool,
    policy_epoch: AtomicU64,
    policy_tx: tokio::sync::watch::Sender<u64>,
    internal_token: String,
    upstream_verifier: Result<Arc<dyn rustls::client::danger::ServerCertVerifier>, String>,
    cert_cache: Mutex<HashMap<String, CachedCertifiedKey>>,
}

impl MitmRuntime {
    pub fn new(
        ca: Arc<MitmCaManager>,
        initial_config: MitmConfig,
        internal_token: String,
    ) -> Arc<Self> {
        let upstream_verifier = build_platform_upstream_verifier(Vec::new());
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(Self {
            ca,
            config: RwLock::new(initial_config),
            pac_policy: RwLock::new(MitmPacRoutePolicy::AlwaysProxy),
            ca_trusted: AtomicBool::new(true),
            policy_epoch: AtomicU64::new(0),
            policy_tx,
            internal_token,
            upstream_verifier,
            cert_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn with_extra_upstream_roots(
        ca: Arc<MitmCaManager>,
        initial_config: MitmConfig,
        internal_token: String,
        extra_roots_der: Vec<Vec<u8>>,
    ) -> Arc<Self> {
        let upstream_verifier = build_platform_upstream_verifier(extra_roots_der);
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(Self {
            ca,
            config: RwLock::new(initial_config),
            pac_policy: RwLock::new(MitmPacRoutePolicy::AlwaysProxy),
            ca_trusted: AtomicBool::new(true),
            policy_epoch: AtomicU64::new(0),
            policy_tx,
            internal_token,
            upstream_verifier,
            cert_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn internal_token(&self) -> &str {
        &self.internal_token
    }

    pub fn is_ca_trusted(&self) -> bool {
        self.ca_trusted.load(Ordering::Acquire)
    }

    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch.load(Ordering::Acquire)
    }

    pub fn subscribe_policy_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.policy_tx.subscribe()
    }

    fn bump_policy_epoch(&self) {
        let next = self
            .policy_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let _ = self.policy_tx.send(next);
    }

    pub fn set_ca_trusted(&self, trusted: bool) {
        self.ca_trusted.store(trusted, Ordering::Release);
        self.bump_policy_epoch();
    }

    pub fn is_enabled(&self) -> bool {
        self.is_ca_trusted() && self.config.read().map(|c| c.enabled).unwrap_or(false)
    }

    pub fn update_config(&self, config: MitmConfig) {
        if let Ok(mut guard) = self.config.write() {
            *guard = config;
        }
        self.bump_policy_epoch();
    }

    pub fn update_pac_policy(&self, policy: MitmPacRoutePolicy) {
        if let Ok(mut guard) = self.pac_policy.write() {
            *guard = policy;
        }
    }

    pub fn should_decrypt(&self, flow: &MitmFlowContext) -> bool {
        if !self.is_ca_trusted() {
            return false;
        }
        let Ok(cfg) = self.config.read() else {
            return false;
        };
        evaluate_mitm(&cfg, flow, 0).decrypt
    }

    /// Atomically checks HTTPS MITM decryption authorization and computes the Header Rewrite plan
    /// from the same `MitmConfig` snapshot so disabling MITM or switching a rule to `Bypass`
    /// immediately revokes header rewriting on already-open HTTPS connections.
    pub fn evaluate_https_rewrite(&self, flow: &MitmFlowContext) -> (bool, HeaderRewritePlan) {
        if !self.is_ca_trusted() {
            return (false, HeaderRewritePlan::default());
        }
        let Ok(cfg) = self.config.read() else {
            return (false, HeaderRewritePlan::default());
        };
        let authorized = evaluate_mitm(&cfg, flow, 0).decrypt;
        if !authorized {
            return (false, HeaderRewritePlan::default());
        }
        let plan = evaluate_header_rewrite(&cfg, flow, 0);
        (true, plan)
    }

    pub fn has_enabled_header_rewrites(&self) -> bool {
        self.config
            .read()
            .map(|c| c.has_enabled_header_rewrites())
            .unwrap_or(false)
    }

    pub fn plan_header_rewrite(&self, flow: &MitmFlowContext) -> HeaderRewritePlan {
        let Ok(cfg) = self.config.read() else {
            return HeaderRewritePlan::default();
        };
        evaluate_header_rewrite(&cfg, flow, 0)
    }

    fn should_pac_dial_direct(&self, host: &str) -> bool {
        self.pac_policy
            .read()
            .map(|p| p.should_dial_direct(host))
            .unwrap_or_else(|_| is_loopback_host(host))
    }

    fn build_upstream_client_config(&self, offered_alpns: &[Vec<u8>]) -> io::Result<ClientConfig> {
        let verifier = self.upstream_verifier.as_ref().map_err(|e| {
            io::Error::other(format!("upstream TLS platform verifier unavailable: {e}"))
        })?;
        let provider = Arc::new(ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(format!("rustls client versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(verifier))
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

/// Builds the platform-native upstream TLS certificate verifier (macOS `SecTrust` via
/// `rustls-platform-verifier`), ensuring OS explicit root distrust, enterprise roots, and
/// live Keychain trust settings are authoritative rather than overridden by an additive
/// bundled root store. Fails closed if platform verification cannot be initialized.
fn build_platform_upstream_verifier(
    extra_roots_der: Vec<Vec<u8>>,
) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>, String> {
    let provider = Arc::new(ring::default_provider());
    let verifier = if extra_roots_der.is_empty() {
        rustls_platform_verifier::Verifier::new(provider)
    } else {
        let roots = extra_roots_der.into_iter().map(CertificateDer::from);
        rustls_platform_verifier::Verifier::new_with_extra_roots(roots, provider)
    }
    .map_err(|e| e.to_string())?;
    Ok(Arc::new(verifier))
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct UpstreamHttpProxy {
    host: String,
    port: u16,
    basic_auth: Option<String>,
}

#[derive(Debug, Clone)]
enum UpstreamDialMode {
    Direct,
    Shadowsocks,
    HttpProxy(UpstreamHttpProxy),
}

enum UpstreamStream {
    Shadowsocks(Box<AutoProxyClientStream>),
    HttpTunnel(PrefixedStream<TcpStream>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Shadowsocks(s) => Pin::new(s).poll_read(cx, buf),
            Self::HttpTunnel(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Shadowsocks(s) => Pin::new(s).poll_write(cx, buf),
            Self::HttpTunnel(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Shadowsocks(s) => Pin::new(s).poll_flush(cx),
            Self::HttpTunnel(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Shadowsocks(s) => Pin::new(s).poll_shutdown(cx),
            Self::HttpTunnel(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

struct ParsedConnect {
    host: String,
    port: u16,
    remote_ip: Option<String>,
    from_transparent: bool,
    app_identities: Vec<String>,
    transparent_direct: bool,
    upstream_proxy: Option<UpstreamHttpProxy>,
    header_end: usize,
}

/// Serves an accepted local HTTP proxy TCP connection, performing live TLS MITM decryption
/// for matching `CONNECT` tunnels, emitting non-blocking telemetry to `traffic_reporter`,
/// and delegating plaintext/fallback HTTP traffic cleanly.
#[allow(clippy::too_many_arguments)]
pub async fn serve_http_or_mitm_connection<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    conn_handler: HttpConnectionHandler,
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
    let rewrite_active = mitm_runtime
        .as_ref()
        .is_some_and(|rt| rt.has_enabled_header_rewrites());
    let recording = traffic_reporter.is_recording();

    // Always inspect initial request line/headers so the CONNECT 403 self-loop guard,
    // Transparent Proxy `X-ProxyTap-Route: direct`/`upstream` headers, and plaintext
    // keep-alive rewrite hot-apply are never bypassed even when MITM and recording are off.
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
        let _ = stream
            .write_all(
                b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = stream.shutdown().await;
        return Ok(());
    };
    let Some(parsed) = parse_connect_request(&head_buf[..header_end], expected_token) else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = stream.shutdown().await;
        return Ok(());
    };

    // Guard against connecting back to ProxyTap's own HTTP proxy listener (loopback, specific LAN
    // listen IP, or any local interface IP when listening on wildcard `0.0.0.0` / `[::]`).
    let target_is_self = is_self_proxy_host(&parsed.host, parsed.port, local_addr);
    let upstream_is_self = parsed
        .upstream_proxy
        .as_ref()
        .is_some_and(|p| is_self_proxy_host(&p.host, p.port, local_addr));
    if target_is_self || upstream_is_self {
        let _ = stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let flow_ctx = build_flow_context(&parsed);
    let should_decrypt = mitm_runtime
        .as_ref()
        .is_some_and(|rt| rt.is_enabled() && rt.should_decrypt(&flow_ctx));

    let dial_mode = if let Some(custom_proxy) = parsed.upstream_proxy.clone() {
        UpstreamDialMode::HttpProxy(custom_proxy)
    } else if parsed.from_transparent {
        if parsed.transparent_direct || is_loopback_host(&parsed.host) {
            UpstreamDialMode::Direct
        } else {
            UpstreamDialMode::Shadowsocks
        }
    } else if should_decrypt {
        if mitm_runtime
            .as_ref()
            .is_some_and(|rt| rt.should_pac_dial_direct(&parsed.host))
        {
            UpstreamDialMode::Direct
        } else {
            UpstreamDialMode::Shadowsocks
        }
    } else if is_loopback_host(&parsed.host) {
        UpstreamDialMode::Direct
    } else {
        UpstreamDialMode::Shadowsocks
    };
    let dial_direct = matches!(dial_mode, UpstreamDialMode::Direct);
    let conn_remote_ip = parsed
        .remote_ip
        .clone()
        .or_else(|| literal_or_loopback_ip(&parsed.host));

    // Pass-through CONNECT (MITM off or bypassed by MITM rules).
    if !should_decrypt {
        if !recording
            && !parsed.transparent_direct
            && parsed.upstream_proxy.is_none()
            && !rewrite_active
            && mitm_runtime.is_none()
        {
            let prefixed = PrefixedStream::new(head_buf, stream);
            return conn_handler
                .serve_connection(prefixed, peer_addr)
                .await
                .map_err(|e| e.to_string());
        }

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
                    local_http_port,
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
        let upstream_res = connect_upstream_tcp(
            Arc::clone(&ss_context),
            &ss_balancer,
            dial_host,
            parsed.port,
            &dial_mode,
            local_addr,
        )
        .await;
        let (upstream, resolved_ip) = match upstream_res {
            Ok(v) => v,
            Err(err) => {
                if let Some(g) = telemetry_guard.as_ref() {
                    g.set_error(err.clone());
                }
                let (status, status_text, status_line): (u16, &str, &[u8]) = if err
                    == SELF_LOOP_DIAL_ERR
                {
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
                        &traffic_reporter,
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
                Arc::clone(&ss_context),
                ss_balancer.clone(),
                traffic_reporter.clone(),
                conn_cancel.clone(),
            );
        }

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;

        let leftover = head_buf.split_off(parsed.header_end);
        let client = PrefixedStream::new(leftover, stream);
        let effective_remote_ip = conn_remote_ip.or(resolved_ip);
        let res = relay_non_tls_connect_tunnel(
            client,
            upstream,
            &parsed,
            effective_remote_ip,
            mitm_runtime,
            conn_id,
            recording,
            traffic_reporter,
            telemetry_guard.clone(),
            conn_cancel,
        )
        .await;

        match res {
            Ok(()) => Ok(()),
            Err(err) => {
                if let Some(g) = telemetry_guard.as_ref() {
                    g.set_error(err.clone());
                }
                Err(err)
            }
        }
    } else {
        // MITM-decrypted CONNECT path.
        let mitm = mitm_runtime.expect("should_decrypt implies mitm_runtime is Some");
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
                    local_http_port,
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

        // Connect upstream TCP BEFORE probing protocol bytes so server-speaks-first protocols
        // (SMTP 220, SSH, MySQL, IMAP) never deadlock waiting for client bytes, and unreachable
        // upstreams cleanly return 502 Bad Gateway.
        // For authenticated transparent-direct flows, dial the original destination IP captured
        // by the Network Extension rather than re-resolving the hostname (preserving split-DNS,
        // /etc/hosts, and pinned backends), while keeping `parsed.host` for Host/SNI/telemetry.
        let dial_host = if parsed.from_transparent && parsed.transparent_direct {
            parsed.remote_ip.as_deref().unwrap_or(&parsed.host)
        } else {
            &parsed.host
        };
        let upstream_res = connect_upstream_tcp(
            Arc::clone(&ss_context),
            &ss_balancer,
            dial_host,
            parsed.port,
            &dial_mode,
            local_addr,
        )
        .await;
        let (mut upstream_tcp, resolved_ip) = match upstream_res {
            Ok(v) => v,
            Err(err) => {
                if let Some(g) = telemetry_guard.as_ref() {
                    g.set_error(err.clone());
                }
                let (status, status_text, status_line): (u16, &str, &[u8]) = if err
                    == SELF_LOOP_DIAL_ERR
                {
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
                        &traffic_reporter,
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
                Arc::clone(&ss_context),
                ss_balancer.clone(),
                traffic_reporter.clone(),
                conn_cancel.clone(),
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
        let effective_remote_ip = conn_remote_ip.or(resolved_ip);

        // Race the initial bytes from BOTH client and server (with bounded timeout):
        // - If the server speaks first (SMTP 220, SSH, MySQL, IMAP), immediately relay raw TCP.
        // - If the client speaks first with non-TLS bytes, immediately relay raw TCP / plain HTTP.
        // - Only when client opens with TLS Handshake (`0x16 0x03`) do we proceed with TLS MITM.
        let mut client_peek = [0u8; 2];
        let mut client_peek_len = 0usize;
        let mut server_first_bytes: Option<Vec<u8>> = None;
        let mut probe_fallback_to_raw = false;
        let sniff_deadline = tokio::time::Instant::now() + HEADER_READ_TIMEOUT;

        while client_peek_len < 2 {
            let mut server_buf = [0u8; 4096];
            tokio::select! {
                _ = tokio::time::sleep_until(sniff_deadline) => {
                    // Keep still-open idle tunnels alive by falling back to raw bidirectional
                    // passthrough instead of closing the connection prematurely.
                    probe_fallback_to_raw = true;
                    break;
                }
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
                        Err(e) => {
                            let err = e.to_string();
                            if is_benign_close_msg(&err) {
                                return Ok(());
                            }
                            if let Some(g) = telemetry_guard.as_ref() {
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
                        Err(e) => {
                            let err = e.to_string();
                            if is_benign_close_msg(&err) {
                                return Ok(());
                            }
                            if let Some(g) = telemetry_guard.as_ref() {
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
            let res = if server_first_bytes.is_none() {
                relay_non_tls_connect_tunnel(
                    client_stream,
                    upstream_tcp,
                    &parsed,
                    effective_remote_ip,
                    Some(Arc::clone(&mitm)),
                    conn_id,
                    recording,
                    traffic_reporter,
                    telemetry_guard.clone(),
                    conn_cancel,
                )
                .await
            } else {
                let mut upstream =
                    PrefixedStream::new(server_first_bytes.unwrap_or_default(), upstream_tcp);
                let io_res = if recording {
                    let mut metered =
                        MeteredTapStream::wire_only(client_stream, conn_id, traffic_reporter);
                    tokio::io::copy_bidirectional(&mut metered, &mut upstream).await
                } else {
                    let mut client_stream = client_stream;
                    tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await
                };
                match io_res {
                    Ok(_) => Ok(()),
                    Err(err) if is_benign_tls_close(&err) => Ok(()),
                    Err(err) => Err(err.to_string()),
                }
            };
            return match res {
                Ok(()) => Ok(()),
                Err(err) => {
                    if let Some(g) = telemetry_guard.as_ref() {
                        g.set_error(err.clone());
                    }
                    let entry = LoggerEntry::new()
                        .with_entry("target", format!("{}:{}", parsed.host, parsed.port))
                        .with_entry("error", err.clone());
                    warn!(entry = entry, "MITM non-TLS fallback relay failed");
                    Err(err)
                }
            };
        }

        // Pre-read the first TLS ClientHello record so we can inspect the real SNI and re-check
        // MITM rules BEFORE committing to TLS decryption (preventing `CONNECT <IP>:443` from
        // bypassing domain-level `Bypass` rules such as Apple certificate pinning hosts).
        let mut client_stream = client_stream;
        let ch_bytes = match read_tls_client_hello_record(&mut client_stream).await {
            Ok(bytes) => bytes,
            Err(err) => {
                let entry = LoggerEntry::new()
                    .with_entry("target", format!("{}:{}", parsed.host, parsed.port))
                    .with_entry("error", err.clone());
                warn!(entry = entry, "MITM TLS ClientHello read failed");
                if let Some(g) = telemetry_guard.as_ref() {
                    g.set_error(err.clone());
                }
                if recording && traffic_reporter.is_recording() {
                    emit_failed_tls_exchange(
                        &traffic_reporter,
                        conn_id,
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
                remote_ip: effective_remote_ip.clone(),
                enforce_app_filter: parsed.from_transparent,
            };
            if !mitm.should_decrypt(&sni_flow) {
                if recording && sni != parsed.host {
                    traffic_reporter.emit(TrafficEvent::ConnMetaUpdated {
                        conn_id,
                        dest_ip: None,
                        dns_reference_ip: None,
                        dest_host: Some(sni.to_string()),
                        route: None,
                        process: None,
                    });
                }
                let mut replayed_client = PrefixedStream::new(ch_bytes, client_stream);
                let io_res = if recording {
                    let mut metered =
                        MeteredTapStream::wire_only(replayed_client, conn_id, traffic_reporter);
                    tokio::io::copy_bidirectional(&mut metered, &mut upstream_tcp).await
                } else {
                    tokio::io::copy_bidirectional(&mut replayed_client, &mut upstream_tcp).await
                };
                return match io_res {
                    Ok(_) => Ok(()),
                    Err(err) if is_benign_tls_close(&err) => Ok(()),
                    Err(err) => {
                        let msg = err.to_string();
                        if let Some(g) = telemetry_guard.as_ref() {
                            g.set_error(msg.clone());
                        }
                        Err(msg)
                    }
                };
            }
        }
        let client_stream = PrefixedStream::new(ch_bytes, client_stream);

        // Perform live TLS MITM over the already-connected upstream TCP socket:
        // capture raw ClientHello wire bytes -> upstream TLS (matching ALPN) -> mint 1-day
        // wildcard leaf cert (offloaded to spawn_blocking) -> downstream TLS -> plaintext bridge.
        let handshake_res = async {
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

            let mitm_for_cert = Arc::clone(&mitm);
            let host_for_cert = effective_host.clone();
            let alpn_for_cert = negotiated_alpn.clone();
            let (server_cfg, cert_cn) = tokio::task::spawn_blocking(move || {
                mitm_for_cert
                    .build_downstream_server_config(&host_for_cert, alpn_for_cert.as_deref())
            })
            .await
            .map_err(|e| format!("MITM leaf cert task failed: {e}"))?
            .map_err(|e| e.to_string())?;

            let client_tls = tokio::time::timeout(
                TLS_HANDSHAKE_TIMEOUT,
                start_handshake.into_stream(server_cfg),
            )
            .await
            .map_err(|_| format!("downstream TLS handshake timed out for {effective_host}"))?
            .map_err(|e| format!("downstream TLS handshake failed for {effective_host}: {e}"))?;

            Ok::<_, String>((
                client_tls,
                upstream_tls,
                effective_host,
                cert_cn,
                negotiated_alpn,
            ))
        }
        .await;

        let (mut client_tls, mut upstream_tls, effective_host, cert_cn, negotiated_alpn) =
            match handshake_res {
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
                    if let Some(g) = telemetry_guard.as_ref() {
                        g.set_error(err.clone());
                    }
                    if recording && traffic_reporter.is_recording() {
                        emit_failed_tls_exchange(
                            &traffic_reporter,
                            conn_id,
                            &fail_host,
                            parsed.port,
                            &err,
                        );
                    }
                    return Err(err);
                }
            };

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

        // Dispatch directly to HTTP/2 or HTTP/1.1 when ALPN already negotiated the protocol so
        // pre-warmed idle browser pools or long request lines never time out of peeking and lose
        // Header Rewrites / telemetry. Only peek when ALPN was not negotiated.
        let tel = recording.then(|| (conn_id, traffic_reporter.clone()));
        let relay_res: Result<(), String> = match negotiated_alpn.as_deref() {
            Some(b"h2") => {
                if recording {
                    let metered = MeteredTapStream::bytes_only(
                        client_tls,
                        conn_id,
                        traffic_reporter.clone(),
                        false,
                    );
                    serve_http2_mitm_with_rewrites(
                        metered,
                        upstream_tls,
                        effective_host.clone(),
                        parsed.port,
                        effective_remote_ip,
                        parsed.app_identities.clone(),
                        parsed.from_transparent,
                        Arc::clone(&mitm),
                        tel,
                        conn_cancel,
                    )
                    .await
                } else {
                    serve_http2_mitm_with_rewrites(
                        client_tls,
                        upstream_tls,
                        effective_host.clone(),
                        parsed.port,
                        effective_remote_ip,
                        parsed.app_identities.clone(),
                        parsed.from_transparent,
                        Arc::clone(&mitm),
                        None,
                        conn_cancel,
                    )
                    .await
                }
            }
            Some(b"http/1.1") => {
                if recording {
                    let metered = MeteredTapStream::bytes_only(
                        client_tls,
                        conn_id,
                        traffic_reporter.clone(),
                        false,
                    );
                    serve_http1_tunnel_with_rewrites(
                        metered,
                        upstream_tls,
                        "https",
                        effective_host.clone(),
                        parsed.port,
                        effective_remote_ip,
                        parsed.app_identities.clone(),
                        parsed.from_transparent,
                        Arc::clone(&mitm),
                        tel,
                        telemetry_guard.clone(),
                        conn_cancel,
                    )
                    .await
                } else {
                    serve_http1_tunnel_with_rewrites(
                        client_tls,
                        upstream_tls,
                        "https",
                        effective_host.clone(),
                        parsed.port,
                        effective_remote_ip,
                        parsed.app_identities.clone(),
                        parsed.from_transparent,
                        Arc::clone(&mitm),
                        None,
                        None,
                        conn_cancel,
                    )
                    .await
                }
            }
            _ => match peek_for_http(&mut client_tls, &mut upstream_tls, false).await {
                Err(err) => Err(err),
                Ok(PlainHttpPeekOutcome::ClosedEmpty) => Ok(()),
                Ok(PlainHttpPeekOutcome::PlainHttp2 {
                    client_prefix,
                    server_prefix,
                }) => {
                    let prefixed_client = PrefixedStream::new(client_prefix, client_tls);
                    let prefixed_upstream = PrefixedStream::new(server_prefix, upstream_tls);
                    if recording {
                        let metered = MeteredTapStream::bytes_only(
                            prefixed_client,
                            conn_id,
                            traffic_reporter.clone(),
                            false,
                        );
                        serve_http2_mitm_with_rewrites(
                            metered,
                            prefixed_upstream,
                            effective_host.clone(),
                            parsed.port,
                            effective_remote_ip,
                            parsed.app_identities.clone(),
                            parsed.from_transparent,
                            Arc::clone(&mitm),
                            tel,
                            conn_cancel,
                        )
                        .await
                    } else {
                        serve_http2_mitm_with_rewrites(
                            prefixed_client,
                            prefixed_upstream,
                            effective_host.clone(),
                            parsed.port,
                            effective_remote_ip,
                            parsed.app_identities.clone(),
                            parsed.from_transparent,
                            Arc::clone(&mitm),
                            None,
                            conn_cancel,
                        )
                        .await
                    }
                }
                Ok(PlainHttpPeekOutcome::PlainHttp1 { client_prefix }) => {
                    let prefixed_client = PrefixedStream::new(client_prefix, client_tls);
                    if recording {
                        let metered = MeteredTapStream::bytes_only(
                            prefixed_client,
                            conn_id,
                            traffic_reporter.clone(),
                            false,
                        );
                        serve_http1_tunnel_with_rewrites(
                            metered,
                            upstream_tls,
                            "https",
                            effective_host.clone(),
                            parsed.port,
                            effective_remote_ip,
                            parsed.app_identities.clone(),
                            parsed.from_transparent,
                            Arc::clone(&mitm),
                            tel,
                            telemetry_guard.clone(),
                            conn_cancel,
                        )
                        .await
                    } else {
                        serve_http1_tunnel_with_rewrites(
                            prefixed_client,
                            upstream_tls,
                            "https",
                            effective_host.clone(),
                            parsed.port,
                            effective_remote_ip,
                            parsed.app_identities.clone(),
                            parsed.from_transparent,
                            Arc::clone(&mitm),
                            None,
                            None,
                            conn_cancel,
                        )
                        .await
                    }
                }
                Ok(PlainHttpPeekOutcome::Raw {
                    client_prefix,
                    server_prefix,
                }) => {
                    let mut c = PrefixedStream::new(client_prefix, client_tls);
                    let mut u = PrefixedStream::new(server_prefix, upstream_tls);
                    let io_res = if recording {
                        let mut tapped = MeteredTapStream::bytes_only(
                            c,
                            conn_id,
                            traffic_reporter.clone(),
                            false,
                        );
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
        };

        match relay_res {
            Ok(()) => Ok(()),
            Err(err) if !err.starts_with("upstream HTTP/") && is_benign_close_msg(&err) => Ok(()),
            Err(err) => {
                if let Some(g) = telemetry_guard.as_ref() {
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
                            conn_id,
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

/// Reads consecutive TLS Handshake (`0x16`) records (up to `MAX_TLS_CLIENT_HELLO_TOTAL_BYTES`)
/// until the complete `ClientHello` handshake message is assembled so SNI carried in multi-record
/// handshakes (e.g. PQ/ML-KEM key shares) is inspected before committing to `LazyConfigAcceptor`,
/// while preserving the exact raw wire records for lossless bypass replay.
async fn read_tls_client_hello_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, String> {
    let deadline = tokio::time::Instant::now() + TLS_HANDSHAKE_TIMEOUT;
    let mut out = Vec::with_capacity(512);
    let mut hs_hdr = [0u8; 4];
    let mut hs_hdr_len = 0usize;
    let mut payload_seen = 0usize;
    let mut expected_hs_total: Option<usize> = None;

    loop {
        let mut header = [0u8; 5];
        let mut hdr_read = 0usize;
        while hdr_read < 5 {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or_else(|| "client TLS ClientHello timed out".to_string())?;
            let n = tokio::time::timeout(remaining, stream.read(&mut header[hdr_read..]))
                .await
                .map_err(|_| "client TLS ClientHello header timed out".to_string())?
                .map_err(|e| format!("read client TLS record header failed: {e}"))?;
            if n == 0 {
                // Client half-closed or closed early; preserve already-read prefix bytes verbatim
                // so caller can still relay short non-TLS payloads + half-close losslessly.
                out.extend_from_slice(&header[..hdr_read]);
                return Ok(out);
            }
            hdr_read += n;
        }

        out.extend_from_slice(&header);
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] != 0x16
            || header[1] != 0x03
            || header[2] > 0x04
            || record_len == 0
            || record_len > MAX_TLS_CLIENT_HELLO_RECORD_BYTES
            || out.len() + record_len > MAX_TLS_CLIENT_HELLO_TOTAL_BYTES
        {
            return Ok(out);
        }

        let body_start = out.len();
        out.resize(body_start + record_len, 0);
        let mut body_read = 0usize;
        while body_read < record_len {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or_else(|| "client TLS ClientHello body timed out".to_string())?;
            let n = tokio::time::timeout(
                remaining,
                stream.read(&mut out[body_start + body_read..body_start + record_len]),
            )
            .await
            .map_err(|_| "client TLS ClientHello body timed out".to_string())?
            .map_err(|e| format!("read client TLS ClientHello failed: {e}"))?;
            if n == 0 {
                out.truncate(body_start + body_read);
                return Ok(out);
            }
            body_read += n;
        }

        let payload = &out[body_start..];
        if hs_hdr_len < 4 {
            let take = (4 - hs_hdr_len).min(payload.len());
            hs_hdr[hs_hdr_len..hs_hdr_len + take].copy_from_slice(&payload[..take]);
            hs_hdr_len += take;
            if hs_hdr_len == 4 {
                if hs_hdr[0] != 0x01 {
                    return Ok(out);
                }
                let hs_len = ((hs_hdr[1] as usize) << 16)
                    | ((hs_hdr[2] as usize) << 8)
                    | (hs_hdr[3] as usize);
                expected_hs_total = Some(4 + hs_len);
            }
        }
        payload_seen += record_len;

        if expected_hs_total
            .is_some_and(|need| payload_seen >= need || need > MAX_TLS_CLIENT_HELLO_TOTAL_BYTES)
        {
            return Ok(out);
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

/// Interleaves IPv4 and IPv6 socket addresses (IPv4 first per pair) so unreachable IPv4 addresses
/// never starve reachable IPv6 addresses when falling back across resolved candidates.
fn interleave_ipv4_ipv6(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() {
            if !v6.contains(&addr) {
                v6.push(addr);
            }
        } else if !v4.contains(&addr) {
            v4.push(addr);
        }
    }
    let mut out = Vec::with_capacity(v4.len() + v6.len());
    let mut i4 = v4.into_iter();
    let mut i6 = v6.into_iter();
    loop {
        match (i4.next(), i6.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

async fn connect_via_upstream_http_proxy(
    proxy: &UpstreamHttpProxy,
    target_host: &str,
    target_port: u16,
    local_addr: SocketAddr,
) -> Result<(UpstreamStream, Option<String>), String> {
    let proxy_host = strip_brackets(proxy.host.trim());
    let mut proxy_tcp: Option<TcpStream> = None;
    let mut last_err: Option<String> = None;

    if let Ok(ip) = proxy_host.parse::<IpAddr>() {
        let sock = SocketAddr::new(ip, proxy.port);
        if is_self_proxy_socket(sock, local_addr) {
            return Err(SELF_LOOP_DIAL_ERR.to_string());
        }
        match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(sock)).await {
            Ok(Ok(tcp)) => proxy_tcp = Some(tcp),
            Ok(Err(e)) => {
                last_err = Some(format!(
                    "connect upstream HTTP proxy {}:{} failed: {e}",
                    proxy.host, proxy.port
                ));
            }
            Err(_) => {
                last_err = Some(format!(
                    "connect upstream HTTP proxy {}:{} timed out",
                    proxy.host, proxy.port
                ));
            }
        }
    } else if let Ok(iter) = lookup_host((proxy_host, proxy.port)).await {
        let candidates = interleave_ipv4_ipv6(iter.collect());
        for sock in candidates.into_iter().take(6) {
            if is_self_proxy_socket(sock, local_addr) {
                last_err = Some(SELF_LOOP_DIAL_ERR.to_string());
                continue;
            }
            match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(sock)).await {
                Ok(Ok(tcp)) => {
                    proxy_tcp = Some(tcp);
                    break;
                }
                Ok(Err(e)) => {
                    last_err = Some(format!(
                        "connect upstream HTTP proxy {}:{} ({sock}) failed: {e}",
                        proxy.host, proxy.port
                    ));
                }
                Err(_) => {
                    last_err = Some(format!(
                        "connect upstream HTTP proxy {}:{} ({sock}) timed out",
                        proxy.host, proxy.port
                    ));
                }
            }
        }
    }

    let mut tcp = match proxy_tcp {
        Some(t) => t,
        None => {
            return Err(last_err.unwrap_or_else(|| {
                format!(
                    "failed to resolve upstream HTTP proxy {}:{}",
                    proxy.host, proxy.port
                )
            }));
        }
    };
    let _ = tcp.set_nodelay(true);

    let stripped_target = strip_brackets(target_host.trim());
    let formatted_target = if stripped_target.contains(':') {
        format!("[{stripped_target}]:{target_port}")
    } else {
        format!("{stripped_target}:{target_port}")
    };

    let mut req = format!(
        "CONNECT {formatted_target} HTTP/1.1\r\nHost: {formatted_target}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = proxy.basic_auth.as_deref()
        && !auth.is_empty()
        && !auth.contains('\r')
        && !auth.contains('\n')
    {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, tcp.write_all(req.as_bytes()))
        .await
        .map_err(|_| {
            format!(
                "upstream HTTP proxy {}:{} CONNECT write timed out",
                proxy.host, proxy.port
            )
        })?
        .map_err(|e| {
            format!(
                "upstream HTTP proxy {}:{} CONNECT write failed: {e}",
                proxy.host, proxy.port
            )
        })?;

    let mut resp_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, tcp.read(&mut tmp))
            .await
            .map_err(|_| {
                format!(
                    "upstream HTTP proxy {}:{} CONNECT response timed out",
                    proxy.host, proxy.port
                )
            })?
            .map_err(|e| {
                format!(
                    "upstream HTTP proxy {}:{} CONNECT read failed: {e}",
                    proxy.host, proxy.port
                )
            })?;
        if n == 0 {
            return Err(format!(
                "upstream HTTP proxy {}:{} closed before CONNECT response",
                proxy.host, proxy.port
            ));
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&resp_buf) {
            break end;
        }
        if resp_buf.len() > MAX_CONNECT_HEADER_BYTES {
            return Err(format!(
                "upstream HTTP proxy {}:{} returned oversized CONNECT response",
                proxy.host, proxy.port
            ));
        }
    };

    let status_line = std::str::from_utf8(&resp_buf[..header_end])
        .ok()
        .and_then(|s| s.split("\r\n").next())
        .unwrap_or("");
    let ok_200 = {
        let mut parts = status_line.split_whitespace();
        parts.next().is_some_and(|v| {
            v.eq_ignore_ascii_case("HTTP/1.1") || v.eq_ignore_ascii_case("HTTP/1.0")
        }) && parts.next() == Some("200")
    };
    if !ok_200 {
        return Err(format!(
            "upstream HTTP proxy {}:{} rejected CONNECT to {formatted_target}: {status_line}",
            proxy.host, proxy.port
        ));
    }

    let leftover = resp_buf.split_off(header_end);
    let literal_ip = stripped_target
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_string());
    Ok((
        UpstreamStream::HttpTunnel(PrefixedStream::new(leftover, tcp)),
        literal_ip,
    ))
}

async fn connect_upstream_tcp(
    ss_context: Arc<ServiceContext>,
    ss_balancer: &PingBalancer,
    host: &str,
    port: u16,
    mode: &UpstreamDialMode,
    local_addr: SocketAddr,
) -> Result<(UpstreamStream, Option<String>), String> {
    if let UpstreamDialMode::HttpProxy(proxy) = mode {
        return connect_via_upstream_http_proxy(proxy, host, port, local_addr).await;
    }

    let stripped = strip_brackets(host.trim());
    if matches!(mode, UpstreamDialMode::Direct) || ss_balancer.is_empty() {
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            let sock = SocketAddr::new(ip, port);
            if is_self_proxy_socket(sock, local_addr) {
                return Err(SELF_LOOP_DIAL_ERR.to_string());
            }
            let addr = Address::SocketAddress(sock);
            let stream = AutoProxyClientStream::connect_bypassed(ss_context, &addr)
                .await
                .map_err(|e| format!("direct connect to {host}:{port} failed: {e}"))?;
            return Ok((
                UpstreamStream::Shadowsocks(Box::new(stream)),
                Some(ip.to_string()),
            ));
        }

        if let Ok(iter) = lookup_host((stripped, port)).await {
            // Interleave IPv4 and IPv6 candidates so unreachable IPv4s never starve reachable IPv6.
            let addrs = interleave_ipv4_ipv6(iter.collect());

            let mut last_err = None;
            for sock in addrs.into_iter().take(6) {
                if is_self_proxy_socket(sock, local_addr) {
                    last_err = Some(SELF_LOOP_DIAL_ERR.to_string());
                    continue;
                }
                let addr = Address::SocketAddress(sock);
                match AutoProxyClientStream::connect_bypassed(Arc::clone(&ss_context), &addr).await
                {
                    Ok(stream) => {
                        return Ok((
                            UpstreamStream::Shadowsocks(Box::new(stream)),
                            Some(sock.ip().to_string()),
                        ));
                    }
                    Err(err) => {
                        last_err = Some(format!(
                            "direct connect to {host}:{port} ({sock}) failed: {err}"
                        ));
                    }
                }
            }
            if let Some(err) = last_err {
                return Err(err);
            }
        }

        let addr = build_socks_address(host, port);
        let stream = AutoProxyClientStream::connect_bypassed(ss_context, &addr)
            .await
            .map_err(|e| format!("direct connect to {host}:{port} failed: {e}"))?;
        Ok((UpstreamStream::Shadowsocks(Box::new(stream)), None))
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
        Ok((UpstreamStream::Shadowsocks(Box::new(stream)), literal_ip))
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
        (Some(parsed.host.clone()), parsed.remote_ip.clone())
    };
    MitmFlowContext {
        pid: None,
        verified_self_component: false,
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
    if let Some(mitm) = rewrite_mitm {
        match peek_for_http(&mut client, &mut upstream, false).await {
            Err(err) if is_benign_close_msg(&err) => return Ok(()),
            Err(err) => return Err(err),
            Ok(PlainHttpPeekOutcome::ClosedEmpty) => return Ok(()),
            Ok(PlainHttpPeekOutcome::PlainHttp1 { client_prefix }) => {
                let prefixed_client = PrefixedStream::new(client_prefix, client);
                let res = if recording {
                    let tel = Some((conn_id, traffic_reporter.clone()));
                    let metered = MeteredTapStream::bytes_only(
                        prefixed_client,
                        conn_id,
                        traffic_reporter,
                        true,
                    );
                    serve_http1_tunnel_with_rewrites(
                        metered,
                        upstream,
                        "http",
                        parsed.host.clone(),
                        parsed.port,
                        conn_remote_ip,
                        parsed.app_identities.clone(),
                        parsed.from_transparent,
                        mitm,
                        tel,
                        conn_guard,
                        conn_cancel,
                    )
                    .await
                } else {
                    serve_http1_tunnel_with_rewrites(
                        prefixed_client,
                        upstream,
                        "http",
                        parsed.host.clone(),
                        parsed.port,
                        conn_remote_ip,
                        parsed.app_identities.clone(),
                        parsed.from_transparent,
                        mitm,
                        None,
                        None,
                        conn_cancel,
                    )
                    .await
                };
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
                let mut client = PrefixedStream::new(client_prefix, client);
                let mut upstream = PrefixedStream::new(server_prefix, upstream);
                let io_res = if recording {
                    let mut metered =
                        MeteredTapStream::wire_only(client, conn_id, traffic_reporter);
                    tokio::io::copy_bidirectional(&mut metered, &mut upstream).await
                } else {
                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await
                };
                return match io_res {
                    Ok(_) => Ok(()),
                    Err(err) if is_benign_tls_close(&err) => Ok(()),
                    Err(err) => Err(err.to_string()),
                };
            }
            Ok(PlainHttpPeekOutcome::Raw {
                client_prefix,
                server_prefix,
            }) => {
                let mut client = PrefixedStream::new(client_prefix, client);
                let mut upstream = PrefixedStream::new(server_prefix, upstream);
                let io_res = if recording {
                    let mut metered =
                        MeteredTapStream::wire_only(client, conn_id, traffic_reporter);
                    tokio::io::copy_bidirectional(&mut metered, &mut upstream).await
                } else {
                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await
                };
                return match io_res {
                    Ok(_) => Ok(()),
                    Err(err) if is_benign_tls_close(&err) => Ok(()),
                    Err(err) => Err(err.to_string()),
                };
            }
        }
    }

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

const MAX_PENDING_PROC_CONNS: usize = 64;

enum PlainClientProcess {
    NotStarted,
    Pending(Vec<u64>),
    Resolved(ProcessInfo),
    Unavailable,
}

fn spawn_plain_client_proc_lookup(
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
async fn serve_plain_http_connection<S>(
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

    let mut recorded_started = false;
    if let Some((conn_id, reporter)) = telemetry.as_ref()
        && reporter.is_recording()
    {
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
                scheme: "http".to_string(),
                host: host.clone(),
                port,
                path: origin_path,
                protocol: "HTTP/1.1".to_string(),
                headers: headers_to_pairs(req.headers()),
                header_bytes: estimate_header_bytes(req.headers()),
                timestamp_ms: started_at_ms,
            },
            rewrite: req_rewrite,
        });
    }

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
            let compressed = resp
                .headers()
                .get(hyper::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    let t = v.trim();
                    !t.is_empty() && !t.eq_ignore_ascii_case("identity")
                });

            if recorded_started && let Some((conn_id, reporter)) = telemetry.as_ref() {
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

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn split_crlf_lines(mut raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if raw.is_empty() {
            return None;
        }
        if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
            let line = &raw[..pos];
            raw = &raw[pos + 2..];
            Some(line)
        } else {
            let line = raw;
            raw = &[];
            Some(line)
        }
    })
}

fn parse_connect_request(raw_headers: &[u8], expected_token: &str) -> Option<ParsedConnect> {
    let mut lines = split_crlf_lines(raw_headers);
    let req_line = std::str::from_utf8(lines.next()?).ok()?;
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
    let mut raw_upstream: Option<String> = None;
    let mut raw_upstream_auth: Option<String> = None;
    let mut raw_remote_ip: Option<String> = None;

    for raw_line in lines {
        if raw_line.is_empty() {
            break;
        }
        let Some(colon) = raw_line.iter().position(|&b| b == b':') else {
            continue;
        };
        let Ok(key) = std::str::from_utf8(&raw_line[..colon]) else {
            continue;
        };
        let key = key.trim();
        // Tolerate non-UTF-8 obs-text in unrelated third-party headers without failing CONNECT
        // parsing; internal ProxyTap control headers must still be valid UTF-8.
        let Ok(val) = std::str::from_utf8(&raw_line[colon + 1..]) else {
            continue;
        };
        let val = val.trim();
        if key.eq_ignore_ascii_case(INTERNAL_TOKEN_HEADER) {
            token_match = !expected_token.is_empty() && val == expected_token;
        } else if key.eq_ignore_ascii_case(INTERNAL_APP_HEADER) {
            raw_apps = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_ROUTE_HEADER) {
            raw_route = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_UPSTREAM_HEADER) {
            raw_upstream = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_UPSTREAM_AUTH_HEADER) {
            raw_upstream_auth = Some(val.to_string());
        } else if key.eq_ignore_ascii_case(INTERNAL_REMOTE_IP_HEADER) {
            raw_remote_ip = Some(val.to_string());
        }
    }

    let (from_transparent, app_identities, transparent_direct, upstream_proxy, remote_ip) =
        if token_match {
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
            let upstream = if raw_route
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("upstream"))
            {
                let (u_host, u_port) = parse_authority(raw_upstream.as_deref()?)?;
                let basic_auth = raw_upstream_auth
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'));
                Some(UpstreamHttpProxy {
                    host: u_host,
                    port: u_port,
                    basic_auth,
                })
            } else {
                None
            };
            let remote_ip = raw_remote_ip
                .as_deref()
                .map(strip_brackets)
                .and_then(|s| s.parse::<IpAddr>().ok())
                .map(|ip| ip.to_string());
            (true, apps, direct, upstream, remote_ip)
        } else {
            (false, Vec::new(), false, None, None)
        };

    Some(ParsedConnect {
        host,
        port,
        remote_ip,
        from_transparent,
        app_identities,
        transparent_direct,
        upstream_proxy,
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

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn is_loopback_or_unspecified_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

#[cfg(unix)]
fn local_interface_ips() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes a heap-allocated linked list freed via `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return out;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            if family == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                out.push(IpAddr::V4(ip));
            } else if family == libc::AF_INET6 {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                out.push(normalize_ip(IpAddr::V6(ip)));
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    out
}

#[cfg(not(unix))]
fn local_interface_ips() -> Vec<IpAddr> {
    Vec::new()
}

fn is_self_proxy_socket_with_ifaces(
    sock: SocketAddr,
    local_addr: SocketAddr,
    iface_ips: &[IpAddr],
) -> bool {
    if local_addr.port() == 0 || sock.port() != local_addr.port() {
        return false;
    }
    let sock_ip = normalize_ip(sock.ip());
    if is_loopback_or_unspecified_ip(sock_ip) {
        return true;
    }
    let listen_ip = normalize_ip(local_addr.ip());
    if sock_ip == listen_ip {
        return true;
    }
    if listen_ip.is_unspecified() && iface_ips.iter().any(|&ip| normalize_ip(ip) == sock_ip) {
        return true;
    }
    false
}

fn is_self_proxy_socket(sock: SocketAddr, local_addr: SocketAddr) -> bool {
    if local_addr.port() == 0 || sock.port() != local_addr.port() {
        return false;
    }
    let sock_ip = normalize_ip(sock.ip());
    if is_loopback_or_unspecified_ip(sock_ip) {
        return true;
    }
    let listen_ip = normalize_ip(local_addr.ip());
    if sock_ip == listen_ip {
        return true;
    }
    if listen_ip.is_unspecified() {
        let iface_ips = local_interface_ips();
        return is_self_proxy_socket_with_ifaces(sock, local_addr, &iface_ips);
    }
    false
}

fn is_self_proxy_host(raw: &str, port: u16, local_addr: SocketAddr) -> bool {
    if local_addr.port() == 0 || port != local_addr.port() {
        return false;
    }
    if is_loopback_host(raw) {
        return true;
    }
    normalize_host(raw)
        .parse::<IpAddr>()
        .is_ok_and(|ip| is_self_proxy_socket(SocketAddr::new(ip, port), local_addr))
}

fn is_loopback_host(raw: &str) -> bool {
    let norm = normalize_host(raw);
    if norm == "localhost" || norm.ends_with(".localhost") {
        return true;
    }
    norm.parse::<IpAddr>()
        .is_ok_and(is_loopback_or_unspecified_ip)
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
    is_benign_close_msg(&err.to_string())
}

fn is_benign_close_msg(raw: &str) -> bool {
    let msg = raw.to_ascii_lowercase();
    msg.contains("close_notify")
        || msg.contains("unexpected eof")
        || msg.contains("broken pipe")
        || msg.contains("connection reset")
        || msg.contains("connection closed before message completed")
        || msg.contains("local proxy stopped")
        || msg.contains("half-closed tunnel idle timeout")
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use hyper::Response;
    use hyper::body::Bytes;
    use proxytap_mitm::{MitmRule, MitmRuleAction};
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, SanType};
    use rustls::RootCertStore;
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
        origin_tls_cfg.alpn_protocols = vec![b"custom-proto".to_vec(), b"http/1.1".to_vec()];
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
                header_rewrites: Vec::new(),
            }],
            ..MitmConfig::default()
        };
        let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
            mitm_ca,
            mitm_cfg,
            "test-token".to_string(),
            vec![origin_cert_der.to_vec()],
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
        client_tls_cfg.alpn_protocols = vec![b"custom-proto".to_vec(), b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_tls_cfg));
        let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut client_tls = connector.connect(server_name, proxy_conn).await.unwrap();

        // Verify negotiated non-HTTP ALPN was preserved end-to-end AND raw bytes flow through
        // under a leaf cert signed by ProxyTap Root CA.
        assert_eq!(
            client_tls.get_ref().1.alpn_protocol(),
            Some(&b"custom-proto"[..])
        );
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
    async fn live_tls_mitm_alpn_http1_keeps_rewrites_after_delayed_first_byte() {
        use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };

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

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let tls = origin_acceptor.accept(tcp).await.unwrap();
            let svc = hyper::service::service_fn(
                |req: hyper::Request<hyper::body::Incoming>| async move {
                    let got = req
                        .headers()
                        .get("x-delayed-alpn")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("missing")
                        .to_string();
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Full::new(hyper::body::Bytes::from(got)),
                    ))
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                .await;
        });

        let mitm_cfg = MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "rw".to_string(),
                name: "Delayed ALPN Rewrite".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
                header_rewrites: vec![HeaderRewriteAction {
                    id: "h1".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Set,
                    name: "X-Delayed-Alpn".to_string(),
                    value: "applied".to_string(),
                }],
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
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            tokio_util::sync::CancellationToken::new(),
            Some(mitm_runtime),
        )
        .await
        .expect("start proxy with MITM");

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
        client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_tls_cfg));
        let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut client_tls = connector.connect(server_name, proxy_conn).await.unwrap();
        assert_eq!(
            client_tls.get_ref().1.alpn_protocol(),
            Some(&b"http/1.1"[..])
        );

        // Sleep longer than the 400ms non-ALPN peek timeout to simulate a pre-warmed idle socket!
        tokio::time::sleep(Duration::from_millis(550)).await;
        client_tls
            .write_all(b"GET /delayed HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        client_tls.flush().await.unwrap();
        let mut raw_resp = Vec::new();
        client_tls.read_to_end(&mut raw_resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_str.ends_with("\r\n\r\napplied"),
            "ALPN-negotiated http/1.1 must retain header rewrites even after idle delay: {resp_str:?}"
        );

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
                header_rewrites: Vec::new(),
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
                header_rewrites: Vec::new(),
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

        let mut raw = Vec::new();
        let mut chunk = [0u8; 64];
        let hdr_end = loop {
            let n = client.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            raw.extend_from_slice(&chunk[..n]);
            if let Some(pos) = find_header_end(&raw) {
                break pos;
            }
        };
        assert!(
            std::str::from_utf8(&raw[..hdr_end])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        // Client waits for server-first 220 banner (must arrive quickly, never deadlock!).
        let mut banner = raw.split_off(hdr_end);
        while !banner.ends_with(b"\r\n") {
            let mut b = [0u8; 64];
            let bn = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut b))
                .await
                .expect("server-first banner must not time out under MITM")
                .unwrap();
            assert!(bn > 0);
            banner.extend_from_slice(&b[..bn]);
        }
        assert_eq!(banner, b"220 smtp.local ESMTP ready\r\n");

        client.write_all(b"QUIT\r\n").await.unwrap();
        let mut bye = Vec::new();
        client.read_to_end(&mut bye).await.unwrap();
        assert_eq!(bye, b"221 Bye\r\n");

        smtp_task.await.unwrap();
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn live_header_rewrite_works_for_plain_http_and_connect_http_with_mitm_off_and_respects_pause()
     {
        use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};
        use proxytap_traffic::TrafficRewriteOp;

        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));

        // Origin HTTP/1.1 echo server that inspects received headers and returns response headers.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (sock, _) = origin_listener.accept().await.unwrap();
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let mut lines = Vec::new();
                    for (k, v) in req.headers() {
                        lines.push(format!("{}:{}", k.as_str(), v.to_str().unwrap_or("")));
                    }
                    lines.sort();
                    let body = lines.join("\n");
                    let resp = Response::builder()
                        .status(200)
                        .header("x-origin-keep", "yes")
                        .header("access-control-allow-origin", "https://old.example")
                        .header("set-cookie", "orig=1; Path=/")
                        .header("content-security-policy", "default-src 'self'")
                        .body(Full::new(Bytes::from(body)))
                        .unwrap();
                    Ok::<_, hyper::Error>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(sock), svc)
                    .await;
            }
        });

        // MITM is OFF, yet header_rewrites MUST still rewrite plaintext HTTP!
        let mitm_cfg = MitmConfig {
            enabled: false,
            rules: vec![MitmRule {
                id: "rw-rule".to_string(),
                name: "Debug Rewrite".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
                header_rewrites: vec![
                    HeaderRewriteAction {
                        id: "a1".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: HeaderRewriteOp::Set,
                        name: "X-Debug-Env".to_string(),
                        value: "Staging-Canary".to_string(),
                    },
                    HeaderRewriteAction {
                        id: "a2".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: HeaderRewriteOp::Append,
                        name: "X-Forwarded-For".to_string(),
                        value: "10.0.0.88".to_string(),
                    },
                    HeaderRewriteAction {
                        id: "a3".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: HeaderRewriteOp::Remove,
                        name: "X-Client-Fingerprint".to_string(),
                        value: String::new(),
                    },
                    HeaderRewriteAction {
                        id: "a4".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Response,
                        op: HeaderRewriteOp::Set,
                        name: "Access-Control-Allow-Origin".to_string(),
                        value: "*".to_string(),
                    },
                    HeaderRewriteAction {
                        id: "a5".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Response,
                        op: HeaderRewriteOp::Append,
                        name: "Set-Cookie".to_string(),
                        value: "canary=1; Path=/".to_string(),
                    },
                    HeaderRewriteAction {
                        id: "a6".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Response,
                        op: HeaderRewriteOp::Remove,
                        name: "Content-Security-Policy".to_string(),
                        value: String::new(),
                    },
                ],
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
        .expect("start proxy");

        // 1. Plain HTTP System Proxy request with MITM OFF and recording ON.
        let mut s1 = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let req1 = format!(
            "GET http://127.0.0.1:{}/one HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Debug-Env: prod\r\nX-Forwarded-For: 192.168.1.5\r\nX-Client-Fingerprint: fp-secret\r\nConnection: close\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s1.write_all(req1.as_bytes()).await.unwrap();
        let mut resp1 = Vec::new();
        s1.read_to_end(&mut resp1).await.unwrap();
        let resp1_str = String::from_utf8_lossy(&resp1);
        assert!(
            resp1_str.contains("x-debug-env:Staging-Canary"),
            "{resp1_str}"
        );
        assert!(
            resp1_str.contains("x-forwarded-for:192.168.1.5"),
            "{resp1_str}"
        );
        assert!(
            resp1_str.contains("x-forwarded-for:10.0.0.88"),
            "{resp1_str}"
        );
        assert!(!resp1_str.contains("x-client-fingerprint"), "{resp1_str}");
        let lower_resp1 = resp1_str.to_ascii_lowercase();
        assert!(
            lower_resp1.contains("access-control-allow-origin: *"),
            "{resp1_str}"
        );
        assert!(
            lower_resp1.contains("set-cookie: orig=1; path=/"),
            "{resp1_str}"
        );
        assert!(
            lower_resp1.contains("set-cookie: canary=1; path=/"),
            "{resp1_str}"
        );
        assert!(
            !lower_resp1.contains("content-security-policy"),
            "{resp1_str}"
        );

        // 2. Transparent CONNECT port-80 style plain HTTP request with MITM OFF.
        let mut s2 = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let conn_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-ProxyTap-Token: test-token\r\nX-ProxyTap-Route: direct\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s2.write_all(conn_req.as_bytes()).await.unwrap();
        let mut conn_hdr = [0u8; 64];
        let cn = s2.read(&mut conn_hdr).await.unwrap();
        assert!(
            std::str::from_utf8(&conn_hdr[..cn])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );
        let inner_req = format!(
            "GET /two HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Client-Fingerprint: dropme\r\nConnection: close\r\n\r\n",
            origin_addr.port()
        );
        s2.write_all(inner_req.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        let resp2_str = String::from_utf8_lossy(&resp2);
        assert!(
            resp2_str.contains("x-debug-env:Staging-Canary"),
            "{resp2_str}"
        );
        assert!(!resp2_str.contains("x-client-fingerprint"), "{resp2_str}");

        // 3. Pause recording: rewriting MUST still work!
        hub.set_recording(false);
        let mut s3 = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        s3.write_all(req1.as_bytes()).await.unwrap();
        let mut resp3 = Vec::new();
        s3.read_to_end(&mut resp3).await.unwrap();
        let resp3_str = String::from_utf8_lossy(&resp3);
        assert!(
            resp3_str.contains("x-debug-env:Staging-Canary"),
            "{resp3_str}"
        );
        assert!(!resp3_str.contains("x-client-fingerprint"), "{resp3_str}");

        // Verify TrafficHub recorded exact post-rewrite headers and old_value diffs for request 1 & 2.
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let snap = hub.snapshot();
        assert!(
            snap.http_exchanges.len() >= 2,
            "expected >=2 exchanges: {:?}",
            snap.http_exchanges
        );
        let ex1_summary = snap
            .http_exchanges
            .iter()
            .find(|e| e.path == "/one")
            .expect("exchange /one recorded");
        assert_eq!(ex1_summary.rewrite_count, 6);
        let ex1 = hub.http_exchange(ex1_summary.id).unwrap();
        let rw = ex1.rewrite.as_ref().expect("rewrite summary");
        assert_eq!(rw.matched_rule_name.as_deref(), Some("Debug Rewrite"));
        assert_eq!(rw.request_changes.len(), 3);
        assert_eq!(rw.request_changes[0].op, TrafficRewriteOp::Set);
        assert_eq!(rw.request_changes[0].old_value.as_deref(), Some("prod"));
        assert_eq!(rw.request_changes[2].op, TrafficRewriteOp::Remove);
        assert_eq!(
            rw.request_changes[2].old_value.as_deref(),
            Some("fp-secret")
        );
        assert_eq!(rw.response_changes.len(), 3);
        assert_eq!(
            rw.response_changes[0].old_value.as_deref(),
            Some("https://old.example")
        );
        assert_eq!(
            rw.response_changes[2].old_value.as_deref(),
            Some("default-src 'self'")
        );

        origin_task.await.unwrap();
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn live_mitm_https_http2_rewrites_headers_and_mitm_off_passes_https_untouched() {
        use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };

        let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_params = CertificateParams::default();
        origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let origin_cert = origin_params.self_signed(&origin_key).unwrap();
        let origin_cert_der = origin_cert.der().as_ref().to_vec();
        let origin_key_der = origin_key.serialize_der();

        let mut origin_srv_cfg =
            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(origin_cert_der.clone())],
                    PrivateKeyDer::try_from(origin_key_der).unwrap(),
                )
                .unwrap();
        origin_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_srv_cfg));

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = origin_listener.accept().await.unwrap();
                let tls = origin_acceptor.accept(tcp).await.unwrap();
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let env_val = req
                        .headers()
                        .get("x-h2-env")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("missing")
                        .to_string();
                    let resp = Response::builder()
                        .status(200)
                        .header("x-server-remove", "secret")
                        .body(Full::new(Bytes::from(env_val)))
                        .unwrap();
                    Ok::<_, hyper::Error>(resp)
                });
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
            }
        });

        let rule = MitmRule {
            id: "h2-rw".to_string(),
            name: "H2 Rewrite".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            header_rewrites: vec![
                HeaderRewriteAction {
                    id: "r1".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Set,
                    name: "X-H2-Env".to_string(),
                    value: "Rewritten-H2".to_string(),
                },
                HeaderRewriteAction {
                    id: "r2".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Response,
                    op: HeaderRewriteOp::Set,
                    name: "X-H2-Resp".to_string(),
                    value: "Injected".to_string(),
                },
                HeaderRewriteAction {
                    id: "r3".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Response,
                    op: HeaderRewriteOp::Remove,
                    name: "X-Server-Remove".to_string(),
                    value: String::new(),
                },
            ],
        };

        let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
            mitm_ca,
            MitmConfig {
                enabled: true,
                rules: vec![rule.clone()],
                ..MitmConfig::default()
            },
            "test-token".to_string(),
            vec![origin_cert_der.clone()],
        );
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
            Some(Arc::clone(&mitm_runtime)),
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        // Helper to execute an HTTP/2 request via CONNECT trusting a given root cert.
        let run_h2_over_connect = |proxy_addr: SocketAddr, target_port: u16, root_der: Vec<u8>| async move {
            let mut tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            tcp.write_all(req.as_bytes()).await.unwrap();
            let mut buf = [0u8; 64];
            let n = tcp.read(&mut buf).await.unwrap();
            assert!(
                std::str::from_utf8(&buf[..n])
                    .unwrap()
                    .starts_with("HTTP/1.1 200")
            );

            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(root_der)).unwrap();
            let mut client_cfg =
                ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            client_cfg.alpn_protocols = vec![b"h2".to_vec()];
            let tls = TlsConnector::from(Arc::new(client_cfg))
                .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp)
                .await
                .unwrap();

            let (mut sender, conn) =
                hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .handshake(TokioIo::new(tls))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let h2_req = Request::builder()
                .method("GET")
                .uri(format!("https://127.0.0.1:{target_port}/h2"))
                .header("x-h2-env", "orig")
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = sender.send_request(h2_req).await.unwrap();
            let headers = resp.headers().clone();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (headers, String::from_utf8_lossy(&body).into_owned())
        };

        // 1. With MITM ON -> decrypted with ProxyTap CA, HTTP/2 headers rewritten!
        let (hdr1, body1) =
            run_h2_over_connect(proxy.local_addr(), origin_addr.port(), mitm_ca_der.to_vec()).await;
        assert_eq!(body1, "Rewritten-H2");
        assert_eq!(hdr1.get("x-h2-resp").unwrap(), "Injected");
        assert!(!hdr1.contains_key("x-server-remove"));

        // 2. Turn MITM OFF -> HTTPS passes through untouched (origin cert, untouched headers)!
        mitm_runtime.update_config(MitmConfig {
            enabled: false,
            rules: vec![rule],
            ..MitmConfig::default()
        });
        let (hdr2, body2) =
            run_h2_over_connect(proxy.local_addr(), origin_addr.port(), origin_cert_der).await;
        assert_eq!(body2, "orig");
        assert!(!hdr2.contains_key("x-h2-resp"));
        assert_eq!(hdr2.get("x-server-remove").unwrap(), "secret");

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let snap = hub.snapshot();
        let h2_ex = snap
            .http_exchanges
            .iter()
            .find(|e| e.path == "/h2")
            .expect("HTTP/2 exchange recorded");
        assert_eq!(h2_ex.protocol, "HTTP/2");
        assert_eq!(h2_ex.rewrite_count, 3);

        origin_task.await.unwrap();
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn live_persistent_http2_connection_hot_applies_newly_added_header_rewrites() {
        use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };

        let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_params = CertificateParams::default();
        origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let origin_cert = origin_params.self_signed(&origin_key).unwrap();
        let origin_cert_der = origin_cert.der().as_ref().to_vec();
        let origin_key_der = origin_key.serialize_der();

        let mut origin_srv_cfg =
            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(origin_cert_der.clone())],
                    PrivateKeyDer::try_from(origin_key_der).unwrap(),
                )
                .unwrap();
        origin_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_srv_cfg));

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let tls = origin_acceptor.accept(tcp).await.unwrap();
            let svc = service_fn(|req: Request<Incoming>| async move {
                let os_type = req
                    .headers()
                    .get("x-lgw-os-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("absent");
                let lsc_ver = req
                    .headers()
                    .get("x-lsc-version")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("absent");
                let body = format!("os={os_type};lsc={lsc_ver}");
                Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(body))))
            });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });

        // Start with MITM ON and ZERO header rewrites (just like Lark connecting before rules are added).
        let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
            mitm_ca,
            MitmConfig {
                enabled: true,
                rules: vec![MitmRule {
                    id: "lark".to_string(),
                    name: "Lark".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    hosts: vec!["*".to_string()],
                    action: MitmRuleAction::Decrypt,
                    header_rewrites: Vec::new(),
                }],
                ..MitmConfig::default()
            },
            "test-token".to_string(),
            vec![origin_cert_der.to_vec()],
        );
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
            Some(Arc::clone(&mitm_runtime)),
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        // Open ONE persistent HTTP/2 connection.
        let mut tcp = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tcp.read(&mut buf).await.unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        let mut roots = RootCertStore::empty();
        roots.add(mitm_ca_der).unwrap();
        let mut client_cfg =
            ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let tls = TlsConnector::from(Arc::new(client_cfg))
            .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp)
            .await
            .unwrap();

        let (mut sender, conn) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .handshake(TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Stream #1 BEFORE adding header rewrites: x-lgw-os-type absent, x-lsc-version preserved.
        let r1 = Request::builder()
            .method("POST")
            .uri(format!("https://127.0.0.1:{}/before", origin_addr.port()))
            .header("x-lsc-version", "1.2.3")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp1 = sender.send_request(r1).await.unwrap();
        let body1 = String::from_utf8_lossy(&resp1.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
        assert_eq!(body1, "os=absent;lsc=1.2.3");

        // Hot-update MITM config mid-connection WITHOUT closing the persistent HTTP/2 socket!
        mitm_runtime.update_config(MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "lark".to_string(),
                name: "Lark".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
                header_rewrites: vec![
                    HeaderRewriteAction {
                        id: "del-lsc".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: HeaderRewriteOp::Remove,
                        name: "x-lsc-version".to_string(),
                        value: String::new(),
                    },
                    HeaderRewriteAction {
                        id: "set-os".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: HeaderRewriteOp::Set,
                        name: "x-lgw-os-type".to_string(),
                        value: "0".to_string(),
                    },
                ],
            }],
            ..MitmConfig::default()
        });

        // Stream #2 on the EXACT SAME HTTP/2 connection MUST immediately apply the new rewrites!
        let r2 = Request::builder()
            .method("POST")
            .uri(format!("https://127.0.0.1:{}/after", origin_addr.port()))
            .header("x-lsc-version", "1.2.3")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp2 = sender.send_request(r2).await.unwrap();
        let body2 = String::from_utf8_lossy(&resp2.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
        assert_eq!(body2, "os=0;lsc=absent");

        drop(sender);
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let snap = hub.snapshot();
        let after_ex = snap
            .http_exchanges
            .iter()
            .find(|e| e.path == "/after")
            .expect("/after exchange recorded");
        assert_eq!(after_ex.rewrite_count, 2);

        origin_task.await.unwrap();
        proxy.shutdown().await;
    }

    #[test]
    fn parse_connect_authenticates_upstream_proxy_and_remote_ip_headers() {
        let raw = b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nX-ProxyTap-Token: tok123\r\nX-ProxyTap-App: Safari\r\nX-ProxyTap-Route: upstream\r\nX-ProxyTap-Upstream: 10.0.0.5:8080\r\nX-ProxyTap-Upstream-Auth: Basic dXNlcjpwYXNz\r\nX-ProxyTap-Remote-IP: 93.184.216.34\r\n\r\n";
        let ok = parse_connect_request(raw, "tok123").expect("valid upstream connect");
        assert!(ok.from_transparent);
        assert!(!ok.transparent_direct);
        assert_eq!(ok.remote_ip.as_deref(), Some("93.184.216.34"));
        assert_eq!(
            ok.upstream_proxy,
            Some(UpstreamHttpProxy {
                host: "10.0.0.5".to_string(),
                port: 8080,
                basic_auth: Some("Basic dXNlcjpwYXNz".to_string()),
            })
        );

        // Wrong token must ignore all internal headers.
        let spoofed = parse_connect_request(raw, "wrong").expect("connect still parses");
        assert!(!spoofed.from_transparent);
        assert!(spoofed.upstream_proxy.is_none());
        assert!(spoofed.remote_ip.is_none());

        // Authenticated route=upstream with missing/invalid X-ProxyTap-Upstream fails closed.
        let bad = b"CONNECT api.example.com:443 HTTP/1.1\r\nX-ProxyTap-Token: tok123\r\nX-ProxyTap-Route: upstream\r\n\r\n";
        assert!(parse_connect_request(bad, "tok123").is_none());
    }

    #[test]
    fn interleave_ipv4_ipv6_balances_and_deduplicates_candidates() {
        let addrs: Vec<SocketAddr> = vec![
            "1.1.1.1:443".parse().unwrap(),
            "1.1.1.2:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            "[2606:4700::1]:443".parse().unwrap(),
            "[2606:4700::2]:443".parse().unwrap(),
        ];
        let interleaved = interleave_ipv4_ipv6(addrs);
        assert_eq!(
            interleaved,
            vec![
                "1.1.1.1:443".parse::<SocketAddr>().unwrap(),
                "[2606:4700::1]:443".parse::<SocketAddr>().unwrap(),
                "1.1.1.2:443".parse::<SocketAddr>().unwrap(),
                "[2606:4700::2]:443".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn transparent_third_party_upstream_chaining_applies_local_rewrite_first_and_blocks_self_loop()
     {
        use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

        // 1. Origin HTTP/1.1 server that echoes received headers.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut tcp, _) = origin_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = tcp.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                req_text.len(),
                req_text
            );
            tcp.write_all(resp.as_bytes()).await.unwrap();
        });

        // 2. Mock third-party HTTP CONNECT proxy requiring Basic auth.
        let upstream_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_proxy_addr = upstream_proxy_listener.local_addr().unwrap();
        let upstream_proxy_task = tokio::spawn(async move {
            let (mut client, _) = upstream_proxy_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = client.read(&mut buf).await.unwrap();
            let connect_req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(
                connect_req.starts_with(&format!(
                    "CONNECT 127.0.0.1:{} HTTP/1.1",
                    origin_addr.port()
                )),
                "unexpected upstream CONNECT: {connect_req}"
            );
            assert!(
                connect_req.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"),
                "missing upstream auth: {connect_req}"
            );
            let mut target = TcpStream::connect(origin_addr).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
        });

        // 3. Local ProxyTap MITM proxy with a Header Rewrite rule matching remote_ip `10.99.0.0/16`.
        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let mitm_runtime = MitmRuntime::new(
            mitm_ca,
            MitmConfig {
                enabled: false,
                rules: vec![MitmRule {
                    id: "r-ip".to_string(),
                    name: "Corp CIDR".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    hosts: vec!["10.99.0.0/16".to_string()],
                    action: MitmRuleAction::Decrypt,
                    header_rewrites: vec![HeaderRewriteAction {
                        id: "add-tag".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: HeaderRewriteOp::Set,
                        name: "X-ProxyTap-Chained".to_string(),
                        value: "applied-first".to_string(),
                    }],
                }],
                ..MitmConfig::default()
            },
            "chain-secret".to_string(),
        );
        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1, // Deliberately unreachable SS endpoint — must route via third-party proxy!
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            tokio_util::sync::CancellationToken::new(),
            Some(mitm_runtime),
        )
        .await
        .expect("start proxy");

        // Self-loop guard: upstream pointing back to local_http_port must return 403.
        let mut loop_tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let loop_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nX-ProxyTap-Token: chain-secret\r\nX-ProxyTap-Route: upstream\r\nX-ProxyTap-Upstream: 127.0.0.1:{}\r\n\r\n",
            origin_addr.port(),
            proxy.local_addr().port()
        );
        loop_tcp.write_all(loop_req.as_bytes()).await.unwrap();
        let mut loop_resp = [0u8; 128];
        let ln = loop_tcp.read(&mut loop_resp).await.unwrap();
        assert!(
            std::str::from_utf8(&loop_resp[..ln])
                .unwrap()
                .starts_with("HTTP/1.1 403"),
            "self-loop upstream must return 403"
        );

        // Real transparent third-party chain: local rewrite applies first (matching X-ProxyTap-Remote-IP),
        // then tunnels to mock third-party proxy, which connects to origin.
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-ProxyTap-Token: chain-secret\r\nX-ProxyTap-Route: upstream\r\nX-ProxyTap-Upstream: 127.0.0.1:{}\r\nX-ProxyTap-Upstream-Auth: Basic dXNlcjpwYXNz\r\nX-ProxyTap-Remote-IP: 10.99.1.42\r\n\r\n",
            origin_addr.port(),
            origin_addr.port(),
            upstream_proxy_addr.port()
        );
        tcp.write_all(connect_req.as_bytes()).await.unwrap();
        let mut hdr_buf = [0u8; 128];
        let hn = tcp.read(&mut hdr_buf).await.unwrap();
        assert!(
            std::str::from_utf8(&hdr_buf[..hn])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        tcp.write_all(b"GET /hello HTTP/1.1\r\nHost: internal.corp\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut echoed = Vec::new();
        tcp.read_to_end(&mut echoed).await.unwrap();
        let echoed_str = String::from_utf8_lossy(&echoed);
        assert!(
            echoed_str
                .to_ascii_lowercase()
                .contains("x-proxytap-chained: applied-first"),
            "third-party chained tunnel must apply local rewrite first: {echoed_str}"
        );

        origin_task.await.unwrap();
        upstream_proxy_task.await.unwrap();
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn ip_connect_rechecks_client_hello_sni_and_bypasses_mitm_when_sni_rule_is_bypass() {
        let dir = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let _ = mitm_ca.ensure_ca().expect("ensure MITM CA");

        // Origin HTTPS server with its own self-signed cert for `bypass.example.com`.
        let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_params = CertificateParams::default();
        origin_params.subject_alt_names = vec![SanType::DnsName(
            "bypass.example.com".to_string().try_into().unwrap(),
        )];
        let origin_cert = origin_params.self_signed(&origin_key).unwrap();
        let origin_cert_der = origin_cert.der().as_ref().to_vec();
        let origin_key_der = origin_key.serialize_der();

        let provider = Arc::new(ring::default_provider());
        let origin_tls_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(origin_cert_der.clone())],
                PrivateKeyDer::try_from(origin_key_der).unwrap(),
            )
            .unwrap();
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let mut tls = origin_acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 32];
            let n = tls.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"BYPASS-OK");
            tls.write_all(b"RAW-ORIGIN").await.unwrap();
            let _ = tls.shutdown().await;
        });

        // Rule 1: Bypass `bypass.example.com`; Rule 2: Decrypt `*`.
        // Client sends `CONNECT 127.0.0.1:<port>` (IP authority -> matches `*` pre-peek),
        // then sends TLS ClientHello with SNI `bypass.example.com` -> MUST bypass MITM!
        let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
            mitm_ca,
            MitmConfig {
                enabled: true,
                rules: vec![
                    MitmRule {
                        id: "bypass-sni".to_string(),
                        name: "Bypass SNI".to_string(),
                        enabled: true,
                        apps: Vec::new(),
                        hosts: vec!["bypass.example.com".to_string()],
                        action: MitmRuleAction::Bypass,
                        header_rewrites: Vec::new(),
                    },
                    MitmRule {
                        id: "decrypt-all".to_string(),
                        name: "All".to_string(),
                        enabled: true,
                        apps: Vec::new(),
                        hosts: vec!["*".to_string()],
                        action: MitmRuleAction::Decrypt,
                        header_rewrites: Vec::new(),
                    },
                ],
                ..MitmConfig::default()
            },
            "tok".to_string(),
            vec![origin_cert_der.clone()],
        );
        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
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
        )
        .await
        .expect("start proxy");

        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut hdr = [0u8; 64];
        let n = tcp.read(&mut hdr).await.unwrap();
        assert!(
            std::str::from_utf8(&hdr[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        // Client trusts ONLY the origin cert (NOT the MITM CA!). If MITM fails to bypass on SNI,
        // the TLS handshake will fail certificate verification.
        let mut origin_only_roots = RootCertStore::empty();
        origin_only_roots
            .add(CertificateDer::from(origin_cert_der))
            .unwrap();
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(origin_only_roots)
            .with_no_client_auth();
        let mut tls = TlsConnector::from(Arc::new(client_cfg))
            .connect(
                ServerName::try_from("bypass.example.com".to_string()).unwrap(),
                tcp,
            )
            .await
            .expect("SNI bypass must pass through origin cert untouched");
        tls.write_all(b"BYPASS-OK").await.unwrap();
        let mut reply = [0u8; 32];
        let rn = tls.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..rn], b"RAW-ORIGIN");

        origin_task.await.unwrap();
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn websocket_upgrade_tracks_frames_while_open_and_closes_silent_upstream_on_shutdown() {
        use proxytap_traffic::{TrafficConfig, TrafficHub};

        let tmp = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
        let mitm_runtime = MitmRuntime::new(mitm_ca, MitmConfig::default(), "tok".to_string());

        for record_enabled in [true, false] {
            let hub = TrafficHub::new(TrafficConfig::default());
            hub.set_recording(record_enabled);

            let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ws_addr = ws_listener.local_addr().unwrap();
            let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
            let upstream_task = tokio::spawn(async move {
                let (mut sock, _) = ws_listener.accept().await.unwrap();
                let mut req = vec![0u8; 2048];
                let mut total = 0usize;
                while total < req.len() {
                    let n = sock.read(&mut req[total..]).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let resp = concat!(
                    "HTTP/1.1 101 Switching Protocols\r\n",
                    "Upgrade: websocket\r\n",
                    "Connection: Upgrade\r\n",
                    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
                    "\r\n",
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                // Send an unmasked server WebSocket Text frame carrying "hi":
                // FIN=1 opcode=1 (0x81), len=2 (0x02), "hi".
                sock.write_all(&[0x81, 0x02, b'h', b'i']).await.unwrap();
                let _ = sock.flush().await;
                // Stay silent and wait for proxy shutdown to close the upstream socket.
                let mut drain = [0u8; 64];
                loop {
                    match sock.read(&mut drain).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = eof_tx.send(());
            });

            let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
                "127.0.0.1",
                0,
                &crate::shadowsocks::EndpointConfig {
                    host: "127.0.0.1".to_string(),
                    port: 1,
                    cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                    password: "test-password".to_string(),
                },
                CancellationToken::new(),
                Some(Arc::clone(&mitm_runtime)),
                hub.reporter(),
            )
            .await
            .expect("start proxy");

            let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{}/ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                ws_addr.port(),
                ws_addr.port()
            );
            client.write_all(req.as_bytes()).await.unwrap();

            // Read 101 response + the 4-byte WebSocket text frame "hi".
            let mut got = Vec::new();
            let mut buf = [0u8; 512];
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let n = client.read(&mut buf).await.unwrap();
                    assert!(n > 0, "client unexpectedly hit EOF before WS frame");
                    got.extend_from_slice(&buf[..n]);
                    if let Some(hdr_end) = got.windows(4).position(|w| w == b"\r\n\r\n")
                        && got.len() >= hdr_end + 4 + 4
                    {
                        break;
                    }
                }
            })
            .await
            .expect("client must receive 101 + WS frame");

            let hdr_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            assert!(
                std::str::from_utf8(&got[..hdr_end])
                    .unwrap()
                    .starts_with("HTTP/1.1 101")
            );
            assert_eq!(&got[hdr_end + 4..hdr_end + 8], &[0x81, 0x02, b'h', b'i']);

            if record_enabled {
                // F02: While WS is still open, connection and exchange MUST remain active and
                // capture the inbound "hi" frame.
                let mut found_frame = false;
                for _ in 0..30 {
                    let snap = hub.snapshot();
                    if snap.active_tcp_connections == 1
                        && let Some(ex_sum) = snap.http_exchanges.first()
                        && ex_sum.active
                        && let Some(ex) = hub.http_exchange(ex_sum.id)
                        && ex
                            .ws_frames
                            .iter()
                            .any(|f| f.payload_text.as_deref() == Some("hi"))
                    {
                        found_frame = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                assert!(
                    found_frame,
                    "active WebSocket must stay open and record post-101 frames (snap={:?})",
                    hub.snapshot()
                );
            }

            // F01: Shutting down the proxy MUST abort the upgraded WS bridge immediately and close
            // the silent upstream socket (both with recording ON and recording OFF).
            proxy.shutdown().await;
            tokio::time::timeout(Duration::from_millis(500), eof_rx)
                .await
                .expect("silent WebSocket upstream must receive EOF promptly on proxy shutdown")
                .expect("eof channel");
            let _ = upstream_task.await;
            drop(client);
        }
    }

    #[tokio::test]
    async fn direct_http_mid_body_pause_prevents_stitched_body_and_marks_incomplete() {
        use proxytap_traffic::{TrafficConfig, TrafficHub};

        let tmp = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
        let mitm_runtime = MitmRuntime::new(mitm_ca, MitmConfig::default(), "tok".to_string());
        let hub = TrafficHub::new(TrafficConfig::default());
        hub.set_recording(true);

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let (send_bb_tx, send_bb_rx) = tokio::sync::oneshot::channel::<()>();
        let (bb_sent_tx, bb_sent_rx) = tokio::sync::oneshot::channel::<()>();
        let (send_cc_tx, send_cc_rx) = tokio::sync::oneshot::channel::<()>();

        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await.unwrap();
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\naa\r\n",
            )
            .await
            .unwrap();
            let _ = sock.flush().await;
            let _ = send_bb_rx.await;
            sock.write_all(b"2\r\nbb\r\n").await.unwrap();
            let _ = sock.flush().await;
            let _ = bb_sent_tx.send(());
            let _ = send_cc_rx.await;
            sock.write_all(b"2\r\ncc\r\n0\r\n\r\n").await.unwrap();
            let _ = sock.flush().await;
            let _ = sock.shutdown().await;
        });

        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            CancellationToken::new(),
            Some(mitm_runtime),
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        // Wait until the client receives chunk "aa" and TrafficHub has recorded it.
        let mut wire = Vec::new();
        let mut buf = [0u8; 256];
        tokio::time::timeout(Duration::from_secs(3), async {
            while !wire.windows(2).any(|w| w == b"aa") {
                let n = client.read(&mut buf).await.unwrap();
                assert!(n > 0);
                wire.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("receive aa");

        // Pause recording, emit "bb", read it on client, then resume recording and emit "cc".
        hub.set_recording(false);
        let _ = send_bb_tx.send(());
        let _ = bb_sent_rx.await;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !wire.windows(2).any(|w| w == b"bb") {
                let n = client.read(&mut buf).await.unwrap();
                assert!(n > 0);
                wire.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("receive bb");

        hub.set_recording(true);
        let _ = send_cc_tx.send(());
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut wire))
            .await
            .expect("receive cc + EOF")
            .unwrap();

        // Client wire stream must have received all three chunks untouched.
        let wire_str = String::from_utf8_lossy(&wire);
        assert!(wire_str.contains("aa") && wire_str.contains("bb") && wire_str.contains("cc"));

        // TrafficHub MUST NOT stitch "aacc"; it must retain only "aa" and mark incomplete/truncated.
        let mut finished_ex = None;
        for _ in 0..40 {
            let snap = hub.snapshot();
            if let Some(sum) = snap.http_exchanges.first()
                && !sum.active
            {
                finished_ex = hub.http_exchange(sum.id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let ex = finished_ex.expect("recorded exchange must finish");
        assert_eq!(
            ex.response_body, b"aa",
            "mid-body pause must not stitch 'cc' after skipped 'bb'"
        );
        assert!(
            ex.incomplete,
            "mid-body pause must mark exchange incomplete"
        );
        assert!(
            ex.response_body_truncated,
            "mid-body pause must mark response_body_truncated"
        );

        let _ = origin_task.await;
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn plain_http_absolute_form_normalizes_conflicting_host_header() {
        let tmp = tempfile::tempdir().unwrap();
        let mitm_ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
        let mitm_runtime = MitmRuntime::new(mitm_ca, MitmConfig::default(), "tok".to_string());

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let (seen_host_tx, seen_host_rx) = tokio::sync::oneshot::channel::<String>();

        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let n = sock.read(&mut req).await.unwrap();
            let req_text = String::from_utf8_lossy(&req[..n]).to_string();
            let host_line = req_text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                .unwrap_or("")
                .to_string();
            let _ = seen_host_tx.send(host_line);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });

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
            Some(mitm_runtime),
        )
        .await
        .expect("start proxy");

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/norm HTTP/1.1\r\nHost: wrong.example\r\nConnection: close\r\n\r\n",
            origin_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
            .await
            .expect("response")
            .unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));

        let seen_host = seen_host_rx.await.unwrap();
        assert_eq!(
            seen_host.to_ascii_lowercase(),
            format!("host: 127.0.0.1:{}", origin_addr.port()),
            "absolute-form URI authority must override conflicting Host header"
        );

        let _ = origin_task.await;
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn connect_blocks_oversized_non_utf8_and_unspecified_self_loops() {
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
            None,
        )
        .await
        .expect("start proxy");
        let port = proxy.local_addr().port();

        // 1. Oversized (>8 KiB) CONNECT to self must return 431, NEVER fall back to conn_handler.
        {
            let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
            let padding = "x".repeat(9000);
            let req = format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: {padding}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = vec![0u8; 512];
            let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut resp))
                .await
                .unwrap()
                .unwrap();
            resp.truncate(n);
            assert!(
                String::from_utf8_lossy(&resp).contains("431"),
                "oversized CONNECT must return 431, got: {}",
                String::from_utf8_lossy(&resp)
            );
        }

        // 2. Non-UTF-8 unrelated header on CONNECT to self must still parse and return 403.
        {
            let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
            let mut req = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nX-Raw: ").into_bytes();
            req.extend_from_slice(&[0xff, 0xfe]);
            req.extend_from_slice(b"\r\n\r\n");
            client.write_all(&req).await.unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert!(
                String::from_utf8_lossy(&resp).contains("403"),
                "non-UTF-8 CONNECT to self must return 403, got: {}",
                String::from_utf8_lossy(&resp)
            );
        }

        // 3. 0.0.0.0 / [::] / [::ffff:127.0.0.1] self-loop targets must return 403.
        for authority in [
            format!("0.0.0.0:{port}"),
            format!("[::]:{port}"),
            format!("[::ffff:127.0.0.1]:{port}"),
        ] {
            let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
            let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert!(
                String::from_utf8_lossy(&resp).contains("403"),
                "CONNECT {authority} must return 403, got: {}",
                String::from_utf8_lossy(&resp)
            );
        }

        let local_addr = proxy.local_addr();
        assert!(is_self_proxy_socket(
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port),
            local_addr
        ));
        assert!(is_self_proxy_socket(
            SocketAddr::new(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()), port),
            local_addr
        ));

        // Wildcard listener (`0.0.0.0:port`) must also block dialing back to local LAN interface IPs.
        let lan_ip: IpAddr = "192.168.1.42".parse().unwrap();
        let wildcard_listen = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port);
        assert!(is_self_proxy_socket_with_ifaces(
            SocketAddr::new(lan_ip, port),
            wildcard_listen,
            &[lan_ip]
        ));
        assert!(!is_self_proxy_socket_with_ifaces(
            SocketAddr::new(lan_ip, port + 1),
            wildcard_listen,
            &[lan_ip]
        ));
        // Specific LAN listener must block dialing itself on the same port.
        assert!(is_self_proxy_socket(
            SocketAddr::new(lan_ip, port),
            SocketAddr::new(lan_ip, port)
        ));

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn read_tls_client_hello_reassembles_multi_record_sni_losslessly() {
        // Build a valid TLS ClientHello with SNI "bypass.example.com" and split across 3 records.
        let sni = b"bypass.example.com";
        let mut exts = Vec::new();
        let entry_len = 1 + 2 + sni.len();
        let list_len = entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0x42; 32]);
        ch.push(0);
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&0x1301u16.to_be_bytes());
        ch.push(1);
        ch.push(0);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let len = ch.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&ch);

        let mut wire = Vec::new();
        for chunk in [&hs[..3], &hs[3..38], &hs[38..]] {
            wire.extend_from_slice(&[0x16, 0x03, 0x01]);
            wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            wire.extend_from_slice(chunk);
        }
        // Trailing bytes after ClientHello must NOT be consumed.
        let mut stream_data = wire.clone();
        stream_data.extend_from_slice(b"NEXT");

        let mut cursor = std::io::Cursor::new(stream_data);
        let captured = read_tls_client_hello_record(&mut cursor).await.unwrap();
        assert_eq!(captured, wire, "must preserve exact raw records for replay");
        assert_eq!(cursor.position() as usize, wire.len());
        let parsed = parse_tls_client_hello(&captured).expect("multi-record ClientHello SNI");
        assert_eq!(parsed.sni.as_deref(), Some("bypass.example.com"));
    }

    #[tokio::test]
    async fn keepalive_cross_target_plain_http_records_exact_per_upstream_endpoints() {
        let origin_v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_v4 = origin_v4.local_addr().unwrap().port();
        let origin_v6 = TcpListener::bind("[::1]:0").await.unwrap();
        let port_v6 = origin_v6.local_addr().unwrap().port();

        let t_v4 = tokio::spawn(async move {
            let (mut sock, _) = origin_v4.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });
        let t_v6 = tokio::spawn(async move {
            let (mut sock, _) = origin_v6.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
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
            CancellationToken::new(),
            None,
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        // Send TWO requests to TWO different (IP, port) origins over ONE HTTP/1.1 keep-alive socket.
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req1 = format!(
            "GET http://127.0.0.1:{port_v4}/one HTTP/1.1\r\nHost: 127.0.0.1:{port_v4}\r\nConnection: keep-alive\r\n\r\n"
        );
        client.write_all(req1.as_bytes()).await.unwrap();
        let mut r1 = vec![0u8; 512];
        let n1 = tokio::time::timeout(Duration::from_secs(3), client.read(&mut r1))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&r1[..n1]).contains("204 No Content"));

        let req2 = format!(
            "GET http://[::1]:{port_v6}/two HTTP/1.1\r\nHost: [::1]:{port_v6}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req2.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut r2))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&r2).contains("204 No Content"));

        let _ = tokio::join!(t_v4, t_v6);

        let mut ok = false;
        for _ in 0..40 {
            let snap = hub.snapshot();
            if snap.tcp_groups.len() == 2 && snap.http_exchanges.len() == 2 {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let snap = hub.snapshot();
        assert!(
            ok,
            "expected 2 distinct TCP groups & 2 HTTP exchanges, got {snap:?}"
        );
        let endpoints: Vec<(String, u16)> = snap
            .tcp_groups
            .iter()
            .map(|g| (g.group_addr.clone(), g.dest_port))
            .collect();
        assert!(
            endpoints.contains(&("127.0.0.1".to_string(), port_v4)),
            "missing real IPv4 endpoint in {endpoints:?}"
        );
        assert!(
            endpoints.contains(&("::1".to_string(), port_v6)),
            "missing real IPv6 endpoint in {endpoints:?}"
        );
        assert!(
            !endpoints.contains(&("::1".to_string(), port_v4)),
            "must never synthesize phantom (::1, port_v4) endpoint: {endpoints:?}"
        );

        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn plain_http_absolute_form_strips_userinfo_from_upstream_host_header() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();

        let captured_req = Arc::new(Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured_req);
        let origin_task = tokio::spawn(async move {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            *captured_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        });

        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            CancellationToken::new(),
            None,
            TrafficReporter::noop(),
        )
        .await
        .expect("start proxy");

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let raw_req = format!(
            "GET http://secret_user:secret_pass@127.0.0.1:{origin_port}/check HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let _ = origin_task.await;
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));

        let upstream_req = captured_req.lock().unwrap().clone();
        assert!(
            !upstream_req.contains("secret_user") && !upstream_req.contains("secret_pass"),
            "userinfo must NEVER leak into upstream Host header: {upstream_req}"
        );
        assert!(
            upstream_req
                .to_ascii_lowercase()
                .contains(&format!("host: 127.0.0.1:{origin_port}\r\n")),
            "upstream Host must be clean host:port: {upstream_req}"
        );
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn mitm_https_websocket_upgrade_relays_frames_and_records_websocket_kind() {
        use tokio_rustls::TlsAcceptor;

        // 1. Set up upstream TLS WebSocket server speaking HTTP/1.1 + 101 Switching Protocols.
        let origin_ca = rcgen::generate_simple_self_signed(vec!["ws.test.local".to_string()])
            .expect("generate origin cert");
        let origin_cert_der = origin_ca.cert.der().as_ref().to_vec();
        let origin_key_der = origin_ca.signing_key.serialize_der();

        let provider = Arc::new(ring::default_provider());
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::try_from(origin_key_der).unwrap())
            .unwrap();
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(origin_cert_der.clone())],
            signing_key,
        ));
        let mut origin_tls_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(certified)));
        origin_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while find_header_end(&req_buf).is_none() {
                let n = tls.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            assert!(
                req_text.to_ascii_lowercase().contains("upgrade: websocket"),
                "upstream must receive Upgrade: websocket: {req_text}"
            );
            tls.write_all(
                concat!(
                    "HTTP/1.1 101 Switching Protocols\r\n",
                    "Upgrade: websocket\r\n",
                    "Connection: Upgrade\r\n",
                    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
                    "\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // Send unmasked server WebSocket Text frame "ok" (0x81, 0x02, 'o', 'k').
            tls.write_all(&[0x81, 0x02, b'o', b'k']).await.unwrap();
            tls.flush().await.unwrap();
            // Wait for client's masked Text frame "yo" (8 bytes: 0x81 0x82 + 4-byte mask + 2 payload).
            let mut c_frame = [0u8; 8];
            let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut c_frame))
                .await
                .expect("upstream must receive client WS frame")
                .unwrap();
            assert_eq!(n, 8);
            let _ = tls.shutdown().await;
        });

        // 2. Start local ProxyTap MITM proxy trusting `origin_cert_der` upstream.
        let ca_dir = tempfile::tempdir().unwrap();
        let ca_mgr = Arc::new(MitmCaManager::new(ca_dir.path().to_path_buf()));
        let ca_info = ca_mgr.ensure_ca().unwrap();
        let mitm_cfg = MitmConfig {
            enabled: true,
            ..MitmConfig::default()
        };
        let mitm_rt = MitmRuntime::with_extra_upstream_roots(
            Arc::clone(&ca_mgr),
            mitm_cfg,
            "tok".to_string(),
            vec![origin_cert_der.to_vec()],
        );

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
            CancellationToken::new(),
            Some(mitm_rt),
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        // 3. Connect client via CONNECT 127.0.0.1:origin_port, TLS SNI = ws.test.local, ALPN http/1.1.
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        );
        tcp.write_all(connect_req.as_bytes()).await.unwrap();
        let mut connect_resp = [0u8; 256];
        let cn = tcp.read(&mut connect_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&connect_resp[..cn]).contains("200"));

        let mut client_roots = RootCertStore::empty();
        let ca_pem = std::fs::read(&ca_info.cert_path).unwrap();
        let ca_der = rustls_pki_types::pem::PemObject::from_pem_slice(&ca_pem).unwrap();
        client_roots.add(ca_der).unwrap();
        let mut client_tls_cfg =
            ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(client_roots)
                .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_tls_cfg));
        let mut tls_client = connector
            .connect(
                ServerName::try_from("ws.test.local".to_string()).unwrap(),
                tcp,
            )
            .await
            .expect("client TLS handshake with MITM cert");

        tls_client
            .write_all(
                concat!(
                    "GET /ws HTTP/1.1\r\n",
                    "Host: ws.test.local\r\n",
                    "Upgrade: websocket\r\n",
                    "Connection: Upgrade\r\n",
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                    "Sec-WebSocket-Version: 13\r\n",
                    "\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        tls_client.flush().await.unwrap();

        let mut resp_buf = Vec::new();
        let mut tmp = [0u8; 512];
        let mut got_ws_payload = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(Duration::from_secs(2), tls_client.read(&mut tmp))
                .await
                .expect("client must receive 101 + WS frame")
                .unwrap();
            if n == 0 {
                break;
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(end) = find_header_end(&resp_buf)
                && resp_buf[end..].starts_with(&[0x81, 0x02, b'o', b'k'])
            {
                got_ws_payload = true;
                break;
            }
        }
        assert!(
            got_ws_payload,
            "client must receive 101 + server WS frame through HTTPS MITM (buf={:?})",
            String::from_utf8_lossy(&resp_buf)
        );

        // Send masked client Text frame "yo" (mask=[1,2,3,4], 'y'^1=0x78, 'o'^2=0x6d).
        tls_client
            .write_all(&[0x81, 0x82, 1, 2, 3, 4, b'y' ^ 1, b'o' ^ 2])
            .await
            .unwrap();
        tls_client.flush().await.unwrap();
        let _ = origin_task.await;
        let _ = tls_client.shutdown().await;

        let mut saw_ws = false;
        for _ in 0..40 {
            let snap = hub.snapshot();
            if let Some(ex) = snap
                .http_exchanges
                .iter()
                .find(|e| e.kind == proxytap_traffic::HttpKind::WebSocket)
                && let Some(detail) = hub.http_exchange(ex.id)
                && detail.ws_frames.len() >= 2
            {
                saw_ws = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            saw_ws,
            "HTTPS MITM WebSocket must appear in HTTP view with HttpKind::WebSocket and frames (snap={:?})",
            hub.snapshot().http_exchanges
        );
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn mitm_downstream_tls_cert_rejection_is_recorded_in_tcp_and_http_views() {
        use rustls::crypto::ring;
        use rustls::server::ServerConfig;
        use tokio_rustls::TlsAcceptor;

        // 1. Origin TLS server for `reject.test.local`.
        let origin_cert = rcgen::generate_simple_self_signed(vec![
            "reject.test.local".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let origin_cert_der = origin_cert.cert.der().clone();
        let origin_key_der =
            rustls_pki_types::PrivateKeyDer::try_from(origin_cert.signing_key.serialize_der())
                .unwrap();
        let mut origin_tls_cfg =
            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![origin_cert_der.clone()], origin_key_der)
                .unwrap();
        origin_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            let (sock, _) = origin_listener.accept().await.unwrap();
            let _ = origin_acceptor.accept(sock).await;
        });

        // 2. Local ProxyTap MITM proxy trusting `origin_cert_der` upstream.
        let ca_dir = tempfile::tempdir().unwrap();
        let ca_mgr = Arc::new(MitmCaManager::new(ca_dir.path().to_path_buf()));
        let _ca_info = ca_mgr.ensure_ca().unwrap();
        let mitm_cfg = MitmConfig {
            enabled: true,
            ..MitmConfig::default()
        };
        let mitm_rt = MitmRuntime::with_extra_upstream_roots(
            Arc::clone(&ca_mgr),
            mitm_cfg,
            "tok".to_string(),
            vec![origin_cert_der.to_vec()],
        );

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
            CancellationToken::new(),
            Some(mitm_rt),
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        // 3. Client connects WITHOUT trusting ProxyTap's Root CA (empty root store -> rejects cert).
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        );
        tcp.write_all(connect_req.as_bytes()).await.unwrap();
        let mut connect_resp = [0u8; 256];
        let cn = tcp.read(&mut connect_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&connect_resp[..cn]).starts_with("HTTP/1.1 200"));

        let empty_roots = rustls::RootCertStore::empty();
        let mut client_tls_cfg =
            ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(empty_roots)
                .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_tls_cfg));
        let handshake_err = connector
            .connect(
                ServerName::try_from("reject.test.local".to_string()).unwrap(),
                tcp,
            )
            .await
            .expect_err("untrusted MITM CA must fail client TLS handshake");
        let _ = handshake_err;
        let _ = origin_task.await;

        // 4. Verify BOTH TCP view (group error_count + conn.error) AND HTTP view (failed `TLS`
        // exchange with `has_error() == true` and non-empty `error`) record the rejection!
        let mut recorded_both = false;
        for _ in 0..50 {
            let snap = hub.snapshot();
            let tcp_has_err = snap.tcp_groups.iter().any(|g| {
                g.error_count >= 1
                    && g.connections.iter().any(|c| {
                        c.error
                            .as_deref()
                            .is_some_and(|e| e.contains("downstream TLS handshake failed"))
                    })
            });
            let http_has_err = snap.http_exchanges.iter().any(|e| {
                e.method == "TLS"
                    && e.host == "reject.test.local"
                    && e.has_error()
                    && e.error
                        .as_deref()
                        .is_some_and(|m| m.contains("downstream TLS handshake failed"))
            });
            if tcp_has_err && http_has_err {
                recorded_both = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let final_snap = hub.snapshot();
        assert!(
            recorded_both,
            "downstream TLS cert rejection must be visible in BOTH TCP and HTTP views (tcp={:?}, http={:?})",
            final_snap.tcp_groups, final_snap.http_exchanges
        );
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn non_connect_https_absolute_uri_is_rejected_without_dialing_upstream() {
        use std::sync::atomic::AtomicUsize;

        let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_port = probe_listener.local_addr().unwrap().port();
        let dial_count = Arc::new(AtomicUsize::new(0));
        let dial_srv = Arc::clone(&dial_count);
        let probe_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = probe_listener.accept().await {
                dial_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
            }
        });

        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            CancellationToken::new(),
            None,
            TrafficReporter::noop(),
        )
        .await
        .expect("start proxy");

        // 1. Absolute-form `https://` over plain HTTP proxy MUST be rejected before any dial!
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "GET https://127.0.0.1:{probe_port}/secret HTTP/1.1\r\nHost: 127.0.0.1:{probe_port}\r\nAuthorization: Bearer topsecret\r\nConnection: close\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tcp.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 501"),
            "expected 501 Not Implemented for non-CONNECT https://, got: {resp_str}"
        );
        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            0,
            "non-CONNECT https:// must NEVER open a TCP connection to upstream"
        );

        // 2. Normal `http://` absolute-form still works cleanly.
        let mut tcp2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req2 = format!(
            "GET http://127.0.0.1:{probe_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{probe_port}\r\nConnection: close\r\n\r\n"
        );
        tcp2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        tcp2.read_to_end(&mut resp2).await.unwrap();
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200"));
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);

        let _ = probe_task.await;
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn platform_upstream_verifier_rejects_untrusted_self_signed_and_accepts_extra_root() {
        let dir = tempfile::tempdir().unwrap();
        let ca_mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = ca_mgr.ensure_ca().expect("ensure MITM CA");
        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };

        let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_params = CertificateParams::default();
        origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let origin_cert = origin_params.self_signed(&origin_key).unwrap();
        let origin_cert_der = origin_cert.der().as_ref().to_vec();
        let origin_key_der = origin_key.serialize_der();

        let origin_srv_cfg =
            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(origin_cert_der.clone())],
                    PrivateKeyDer::try_from(origin_key_der).unwrap(),
                )
                .unwrap();
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_srv_cfg));
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((tcp, _)) = origin_listener.accept().await {
                    let acc = origin_acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(tls) = acc.accept(tcp).await {
                            let svc = service_fn(|_req: Request<Incoming>| async move {
                                Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                    Bytes::from("verified-upstream"),
                                )))
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(tls), svc)
                                .await;
                        }
                    });
                }
            }
        });

        let mitm_cfg = MitmConfig {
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

        // 1. Default platform verifier (`MitmRuntime::new`) MUST reject untrusted self-signed origin.
        let default_rt = MitmRuntime::new(Arc::clone(&ca_mgr), mitm_cfg.clone(), "tok".to_string());
        let proxy_default = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            CancellationToken::new(),
            Some(default_rt),
            TrafficReporter::noop(),
        )
        .await
        .expect("start proxy default");

        let mut tcp1 = TcpStream::connect(proxy_default.local_addr())
            .await
            .unwrap();
        tcp1.write_all(
            format!(
                "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf1 = [0u8; 64];
        let n1 = tcp1.read(&mut buf1).await.unwrap();
        assert!(String::from_utf8_lossy(&buf1[..n1]).starts_with("HTTP/1.1 200"));

        let mut client_roots = RootCertStore::empty();
        client_roots.add(mitm_ca_der.clone()).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(client_roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        assert!(
            connector
                .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp1)
                .await
                .is_err(),
            "platform verifier must reject untrusted self-signed upstream certificate"
        );
        proxy_default.shutdown().await;

        // 2. With explicit extra root anchor, platform verifier accepts the same upstream cert.
        let extra_rt = MitmRuntime::with_extra_upstream_roots(
            ca_mgr,
            mitm_cfg,
            "tok".to_string(),
            vec![origin_cert_der],
        );
        let proxy_extra = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            CancellationToken::new(),
            Some(extra_rt),
            TrafficReporter::noop(),
        )
        .await
        .expect("start proxy extra");

        let mut tcp2 = TcpStream::connect(proxy_extra.local_addr()).await.unwrap();
        tcp2.write_all(
            format!(
                "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf2 = [0u8; 64];
        let n2 = tcp2.read(&mut buf2).await.unwrap();
        assert!(String::from_utf8_lossy(&buf2[..n2]).starts_with("HTTP/1.1 200"));
        let mut tls2 = connector
            .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp2)
            .await
            .expect("explicit extra root must verify upstream");
        tls2.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out2 = Vec::new();
        tls2.read_to_end(&mut out2).await.unwrap();
        assert!(String::from_utf8_lossy(&out2).contains("verified-upstream"));

        proxy_extra.shutdown().await;
        let _ = origin_task.await;
    }

    #[tokio::test]
    async fn transparent_direct_dials_original_remote_ip_while_preserving_logical_host() {
        use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

        let dir = tempfile::tempdir().unwrap();
        let ca_mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = ca_mgr.ensure_ca().expect("ensure MITM CA");
        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };

        // Origin server on 127.0.0.1 whose cert is valid ONLY for the unresolvable logical
        // hostname `split-dns.proxytap.invalid`. If ProxyTap tried to re-resolve that hostname
        // via DNS instead of dialing `X-ProxyTap-Remote-IP: 127.0.0.1`, connecting would fail!
        let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_params = CertificateParams::default();
        origin_params.subject_alt_names = vec![SanType::DnsName(
            "split-dns.proxytap.invalid".try_into().unwrap(),
        )];
        let origin_cert = origin_params.self_signed(&origin_key).unwrap();
        let origin_cert_der = origin_cert.der().as_ref().to_vec();
        let origin_key_der = origin_key.serialize_der();

        let origin_srv_cfg =
            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(origin_cert_der.clone())],
                    PrivateKeyDer::try_from(origin_key_der).unwrap(),
                )
                .unwrap();
        let origin_acceptor = TlsAcceptor::from(Arc::new(origin_srv_cfg));
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let tls = origin_acceptor.accept(tcp).await.unwrap();
            let svc = service_fn(|req: Request<Incoming>| async move {
                let host = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let injected = req
                    .headers()
                    .get("x-direct-test")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let body = format!("host={host};injected={injected}");
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(body))))
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });

        let mitm_cfg = MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "split-dns".to_string(),
                name: "SplitDNS".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["split-dns.proxytap.invalid".to_string()],
                action: MitmRuleAction::Decrypt,
                header_rewrites: vec![HeaderRewriteAction {
                    id: "h1".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Set,
                    name: "x-direct-test".to_string(),
                    value: "pinned-ip".to_string(),
                }],
            }],
            ..MitmConfig::default()
        };
        let mitm_rt = MitmRuntime::with_extra_upstream_roots(
            ca_mgr,
            mitm_cfg,
            "secret-tp-token".to_string(),
            vec![origin_cert_der],
        );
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
            CancellationToken::new(),
            Some(mitm_rt),
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let connect = format!(
            "CONNECT split-dns.proxytap.invalid:{origin_port} HTTP/1.1\r\n\
             Host: split-dns.proxytap.invalid:{origin_port}\r\n\
             X-ProxyTap-Token: secret-tp-token\r\n\
             X-ProxyTap-Route: direct\r\n\
             X-ProxyTap-Remote-IP: 127.0.0.1\r\n\r\n"
        );
        tcp.write_all(connect.as_bytes()).await.unwrap();
        let mut resp_buf = [0u8; 128];
        let n = tcp.read(&mut resp_buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp_buf[..n]).starts_with("HTTP/1.1 200"),
            "authenticated transparent direct CONNECT must succeed by dialing remote_ip: {}",
            String::from_utf8_lossy(&resp_buf[..n])
        );

        let mut client_roots = RootCertStore::empty();
        client_roots.add(mitm_ca_der).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(client_roots)
            .with_no_client_auth();
        let mut tls = TlsConnector::from(Arc::new(client_cfg))
            .connect(
                ServerName::try_from("split-dns.proxytap.invalid".to_string()).unwrap(),
                tcp,
            )
            .await
            .expect("TLS handshake with exact logical SNI");
        tls.write_all(
            b"GET /direct-ip HTTP/1.1\r\nHost: split-dns.proxytap.invalid\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut body = Vec::new();
        tls.read_to_end(&mut body).await.unwrap();
        let body_str = String::from_utf8_lossy(&body);
        assert!(
            body_str.contains("host=split-dns.proxytap.invalid;injected=pinned-ip"),
            "got: {body_str}"
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        let snap = hub.snapshot();
        assert!(
            snap.tcp_groups.iter().any(|g| {
                g.connections.iter().any(|c| {
                    c.dest_host == "split-dns.proxytap.invalid"
                        && c.dest_ip.as_deref() == Some("127.0.0.1")
                })
            }),
            "telemetry must record logical host + original remote IP: {:?}",
            snap.tcp_groups
        );

        let _ = origin_task.await;
        proxy.shutdown().await;
    }
}
