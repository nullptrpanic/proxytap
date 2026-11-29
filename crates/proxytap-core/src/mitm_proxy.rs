use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proxytap_logger::{LoggerEntry, debug, warn};
use proxytap_mitm::{MitmCaManager, MitmConfig, MitmFlowContext, evaluate_mitm};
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
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::pac::CompiledRules;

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
/// for matching `CONNECT` tunnels and delegating all other traffic verbatim to
/// `shadowsocks-service`'s `HttpConnectionHandler`.
#[allow(clippy::too_many_arguments)]
pub async fn serve_http_or_mitm_connection<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    local_http_port: u16,
    conn_handler: HttpConnectionHandler,
    ss_context: Arc<ServiceContext>,
    ss_balancer: PingBalancer,
    mitm_runtime: Option<Arc<MitmRuntime>>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(mitm) = mitm_runtime.filter(|rt| rt.is_enabled()) else {
        return conn_handler
            .serve_connection(stream, peer_addr)
            .await
            .map_err(|e| e.to_string());
    };

    // Read initial bytes to see whether this connection begins with `CONNECT `.
    let mut head_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = match tokio::time::timeout(HEADER_READ_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("timed out reading HTTP proxy request headers".to_string()),
        };
        head_buf.extend_from_slice(&tmp[..n]);

        // Fast non-CONNECT bailout: as soon as first bytes cannot be `CONNECT `, delegate verbatim.
        if !could_be_connect_prefix(&head_buf) {
            let prefixed = PrefixedStream::new(head_buf, stream);
            return conn_handler
                .serve_connection(prefixed, peer_addr)
                .await
                .map_err(|e| e.to_string());
        }

        if let Some(pos) = find_header_end(&head_buf) {
            break pos;
        }
        if head_buf.len() >= MAX_CONNECT_HEADER_BYTES {
            let prefixed = PrefixedStream::new(head_buf, stream);
            return conn_handler
                .serve_connection(prefixed, peer_addr)
                .await
                .map_err(|e| e.to_string());
        }
    };

    let Some(parsed) = parse_connect_request(&head_buf[..header_end], mitm.internal_token()) else {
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
    let should_decrypt = mitm.should_decrypt(&flow_ctx);

    if !should_decrypt {
        if parsed.transparent_direct {
            let leftover = head_buf.split_off(parsed.header_end);
            let mut client = PrefixedStream::new(leftover, stream);
            return run_plain_direct_tunnel(&mut client, ss_context, &parsed.host, parsed.port)
                .await;
        }
        let prefixed = PrefixedStream::new(head_buf, stream);
        return conn_handler
            .serve_connection(prefixed, peer_addr)
            .await
            .map_err(|e| e.to_string());
    }

    // Decide whether upstream dials direct or via Shadowsocks.
    let dial_direct = if parsed.from_transparent {
        parsed.transparent_direct || is_loopback_host(&parsed.host)
    } else {
        mitm.should_pac_dial_direct(&parsed.host)
    };

    // Establish the CONNECT tunnel to the client first so it sends its TLS ClientHello.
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

    // Peek first 2 bytes to verify this is actually a TLS Handshake record (`0x16 0x03`).
    // Non-TLS protocols over CONNECT (SSH, raw TCP, plain HTTP) fall back to raw byte relay.
    let mut peek = [0u8; 2];
    let mut peeked_len = 0usize;
    while peeked_len < 2 {
        match tokio::time::timeout(HEADER_READ_TIMEOUT, tunnel.read(&mut peek[peeked_len..])).await
        {
            Ok(Ok(0)) => {
                if peeked_len == 0 {
                    return Ok(());
                }
                break;
            }
            Ok(Ok(n)) => peeked_len += n,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("timed out waiting for client TLS ClientHello".to_string()),
        }
    }

    let client_stream = PrefixedStream::new(peek[..peeked_len].to_vec(), tunnel);

    if peeked_len < 2 || peek[0] != 0x16 || peek[1] != 0x03 {
        return run_raw_upstream_tunnel(
            client_stream,
            ss_context,
            &ss_balancer,
            &parsed.host,
            parsed.port,
            dial_direct,
        )
        .await;
    }

    // Perform live TLS MITM: read ClientHello -> upstream TLS (matching ALPN) -> mint 1-day
    // wildcard leaf cert -> downstream TLS -> bidirectional plaintext bridge.
    let start_handshake = tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client_stream),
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

    let upstream_tcp = connect_upstream_tcp(
        ss_context,
        &ss_balancer,
        &effective_host,
        parsed.port,
        dial_direct,
    )
    .await?;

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

    let mut client_tls = tokio::time::timeout(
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

    match tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls).await {
        Ok(_) => Ok(()),
        Err(err) => {
            if is_benign_tls_close(&err) {
                Ok(())
            } else {
                let entry = LoggerEntry::new()
                    .with_entry("target", format!("{effective_host}:{}", parsed.port))
                    .with_error(&err);
                debug!(entry = entry, "MITM TLS relay ended with error");
                Err(err.to_string())
            }
        }
    }
}

async fn connect_upstream_tcp(
    ss_context: Arc<ServiceContext>,
    ss_balancer: &PingBalancer,
    host: &str,
    port: u16,
    dial_direct: bool,
) -> Result<AutoProxyClientStream, String> {
    let addr = build_socks_address(host, port);
    if dial_direct || ss_balancer.is_empty() {
        AutoProxyClientStream::connect_bypassed(ss_context, &addr)
            .await
            .map_err(|e| format!("direct connect to {host}:{port} failed: {e}"))
    } else {
        let server = ss_balancer.best_tcp_server();
        AutoProxyClientStream::connect_with_opts(
            ss_context,
            server.as_ref(),
            &addr,
            server.connect_opts_ref(),
        )
        .await
        .map_err(|e| format!("shadowsocks connect to {host}:{port} failed: {e}"))
    }
}

async fn run_plain_direct_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut S,
    ss_context: Arc<ServiceContext>,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let addr = build_socks_address(host, port);
    let mut upstream = AutoProxyClientStream::connect_bypassed(ss_context, &addr)
        .await
        .map_err(|e| format!("direct tunnel connect to {host}:{port} failed: {e}"))?;
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    client.flush().await.map_err(|e| e.to_string())?;
    let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
    Ok(())
}

async fn run_raw_upstream_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    ss_context: Arc<ServiceContext>,
    ss_balancer: &PingBalancer,
    host: &str,
    port: u16,
    dial_direct: bool,
) -> Result<(), String> {
    let mut upstream =
        connect_upstream_tcp(ss_context, ss_balancer, host, port, dial_direct).await?;
    match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        Ok(_) => Ok(()),
        Err(err) if is_benign_tls_close(&err) => Ok(()),
        Err(err) => {
            let entry = LoggerEntry::new()
                .with_entry("target", format!("{host}:{port}"))
                .with_error(&err);
            warn!(entry = entry, "MITM non-TLS fallback relay failed");
            Err(err.to_string())
        }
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
}
