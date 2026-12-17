use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use proxytap_logger::{LoggerEntry, debug, info, warn};
use serde::{Deserialize, Serialize};
use shadowsocks::ServerConfig as SsServerConfig;
use shadowsocks::config::{Mode, ServerAddr};
use shadowsocks::crypto::CipherKind;
use shadowsocks::net::ConnectOpts;
use shadowsocks_service::config::ServerInstanceConfig;
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::loadbalancing::PingBalancerBuilder;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, lookup_host};
use tokio::task::JoinHandle;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::dns_resolve::RemoteDnsCache;
use crate::engine::UpstreamEndpoint;
use crate::proxy::MitmRuntime;
use crate::proxy::connect::{UpstreamDialMode, UpstreamHttpProxy, is_self_proxy_host};
use crate::proxy::tls_mitm::serve_connection;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use proxytap_traffic::TrafficReporter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShadowsocksCipher {
    #[serde(rename = "2022-blake3-aes-128-gcm")]
    Aes128Gcm2022,
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Aes256Gcm2022,
    #[serde(rename = "2022-blake3-chacha20-poly1305")]
    Chacha20Poly13052022,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20-ietf-poly1305")]
    Chacha20IetfPoly1305,
}

impl ShadowsocksCipher {
    pub const ALL: &'static [Self] = &[
        Self::Aes128Gcm2022,
        Self::Aes256Gcm2022,
        Self::Chacha20Poly13052022,
        Self::Aes128Gcm,
        Self::Aes256Gcm,
        Self::Chacha20IetfPoly1305,
    ];

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Aes128Gcm2022 => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm2022 => "2022-blake3-aes-256-gcm",
            Self::Chacha20Poly13052022 => "2022-blake3-chacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20IetfPoly1305 => "chacha20-ietf-poly1305",
        }
    }

    pub(crate) fn to_cipher_kind(self) -> CipherKind {
        match self {
            Self::Aes128Gcm2022 => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            Self::Aes256Gcm2022 => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            Self::Chacha20Poly13052022 => CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
            Self::Aes128Gcm => CipherKind::AES_128_GCM,
            Self::Aes256Gcm => CipherKind::AES_256_GCM,
            Self::Chacha20IetfPoly1305 => CipherKind::CHACHA20_POLY1305,
        }
    }
}

impl fmt::Display for ShadowsocksCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ShadowsocksCipher {
    type Err = ShadowsocksError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm2022),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm2022),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Chacha20Poly13052022),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" => Ok(Self::Chacha20IetfPoly1305),
            other => Err(ShadowsocksError::UnsupportedCipher(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointConfig {
    pub host: String,
    pub port: u16,
    pub cipher: ShadowsocksCipher,
    pub password: String,
}

#[derive(Debug, Error)]
pub enum ShadowsocksError {
    #[error("unsupported cipher method: {0}")]
    UnsupportedCipher(String),
    #[error("invalid listen address: {0}")]
    InvalidListenAddr(String),
    #[error("invalid server config: {0}")]
    InvalidServerConfig(String),
    #[error("failed to start local HTTP proxy: {0}")]
    Io(#[from] std::io::Error),
}

const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const FLAG_READ_EOF: u8 = 1 << 0;
const FLAG_WRITE_SHUTDOWN: u8 = 1 << 1;

/// Shared half-close state observed outside `CancellableStream` so the connection task can
/// enforce `HALF_CLOSE_IDLE_TIMEOUT` and `CancellationToken` even when `copy_bidirectional`
/// stops polling the client half (e.g. client sent FIN while upstream remains completely silent).
#[derive(Default)]
struct HalfCloseMonitor {
    flags: AtomicU8,
    activity: AtomicU64,
    changed: tokio::sync::Notify,
}

impl HalfCloseMonitor {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn is_half_closed(&self) -> bool {
        let f = self.flags.load(Ordering::Acquire);
        (f & FLAG_READ_EOF != 0) != (f & FLAG_WRITE_SHUTDOWN != 0)
    }

    fn mark_read_eof(&self) {
        let prev = self.flags.fetch_or(FLAG_READ_EOF, Ordering::AcqRel);
        if prev & FLAG_READ_EOF == 0 {
            self.activity.fetch_add(1, Ordering::AcqRel);
            self.changed.notify_one();
        }
    }

    fn mark_write_shutdown(&self) {
        let prev = self.flags.fetch_or(FLAG_WRITE_SHUTDOWN, Ordering::AcqRel);
        if prev & FLAG_WRITE_SHUTDOWN == 0 {
            self.activity.fetch_add(1, Ordering::AcqRel);
            self.changed.notify_one();
        }
    }

    fn record_activity(&self) {
        self.activity.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_one();
    }

    async fn wait_for_idle_timeout(&self, timeout: Duration) {
        loop {
            let notified = self.changed.notified();
            if !self.is_half_closed() {
                notified.await;
                continue;
            }
            let seq = self.activity.load(Ordering::Acquire);
            tokio::select! {
                _ = tokio::time::sleep(timeout) => {
                    if self.is_half_closed() && self.activity.load(Ordering::Acquire) == seq {
                        return;
                    }
                }
                _ = notified => {}
            }
        }
    }
}

async fn drive_with_cancellable_guard<F>(
    cancel: CancellationToken,
    monitor: Arc<HalfCloseMonitor>,
    half_close_timeout: Duration,
    fut: F,
) -> Result<(), String>
where
    F: Future<Output = Result<(), String>>,
{
    tokio::select! {
        res = fut => res,
        _ = cancel.cancelled() => Err("local proxy stopped".to_string()),
        _ = monitor.wait_for_idle_timeout(half_close_timeout) => {
            Err("half-closed tunnel idle timeout".to_string())
        }
    }
}

/// Wraps an accepted client TCP stream so:
/// 1. Cancelling `conn_cancel` immediately wakes and aborts both plain HTTP connections and
///    upgraded `CONNECT` tunnels spawned inside `shadowsocks-service`'s `HttpConnectionHandler`.
/// 2. Once one direction enters half-close (`read_eof != write_shutdown`), a bounded idle timer
///    reclaims zombie half-closed tunnels that would otherwise hold FDs indefinitely while leaving
///    active half-closed transfers and open bidirectional long-lived streams untouched.
struct CancellableStream<S> {
    inner: S,
    cancel: CancellationToken,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    monitor: Arc<HalfCloseMonitor>,
    half_close_timeout: Duration,
    read_eof: bool,
    write_shutdown: bool,
    half_close_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> CancellableStream<S> {
    fn new(inner: S, cancel: CancellationToken, monitor: Arc<HalfCloseMonitor>) -> Self {
        Self::with_half_close_timeout(inner, cancel, monitor, HALF_CLOSE_IDLE_TIMEOUT)
    }

    fn with_half_close_timeout(
        inner: S,
        cancel: CancellationToken,
        monitor: Arc<HalfCloseMonitor>,
        half_close_timeout: Duration,
    ) -> Self {
        let cancelled = Box::pin(cancel.clone().cancelled_owned());
        Self {
            inner,
            cancel,
            cancelled,
            monitor,
            half_close_timeout,
            read_eof: false,
            write_shutdown: false,
            half_close_sleep: None,
        }
    }

    fn arm_or_reset_half_close_timer(&mut self) {
        if self.read_eof != self.write_shutdown {
            self.half_close_sleep = Some(Box::pin(tokio::time::sleep(self.half_close_timeout)));
        } else {
            self.half_close_sleep = None;
        }
    }

    fn check_cancelled(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.cancel.is_cancelled() || self.cancelled.as_mut().poll(cx).is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "local proxy stopped",
            ));
        }
        Ok(())
    }

    fn check_half_close_timeout(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.read_eof != self.write_shutdown
            && let Some(sleep) = self.half_close_sleep.as_mut()
            && sleep.as_mut().poll(cx).is_ready()
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "half-closed tunnel idle timeout",
            ));
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CancellableStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_cancelled(cx) {
            return Poll::Ready(Err(err));
        }
        if let Err(err) = self.check_half_close_timeout(cx) {
            return Poll::Ready(Err(err));
        }
        let before_len = buf.filled().len();
        let had_capacity = buf.remaining() > 0;
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let read_bytes = buf.filled().len().saturating_sub(before_len);
            if had_capacity && read_bytes == 0 {
                if !self.read_eof {
                    self.read_eof = true;
                    self.monitor.mark_read_eof();
                    self.arm_or_reset_half_close_timer();
                }
            } else if read_bytes > 0 && self.write_shutdown {
                self.monitor.record_activity();
                self.arm_or_reset_half_close_timer();
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CancellableStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(err) = self.check_cancelled(cx) {
            return Poll::Ready(Err(err));
        }
        if let Err(err) = self.check_half_close_timeout(cx) {
            return Poll::Ready(Err(err));
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
            && self.read_eof
        {
            self.monitor.record_activity();
            self.arm_or_reset_half_close_timer();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_cancelled(cx) {
            return Poll::Ready(Err(err));
        }
        if let Err(err) = self.check_half_close_timeout(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_cancelled(cx) {
            return Poll::Ready(Err(err));
        }
        let res = Pin::new(&mut self.inner).poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = &res
            && !self.write_shutdown
        {
            self.write_shutdown = true;
            self.monitor.mark_write_shutdown();
            self.arm_or_reset_half_close_timer();
        }
        res
    }
}

pub struct ShadowsocksHttpServer {
    local_addr: SocketAddr,
    accept_cancel: CancellationToken,
    conn_cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl ShadowsocksHttpServer {
    pub async fn start(
        listen_addr: &str,
        port: u16,
        endpoint: &EndpointConfig,
    ) -> Result<Self, ShadowsocksError> {
        Self::start_with_conn_cancel(listen_addr, port, endpoint, CancellationToken::new()).await
    }

    pub async fn start_with_conn_cancel(
        listen_addr: &str,
        port: u16,
        endpoint: &EndpointConfig,
        conn_cancel: CancellationToken,
    ) -> Result<Self, ShadowsocksError> {
        Self::start_with_mitm(listen_addr, port, endpoint, conn_cancel, None).await
    }

    pub async fn start_with_mitm(
        listen_addr: &str,
        port: u16,
        endpoint: &EndpointConfig,
        conn_cancel: CancellationToken,
        mitm_runtime: Option<Arc<MitmRuntime>>,
    ) -> Result<Self, ShadowsocksError> {
        Self::start_with_mitm_and_traffic(
            listen_addr,
            port,
            endpoint,
            conn_cancel,
            mitm_runtime,
            TrafficReporter::noop(),
        )
        .await
    }

    pub async fn start_with_mitm_and_traffic(
        listen_addr: &str,
        port: u16,
        endpoint: &EndpointConfig,
        conn_cancel: CancellationToken,
        mitm_runtime: Option<Arc<MitmRuntime>>,
        traffic_reporter: TrafficReporter,
    ) -> Result<Self, ShadowsocksError> {
        Self::start_upstream(
            listen_addr,
            port,
            &UpstreamEndpoint::Shadowsocks(endpoint.clone()),
            conn_cancel,
            mitm_runtime,
            traffic_reporter,
        )
        .await
    }

    pub(crate) async fn start_upstream(
        listen_addr: &str,
        port: u16,
        endpoint: &UpstreamEndpoint,
        conn_cancel: CancellationToken,
        mitm_runtime: Option<Arc<MitmRuntime>>,
        traffic_reporter: TrafficReporter,
    ) -> Result<Self, ShadowsocksError> {
        let bind_addr = resolve_bind_addr(listen_addr, port).await?;
        let mut connect_opts = ConnectOpts::default();
        connect_opts.tcp.nodelay = true;
        connect_opts.tcp.keepalive = Some(Duration::from_secs(30));

        let mut service_ctx = ServiceContext::new();
        service_ctx.set_connect_opts(connect_opts);
        let context = Arc::new(service_ctx);
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (primary, server_addr) = match endpoint {
            UpstreamEndpoint::Shadowsocks(ss) => {
                let remote = build_server_addr(&ss.host, ss.port)?;
                let mut cfg =
                    SsServerConfig::new(remote, ss.password.clone(), ss.cipher.to_cipher_kind())
                        .map_err(|e| ShadowsocksError::InvalidServerConfig(e.to_string()))?;
                cfg.set_mode(Mode::TcpOnly);
                let mut builder = PingBalancerBuilder::new(Arc::clone(&context), Mode::TcpOnly);
                builder.add_server(ServerInstanceConfig::with_server_config(cfg));
                (
                    UpstreamDialMode::Shadowsocks(builder.build().await?),
                    format!("{}:{}", ss.host, ss.port),
                )
            }
            UpstreamEndpoint::Http {
                host,
                port,
                username,
                password,
            } => {
                let host = host.trim();
                if !UpstreamEndpoint::valid_http_host(host)
                    || *port == 0
                    || is_self_proxy_host(host, *port, local_addr)
                {
                    return Err(ShadowsocksError::InvalidServerConfig(
                        "invalid HTTP proxy address or self-loop".into(),
                    ));
                }
                let user = username.as_deref().unwrap_or("");
                let pass = password.as_deref().unwrap_or("");
                if !UpstreamEndpoint::valid_http_auth(user, pass) {
                    return Err(ShadowsocksError::InvalidServerConfig(
                        "invalid HTTP Basic credentials".into(),
                    ));
                }
                let basic_auth = (!user.is_empty())
                    .then(|| format!("Basic {}", STANDARD.encode(format!("{user}:{pass}"))));
                let proxy = UpstreamHttpProxy {
                    host: host.into(),
                    port: *port,
                    basic_auth,
                };
                (
                    UpstreamDialMode::HttpProxy(Arc::new(proxy)),
                    format!("{host}:{port}"),
                )
            }
        };

        let accept_cancel = CancellationToken::new();
        let loop_accept_cancel = accept_cancel.clone();
        let loop_conn_cancel = conn_cancel.clone();
        let dns_cache = RemoteDnsCache::new();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = loop_accept_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer_addr)) => {
                                let _ = stream.set_nodelay(true);
                                let conn_ctx = Arc::clone(&context);
                                let upstream = primary.clone();
                                let conn_mitm = mitm_runtime.clone();
                                let conn_reporter = traffic_reporter.clone();
                                let conn_dns = Arc::clone(&dns_cache);
                                let per_conn_cancel = loop_conn_cancel.clone();
                                tokio::spawn(async move {
                                    let monitor = HalfCloseMonitor::new();
                                    let wrapped = CancellableStream::new(
                                        stream,
                                        per_conn_cancel.clone(),
                                        Arc::clone(&monitor),
                                    );
                                    let conn_fut = serve_connection(
                                        wrapped,
                                        peer_addr,
                                        local_addr,
                                        conn_ctx,
                                        upstream,
                                        conn_mitm,
                                        conn_reporter,
                                        conn_dns,
                                        per_conn_cancel.clone(),
                                    );
                                    if let Err(err) = drive_with_cancellable_guard(
                                        per_conn_cancel.clone(),
                                        monitor,
                                        HALF_CLOSE_IDLE_TIMEOUT,
                                        conn_fut,
                                    )
                                    .await
                                        && !per_conn_cancel.is_cancelled()
                                        && !is_benign_http_disconnect_str(&err)
                                    {
                                        let entry = LoggerEntry::new()
                                            .with_entry("peer", peer_addr.to_string())
                                            .with_entry("error", err);
                                        debug!(
                                            entry = entry,
                                            "local http client connection closed with error"
                                        );
                                    }
                                });
                            }
                            Err(err) => {
                                let entry = LoggerEntry::new().with_error(err);
                                warn!(entry = entry, "local http accept error");
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
        });

        let entry = LoggerEntry::new()
            .with_entry("addr", local_addr.to_string())
            .with_entry("server", server_addr);
        info!(entry = entry, "local http proxy listening");

        Ok(Self {
            local_addr,
            accept_cancel,
            conn_cancel,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting new connections AND aborts all active HTTP / `CONNECT` tunnels immediately.
    pub async fn shutdown(self) {
        self.accept_cancel.cancel();
        self.conn_cancel.cancel();
        let _ = self.task.await;
        let entry = LoggerEntry::new().with_entry("addr", self.local_addr.to_string());
        info!(entry = entry, "local http proxy stopped");
    }

    /// Stops only the listener socket (freeing the port for an immediate node hot-swap) while
    /// allowing existing in-flight tunnels bound to the shared session token to continue until
    /// they complete or the proxy session is explicitly stopped.
    pub async fn shutdown_listener_only(self) {
        self.accept_cancel.cancel();
        let _ = self.task.await;
    }
}

fn is_benign_http_disconnect_str(err: &str) -> bool {
    let text = err.to_ascii_lowercase();
    text.contains("connection closed before message completed")
        || text.contains("broken pipe")
        || text.contains("connection reset by peer")
        || text.contains("unexpected end of file")
        || text.contains("local proxy stopped")
        || text.contains("half-closed tunnel idle timeout")
        || text.contains("close_notify")
}

async fn resolve_bind_addr(host: &str, port: u16) -> Result<SocketAddr, ShadowsocksError> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return Err(ShadowsocksError::InvalidListenAddr(host.to_string()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let formatted = format!("{trimmed}:{port}");
    let first = lookup_host(&formatted)
        .await
        .map_err(|_| ShadowsocksError::InvalidListenAddr(formatted.clone()))?
        .next();
    first.ok_or(ShadowsocksError::InvalidListenAddr(formatted))
}

fn build_server_addr(host: &str, port: u16) -> Result<ServerAddr, ShadowsocksError> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() || port == 0 {
        return Err(ShadowsocksError::InvalidServerConfig(format!(
            "{host}:{port}"
        )));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerAddr::SocketAddr(SocketAddr::new(ip, port)));
    }
    Ok(ServerAddr::DomainName(trimmed.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn cancellable_stream_reaps_idle_half_closed_socket() {
        let (server_end, _client_end) = tokio::io::duplex(256);
        let mut wrapped = CancellableStream::with_half_close_timeout(
            server_end,
            CancellationToken::new(),
            HalfCloseMonitor::new(),
            Duration::from_millis(60),
        );

        // Simulate remote FIN -> shutdown write half toward client, while client keeps write open.
        wrapped.shutdown().await.expect("shutdown write half");
        let mut buf = [0u8; 32];
        let err = tokio::time::timeout(Duration::from_secs(1), wrapped.read(&mut buf))
            .await
            .expect("half-close timeout should fire promptly")
            .expect_err("idle half-closed read must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn cancellable_stream_preserves_active_half_close_upload_and_open_idle_streams() {
        let (server_end, mut client_end) = tokio::io::duplex(256);
        let mut wrapped = CancellableStream::with_half_close_timeout(
            server_end,
            CancellationToken::new(),
            HalfCloseMonitor::new(),
            Duration::from_millis(120),
        );

        // 1. Open bidirectional stream (neither side closed) must NOT time out even past 120ms.
        let mut buf = [0u8; 32];
        let pending =
            tokio::time::timeout(Duration::from_millis(180), wrapped.read(&mut buf)).await;
        assert!(
            pending.is_err(),
            "open bidirectional stream must not be reaped by half-close timer"
        );

        // 2. After write shutdown (half-closed), active client uploads keep resetting the timer.
        wrapped.shutdown().await.expect("shutdown write half");
        let writer = tokio::spawn(async move {
            for chunk in [b"part1", b"part2", b"part3"] {
                tokio::time::sleep(Duration::from_millis(50)).await;
                client_end.write_all(chunk).await.unwrap();
            }
            drop(client_end);
        });

        let mut received = Vec::new();
        wrapped
            .read_to_end(&mut received)
            .await
            .expect("active half-close upload must complete cleanly");
        writer.await.unwrap();
        assert_eq!(received, b"part1part2part3");
    }

    #[tokio::test]
    async fn drive_guard_reaps_client_fin_silent_upstream_and_honors_cancellation() {
        // Case 1: Client sends FIN, upstream stays open & silent forever. `copy_bidirectional`
        // stops polling the client stream altogether, yet `drive_with_cancellable_guard` MUST
        // reap the stalled half-closed tunnel promptly.
        let (proxy_client, mut client) = tokio::io::duplex(256);
        let (mut proxy_upstream, _silent_upstream) = tokio::io::duplex(256);
        let monitor = HalfCloseMonitor::new();
        let cancel = CancellationToken::new();
        let mut wrapped = CancellableStream::with_half_close_timeout(
            proxy_client,
            cancel.clone(),
            Arc::clone(&monitor),
            Duration::from_millis(70),
        );

        client.shutdown().await.unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(1),
            drive_with_cancellable_guard(cancel, monitor, Duration::from_millis(70), async move {
                tokio::io::copy_bidirectional(&mut wrapped, &mut proxy_upstream)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }),
        )
        .await
        .expect("half-closed copy_bidirectional must be reaped promptly");
        assert!(
            res.as_ref()
                .is_err_and(|m| m.contains("half-closed tunnel idle timeout")),
            "unexpected result: {res:?}"
        );

        // Case 2: Cancellation aborts a client-FIN + silent-upstream tunnel immediately.
        let (proxy_client2, mut client2) = tokio::io::duplex(256);
        let (mut proxy_upstream2, _silent_upstream2) = tokio::io::duplex(256);
        let monitor2 = HalfCloseMonitor::new();
        let cancel2 = CancellationToken::new();
        let mut wrapped2 = CancellableStream::with_half_close_timeout(
            proxy_client2,
            cancel2.clone(),
            Arc::clone(&monitor2),
            Duration::from_secs(60),
        );
        client2.shutdown().await.unwrap();
        let cancel_trigger = cancel2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_trigger.cancel();
        });
        let res2 = tokio::time::timeout(
            Duration::from_secs(1),
            drive_with_cancellable_guard(cancel2, monitor2, Duration::from_secs(60), async move {
                tokio::io::copy_bidirectional(&mut wrapped2, &mut proxy_upstream2)
                    .await
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }),
        )
        .await
        .expect("cancellation must abort stalled half-closed copy_bidirectional promptly");
        assert!(
            res2.as_ref()
                .is_err_and(|m| m.contains("local proxy stopped")),
            "unexpected cancel result: {res2:?}"
        );
    }
}
