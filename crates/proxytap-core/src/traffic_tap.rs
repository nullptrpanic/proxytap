use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use proxytap_traffic::{Direction, PlaintextProtocol, TrafficEvent, TrafficReporter, now_unix_ms};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const WIRE_SAMPLE_LIMIT: usize = 16 * 1024;
const BYTES_FLUSH_INTERVAL: Duration = Duration::from_millis(150);
const BYTES_FLUSH_THRESHOLD: u64 = 64 * 1024;
const HTTP2_CLEARTEXT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaintextSniffVerdict {
    Match(PlaintextProtocol),
    NeedMore,
    NoMatch,
}

fn classify_plaintext_http_prefix(bytes: &[u8]) -> PlaintextSniffVerdict {
    if bytes.is_empty() {
        return PlaintextSniffVerdict::NeedMore;
    }
    const HTTP1_METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"TRACE ",
    ];
    for &method in HTTP1_METHODS {
        if bytes.starts_with(method) {
            return PlaintextSniffVerdict::Match(PlaintextProtocol::Http1);
        }
    }
    if bytes.starts_with(HTTP2_CLEARTEXT_PREFACE) {
        return PlaintextSniffVerdict::Match(PlaintextProtocol::Http2);
    }
    let could_match_h1 = HTTP1_METHODS
        .iter()
        .any(|m| bytes.len() < m.len() && m.starts_with(bytes));
    let could_match_h2 =
        bytes.len() < HTTP2_CLEARTEXT_PREFACE.len() && HTTP2_CLEARTEXT_PREFACE.starts_with(bytes);
    if could_match_h1 || could_match_h2 {
        PlaintextSniffVerdict::NeedMore
    } else {
        PlaintextSniffVerdict::NoMatch
    }
}

enum PlaintextTapMode {
    /// Explicitly enabled plaintext decoder (e.g. MITM TLS -> HTTP/1.1 or HTTP/2, or plain HTTP proxy).
    Active(PlaintextProtocol, &'static str),
    /// Auto-sniff the initial client bytes on pass-through / transparent CONNECT tunnels
    /// (such as port 80 / 8080 plaintext HTTP) without delaying forwarding; promotes to
    /// `Active` on HTTP/1.x or h2c and disables immediately on TLS/SSH/binary protocols.
    AutoSniff { probe: Vec<u8> },
    /// Confirmed non-HTTP wire stream — zero extra allocations or copies.
    Disabled,
}

/// RAII guard guaranteeing `ConnClosed` is emitted even when a connection errors, cancels, or drops.
/// Uses interior mutability so an `Arc<ConnTelemetryGuard>` can be shared with spawned WebSocket
/// upgrade bridges, deferring `ConnClosed` until both HTTP handling and the upgraded tunnel end.
pub struct ConnTelemetryGuard {
    conn_id: u64,
    reporter: TrafficReporter,
    error: Mutex<Option<String>>,
    emitted: AtomicBool,
}

impl ConnTelemetryGuard {
    pub fn new(conn_id: u64, reporter: TrafficReporter) -> Self {
        Self {
            conn_id,
            reporter,
            error: Mutex::new(None),
            emitted: AtomicBool::new(false),
        }
    }

    pub fn set_error(&self, err: String) {
        if let Ok(mut guard) = self.error.lock() {
            *guard = Some(err);
        }
    }

    fn emit_now(&self) {
        if self.emitted.swap(true, Ordering::AcqRel) {
            return;
        }
        let error = self.error.lock().ok().and_then(|mut g| g.take());
        self.reporter.emit_lifecycle(TrafficEvent::ConnClosed {
            conn_id: self.conn_id,
            ended_at_ms: now_unix_ms(),
            error,
        });
    }
}

impl Drop for ConnTelemetryGuard {
    fn drop(&mut self) {
        self.emit_now();
    }
}

/// Captures raw client bytes read during `LazyConfigAcceptor` and emits them directly as
/// `ConnWireSample(Outbound)` so MITM TLS connections report identical passive ClientHello
/// handshake metadata to non-MITM pass-through TLS connections.
pub struct ClientHelloWireTap<S> {
    inner: S,
    conn_id: u64,
    reporter: TrafficReporter,
    captured_len: usize,
}

impl<S> ClientHelloWireTap<S> {
    pub fn new(inner: S, conn_id: u64, reporter: TrafficReporter) -> Self {
        Self {
            inner,
            conn_id,
            reporter,
            captured_len: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientHelloWireTap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let filled = buf.filled();
            if filled.len() > before && self.captured_len < WIRE_SAMPLE_LIMIT {
                let slice = &filled[before..];
                let rem = WIRE_SAMPLE_LIMIT - self.captured_len;
                let take = slice.len().min(rem);
                self.captured_len += take;
                self.reporter.emit(TrafficEvent::ConnWireSample {
                    conn_id: self.conn_id,
                    direction: Direction::Outbound,
                    data: slice[..take].to_vec(),
                });
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientHelloWireTap<S> {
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

/// Non-blocking stream tap wrapping either the client-facing side (`upstream_side = false`:
/// `poll_read` = Outbound, `poll_write` = Inbound) or the upstream-facing side
/// (`upstream_side = true`: `poll_write` = Outbound, `poll_read` = Inbound) of a connection.
pub struct MeteredTapStream<S> {
    inner: S,
    conn_id: u64,
    reporter: TrafficReporter,
    upstream_side: bool,
    capture_wire_samples: bool,
    outbound_wire_captured: usize,
    inbound_wire_captured: usize,
    plaintext_tap: PlaintextTapMode,
    next_out_chunk_seq: u64,
    next_in_chunk_seq: u64,
    pending_out_bytes: u64,
    pending_in_bytes: u64,
    last_out_flush: Instant,
    last_in_flush: Instant,
}

impl<S> MeteredTapStream<S> {
    pub fn wire_only(inner: S, conn_id: u64, reporter: TrafficReporter) -> Self {
        let now = Instant::now();
        Self {
            inner,
            conn_id,
            reporter,
            upstream_side: false,
            capture_wire_samples: true,
            outbound_wire_captured: 0,
            inbound_wire_captured: 0,
            plaintext_tap: PlaintextTapMode::AutoSniff { probe: Vec::new() },
            next_out_chunk_seq: 0,
            next_in_chunk_seq: 0,
            pending_out_bytes: 0,
            pending_in_bytes: 0,
            last_out_flush: now,
            last_in_flush: now,
        }
    }

    /// Meters wire byte counts (and optional initial wire samples) without running passive
    /// HTTP/1.1 or HTTP/2 decoding, for relays that emit structured `HttpDirectAction` events.
    pub fn bytes_only(
        inner: S,
        conn_id: u64,
        reporter: TrafficReporter,
        capture_wire_samples: bool,
    ) -> Self {
        let now = Instant::now();
        Self {
            inner,
            conn_id,
            reporter,
            upstream_side: false,
            capture_wire_samples,
            outbound_wire_captured: 0,
            inbound_wire_captured: 0,
            plaintext_tap: PlaintextTapMode::Disabled,
            next_out_chunk_seq: 0,
            next_in_chunk_seq: 0,
            pending_out_bytes: 0,
            pending_in_bytes: 0,
            last_out_flush: now,
            last_in_flush: now,
        }
    }

    /// Upstream-facing variant of [`Self::bytes_only`] where `poll_write` writes outbound
    /// client-to-server bytes and `poll_read` reads inbound server-to-client bytes.
    pub fn upstream_bytes_only(
        inner: S,
        conn_id: u64,
        reporter: TrafficReporter,
        capture_wire_samples: bool,
    ) -> Self {
        let mut s = Self::bytes_only(inner, conn_id, reporter, capture_wire_samples);
        s.upstream_side = true;
        s
    }

    fn emit_plaintext_outbound(
        &mut self,
        protocol: PlaintextProtocol,
        scheme: &'static str,
        payload: Vec<u8>,
    ) {
        let chunk_seq = self.next_out_chunk_seq;
        self.next_out_chunk_seq = self.next_out_chunk_seq.saturating_add(1);
        if self.reporter.is_recording() {
            self.reporter.emit(TrafficEvent::ConnPlaintextChunk {
                conn_id: self.conn_id,
                protocol,
                scheme,
                direction: Direction::Outbound,
                chunk_seq,
                data: payload,
                timestamp_ms: now_unix_ms(),
            });
        }
    }

    fn record_outbound(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.pending_out_bytes += data.len() as u64;
        if self.pending_out_bytes >= BYTES_FLUSH_THRESHOLD
            || self.last_out_flush.elapsed() >= BYTES_FLUSH_INTERVAL
        {
            self.flush_outbound_bytes();
        }
        if self.capture_wire_samples && self.outbound_wire_captured < WIRE_SAMPLE_LIMIT {
            let rem = WIRE_SAMPLE_LIMIT - self.outbound_wire_captured;
            let take = data.len().min(rem);
            self.outbound_wire_captured += take;
            self.reporter.emit(TrafficEvent::ConnWireSample {
                conn_id: self.conn_id,
                direction: Direction::Outbound,
                data: data[..take].to_vec(),
            });
        }
        match &mut self.plaintext_tap {
            PlaintextTapMode::Active(protocol, scheme) => {
                let (protocol, scheme) = (*protocol, *scheme);
                self.emit_plaintext_outbound(protocol, scheme, data.to_vec());
            }
            PlaintextTapMode::AutoSniff { probe } => {
                if probe.is_empty() {
                    match classify_plaintext_http_prefix(data) {
                        PlaintextSniffVerdict::Match(protocol) => {
                            self.plaintext_tap = PlaintextTapMode::Active(protocol, "http");
                            self.emit_plaintext_outbound(protocol, "http", data.to_vec());
                        }
                        PlaintextSniffVerdict::NeedMore => {
                            probe.extend_from_slice(data);
                        }
                        PlaintextSniffVerdict::NoMatch => {
                            self.plaintext_tap = PlaintextTapMode::Disabled;
                        }
                    }
                } else {
                    probe.extend_from_slice(data);
                    match classify_plaintext_http_prefix(probe) {
                        PlaintextSniffVerdict::Match(protocol) => {
                            let full = std::mem::take(probe);
                            self.plaintext_tap = PlaintextTapMode::Active(protocol, "http");
                            self.emit_plaintext_outbound(protocol, "http", full);
                        }
                        PlaintextSniffVerdict::NeedMore => {}
                        PlaintextSniffVerdict::NoMatch => {
                            self.plaintext_tap = PlaintextTapMode::Disabled;
                        }
                    }
                }
            }
            PlaintextTapMode::Disabled => {}
        }
    }

    fn record_inbound(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.pending_in_bytes += data.len() as u64;
        if self.pending_in_bytes >= BYTES_FLUSH_THRESHOLD
            || self.last_in_flush.elapsed() >= BYTES_FLUSH_INTERVAL
        {
            self.flush_inbound_bytes();
        }
        if self.capture_wire_samples && self.inbound_wire_captured < WIRE_SAMPLE_LIMIT {
            let rem = WIRE_SAMPLE_LIMIT - self.inbound_wire_captured;
            let take = data.len().min(rem);
            self.inbound_wire_captured += take;
            self.reporter.emit(TrafficEvent::ConnWireSample {
                conn_id: self.conn_id,
                direction: Direction::Inbound,
                data: data[..take].to_vec(),
            });
        }
        match self.plaintext_tap {
            PlaintextTapMode::Active(protocol, scheme) => {
                let chunk_seq = self.next_in_chunk_seq;
                self.next_in_chunk_seq = self.next_in_chunk_seq.saturating_add(1);
                if self.reporter.is_recording() {
                    self.reporter.emit(TrafficEvent::ConnPlaintextChunk {
                        conn_id: self.conn_id,
                        protocol,
                        scheme,
                        direction: Direction::Inbound,
                        chunk_seq,
                        data: data.to_vec(),
                        timestamp_ms: now_unix_ms(),
                    });
                }
            }
            PlaintextTapMode::AutoSniff { .. } => {
                // Server spoke before client completed a plaintext HTTP prefix (e.g. SSH / SMTP / MySQL).
                self.plaintext_tap = PlaintextTapMode::Disabled;
            }
            PlaintextTapMode::Disabled => {}
        }
    }

    fn flush_outbound_bytes(&mut self) {
        if self.pending_out_bytes > 0 {
            let bytes = self.pending_out_bytes;
            self.pending_out_bytes = 0;
            self.last_out_flush = Instant::now();
            self.reporter.emit(TrafficEvent::ConnBytes {
                conn_id: self.conn_id,
                direction: Direction::Outbound,
                bytes,
            });
        }
    }

    fn flush_inbound_bytes(&mut self) {
        if self.pending_in_bytes > 0 {
            let bytes = self.pending_in_bytes;
            self.pending_in_bytes = 0;
            self.last_in_flush = Instant::now();
            self.reporter.emit(TrafficEvent::ConnBytes {
                conn_id: self.conn_id,
                direction: Direction::Inbound,
                bytes,
            });
        }
    }
}

impl<S> Drop for MeteredTapStream<S> {
    fn drop(&mut self) {
        self.flush_outbound_bytes();
        self.flush_inbound_bytes();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredTapStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let filled = buf.filled();
            if filled.len() > before {
                let slice = &filled[before..];
                if self.upstream_side {
                    self.record_inbound(slice);
                } else {
                    self.record_outbound(slice);
                }
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredTapStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            if self.upstream_side {
                self.record_outbound(&buf[..*n]);
            } else {
                self.record_inbound(&buf[..*n]);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.upstream_side {
            self.flush_outbound_bytes();
        } else {
            self.flush_inbound_bytes();
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_outbound_bytes();
        self.flush_inbound_bytes();
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Extracts `(host, port)` strictly from the HTTP request header block (never failing on binary
/// request body bytes concatenated into the same initial read buffer).
#[cfg(test)]
pub fn extract_plain_http_target(buf: &[u8]) -> Option<(String, u16)> {
    let header_slice = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| &buf[..pos + 4])
        .unwrap_or(buf);
    let text = String::from_utf8_lossy(header_slice);
    let mut lines = text.split("\r\n");
    let first_line = lines.next()?;
    let mut parts = first_line.split_whitespace();
    let _method = parts.next()?;
    let target = parts.next()?;

    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let default_port = if target.starts_with("https://") {
            443
        } else {
            80
        };
        let authority = rest.split(['/', '?']).next().unwrap_or(rest);
        if !authority.is_empty() {
            return Some(split_host_port(authority, default_port));
        }
    }

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(split_host_port(val, 80));
            }
        }
    }
    None
}

#[cfg(test)]
fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (ipv6.to_string(), port);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    (trimmed.to_string(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_plain_http_target_ignores_binary_body_after_headers() {
        let mut raw = b"POST http://127.0.0.1:9001/upload HTTP/1.1\r\nHost: 127.0.0.1:9001\r\nContent-Length: 2\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0xff, 0xfe]);
        assert_eq!(
            extract_plain_http_target(&raw),
            Some(("127.0.0.1".to_string(), 9001))
        );
    }

    #[test]
    fn classify_plaintext_http_prefix_handles_split_reads_tls_and_h2c() {
        assert_eq!(
            classify_plaintext_http_prefix(b"PO"),
            PlaintextSniffVerdict::NeedMore
        );
        assert_eq!(
            classify_plaintext_http_prefix(b"POST /mmtls HTTP/1.1\r\n"),
            PlaintextSniffVerdict::Match(PlaintextProtocol::Http1)
        );
        assert_eq!(
            classify_plaintext_http_prefix(b"PRI * HTTP/2.0\r\n"),
            PlaintextSniffVerdict::NeedMore
        );
        assert_eq!(
            classify_plaintext_http_prefix(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
            PlaintextSniffVerdict::Match(PlaintextProtocol::Http2)
        );
        assert_eq!(
            classify_plaintext_http_prefix(&[0x16, 0x03, 0x01, 0x02, 0x00]),
            PlaintextSniffVerdict::NoMatch
        );
        assert_eq!(
            classify_plaintext_http_prefix(b"SSH-2.0-OpenSSH"),
            PlaintextSniffVerdict::NoMatch
        );
    }

    #[tokio::test]
    async fn wire_only_auto_promotes_split_plaintext_http_tunnel_to_http_exchange() {
        use proxytap_traffic::{TrafficConfig, TrafficHub, TrafficRoute, TrafficSource};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let hub = TrafficHub::new(TrafficConfig::default());
        let reporter = hub.reporter();
        let conn_id = reporter.next_conn_id();
        reporter.emit(TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: now_unix_ms(),
            dest_host: "124.156.190.237".to_string(),
            dest_ip: Some("124.156.190.237".to_string()),
            dest_port: 80,
            route: TrafficRoute::Proxy,
            source: TrafficSource::TransparentProxy,
            process: None,
        });

        let (mut peer, server_side) = tokio::io::duplex(4096);
        let mut tap = MeteredTapStream::wire_only(server_side, conn_id, reporter.clone());

        // Client sends split plaintext HTTP/1.1 request across two reads, then reads response.
        peer.write_all(b"PO").await.unwrap();
        let mut buf = [0u8; 256];
        let n1 = tap.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"PO");

        peer.write_all(
            b"ST /mmtls HTTP/1.1\r\nHost: minorshort.weixin.qq.com\r\nContent-Length: 4\r\n\r\nping",
        )
        .await
        .unwrap();
        let n2 = tap.read(&mut buf).await.unwrap();
        assert!(n2 > 10);

        tap.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
            .await
            .unwrap();
        tap.flush().await.unwrap();
        drop(tap);
        reporter.emit_lifecycle(TrafficEvent::ConnClosed {
            conn_id,
            ended_at_ms: now_unix_ms(),
            error: None,
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        let snap = hub.snapshot();
        assert_eq!(snap.http_exchanges.len(), 1);
        let ex = &snap.http_exchanges[0];
        assert_eq!(ex.conn_id, conn_id);
        assert_eq!(ex.host, "minorshort.weixin.qq.com");
        assert_eq!(ex.path, "/mmtls");
        assert_eq!(ex.status, Some(200));
        assert_eq!(ex.scheme, "http");
        let tcp_conn = snap
            .tcp_groups
            .iter()
            .flat_map(|g| g.connections.iter())
            .find(|c| c.conn_id == conn_id)
            .expect("tcp conn present");
        assert_eq!(tcp_conn.http_count, 1);
        assert_eq!(tcp_conn.dest_host, "minorshort.weixin.qq.com");
    }
}
