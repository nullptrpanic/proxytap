use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use proxytap_traffic::{Direction, TrafficEvent, TrafficReporter, now_unix_ms};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const WIRE_SAMPLE_LIMIT: usize = 16 * 1024;
const BYTES_FLUSH_INTERVAL: Duration = Duration::from_millis(150);
const BYTES_FLUSH_THRESHOLD: u64 = 64 * 1024;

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

/// Non-blocking wire-byte meter wrapping either the client-facing side (`upstream_side = false`:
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
    pending_out_bytes: u64,
    pending_in_bytes: u64,
    last_out_flush: Instant,
    last_in_flush: Instant,
}

impl<S> MeteredTapStream<S> {
    /// Meters wire byte counts and captures initial bounded wire samples for passive protocol
    /// sniffing (TLS ClientHello / SSH banner / etc.).
    pub fn wire_only(inner: S, conn_id: u64, reporter: TrafficReporter) -> Self {
        Self::bytes_only(inner, conn_id, reporter, true)
    }

    /// Meters wire byte counts (and optional initial wire samples) for relays that emit structured
    /// `HttpDirectAction` events.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wire_only_meters_bytes_and_captures_initial_banner_for_protocol_sniffing() {
        use proxytap_traffic::{
            TcpProtocol, TrafficConfig, TrafficHub, TrafficRoute, TrafficSource,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let hub = TrafficHub::new(TrafficConfig::default());
        let reporter = hub.reporter();
        let conn_id = reporter.next_conn_id();
        reporter.emit(TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: now_unix_ms(),
            dest_host: "git.example.com".to_string(),
            dest_ip: Some("203.0.113.10".to_string()),
            dest_port: 22,
            route: TrafficRoute::Proxy,
            source: TrafficSource::TransparentProxy,
            process: None,
        });

        let (mut peer, server_side) = tokio::io::duplex(4096);
        let mut tap = MeteredTapStream::wire_only(server_side, conn_id, reporter.clone());

        peer.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tap.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"SSH-2.0-OpenSSH_9.6\r\n");

        tap.write_all(b"SSH-2.0-Server\r\n").await.unwrap();
        tap.flush().await.unwrap();
        drop(tap);
        reporter.emit_lifecycle(TrafficEvent::ConnClosed {
            conn_id,
            ended_at_ms: now_unix_ms(),
            error: None,
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        let snap = hub.snapshot();
        let tcp_conn = snap
            .tcp_groups
            .iter()
            .flat_map(|g| g.connections.iter())
            .find(|c| c.conn_id == conn_id)
            .expect("tcp conn present");
        assert_eq!(tcp_conn.protocol, TcpProtocol::Ssh);
        assert_eq!(tcp_conn.sent_bytes, 21);
        assert_eq!(tcp_conn.recv_bytes, 16);
    }
}
