use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use proxytap_traffic::{
    Direction, HttpAction, MAX_WS_FRAME_PAYLOAD, TrafficEvent, TrafficReporter, WebSocketDecoder,
    now_unix_ms,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::traffic_tap::ConnTelemetryGuard;

use super::exchange::Exchange;
use super::telemetry_body::LiveAuthGate;

const WS_HALF_CLOSE_GRACE: Duration = Duration::from_secs(15);

pub(super) async fn bridge_upgraded_websocket(
    client_upgrade: hyper::upgrade::OnUpgrade,
    upstream_upgrade: hyper::upgrade::OnUpgrade,
    exchange: Exchange,
    conn_guard: Option<Arc<ConnTelemetryGuard>>,
    is_websocket: bool,
    conn_cancel: CancellationToken,
    auth_gate: Option<Arc<LiveAuthGate>>,
) {
    // Hold `_conn_guard` for the full lifetime of the upgraded tunnel so `ConnClosed` is not
    // emitted prematurely when hyper finishes the HTTP 101 handoff.
    let _conn_guard = conn_guard;
    let upgraded = tokio::select! {
        _ = conn_cancel.cancelled() => None,
        pair = async { tokio::join!(client_upgrade, upstream_upgrade) } => match pair {
            (Ok(c), Ok(u)) => Some((c, u)),
            _ => None,
        },
    };
    let Some((client_io, upstream_io)) = upgraded else {
        // Drop finalizes an unsuccessful handoff, including an aborted task.
        return;
    };

    let client = TokioIo::new(client_io);
    let upstream = TokioIo::new(upstream_io);
    bridge_upgraded_streams_with_grace(
        client,
        upstream,
        exchange,
        is_websocket,
        conn_cancel,
        WS_HALF_CLOSE_GRACE,
        auth_gate,
    )
    .await;
}

pub(super) async fn bridge_upgraded_streams_with_grace<C, U>(
    client: C,
    upstream: U,
    exchange: Exchange,
    is_websocket: bool,
    conn_cancel: CancellationToken,
    half_close_grace: Duration,
    auth_gate: Option<Arc<LiveAuthGate>>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (cr, cw) = tokio::io::split(client);
    let (ur, uw) = tokio::io::split(upstream);
    let capture = exchange.upgrade_telemetry().filter(|_| is_websocket).map(
        |(conn_id, exchange_id, reporter)| WsCapture {
            conn_id,
            exchange_id,
            reporter,
            auth: auth_gate.as_deref(),
            decoder: Mutex::default(),
            gap: AtomicBool::new(false),
        },
    );

    let aborted = {
        let c2s = relay_direction(cr, uw, Direction::Outbound, capture.as_ref());
        let s2c = relay_direction(ur, cw, Direction::Inbound, capture.as_ref());
        tokio::pin!(c2s);
        tokio::pin!(s2c);

        // Apply bounded half-close reaping uniformly across ALL upgraded bridges (including when
        // recording is paused or for non-WS 101 upgrades) so a half-closed
        // socket with a silent peer never leaks tasks or FDs.
        tokio::select! {
            _ = conn_cancel.cancelled() => true,
            r1 = &mut c2s => match r1 {
                Ok(()) => tokio::select! {
                    _ = conn_cancel.cancelled() => true,
                    drain = tokio::time::timeout(half_close_grace, &mut s2c) => {
                        !matches!(drain, Ok(Ok(())))
                    }
                },
                Err(_) => true,
            },
            r2 = &mut s2c => match r2 {
                Ok(()) => tokio::select! {
                    _ = conn_cancel.cancelled() => true,
                    drain = tokio::time::timeout(half_close_grace, &mut c2s) => {
                        !matches!(drain, Ok(Ok(())))
                    }
                },
                Err(_) => true,
            },
        }
    };

    let gap = capture
        .as_ref()
        .is_some_and(|c| c.gap.load(Ordering::Acquire));
    exchange.finish_upgrade(aborted, gap);
}

// Both directions share frame sequence numbers but lose framing independently.
struct WsCapture<'a> {
    conn_id: u64,
    exchange_id: u64,
    reporter: &'a TrafficReporter,
    auth: Option<&'a LiveAuthGate>,
    decoder: Mutex<WebSocketDecoder>,
    gap: AtomicBool,
}

impl WsCapture<'_> {
    fn record(&self, direction: Direction, bytes: &[u8]) -> bool {
        if !self.reporter.is_recording() || self.auth.is_some_and(|g| !g.is_authorized()) {
            return false;
        }
        let Ok(mut decoder) = self.decoder.lock() else {
            return false;
        };
        let frames = decoder.feed(direction, bytes, now_unix_ms(), MAX_WS_FRAME_PAYLOAD);
        frames.is_empty()
            || self.reporter.try_emit(TrafficEvent::HttpDirectAction {
                conn_id: self.conn_id,
                action: HttpAction::WsFrames {
                    exchange_id: self.exchange_id,
                    frames,
                },
                rewrite: None,
            })
    }
}

async fn relay_direction(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    direction: Direction,
    mut capture: Option<&WsCapture<'_>>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        if let Some(ws) = capture
            && !ws.record(direction, &buf[..n])
        {
            // Never resume mid-frame after a pause, authorization change or queue drop.
            ws.gap.store(true, Ordering::Release);
            capture = None;
        }
        writer.write_all(&buf[..n]).await?;
    }
}
