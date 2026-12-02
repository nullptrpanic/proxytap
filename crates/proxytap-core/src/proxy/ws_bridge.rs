use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use proxytap_traffic::{
    Direction, HttpAction, MAX_WS_FRAME_PAYLOAD, TrafficEvent, TrafficReporter, WebSocketDecoder,
    now_unix_ms,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::traffic_tap::ConnTelemetryGuard;

use super::telemetry_body::LiveAuthGate;

const WS_HALF_CLOSE_GRACE: Duration = Duration::from_secs(15);

pub async fn bridge_upgraded_websocket(
    client_upgrade: hyper::upgrade::OnUpgrade,
    upstream_upgrade: hyper::upgrade::OnUpgrade,
    telemetry: Option<(u64, u64, TrafficReporter)>,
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
        if let Some((conn_id, exchange_id, reporter)) = telemetry {
            reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseFinished {
                    exchange_id,
                    timestamp_ms: now_unix_ms(),
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: true,
                    error: Some("WebSocket upgrade failed or cancelled".to_string()),
                },
                rewrite: None,
            });
        }
        return;
    };

    let client = TokioIo::new(client_io);
    let upstream = TokioIo::new(upstream_io);
    bridge_upgraded_streams_with_grace(
        client,
        upstream,
        telemetry,
        is_websocket,
        conn_cancel,
        WS_HALF_CLOSE_GRACE,
        auth_gate,
    )
    .await;
}

pub(crate) async fn bridge_upgraded_streams_with_grace<C, U>(
    client: C,
    upstream: U,
    telemetry: Option<(u64, u64, TrafficReporter)>,
    is_websocket: bool,
    conn_cancel: CancellationToken,
    half_close_grace: Duration,
    auth_gate: Option<Arc<LiveAuthGate>>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let ws_telemetry = telemetry
        .as_ref()
        .filter(|_| is_websocket)
        .map(|(cid, eid, rep)| (*cid, *eid, rep.clone()));
    let decoder = ws_telemetry
        .as_ref()
        .map(|_| Arc::new(std::sync::Mutex::new(WebSocketDecoder::default())));
    let ws_gap = Arc::new(AtomicBool::new(false));

    let dec_c2s = decoder.clone();
    let tel_c2s = ws_telemetry.clone();
    let gap_c2s = Arc::clone(&ws_gap);
    let auth_c2s = auth_gate.clone();
    let c2s = async move {
        let mut buf = [0u8; 8192];
        let mut capture_gap = false;
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                let _ = uw.shutdown().await;
                break;
            }
            if !capture_gap
                && let (Some((conn_id, exchange_id, rep_c2s)), Some(dec_c2s)) =
                    (tel_c2s.as_ref(), dec_c2s.as_ref())
            {
                let auth_ok = auth_c2s.as_ref().is_none_or(|g| g.is_authorized());
                if !rep_c2s.is_recording() || !auth_ok {
                    // Recording paused or HTTPS MITM revoked mid-session: stop capturing frames
                    // immediately so no unauthorized plaintext is recorded and framing never desyncs.
                    capture_gap = true;
                    gap_c2s.store(true, Ordering::Release);
                } else if let Ok(mut d) = dec_c2s.lock() {
                    let frames = d.feed(
                        Direction::Outbound,
                        &buf[..n],
                        now_unix_ms(),
                        MAX_WS_FRAME_PAYLOAD,
                    );
                    if !frames.is_empty()
                        && !rep_c2s.try_emit(TrafficEvent::HttpDirectAction {
                            conn_id: *conn_id,
                            action: HttpAction::WsFrames {
                                exchange_id: *exchange_id,
                                frames,
                            },
                            rewrite: None,
                        })
                    {
                        capture_gap = true;
                        gap_c2s.store(true, Ordering::Release);
                    }
                }
            }
            uw.write_all(&buf[..n]).await?;
        }
        Ok::<_, std::io::Error>(())
    };

    let dec_s2c = decoder;
    let tel_s2c = ws_telemetry;
    let gap_s2c = Arc::clone(&ws_gap);
    let auth_s2c = auth_gate;
    let s2c = async move {
        let mut buf = [0u8; 8192];
        let mut capture_gap = false;
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = cw.shutdown().await;
                break;
            }
            if !capture_gap
                && let (Some((conn_id, exchange_id, rep_s2c)), Some(dec_s2c)) =
                    (tel_s2c.as_ref(), dec_s2c.as_ref())
            {
                let auth_ok = auth_s2c.as_ref().is_none_or(|g| g.is_authorized());
                if !rep_s2c.is_recording() || !auth_ok {
                    capture_gap = true;
                    gap_s2c.store(true, Ordering::Release);
                } else if let Ok(mut d) = dec_s2c.lock() {
                    let frames = d.feed(
                        Direction::Inbound,
                        &buf[..n],
                        now_unix_ms(),
                        MAX_WS_FRAME_PAYLOAD,
                    );
                    if !frames.is_empty()
                        && !rep_s2c.try_emit(TrafficEvent::HttpDirectAction {
                            conn_id: *conn_id,
                            action: HttpAction::WsFrames {
                                exchange_id: *exchange_id,
                                frames,
                            },
                            rewrite: None,
                        })
                    {
                        capture_gap = true;
                        gap_s2c.store(true, Ordering::Release);
                    }
                }
            }
            cw.write_all(&buf[..n]).await?;
        }
        Ok::<_, std::io::Error>(())
    };

    tokio::pin!(c2s);
    tokio::pin!(s2c);

    // Apply bounded half-close reaping uniformly across ALL upgraded bridges (including when
    // recording is paused / `telemetry == None` or for non-WS 101 upgrades) so a half-closed
    // socket with a silent peer never leaks tasks or FDs.
    let aborted = tokio::select! {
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
    };

    if let Some((conn_id, exchange_id, reporter)) = telemetry {
        reporter.emit_lifecycle(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::ResponseFinished {
                exchange_id,
                timestamp_ms: now_unix_ms(),
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: aborted || ws_gap.load(Ordering::Acquire),
                error: aborted.then(|| "upgraded tunnel closed abnormally".to_string()),
            },
            rewrite: None,
        });
    }
}
