mod decompress;
mod hpack;
mod http1;
mod http2;
mod http_action;
pub mod model;
pub mod protocol;
mod sse;
pub mod store;
mod ws;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub use model::*;
pub use store::TrafficConfig;

use store::TrafficStore;

/// Current wall-clock timestamp in Unix milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Cheap, cloneable, non-blocking OTel-style telemetry emitter passed into the proxy data plane.
/// Emitting an event NEVER blocks network I/O; when paused or saturated, events are dropped cleanly.
#[derive(Clone)]
pub struct TrafficReporter {
    tx: Option<SyncSender<TrafficEvent>>,
    recording: Arc<AtomicBool>,
    next_conn_id: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
}

impl std::fmt::Debug for TrafficReporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficReporter")
            .field("active", &self.tx.is_some())
            .field("recording", &self.is_recording())
            .finish()
    }
}

impl TrafficReporter {
    /// Returns a zero-overhead no-op reporter for tests or headless engine runs.
    pub fn noop() -> Self {
        Self {
            tx: None,
            recording: Arc::new(AtomicBool::new(false)),
            next_conn_id: Arc::new(AtomicU64::new(0)),
            dropped_events: Arc::new(AtomicU64::new(0)),
        }
    }

    #[inline]
    pub fn is_recording(&self) -> bool {
        self.tx.is_some() && self.recording.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn next_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Emits a telemetry event without ever blocking the caller.
    #[inline]
    pub fn emit(&self, event: TrafficEvent) {
        if !self.is_recording() {
            return;
        }
        let Some(tx) = self.tx.as_ref() else {
            return;
        };
        if let Err(TrySendError::Full(_)) = tx.try_send(event) {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Emits a lifecycle event even if recording was toggled off mid-connection (so active
    /// connections are cleanly marked closed rather than stuck forever).
    #[inline]
    pub fn emit_lifecycle(&self, event: TrafficEvent) {
        let Some(tx) = self.tx.as_ref() else {
            return;
        };
        if let Err(TrySendError::Full(_)) = tx.try_send(event) {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Standalone telemetry hub owning the background collector thread and bounded in-memory store.
pub struct TrafficHub {
    reporter: TrafficReporter,
    recording: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
    store: Arc<RwLock<TrafficStore>>,
}

impl std::fmt::Debug for TrafficHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficHub")
            .field("version", &self.version())
            .field("recording", &self.is_recording())
            .finish()
    }
}

impl TrafficHub {
    pub fn new(config: TrafficConfig) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<TrafficEvent>(config.channel_capacity.max(256));
        let recording = Arc::new(AtomicBool::new(true));
        let next_conn_id = Arc::new(AtomicU64::new(0));
        let version = Arc::new(AtomicU64::new(1));
        let dropped_events = Arc::new(AtomicU64::new(0));
        let store = Arc::new(RwLock::new(TrafficStore::new(config)));

        let thread_store = Arc::clone(&store);
        let thread_version = Arc::clone(&version);
        let _ = std::thread::Builder::new()
            .name("proxytap-traffic-collector".to_string())
            .spawn(move || {
                while let Ok(first) = rx.recv() {
                    if let Ok(mut guard) = thread_store.write() {
                        guard.apply(first);
                        // Batch-drain any immediately queued events under one write lock.
                        for _ in 0..256 {
                            match rx.try_recv() {
                                Ok(evt) => guard.apply(evt),
                                Err(_) => break,
                            }
                        }
                    }
                    thread_version.fetch_add(1, Ordering::Release);
                }
            });

        let reporter = TrafficReporter {
            tx: Some(tx),
            recording: Arc::clone(&recording),
            next_conn_id,
            dropped_events: Arc::clone(&dropped_events),
        };

        Arc::new(Self {
            reporter,
            recording,
            version,
            dropped_events,
            store,
        })
    }

    pub fn reporter(&self) -> TrafficReporter {
        self.reporter.clone()
    }

    pub fn is_recording(&self) -> bool {
        self.recording.load(Ordering::Relaxed)
    }

    pub fn set_recording(&self, enabled: bool) {
        self.recording.store(enabled, Ordering::Relaxed);
        self.version.fetch_add(1, Ordering::Release);
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.store.write() {
            guard.clear();
        }
        if let Some(tx) = self.reporter.tx.as_ref() {
            let _ = tx.try_send(TrafficEvent::ClearAll);
        }
        self.version.fetch_add(1, Ordering::Release);
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        let ver = self.version();
        let rec = self.is_recording();
        let dropped = self.dropped_events.load(Ordering::Relaxed);
        match self.store.read() {
            Ok(guard) => guard.snapshot(ver, rec, dropped),
            Err(_) => TrafficSnapshot {
                version: ver,
                recording: rec,
                dropped_events: dropped,
                ..TrafficSnapshot::default()
            },
        }
    }

    /// On-demand lookup of a single full HTTP exchange (with headers, bodies, SSE & WS payloads)
    /// so periodic UI list refreshes never deep-copy payload buffers.
    pub fn http_exchange(&self, id: u64) -> Option<HttpExchangeSnapshot> {
        self.store.read().ok().and_then(|g| g.http_exchange(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn end_to_end_hub_groups_tcp_by_ip_port_and_decodes_http_and_sse() {
        let hub = TrafficHub::new(TrafficConfig::default());
        let rep = hub.reporter();

        let c1 = rep.next_conn_id();
        rep.emit(TrafficEvent::ConnOpened {
            conn_id: c1,
            started_at_ms: 1000,
            dest_host: "api.openai.com".into(),
            dest_ip: Some("162.159.140.245".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: Some(ProcessInfo {
                pid: Some(42),
                name: "Cursor".into(),
                detail: None,
            }),
        });
        rep.emit(TrafficEvent::ConnBytes {
            conn_id: c1,
            direction: Direction::Outbound,
            bytes: 512,
        });
        rep.emit(TrafficEvent::ConnBytes {
            conn_id: c1,
            direction: Direction::Inbound,
            bytes: 2048,
        });
        rep.emit(TrafficEvent::ConnPlaintextChunk {
            conn_id: c1,
            protocol: PlaintextProtocol::Http1,
            scheme: "https",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: b"GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\n\r\n".to_vec(),
            timestamp_ms: 1010,
        });
        rep.emit(TrafficEvent::ConnPlaintextChunk {
            conn_id: c1,
            protocol: PlaintextProtocol::Http1,
            scheme: "https",
            direction: Direction::Inbound,
            chunk_seq: 0,
            data: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_vec(),
            timestamp_ms: 1050,
        });
        rep.emit_lifecycle(TrafficEvent::ConnClosed {
            conn_id: c1,
            ended_at_ms: 1060,
            error: None,
        });

        let c2 = rep.next_conn_id();
        rep.emit(TrafficEvent::ConnOpened {
            conn_id: c2,
            started_at_ms: 1100,
            dest_host: "chatgpt.com".into(),
            dest_ip: Some("162.159.140.245".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });

        // Wait briefly for collector thread to drain.
        for _ in 0..40 {
            let snap = hub.snapshot();
            if snap.tcp_groups.len() == 1
                && snap.tcp_groups[0].total_count == 2
                && snap.http_exchanges.len() == 1
                && !snap.http_exchanges[0].active
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let snap = hub.snapshot();
        assert_eq!(snap.tcp_groups.len(), 1);
        assert_eq!(snap.tcp_groups[0].group_key, "162.159.140.245:443");
        assert_eq!(snap.tcp_groups[0].total_count, 2);
        assert_eq!(snap.tcp_groups[0].active_count, 1);
        assert_eq!(snap.http_exchanges.len(), 1);
        let summary = &snap.http_exchanges[0];
        assert_eq!(summary.status, Some(200));
        assert_eq!(
            summary.process.as_ref().map(|p| p.name.as_str()),
            Some("Cursor")
        );
        let detail = hub.http_exchange(summary.id).expect("detail present");
        assert_eq!(detail.response_body, b"{\"ok\":true}");
    }
}
