use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::budget::{
    MAX_RETAINED_HEADERS_BYTES_PER_SIDE, MAX_RETAINED_REWRITE_BYTES, cap_event_before_enqueue,
    estimate_event_bytes,
};
use crate::model::*;
use crate::overflow::{QueuedTrafficEvent, SharedTrafficQueue, TrafficQueueState};
use crate::store::{TrafficConfig, TrafficStore};

/// Current wall-clock timestamp in Unix milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Cheap, cloneable, non-blocking OTel-style telemetry emitter passed into the proxy data plane.
/// Emitting an event NEVER blocks network I/O; when paused or saturated, body/content events are
/// dropped cleanly while lifecycle terminations coalesce into a bounded overflow buffer.
#[derive(Clone)]
pub struct TrafficReporter {
    queue: Option<Arc<SharedTrafficQueue>>,
    max_header_cap: usize,
    max_rewrite_cap: usize,
    recording: Arc<AtomicBool>,
    next_conn_id: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
    clear_epoch: Arc<AtomicU64>,
}

impl std::fmt::Debug for TrafficReporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficReporter")
            .field("active", &self.queue.is_some())
            .field("recording", &self.is_recording())
            .finish()
    }
}

impl TrafficReporter {
    /// Returns a zero-overhead no-op reporter for tests or headless engine runs.
    pub fn noop() -> Self {
        Self {
            queue: None,
            max_header_cap: MAX_RETAINED_HEADERS_BYTES_PER_SIDE,
            max_rewrite_cap: MAX_RETAINED_REWRITE_BYTES,
            recording: Arc::new(AtomicBool::new(false)),
            next_conn_id: Arc::new(AtomicU64::new(0)),
            dropped_events: Arc::new(AtomicU64::new(0)),
            clear_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    #[inline]
    pub fn is_recording(&self) -> bool {
        self.queue.is_some() && self.recording.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn next_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Emits a telemetry event without ever blocking the caller.
    #[inline]
    pub fn emit(&self, event: TrafficEvent) {
        let _ = self.try_emit(event);
    }

    /// Attempts to emit a telemetry event when recording is active, returning `true` if queued
    /// and `false` if paused, inactive, or dropped due to event/byte saturation or active overflow.
    #[inline]
    pub fn try_emit(&self, mut event: TrafficEvent) -> bool {
        if !self.is_recording() {
            return false;
        }
        let Some(shared) = self.queue.as_ref() else {
            return false;
        };
        cap_event_before_enqueue(&mut event, self.max_header_cap, self.max_rewrite_cap);
        let ev_bytes = estimate_event_bytes(&event);

        let Ok(mut state) = shared.state.lock() else {
            return false;
        };
        if state.closed {
            return false;
        }
        // Strict causality guard: while lifecycle events are buffered in `overflow`, reject all
        // `try_emit` events (including new `ConnOpened` / `RequestStarted` and body chunks) so no
        // event can land in `queue` and be drained AHEAD of older events in `overflow`.
        if !state.overflow.is_empty()
            || state.queue.len() >= state.max_events
            || state.queue_bytes.saturating_add(ev_bytes) > state.max_queue_bytes
        {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let was_empty = !state.has_pending_work();
        let queued = QueuedTrafficEvent {
            clear_epoch: self.clear_epoch.load(Ordering::Acquire),
            event,
        };
        state.queue.push_back((queued, ev_bytes));
        state.queue_bytes = state.queue_bytes.saturating_add(ev_bytes);
        if was_empty {
            shared.cvar.notify_one();
        }
        true
    }

    /// Emits a lifecycle event even if recording was toggled off mid-connection or the main queue
    /// is saturated, coalescing terminal transitions into the bounded overflow buffer so active
    /// exchanges and connections never get stuck open indefinitely.
    #[inline]
    pub fn emit_lifecycle(&self, mut event: TrafficEvent) {
        let Some(shared) = self.queue.as_ref() else {
            return;
        };
        cap_event_before_enqueue(&mut event, self.max_header_cap, self.max_rewrite_cap);
        let ev_bytes = estimate_event_bytes(&event);

        let Ok(mut state) = shared.state.lock() else {
            return;
        };
        if state.closed {
            return;
        }
        let was_empty = !state.has_pending_work();
        let queued = QueuedTrafficEvent {
            clear_epoch: self.clear_epoch.load(Ordering::Acquire),
            event,
        };
        if state.overflow.is_empty()
            && state.queue.len() < state.max_events
            && state.queue_bytes.saturating_add(ev_bytes) <= state.max_queue_bytes
        {
            state.queue.push_back((queued, ev_bytes));
            state.queue_bytes = state.queue_bytes.saturating_add(ev_bytes);
        } else {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
            state.overflow.push(queued, ev_bytes);
        }
        if was_empty || !state.overflow.is_empty() {
            shared.cvar.notify_one();
        }
    }
}

/// Standalone telemetry hub owning the background collector thread and bounded in-memory store.
pub struct TrafficHub {
    reporter: TrafficReporter,
    pub(crate) queue: Arc<SharedTrafficQueue>,
    recording: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
    live_http_count: Arc<AtomicUsize>,
    dropped_events: Arc<AtomicU64>,
    clear_epoch: Arc<AtomicU64>,
    pub(crate) store: Arc<RwLock<TrafficStore>>,
}

impl Drop for TrafficHub {
    fn drop(&mut self) {
        if let Ok(mut state) = self.queue.state.lock() {
            state.closed = true;
            self.queue.cvar.notify_all();
        }
    }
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
        let queue = Arc::new(SharedTrafficQueue {
            state: Mutex::new(TrafficQueueState::new(&config)),
            cvar: Condvar::new(),
        });
        let max_header_cap =
            MAX_RETAINED_HEADERS_BYTES_PER_SIDE.min(config.max_total_payload_bytes);
        let max_rewrite_cap = MAX_RETAINED_REWRITE_BYTES.min(config.max_total_payload_bytes);
        let recording = Arc::new(AtomicBool::new(true));
        let next_conn_id = Arc::new(AtomicU64::new(0));
        let version = Arc::new(AtomicU64::new(1));
        let live_http_count = Arc::new(AtomicUsize::new(0));
        let dropped_events = Arc::new(AtomicU64::new(0));
        let clear_epoch = Arc::new(AtomicU64::new(0));
        let store = Arc::new(RwLock::new(TrafficStore::new(config)));

        let thread_store = Arc::clone(&store);
        let thread_version = Arc::clone(&version);
        let thread_live_http_count = Arc::clone(&live_http_count);
        let thread_clear_epoch = Arc::clone(&clear_epoch);
        let thread_queue = Arc::clone(&queue);
        let _ = std::thread::Builder::new()
            .name("proxytap-traffic-collector".to_string())
            .spawn(move || {
                let should_apply = |item: &QueuedTrafficEvent, epoch: u64| {
                    item.clear_epoch >= epoch
                        || matches!(item.event, TrafficEvent::ConnClosed { .. })
                };
                loop {
                    {
                        let Ok(mut state) = thread_queue.state.lock() else {
                            break;
                        };
                        while !state.closed && !state.has_pending_work() {
                            match thread_queue.cvar.wait(state) {
                                Ok(g) => state = g,
                                Err(_) => return,
                            }
                        }
                        if state.closed && !state.has_pending_work() {
                            break;
                        }
                    }

                    // Strict total lock order: acquire `store.write()` BEFORE briefly locking
                    // `queue.state` to pop a batch (matching `clear()`), preventing deadlocks and
                    // ensuring `clear()` atomically fences stale events before releasing `store`.
                    let mut should_exit = false;
                    let mut did_work = false;
                    if let Ok(mut guard) = thread_store.write() {
                        let (batch, drained_overflow) = match thread_queue.state.lock() {
                            Ok(mut state) => {
                                let mut batch = Vec::with_capacity(state.queue.len().min(256));
                                for _ in 0..256 {
                                    if let Some((item, bytes)) = state.queue.pop_front() {
                                        state.queue_bytes = state.queue_bytes.saturating_sub(bytes);
                                        batch.push(item);
                                    } else {
                                        break;
                                    }
                                }
                                // Drain coalesced lifecycle overflow ONLY when `queue` is observed
                                // empty under the EXACT SAME lock so causal ordering is unbroken.
                                let overflow =
                                    if state.queue.is_empty() && !state.overflow.is_empty() {
                                        Some(state.overflow.take_all())
                                    } else {
                                        None
                                    };
                                should_exit = state.closed && !state.has_pending_work();
                                (batch, overflow)
                            }
                            Err(_) => break,
                        };

                        let epoch = thread_clear_epoch.load(Ordering::Acquire);
                        if !batch.is_empty() {
                            did_work = true;
                            for item in batch {
                                if should_apply(&item, epoch) {
                                    guard.apply(item.event);
                                }
                            }
                        }
                        if let Some(drained) = drained_overflow {
                            did_work = true;
                            let latest_epoch = thread_clear_epoch.load(Ordering::Acquire);
                            for item in drained.started {
                                if should_apply(&item, latest_epoch) {
                                    guard.apply(item.event);
                                }
                            }
                            for item in drained.finished {
                                if should_apply(&item, latest_epoch) {
                                    guard.apply(item.event);
                                }
                            }
                            for (cid, eid, ts, ev_ep) in drained.evicted_finish_keys {
                                if ev_ep >= latest_epoch {
                                    guard.finalize_aborted_direct_exchange(cid, eid, ts);
                                }
                            }
                            if let Some((cutoff_ms, ev_ep)) = drained.finish_saturation_cutoff
                                && ev_ep >= latest_epoch
                            {
                                guard.finalize_active_exchanges_started_at_or_before(
                                    cutoff_ms,
                                    now_unix_ms(),
                                );
                            }
                            for item in drained.closed {
                                if should_apply(&item, latest_epoch) {
                                    guard.apply(item.event);
                                }
                            }
                            for (cid, ended_at_ms) in drained.evicted_close_keys {
                                guard.apply(TrafficEvent::ConnClosed {
                                    conn_id: cid,
                                    ended_at_ms,
                                    error: Some("overflow_evicted".to_string()),
                                });
                            }
                            if let Some(cutoff_ms) = drained.close_saturation_cutoff_ms {
                                guard.close_active_conns_started_at_or_before(
                                    cutoff_ms,
                                    now_unix_ms(),
                                );
                            }
                        }
                        if did_work {
                            thread_live_http_count.store(guard.http_count(), Ordering::Release);
                        }
                    }
                    if did_work {
                        thread_version.fetch_add(1, Ordering::Release);
                    }
                    if should_exit {
                        break;
                    }
                }
            });

        let reporter = TrafficReporter {
            queue: Some(Arc::clone(&queue)),
            max_header_cap,
            max_rewrite_cap,
            recording: Arc::clone(&recording),
            next_conn_id,
            dropped_events: Arc::clone(&dropped_events),
            clear_epoch: Arc::clone(&clear_epoch),
        };

        Arc::new(Self {
            reporter,
            queue,
            recording,
            version,
            live_http_count,
            dropped_events,
            clear_epoch,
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

    /// Lock-free count of HTTP exchanges currently retained in the live ring buffer.
    pub fn live_http_count(&self) -> usize {
        self.live_http_count.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        // Bump clear_epoch BEFORE acquiring `store.write()` so any collector batch running after
        // we release the lock drops all pre-clear queued events even when the queue is full.
        let next_epoch = self.clear_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(mut guard) = self.store.write() {
            if let Ok(mut state) = self.queue.state.lock() {
                state.prune_before_epoch(next_epoch);
            }
            guard.clear();
            self.live_http_count.store(0, Ordering::Release);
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

    /// Snapshots all visible TCP groups and all full HTTP exchanges in one atomic read lock for
    /// ZIP export.
    pub fn export_snapshot(&self) -> crate::TrafficExportSnapshot {
        let now = now_unix_ms();
        match self.store.read() {
            Ok(guard) => guard.export_snapshot(now),
            Err(_) => crate::TrafficExportSnapshot {
                exported_at_ms: now,
                ..crate::TrafficExportSnapshot::default()
            },
        }
    }
}
