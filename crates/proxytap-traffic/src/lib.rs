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

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub use http_action::HttpAction;
pub use model::*;
pub use sse::SseStreamParser;
pub use store::TrafficConfig;
pub use ws::WebSocketDecoder;

use store::{
    MAX_RETAINED_ERROR_BYTES, MAX_RETAINED_HEADERS_BYTES_PER_SIDE, MAX_RETAINED_HOST_BYTES,
    MAX_RETAINED_METHOD_BYTES, MAX_RETAINED_PATH_BYTES, MAX_RETAINED_REWRITE_BYTES,
    MAX_RETAINED_STATUS_TEXT_BYTES, TrafficStore, cap_retained_headers, cap_retained_string,
    cap_rewrite_summary,
};

const MAX_QUEUE_BYTES_CEILING: usize = 16 * 1024 * 1024;
const MIN_QUEUE_BYTES: usize = 16 * 1024;
const HEADER_TRUNCATION_SENTINEL_SLACK: usize = 64;

/// Current wall-clock timestamp in Unix milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

struct QueuedTrafficEvent {
    clear_epoch: u64,
    event: TrafficEvent,
}

fn estimate_header_pairs_bytes(headers: &[(String, String)]) -> usize {
    headers
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(48))
        .sum()
}

fn estimate_rewrite_bytes(rewrite: Option<&HttpRewriteSummary>) -> usize {
    let Some(r) = rewrite else {
        return 0;
    };
    let rec_bytes = |rec: &HeaderRewriteRecord| {
        rec.name
            .len()
            .saturating_add(rec.value.as_ref().map_or(0, String::len))
            .saturating_add(rec.old_value.as_ref().map_or(0, String::len))
            .saturating_add(64)
    };
    r.matched_rule_name
        .as_ref()
        .map_or(0, String::len)
        .saturating_add(r.request_changes.iter().map(rec_bytes).sum::<usize>())
        .saturating_add(r.response_changes.iter().map(rec_bytes).sum::<usize>())
}

fn estimate_event_bytes(event: &TrafficEvent) -> usize {
    match event {
        TrafficEvent::ClearAll => 64,
        TrafficEvent::ConnOpened {
            dest_host,
            dest_ip,
            process,
            ..
        } => 192usize
            .saturating_add(dest_host.len())
            .saturating_add(dest_ip.as_ref().map_or(0, String::len))
            .saturating_add(process.as_ref().map_or(0, |p| {
                p.name
                    .len()
                    .saturating_add(p.detail.as_ref().map_or(0, String::len))
                    .saturating_add(48)
            })),
        TrafficEvent::ConnMetaUpdated {
            dest_ip,
            dns_reference_ip,
            dest_host,
            process,
            ..
        } => 192usize
            .saturating_add(dest_ip.as_ref().map_or(0, String::len))
            .saturating_add(dns_reference_ip.as_ref().map_or(0, String::len))
            .saturating_add(dest_host.as_ref().map_or(0, String::len))
            .saturating_add(process.as_ref().map_or(0, |p| {
                p.name
                    .len()
                    .saturating_add(p.detail.as_ref().map_or(0, String::len))
                    .saturating_add(48)
            })),
        TrafficEvent::ConnBytes { .. } => 96,
        TrafficEvent::ConnWireSample { data, .. } => 128usize.saturating_add(data.len()),
        TrafficEvent::ConnPlaintextChunk { data, .. } => 160usize.saturating_add(data.len()),
        TrafficEvent::ConnClosed { error, .. } => {
            128usize.saturating_add(error.as_ref().map_or(0, String::len))
        }
        TrafficEvent::HttpDirectAction {
            action, rewrite, ..
        } => {
            let rw = estimate_rewrite_bytes(rewrite.as_ref());
            let act = match action {
                HttpAction::RequestStarted {
                    method,
                    scheme,
                    host,
                    path,
                    protocol,
                    headers,
                    ..
                } => 256usize
                    .saturating_add(method.len())
                    .saturating_add(scheme.len())
                    .saturating_add(host.len())
                    .saturating_add(path.len())
                    .saturating_add(protocol.len())
                    .saturating_add(estimate_header_pairs_bytes(headers)),
                HttpAction::RequestBodyChunk { data, .. } => 128usize.saturating_add(data.len()),
                HttpAction::ResponseStarted {
                    status_text,
                    protocol,
                    headers,
                    ..
                } => 224usize
                    .saturating_add(status_text.len())
                    .saturating_add(protocol.len())
                    .saturating_add(estimate_header_pairs_bytes(headers)),
                HttpAction::ResponseBodyChunk {
                    data, sse_events, ..
                } => {
                    let sse_bytes: usize = sse_events
                        .iter()
                        .map(|e| {
                            e.event_type
                                .len()
                                .saturating_add(e.id.as_ref().map_or(0, String::len))
                                .saturating_add(e.data.len())
                                .saturating_add(64)
                        })
                        .sum();
                    160usize
                        .saturating_add(data.len())
                        .saturating_add(sse_bytes)
                }
                HttpAction::ResponseFinished {
                    sse_events, error, ..
                } => {
                    let sse_bytes: usize = sse_events
                        .iter()
                        .map(|e| {
                            e.event_type
                                .len()
                                .saturating_add(e.id.as_ref().map_or(0, String::len))
                                .saturating_add(e.data.len())
                                .saturating_add(64)
                        })
                        .sum();
                    160usize
                        .saturating_add(sse_bytes)
                        .saturating_add(error.as_ref().map_or(0, String::len))
                }
                HttpAction::WsFrames { frames, .. } => {
                    let ws_bytes: usize = frames
                        .iter()
                        .map(|f| {
                            f.payload_bytes
                                .len()
                                .saturating_add(f.payload_text.as_ref().map_or(0, String::len))
                                .saturating_add(64)
                        })
                        .sum();
                    128usize.saturating_add(ws_bytes)
                }
            };
            act.saturating_add(rw)
        }
    }
}

/// Truncates oversized request/response headers, URL paths, status lines, and rewrite summaries
/// BEFORE entering the bounded telemetry queue so a burst of huge headers cannot spike queue RAM.
/// Preserves `+64` bytes above the store's retention cap so `TrafficStore` still detects truncation
/// and sets `headers_truncated = true` accurately.
fn cap_event_before_enqueue(
    event: &mut TrafficEvent,
    max_header_cap: usize,
    max_rewrite_cap: usize,
) {
    let header_pre_cap = max_header_cap.saturating_add(HEADER_TRUNCATION_SENTINEL_SLACK);
    let rewrite_pre_cap = max_rewrite_cap.saturating_add(HEADER_TRUNCATION_SENTINEL_SLACK);
    if let TrafficEvent::HttpDirectAction {
        action, rewrite, ..
    } = event
    {
        if let Some(rw) = rewrite.as_mut() {
            cap_rewrite_summary(rw, rewrite_pre_cap);
        }
        match action {
            HttpAction::RequestStarted {
                method,
                host,
                path,
                headers,
                ..
            } => {
                let (m, _) = cap_retained_string(std::mem::take(method), MAX_RETAINED_METHOD_BYTES);
                *method = m;
                let (h, _) = cap_retained_string(std::mem::take(host), MAX_RETAINED_HOST_BYTES);
                *host = h;
                let (p, _) = cap_retained_string(std::mem::take(path), MAX_RETAINED_PATH_BYTES);
                *path = p;
                let (capped, _) = cap_retained_headers(std::mem::take(headers), header_pre_cap);
                *headers = capped;
            }
            HttpAction::ResponseStarted {
                status_text,
                headers,
                ..
            } => {
                let (st, _) = cap_retained_string(
                    std::mem::take(status_text),
                    MAX_RETAINED_STATUS_TEXT_BYTES,
                );
                *status_text = st;
                let orig = std::mem::take(headers);
                let total_hdr_bytes: usize = orig.iter().map(|(k, v)| k.len() + v.len()).sum();
                if total_hdr_bytes > header_pre_cap {
                    // Hoist `content-type` and `content-encoding` ahead of truncation so
                    // `TrafficStore` still classifies SSE/JSON and decompresses accurately.
                    let mut prioritized = Vec::with_capacity(orig.len().min(64));
                    let mut rest = Vec::new();
                    for (k, v) in orig {
                        if k.eq_ignore_ascii_case("content-type")
                            || k.eq_ignore_ascii_case("content-encoding")
                        {
                            prioritized.push((k, v));
                        } else {
                            rest.push((k, v));
                        }
                    }
                    prioritized.extend(rest);
                    let (capped, _) = cap_retained_headers(prioritized, header_pre_cap);
                    *headers = capped;
                } else {
                    *headers = orig;
                }
            }
            HttpAction::ResponseFinished { error, .. } => {
                if let Some(err) = error.take() {
                    let (capped, _) = cap_retained_string(err, MAX_RETAINED_ERROR_BYTES);
                    *error = Some(capped);
                }
            }
            _ => {}
        }
    } else if let TrafficEvent::ConnClosed { error, .. } = event
        && let Some(err) = error.take()
    {
        let (capped, _) = cap_retained_string(err, MAX_RETAINED_ERROR_BYTES);
        *error = Some(capped);
    }
}

/// Drained batch from `LifecycleOverflow`, applied in strict causal order after the main queue
/// empties (`ResponseStarted` -> `ResponseFinished` -> `ConnClosed`).
struct DrainedLifecycleOverflow {
    started: Vec<QueuedTrafficEvent>,
    finished: Vec<QueuedTrafficEvent>,
    evicted_finish_keys: Vec<(u64, u64, i64, u64)>,
    finish_saturation_cutoff: Option<(i64, u64)>,
    closed: Vec<QueuedTrafficEvent>,
    evicted_close_keys: Vec<(u64, i64)>,
    close_saturation_cutoff_ms: Option<i64>,
}

/// Bounded coalescing side-buffer for lifecycle transitions (`ResponseStarted`,
/// `ResponseFinished`, `ConnClosed`) whenever the main bounded queue is saturated. Synchronized
/// under the same `Mutex<TrafficQueueState>` as the main queue so causal ordering is strictly
/// preserved and total buffered bytes stay capped.
struct LifecycleOverflow {
    started_responses: BTreeMap<(u64, u64), (QueuedTrafficEvent, usize)>,
    finished_exchanges: BTreeMap<(u64, u64), (QueuedTrafficEvent, usize)>,
    closed_conns: BTreeMap<u64, (QueuedTrafficEvent, usize)>,
    /// Compact finish tombstones `(conn_id, exchange_id, timestamp_ms, clear_epoch)` for entries
    /// displaced when `finished_exchanges` reaches capacity.
    evicted_finish_keys: Vec<(u64, u64, i64, u64)>,
    /// Compact close tombstones `(conn_id, ended_at_ms)` for entries displaced when `closed_conns`
    /// reaches capacity.
    evicted_close_keys: Vec<(u64, i64)>,
    /// Fallback saturation cutoff `(timestamp_ms, clear_epoch)` if an extreme burst exceeds even
    /// the compact tombstone budget, ensuring visible exchanges still converge to `incomplete`.
    finish_saturation_cutoff: Option<(i64, u64)>,
    close_saturation_cutoff_ms: Option<i64>,
    max_exchanges: usize,
    max_conns: usize,
    retained_bytes: usize,
    max_overflow_bytes: usize,
}

impl LifecycleOverflow {
    fn new(max_exchanges: usize, max_conns: usize, max_overflow_bytes: usize) -> Self {
        Self {
            started_responses: BTreeMap::new(),
            finished_exchanges: BTreeMap::new(),
            closed_conns: BTreeMap::new(),
            evicted_finish_keys: Vec::new(),
            evicted_close_keys: Vec::new(),
            finish_saturation_cutoff: None,
            close_saturation_cutoff_ms: None,
            max_exchanges: max_exchanges.max(256),
            max_conns: max_conns.max(256),
            retained_bytes: 0,
            max_overflow_bytes: max_overflow_bytes.max(MIN_QUEUE_BYTES),
        }
    }

    fn is_empty(&self) -> bool {
        self.started_responses.is_empty()
            && self.finished_exchanges.is_empty()
            && self.closed_conns.is_empty()
            && self.evicted_finish_keys.is_empty()
            && self.evicted_close_keys.is_empty()
            && self.finish_saturation_cutoff.is_none()
            && self.close_saturation_cutoff_ms.is_none()
    }

    fn record_evicted_finish(&mut self, conn_id: u64, exchange_id: u64, ts: i64, epoch: u64) {
        let cap = self.max_exchanges.saturating_mul(4);
        if self.evicted_finish_keys.len() < cap {
            self.evicted_finish_keys
                .push((conn_id, exchange_id, ts, epoch));
        } else {
            self.finish_saturation_cutoff = Some(match self.finish_saturation_cutoff {
                Some((prev_ts, prev_ep)) => (prev_ts.max(ts), prev_ep.max(epoch)),
                None => (ts, epoch),
            });
        }
    }

    fn record_evicted_close(&mut self, conn_id: u64, ended_at_ms: i64) {
        let cap = self.max_conns.saturating_mul(4);
        if self.evicted_close_keys.len() < cap {
            self.evicted_close_keys.push((conn_id, ended_at_ms));
        } else {
            self.close_saturation_cutoff_ms = Some(
                self.close_saturation_cutoff_ms
                    .map_or(ended_at_ms, |prev| prev.max(ended_at_ms)),
            );
        }
    }

    fn push(&mut self, mut queued: QueuedTrafficEvent, mut ev_bytes: usize) {
        match &mut queued.event {
            TrafficEvent::HttpDirectAction {
                conn_id,
                action:
                    HttpAction::ResponseFinished {
                        exchange_id,
                        timestamp_ms,
                        sse_events,
                        sse_truncated,
                        aborted,
                        error,
                    },
                rewrite,
            } => {
                // Force `aborted = true` and drop buffered SSE payloads on overflow: the main
                // queue was saturated so earlier chunks may have been lost.
                *aborted = true;
                *sse_truncated = true;
                sse_events.clear();
                *rewrite = None;
                ev_bytes = 160usize.saturating_add(error.as_ref().map_or(0, String::len));
                let key = (*conn_id, *exchange_id);
                let ts = *timestamp_ms;
                let ep = queued.clear_epoch;
                if self.finished_exchanges.contains_key(&key)
                    || self.finished_exchanges.len() < self.max_exchanges
                {
                    if let Some((_, prev_bytes)) =
                        self.finished_exchanges.insert(key, (queued, ev_bytes))
                    {
                        self.retained_bytes = self.retained_bytes.saturating_sub(prev_bytes);
                    }
                    self.retained_bytes = self.retained_bytes.saturating_add(ev_bytes);
                } else if self
                    .finished_exchanges
                    .first_key_value()
                    .is_some_and(|(&oldest_key, _)| key > oldest_key)
                {
                    if let Some((old_key, (old_ev, old_bytes))) =
                        self.finished_exchanges.pop_first()
                    {
                        self.retained_bytes = self.retained_bytes.saturating_sub(old_bytes);
                        let old_ts = match &old_ev.event {
                            TrafficEvent::HttpDirectAction {
                                action: HttpAction::ResponseFinished { timestamp_ms, .. },
                                ..
                            } => *timestamp_ms,
                            _ => ts,
                        };
                        self.record_evicted_finish(
                            old_key.0,
                            old_key.1,
                            old_ts,
                            old_ev.clear_epoch,
                        );
                    }
                    self.finished_exchanges.insert(key, (queued, ev_bytes));
                    self.retained_bytes = self.retained_bytes.saturating_add(ev_bytes);
                } else {
                    self.record_evicted_finish(key.0, key.1, ts, ep);
                }
            }
            TrafficEvent::HttpDirectAction {
                conn_id,
                action:
                    HttpAction::ResponseStarted {
                        exchange_id,
                        status_text,
                        protocol,
                        headers,
                        ..
                    },
                rewrite,
            } => {
                let key = (*conn_id, *exchange_id);
                let replaced_bytes = self.started_responses.get(&key).map_or(0, |(_, b)| *b);
                // Enforce the overflow byte budget: if retaining full headers would exceed
                // `max_overflow_bytes`, downgrade this buffered `ResponseStarted` to minimal
                // headerless metadata (status, protocol, kind, timestamp) so status still
                // converges without allowing unbounded overflow RAM growth.
                if self
                    .retained_bytes
                    .saturating_sub(replaced_bytes)
                    .saturating_add(ev_bytes)
                    > self.max_overflow_bytes
                {
                    headers.clear();
                    *rewrite = None;
                    ev_bytes = 224usize
                        .saturating_add(status_text.len())
                        .saturating_add(protocol.len());
                }
                if self.started_responses.contains_key(&key)
                    || self.started_responses.len() < self.max_exchanges
                {
                    if let Some((_, prev_bytes)) =
                        self.started_responses.insert(key, (queued, ev_bytes))
                    {
                        self.retained_bytes = self.retained_bytes.saturating_sub(prev_bytes);
                    }
                    self.retained_bytes = self.retained_bytes.saturating_add(ev_bytes);
                } else if self
                    .started_responses
                    .first_key_value()
                    .is_some_and(|(&oldest_key, _)| key > oldest_key)
                {
                    if let Some((_, (_, old_bytes))) = self.started_responses.pop_first() {
                        self.retained_bytes = self.retained_bytes.saturating_sub(old_bytes);
                    }
                    self.started_responses.insert(key, (queued, ev_bytes));
                    self.retained_bytes = self.retained_bytes.saturating_add(ev_bytes);
                }
            }
            TrafficEvent::ConnClosed {
                conn_id,
                ended_at_ms,
                ..
            } => {
                let key = *conn_id;
                let ts = *ended_at_ms;
                if self.closed_conns.contains_key(&key) || self.closed_conns.len() < self.max_conns
                {
                    if let Some((_, prev_bytes)) = self.closed_conns.insert(key, (queued, ev_bytes))
                    {
                        self.retained_bytes = self.retained_bytes.saturating_sub(prev_bytes);
                    }
                    self.retained_bytes = self.retained_bytes.saturating_add(ev_bytes);
                } else if self
                    .closed_conns
                    .first_key_value()
                    .is_some_and(|(&oldest_key, _)| key > oldest_key)
                {
                    if let Some((old_key, (old_ev, old_bytes))) = self.closed_conns.pop_first() {
                        self.retained_bytes = self.retained_bytes.saturating_sub(old_bytes);
                        let old_ts = match &old_ev.event {
                            TrafficEvent::ConnClosed { ended_at_ms, .. } => *ended_at_ms,
                            _ => ts,
                        };
                        self.record_evicted_close(old_key, old_ts);
                    }
                    self.closed_conns.insert(key, (queued, ev_bytes));
                    self.retained_bytes = self.retained_bytes.saturating_add(ev_bytes);
                } else {
                    self.record_evicted_close(key, ts);
                }
            }
            _ => {}
        }
    }

    fn take_all(&mut self) -> DrainedLifecycleOverflow {
        self.retained_bytes = 0;
        DrainedLifecycleOverflow {
            started: std::mem::take(&mut self.started_responses)
                .into_values()
                .map(|(ev, _)| ev)
                .collect(),
            finished: std::mem::take(&mut self.finished_exchanges)
                .into_values()
                .map(|(ev, _)| ev)
                .collect(),
            evicted_finish_keys: std::mem::take(&mut self.evicted_finish_keys),
            finish_saturation_cutoff: self.finish_saturation_cutoff.take(),
            closed: std::mem::take(&mut self.closed_conns)
                .into_values()
                .map(|(ev, _)| ev)
                .collect(),
            evicted_close_keys: std::mem::take(&mut self.evicted_close_keys),
            close_saturation_cutoff_ms: self.close_saturation_cutoff_ms.take(),
        }
    }

    fn prune_before_epoch(&mut self, epoch: u64) {
        self.started_responses.retain(|_, (v, b)| {
            let keep = v.clear_epoch >= epoch;
            if !keep {
                self.retained_bytes = self.retained_bytes.saturating_sub(*b);
            }
            keep
        });
        self.finished_exchanges.retain(|_, (v, b)| {
            let keep = v.clear_epoch >= epoch;
            if !keep {
                self.retained_bytes = self.retained_bytes.saturating_sub(*b);
            }
            keep
        });
        self.evicted_finish_keys
            .retain(|(_, _, _, ev_ep)| *ev_ep >= epoch);
        if self
            .finish_saturation_cutoff
            .is_some_and(|(_, ev_ep)| ev_ep < epoch)
        {
            self.finish_saturation_cutoff = None;
        }
    }
}

/// Unified bounded queue + coalescing lifecycle overflow protected by a single `Mutex` + `Condvar`.
/// Eliminates the TOCTOU causality-inversion window between a separate channel and overflow lock:
/// while `overflow` is non-empty, `try_emit` rejects all new events so nothing can be enqueued
/// ahead of buffered overflow events, and the collector drains `overflow` ONLY when `queue` is
/// atomically observed empty under the exact same lock.
struct TrafficQueueState {
    queue: VecDeque<(QueuedTrafficEvent, usize)>,
    queue_bytes: usize,
    overflow: LifecycleOverflow,
    closed: bool,
    max_events: usize,
    max_queue_bytes: usize,
}

impl TrafficQueueState {
    fn new(config: &TrafficConfig) -> Self {
        let max_events = config.channel_capacity.max(256);
        let max_queue_bytes = config
            .max_total_payload_bytes
            .clamp(MIN_QUEUE_BYTES, MAX_QUEUE_BYTES_CEILING);
        let max_overflow_bytes = (max_queue_bytes / 2).max(MIN_QUEUE_BYTES);
        Self {
            queue: VecDeque::new(),
            queue_bytes: 0,
            overflow: LifecycleOverflow::new(
                config.max_http_exchanges.saturating_mul(2),
                config.max_tcp_connections.saturating_mul(2),
                max_overflow_bytes,
            ),
            closed: false,
            max_events,
            max_queue_bytes,
        }
    }

    fn has_pending_work(&self) -> bool {
        !self.queue.is_empty() || !self.overflow.is_empty()
    }

    fn prune_before_epoch(&mut self, epoch: u64) {
        self.queue.retain(|(item, bytes)| {
            let keep =
                item.clear_epoch >= epoch || matches!(item.event, TrafficEvent::ConnClosed { .. });
            if !keep {
                self.queue_bytes = self.queue_bytes.saturating_sub(*bytes);
            }
            keep
        });
        self.overflow.prune_before_epoch(epoch);
    }
}

struct SharedTrafficQueue {
    state: Mutex<TrafficQueueState>,
    cvar: Condvar,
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
    queue: Arc<SharedTrafficQueue>,
    recording: Arc<AtomicBool>,
    version: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
    clear_epoch: Arc<AtomicU64>,
    store: Arc<RwLock<TrafficStore>>,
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
        let dropped_events = Arc::new(AtomicU64::new(0));
        let clear_epoch = Arc::new(AtomicU64::new(0));
        let store = Arc::new(RwLock::new(TrafficStore::new(config)));

        let thread_store = Arc::clone(&store);
        let thread_version = Arc::clone(&version);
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

    pub fn clear(&self) {
        // Bump clear_epoch BEFORE acquiring `store.write()` so any collector batch running after
        // we release the lock drops all pre-clear queued events even when the queue is full.
        let next_epoch = self.clear_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(mut guard) = self.store.write() {
            if let Ok(mut state) = self.queue.state.lock() {
                state.prune_before_epoch(next_epoch);
            }
            guard.clear();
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

    #[test]
    fn clear_epoch_drops_queued_pre_clear_events_even_under_channel_saturation() {
        let hub = TrafficHub::new(TrafficConfig {
            channel_capacity: 64,
            ..TrafficConfig::default()
        });
        let rep = hub.reporter();
        for i in 0..500u64 {
            rep.emit(TrafficEvent::ConnOpened {
                conn_id: rep.next_conn_id(),
                started_at_ms: i as i64,
                dest_host: "spam.example.com".into(),
                dest_ip: Some("1.2.3.4".into()),
                dest_port: 443,
                route: TrafficRoute::Proxy,
                source: TrafficSource::SystemProxy,
                process: None,
            });
        }
        // Clear immediately while events are still queued in the channel.
        hub.clear();
        std::thread::sleep(Duration::from_millis(80));
        let snap = hub.snapshot();
        assert_eq!(
            snap.total_tcp_connections, 0,
            "pre-clear queued events must not resurrect after clear()"
        );
    }

    #[test]
    fn lifecycle_finish_and_close_converge_even_when_main_channel_is_saturated() {
        let hub = TrafficHub::new(TrafficConfig {
            channel_capacity: 256,
            ..TrafficConfig::default()
        });
        let rep = hub.reporter();
        let conn_id = rep.next_conn_id();

        rep.emit(TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: 1000,
            dest_host: "saturated.example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        rep.emit(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::RequestStarted {
                exchange_id: 1,
                stream_id: None,
                method: "GET".into(),
                scheme: "https".into(),
                host: "saturated.example.com".into(),
                port: 443,
                path: "/big".into(),
                protocol: "HTTP/2".into(),
                headers: vec![("host".into(), "saturated.example.com".into())],
                header_bytes: 32,
                timestamp_ms: 1001,
            },
            rewrite: None,
        });

        // Wait until the active exchange is visible in store.
        for _ in 0..40 {
            let snap = hub.snapshot();
            if snap.http_exchanges.len() == 1 && snap.http_exchanges[0].active {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(hub.snapshot().http_exchanges.len(), 1);
        assert!(hub.snapshot().http_exchanges[0].active);

        // Hold `store.write()` to deterministically block the collector thread and saturate the
        // 256-slot main channel, then emit `ResponseStarted`, `ResponseFinished`, and `ConnClosed`
        // via `emit_lifecycle` while the channel is completely full!
        {
            let _block_collector = hub.store.write().unwrap();
            for seq in 0..400u64 {
                rep.emit(TrafficEvent::ConnBytes {
                    conn_id,
                    direction: Direction::Inbound,
                    bytes: 1 + (seq % 16),
                });
            }
            rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseStarted {
                    exchange_id: 1,
                    status: 200,
                    status_text: "OK".into(),
                    protocol: "HTTP/2".into(),
                    headers: vec![("content-type".into(), "text/plain".into())],
                    header_bytes: 24,
                    kind: HttpKind::Http,
                    timestamp_ms: 1010,
                },
                rewrite: None,
            });
            rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseFinished {
                    exchange_id: 1,
                    timestamp_ms: 1020,
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: false,
                    error: None,
                },
                rewrite: None,
            });
            rep.emit_lifecycle(TrafficEvent::ConnClosed {
                conn_id,
                ended_at_ms: 1030,
                error: None,
            });
        }

        // Once the collector resumes, both the exchange and TCP connection MUST converge to
        // finished/closed and flag `incomplete` due to saturation overflow!
        let mut converged = false;
        for _ in 0..50 {
            let snap = hub.snapshot();
            if snap.active_tcp_connections == 0
                && snap.http_exchanges.len() == 1
                && !snap.http_exchanges[0].active
            {
                converged = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let snap = hub.snapshot();
        assert!(
            converged,
            "exchange & connection must converge after channel saturation (snap={snap:?})"
        );
        assert!(snap.dropped_events > 0);
        let detail = hub.http_exchange(snap.http_exchanges[0].id).unwrap();
        assert!(!detail.active);
        assert!(detail.incomplete, "overflowed finish must mark incomplete");
        assert!(detail.response_body_truncated);
        assert_eq!(detail.status, Some(200));
    }

    #[test]
    fn overflow_preserves_response_started_before_finished_and_converges_when_saturated_by_evicted()
    {
        // A08 + A09 combined regression:
        // 1) `max_http_exchanges = 1`, create 256 evicted exchanges + 1 retained exchange (id 257).
        // 2) Saturate main channel, overflow `ResponseStarted(200)` for exchange 257, then let a
        //    main-channel slot open BEFORE emitting `ResponseFinished` for all 256 evicted + 257.
        // 3) Exchange 257 MUST retain status 200 & headers (no Finish overtaking Start) AND MUST
        //    converge to `active = false, incomplete = true` (never dropped by evicted finishes).
        let hub = TrafficHub::new(TrafficConfig {
            channel_capacity: 256,
            max_http_exchanges: 1,
            ..TrafficConfig::default()
        });
        let rep = hub.reporter();
        let conn_id = rep.next_conn_id();
        rep.emit(TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: 1000,
            dest_host: "example.com".to_string(),
            dest_ip: Some("1.2.3.4".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        for eid in 1..=257u64 {
            rep.emit(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::RequestStarted {
                    exchange_id: eid,
                    stream_id: None,
                    method: "GET".to_string(),
                    scheme: "https".to_string(),
                    host: "example.com".to_string(),
                    port: 443,
                    path: format!("/r/{eid}"),
                    protocol: "HTTP/1.1".to_string(),
                    headers: Vec::new(),
                    header_bytes: 0,
                    timestamp_ms: 1000 + eid as i64,
                },
                rewrite: None,
            });
            // Keep channel from dropping initial RequestStarted events.
            if eid % 64 == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        // Wait until exchange 257 is visible in store (and 1..=256 are evicted).
        for _ in 0..80 {
            let snap = hub.snapshot();
            if snap.http_exchanges.len() == 1 && snap.http_exchanges[0].path == "/r/257" {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(hub.snapshot().http_exchanges[0].path, "/r/257");

        // Pause collector via store write lock, saturate main channel, push ResponseStarted(257)
        // into overflow, then push 256 evicted finishes + retained finish(257).
        {
            let _pause = hub.store.write().unwrap();
            for _ in 0..320 {
                rep.emit(TrafficEvent::ConnBytes {
                    conn_id,
                    direction: Direction::Inbound,
                    bytes: 1,
                });
            }
            rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseStarted {
                    exchange_id: 257,
                    status: 200,
                    status_text: "OK".to_string(),
                    protocol: "HTTP/1.1".to_string(),
                    headers: vec![("x-order-check".to_string(), "ok".to_string())],
                    header_bytes: 32,
                    kind: HttpKind::Http,
                    timestamp_ms: 2000,
                },
                rewrite: None,
            });
            for eid in 1..=257u64 {
                rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
                    conn_id,
                    action: HttpAction::ResponseFinished {
                        exchange_id: eid,
                        timestamp_ms: 2100 + eid as i64,
                        sse_events: Vec::new(),
                        sse_truncated: false,
                        aborted: false,
                        error: None,
                    },
                    rewrite: None,
                });
            }
        }

        let mut converged = false;
        for _ in 0..80 {
            let snap = hub.snapshot();
            if snap.http_exchanges.len() == 1 && !snap.http_exchanges[0].active {
                converged = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(converged, "retained exchange 257 must converge to inactive");
        let snap = hub.snapshot();
        let detail = hub.http_exchange(snap.http_exchanges[0].id).unwrap();
        assert_eq!(detail.path, "/r/257");
        assert!(!detail.active);
        assert!(detail.incomplete);
        assert_eq!(
            detail.status,
            Some(200),
            "ResponseFinished must never overtake buffered ResponseStarted"
        );
        assert!(
            detail
                .response_headers
                .iter()
                .any(|(k, v)| k == "x-order-check" && v == "ok")
        );
    }

    #[test]
    fn overflow_rejects_new_try_emit_until_drained_preventing_causality_inversion() {
        let hub = TrafficHub::new(TrafficConfig {
            channel_capacity: 256,
            ..TrafficConfig::default()
        });
        let rep = hub.reporter();
        let conn_id = rep.next_conn_id();
        rep.emit(TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: 1000,
            dest_host: "order.example.com".to_string(),
            dest_ip: Some("1.2.3.4".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        for _ in 0..40 {
            if hub.snapshot().total_tcp_connections == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        // Pause collector, saturate queue, push `ConnClosed` into `overflow`, then remove one item
        // from `queue` (simulating a concurrent partial drain) while `overflow` is still non-empty.
        // A new `try_emit` (`ConnOpened` / `RequestStarted`) MUST still be rejected rather than
        // jumping into `queue` ahead of `overflow`.
        {
            let _pause = hub.store.write().unwrap();
            for _ in 0..300 {
                let _ = rep.try_emit(TrafficEvent::ConnBytes {
                    conn_id,
                    direction: Direction::Inbound,
                    bytes: 1,
                });
            }
            rep.emit_lifecycle(TrafficEvent::ConnClosed {
                conn_id,
                ended_at_ms: 2000,
                error: None,
            });
            // Even if queue slots free up while overflow is non-empty, `try_emit` must return false.
            {
                let mut st = hub.queue.state.lock().unwrap();
                assert!(!st.overflow.is_empty());
                let _ = st.queue.pop_front();
            }
            let injected_start = rep.try_emit(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::RequestStarted {
                    exchange_id: 99,
                    stream_id: None,
                    method: "GET".to_string(),
                    scheme: "https".to_string(),
                    host: "order.example.com".to_string(),
                    port: 443,
                    path: "/must-not-leapfrog".to_string(),
                    protocol: "HTTP/1.1".to_string(),
                    headers: Vec::new(),
                    header_bytes: 0,
                    timestamp_ms: 2001,
                },
                rewrite: None,
            });
            assert!(
                !injected_start,
                "try_emit must drop new starts while overflow is non-empty"
            );
        }

        // Once collector resumes, conn_id converges closed and no leapfrogged active exchange exists.
        for _ in 0..50 {
            let snap = hub.snapshot();
            if snap.active_tcp_connections == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let snap = hub.snapshot();
        assert_eq!(snap.active_tcp_connections, 0);
        assert!(snap.http_exchanges.is_empty());
    }

    #[test]
    fn queue_and_overflow_enforce_byte_budget_under_oversized_headers() {
        // Use a tight 64 KiB budget so oversized 1 MiB header events deterministically exercise
        // pre-enqueue header truncation, queue byte backpressure, and overflow header downgrade.
        let hub = TrafficHub::new(TrafficConfig {
            channel_capacity: 512,
            max_total_payload_bytes: 64 * 1024,
            ..TrafficConfig::default()
        });
        let rep = hub.reporter();
        let conn_id = rep.next_conn_id();
        rep.emit(TrafficEvent::ConnOpened {
            conn_id,
            started_at_ms: 1000,
            dest_host: "big-hdr.example.com".to_string(),
            dest_ip: Some("1.2.3.4".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        // Seed one small exchange so we can later verify overflow ResponseStarted downgrade.
        rep.emit(TrafficEvent::HttpDirectAction {
            conn_id,
            action: HttpAction::RequestStarted {
                exchange_id: 1,
                stream_id: None,
                method: "GET".to_string(),
                scheme: "https".to_string(),
                host: "big-hdr.example.com".to_string(),
                port: 443,
                path: "/seeded".to_string(),
                protocol: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                header_bytes: 0,
                timestamp_ms: 1001,
            },
            rewrite: None,
        });
        for _ in 0..40 {
            if hub.snapshot().http_exchanges.len() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        let one_mib_value = "x".repeat(1024 * 1024);
        {
            let _pause = hub.store.write().unwrap();
            let mut accepted = 0usize;
            for eid in 2..=20u64 {
                if rep.try_emit(TrafficEvent::HttpDirectAction {
                    conn_id,
                    action: HttpAction::RequestStarted {
                        exchange_id: eid,
                        stream_id: None,
                        method: "GET".to_string(),
                        scheme: "https".to_string(),
                        host: "big-hdr.example.com".to_string(),
                        port: 443,
                        path: format!("/big/{eid}"),
                        protocol: "HTTP/1.1".to_string(),
                        headers: vec![("x-huge".to_string(), one_mib_value.clone())],
                        header_bytes: one_mib_value.len() as u64,
                        timestamp_ms: 1010 + eid as i64,
                    },
                    rewrite: None,
                }) {
                    accepted += 1;
                }
            }
            // Queue byte budget (64 KiB) must reject events well before 512 slots fill up.
            assert!(
                accepted < 10,
                "byte budget must bound queued oversized events (accepted={accepted})"
            );
            {
                let st = hub.queue.state.lock().unwrap();
                assert!(
                    st.queue_bytes <= st.max_queue_bytes,
                    "queue_bytes={} exceeded max_queue_bytes={}",
                    st.queue_bytes,
                    st.max_queue_bytes
                );
            }

            // Emit an oversized ResponseStarted via `emit_lifecycle` — it overflows and exceeds
            // `max_overflow_bytes` (32 KiB), so overflow must downgrade it to minimal headerless
            // metadata while preserving status 200.
            rep.emit_lifecycle(TrafficEvent::HttpDirectAction {
                conn_id,
                action: HttpAction::ResponseStarted {
                    exchange_id: 1,
                    status: 200,
                    status_text: "OK".to_string(),
                    protocol: "HTTP/1.1".to_string(),
                    headers: vec![("x-huge-resp".to_string(), one_mib_value.clone())],
                    header_bytes: one_mib_value.len() as u64,
                    kind: HttpKind::Http,
                    timestamp_ms: 2000,
                },
                rewrite: None,
            });
            {
                let st = hub.queue.state.lock().unwrap();
                assert!(
                    st.overflow.retained_bytes <= st.overflow.max_overflow_bytes,
                    "overflow retained_bytes={} exceeded max_overflow_bytes={}",
                    st.overflow.retained_bytes,
                    st.overflow.max_overflow_bytes
                );
            }
        }

        let mut saw_status = false;
        for _ in 0..60 {
            let snap = hub.snapshot();
            if snap
                .http_exchanges
                .iter()
                .any(|e| e.path == "/seeded" && e.status == Some(200))
            {
                saw_status = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            saw_status,
            "downgraded overflow ResponseStarted must still deliver status 200"
        );
        let seeded_id = hub
            .snapshot()
            .http_exchanges
            .iter()
            .find(|e| e.path == "/seeded")
            .unwrap()
            .id;
        let detail = hub.http_exchange(seeded_id).unwrap();
        assert_eq!(detail.status, Some(200));
        assert!(
            detail.response_headers.is_empty(),
            "oversized overflow ResponseStarted should have downgraded headers to stay within budget"
        );
    }
}
