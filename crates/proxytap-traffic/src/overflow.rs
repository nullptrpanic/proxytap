use std::collections::{BTreeMap, VecDeque};
use std::sync::{Condvar, Mutex};

use crate::http_action::HttpAction;
use crate::model::TrafficEvent;
use crate::store::TrafficConfig;

const MAX_QUEUE_BYTES_CEILING: usize = 16 * 1024 * 1024;
const MIN_QUEUE_BYTES: usize = 16 * 1024;

pub(crate) struct QueuedTrafficEvent {
    pub(crate) clear_epoch: u64,
    pub(crate) event: TrafficEvent,
}

/// Drained batch from `LifecycleOverflow`, applied in strict causal order after the main queue
/// empties (`ResponseStarted` -> `ResponseFinished` -> `ConnClosed`).
pub(crate) struct DrainedLifecycleOverflow {
    pub(crate) started: Vec<QueuedTrafficEvent>,
    pub(crate) finished: Vec<QueuedTrafficEvent>,
    pub(crate) evicted_finish_keys: Vec<(u64, u64, i64, u64)>,
    pub(crate) finish_saturation_cutoff: Option<(i64, u64)>,
    pub(crate) closed: Vec<QueuedTrafficEvent>,
    pub(crate) evicted_close_keys: Vec<(u64, i64)>,
    pub(crate) close_saturation_cutoff_ms: Option<i64>,
}

/// Bounded coalescing side-buffer for lifecycle transitions (`ResponseStarted`,
/// `ResponseFinished`, `ConnClosed`) whenever the main bounded queue is saturated. Synchronized
/// under the same `Mutex<TrafficQueueState>` as the main queue so causal ordering is strictly
/// preserved and total buffered bytes stay capped.
pub(crate) struct LifecycleOverflow {
    started_responses: BTreeMap<(u64, u64), (QueuedTrafficEvent, usize)>,
    finished_exchanges: BTreeMap<(u64, u64), (QueuedTrafficEvent, usize)>,
    closed_conns: BTreeMap<u64, (QueuedTrafficEvent, usize)>,
    /// Compact finish tombstones `(conn_id, exchange_id, timestamp_ms, clear_epoch)` for entries
    /// displaced when `finished_exchanges` reaches capacity.
    pub(crate) evicted_finish_keys: Vec<(u64, u64, i64, u64)>,
    /// Compact close tombstones `(conn_id, ended_at_ms)` for entries displaced when `closed_conns`
    /// reaches capacity.
    pub(crate) evicted_close_keys: Vec<(u64, i64)>,
    /// Fallback saturation cutoff `(timestamp_ms, clear_epoch)` if an extreme burst exceeds even
    /// the compact tombstone budget, ensuring visible exchanges still converge to `incomplete`.
    pub(crate) finish_saturation_cutoff: Option<(i64, u64)>,
    pub(crate) close_saturation_cutoff_ms: Option<i64>,
    max_exchanges: usize,
    max_conns: usize,
    pub(crate) retained_bytes: usize,
    pub(crate) max_overflow_bytes: usize,
}

impl LifecycleOverflow {
    pub(crate) fn new(max_exchanges: usize, max_conns: usize, max_overflow_bytes: usize) -> Self {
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

    pub(crate) fn is_empty(&self) -> bool {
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

    pub(crate) fn push(&mut self, mut queued: QueuedTrafficEvent, mut ev_bytes: usize) {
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

    pub(crate) fn take_all(&mut self) -> DrainedLifecycleOverflow {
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

    pub(crate) fn prune_before_epoch(&mut self, epoch: u64) {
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
pub(crate) struct TrafficQueueState {
    pub(crate) queue: VecDeque<(QueuedTrafficEvent, usize)>,
    pub(crate) queue_bytes: usize,
    pub(crate) overflow: LifecycleOverflow,
    pub(crate) closed: bool,
    pub(crate) max_events: usize,
    pub(crate) max_queue_bytes: usize,
}

impl TrafficQueueState {
    pub(crate) fn new(config: &TrafficConfig) -> Self {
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

    /// Return the event if the main queue cannot accept it. New events cannot
    /// overtake older lifecycle events waiting in the overflow buffer.
    pub(crate) fn try_push(
        &mut self,
        event: QueuedTrafficEvent,
        bytes: usize,
    ) -> Option<QueuedTrafficEvent> {
        let total = self.queue_bytes.saturating_add(bytes);
        if !self.overflow.is_empty()
            || self.queue.len() >= self.max_events
            || total > self.max_queue_bytes
        {
            return Some(event);
        }
        self.queue.push_back((event, bytes));
        self.queue_bytes = total;
        None
    }

    pub(crate) fn has_pending_work(&self) -> bool {
        !self.queue.is_empty() || !self.overflow.is_empty()
    }

    pub(crate) fn prune_before_epoch(&mut self, epoch: u64) {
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

pub(crate) struct SharedTrafficQueue {
    pub(crate) state: Mutex<TrafficQueueState>,
    pub(crate) cvar: Condvar,
}
