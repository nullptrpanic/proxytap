use crate::budget::{
    exchange_payload_bytes, shed_exchange_headers_and_rewrite, shed_exchange_payloads,
};

use super::{EvictedConnMeta, MAX_EVICTED_CONN_META, TrafficStore};

impl TrafficStore {
    fn remove_evicted_tcp_conn(&mut self, id: u64) {
        let removed = self.tcp_conns.remove(&id);
        let ended_at_ms = removed
            .as_ref()
            .and_then(|c| c.ended_at_ms)
            .unwrap_or_else(crate::now_unix_ms);
        if let Some(rec) = removed
            && rec.active
        {
            self.record_evicted_conn_meta(
                id,
                EvictedConnMeta {
                    route: rec.route,
                    source: rec.source,
                    process: rec.process,
                },
            );
        }
        let direct_rev = &mut self.direct_exchange_reverse;
        self.direct_exchange_ids.retain(|(cid, _), sid| {
            let keep = *cid != id;
            if !keep {
                direct_rev.remove(sid);
            }
            keep
        });
        self.finalize_remaining_exchanges_for_conn(id, ended_at_ms, true, None);
    }

    fn record_evicted_conn_meta(&mut self, conn_id: u64, meta: EvictedConnMeta) {
        if self.evicted_conn_meta.insert(conn_id, meta).is_none() {
            self.evicted_conn_meta_order.push_back(conn_id);
        }
        while self.evicted_conn_meta_order.len() > MAX_EVICTED_CONN_META {
            if let Some(old_id) = self.evicted_conn_meta_order.pop_front() {
                self.evicted_conn_meta.remove(&old_id);
            }
        }
    }

    pub(super) fn evict_tcp_if_needed(&mut self) {
        while self.tcp_order.len() > self.config.max_tcp_connections {
            // Prefer evicting oldest closed connection first.
            let closed_pos = self
                .tcp_order
                .iter()
                .position(|id| self.tcp_conns.get(id).is_none_or(|c| !c.active));
            let victim = match closed_pos {
                Some(idx) => self.tcp_order.remove(idx),
                None => self.tcp_order.pop_front(),
            };
            if let Some(id) = victim {
                self.remove_evicted_tcp_conn(id);
            }
        }
        // Enforce `max_tcp_connections` across ALL retained connections (including hidden
        // post-clear connections and their HTTP/1.1 / HTTP/2 decoders) by evicting oldest hidden
        // connections first so repeated `clear()` can never cause unbounded memory growth.
        while self.tcp_conns.len() > self.config.max_tcp_connections {
            let victim = if let Some(id) = self.hidden_tcp_order.pop_front() {
                Some(id)
            } else {
                self.tcp_order.pop_front()
            };
            let Some(id) = victim else {
                let any_id = self.tcp_conns.keys().next().copied();
                if let Some(id) = any_id {
                    self.remove_evicted_tcp_conn(id);
                } else {
                    break;
                }
                continue;
            };
            self.remove_evicted_tcp_conn(id);
        }
    }

    pub(super) fn evict_http_if_needed(&mut self) {
        while self.http_order.len() > self.config.max_http_exchanges {
            let done_pos = self
                .http_order
                .iter()
                .position(|id| self.http_exchanges.get(id).is_none_or(|e| !e.active));
            let victim = match done_pos {
                Some(idx) => self.http_order.remove(idx),
                None => self.http_order.pop_front(),
            };
            if let Some(id) = victim {
                if let Some(key) = self.direct_exchange_reverse.remove(&id) {
                    self.direct_exchange_ids.remove(&key);
                }
                self.sse_retained_bytes.remove(&id);
                if let Some(removed) = self.http_exchanges.remove(&id) {
                    self.total_retained_payload_bytes = self
                        .total_retained_payload_bytes
                        .saturating_sub(exchange_payload_bytes(&removed));
                }
            }
        }
    }

    /// Sheds retained bodies / stream events — and, if still over budget, retained headers and
    /// rewrite audit records — from the oldest exchanges whenever global retained bytes exceed
    /// `config.max_total_payload_bytes`, preserving lightweight summaries.
    pub(super) fn enforce_global_payload_budget(&mut self, protect_exchange_id: u64) {
        let budget = self.config.max_total_payload_bytes;
        if self.total_retained_payload_bytes <= budget {
            return;
        }

        // Stage 1: shed bodies / SSE / WS payloads (oldest completed first, then oldest active).
        for only_inactive in [true, false] {
            for &id in &self.http_order {
                if self.total_retained_payload_bytes <= budget {
                    return;
                }
                if id == protect_exchange_id {
                    continue;
                }
                let Some(ex) = self.http_exchanges.get_mut(&id) else {
                    continue;
                };
                if only_inactive && ex.active {
                    continue;
                }
                let freed = shed_exchange_payloads(ex);
                if freed > 0 {
                    self.sse_retained_bytes.remove(&id);
                    self.total_retained_payload_bytes =
                        self.total_retained_payload_bytes.saturating_sub(freed);
                }
            }
        }

        // Stage 2: if large headers or rewrite records alone still exceed the budget, shed them
        // from oldest exchanges while keeping lightweight summary rows intact.
        for only_inactive in [true, false] {
            for &id in &self.http_order {
                if self.total_retained_payload_bytes <= budget {
                    return;
                }
                if id == protect_exchange_id {
                    continue;
                }
                let Some(ex) = self.http_exchanges.get_mut(&id) else {
                    continue;
                };
                if only_inactive && ex.active {
                    continue;
                }
                let freed = shed_exchange_headers_and_rewrite(ex);
                if freed > 0 {
                    self.total_retained_payload_bytes =
                        self.total_retained_payload_bytes.saturating_sub(freed);
                }
            }
        }
    }
}
