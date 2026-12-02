mod eviction;
mod http_state;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::budget::{
    MAX_RETAINED_ERROR_BYTES, MAX_RETAINED_REWRITE_BYTES, MAX_WS_FRAME_PAYLOAD,
    cap_retained_string, cap_rewrite_summary, exchange_payload_bytes, rewrite_summary_bytes,
};
use crate::http_action::HttpAction;
use crate::http1::Http1ConnDecoder;
use crate::http2::Http2ConnDecoder;
use crate::model::*;
use crate::protocol::identify_protocol;

const MAX_WIRE_SAMPLE_BYTES: usize = 16 * 1024;
pub(super) const MAX_EVICTED_CONN_META: usize = 4_096;

#[derive(Debug, Clone)]
pub struct TrafficConfig {
    pub max_tcp_connections: usize,
    pub max_http_exchanges: usize,
    pub max_body_bytes: usize,
    pub max_stream_events: usize,
    /// Global cap on retained HTTP request/response bodies + SSE/WS payloads across all exchanges.
    pub max_total_payload_bytes: usize,
    pub channel_capacity: usize,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        Self {
            max_tcp_connections: 1_000,
            max_http_exchanges: 2_000,
            max_body_bytes: 2 * 1024 * 1024,
            max_stream_events: 1_000,
            max_total_payload_bytes: 64 * 1024 * 1024,
            channel_capacity: 8_192,
        }
    }
}

#[derive(Debug)]
enum PlaintextDecoder {
    Http1(Box<Http1ConnDecoder>),
    Http2(Box<Http2ConnDecoder>),
}

#[derive(Debug)]
struct TcpConnRecord {
    conn_id: u64,
    dest_host: String,
    dest_ip: Option<String>,
    dns_reference_ip: Option<String>,
    dest_port: u16,
    active: bool,
    /// Active connections remain in `tcp_conns` across `clear()` so keep-alive / HTTP/2 decoders
    /// stay synchronized; they stay hidden from the TCP list until new post-clear activity arrives.
    hidden_after_clear: bool,
    started_at_ms: i64,
    ended_at_ms: Option<i64>,
    sent_bytes: u64,
    recv_bytes: u64,
    protocol: TcpProtocol,
    protocol_reason: ProtocolReason,
    route: TrafficRoute,
    source: TrafficSource,
    process: Option<ProcessInfo>,
    tls: Option<TlsHandshakeInfo>,
    http_count: usize,
    error: Option<String>,
    client_wire_sample: Vec<u8>,
    server_wire_sample: Vec<u8>,
    expected_out_chunk_seq: u64,
    expected_in_chunk_seq: u64,
    stream_desynced: bool,
    decoder: Option<PlaintextDecoder>,
}

impl TcpConnRecord {
    fn group_addr(&self) -> String {
        self.dest_ip
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.dest_host.clone())
    }

    fn refresh_protocol(&mut self) {
        let (proto, reason, tls) = identify_protocol(
            self.dest_port,
            &self.client_wire_sample,
            &self.server_wire_sample,
        );
        self.protocol = proto;
        self.protocol_reason = reason;
        if let Some(info) = tls {
            self.tls = Some(info);
        }
    }

    fn to_snapshot(&self) -> TcpConnectionSnapshot {
        TcpConnectionSnapshot {
            conn_id: self.conn_id,
            group_addr: self.group_addr(),
            dest_ip: self.dest_ip.clone(),
            dns_reference_ip: self.dns_reference_ip.clone(),
            dest_host: self.dest_host.clone(),
            dest_port: self.dest_port,
            active: self.active,
            started_at_ms: self.started_at_ms,
            ended_at_ms: self.ended_at_ms,
            sent_bytes: self.sent_bytes,
            recv_bytes: self.recv_bytes,
            protocol: self.protocol.clone(),
            protocol_reason: self.protocol_reason.clone(),
            route: self.route,
            source: self.source,
            process: self.process.clone(),
            tls: self.tls.clone(),
            http_count: self.http_count,
            error: self.error.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct EvictedConnMeta {
    route: TrafficRoute,
    source: TrafficSource,
    process: Option<ProcessInfo>,
}

/// Bounded in-memory telemetry store owned by the collector thread and queried by the UI.
pub struct TrafficStore {
    config: TrafficConfig,
    next_exchange_id: u64,
    tcp_order: VecDeque<u64>,
    hidden_tcp_order: VecDeque<u64>,
    tcp_conns: HashMap<u64, TcpConnRecord>,
    /// Bounded tombstone cache preserving `(route, source, process)` for still-active TCP
    /// connections evicted from `tcp_conns`, so subsequent `HttpDirectAction` events on those
    /// long-lived connections never fall back to inaccurate default attribution.
    evicted_conn_meta_order: VecDeque<u64>,
    evicted_conn_meta: HashMap<u64, EvictedConnMeta>,
    http_order: VecDeque<u64>,
    http_exchanges: HashMap<u64, HttpExchangeSnapshot>,
    direct_exchange_ids: HashMap<(u64, u64), u64>,
    direct_exchange_reverse: HashMap<u64, (u64, u64)>,
    sse_retained_bytes: HashMap<u64, usize>,
    total_retained_payload_bytes: usize,
    total_sent_bytes: u64,
    total_recv_bytes: u64,
}

impl TrafficStore {
    pub fn new(config: TrafficConfig) -> Self {
        Self {
            config,
            next_exchange_id: 0,
            tcp_order: VecDeque::new(),
            hidden_tcp_order: VecDeque::new(),
            tcp_conns: HashMap::new(),
            evicted_conn_meta_order: VecDeque::new(),
            evicted_conn_meta: HashMap::new(),
            http_order: VecDeque::new(),
            http_exchanges: HashMap::new(),
            direct_exchange_ids: HashMap::new(),
            direct_exchange_reverse: HashMap::new(),
            sse_retained_bytes: HashMap::new(),
            total_retained_payload_bytes: 0,
            total_sent_bytes: 0,
            total_recv_bytes: 0,
        }
    }

    pub fn apply(&mut self, event: TrafficEvent) {
        match event {
            TrafficEvent::ClearAll => self.clear(),
            TrafficEvent::ConnOpened {
                conn_id,
                started_at_ms,
                dest_host,
                dest_ip,
                dest_port,
                route,
                source,
                process,
            } => {
                let mut rec = TcpConnRecord {
                    conn_id,
                    dest_host,
                    dest_ip,
                    dns_reference_ip: None,
                    dest_port,
                    active: true,
                    hidden_after_clear: false,
                    started_at_ms,
                    ended_at_ms: None,
                    sent_bytes: 0,
                    recv_bytes: 0,
                    protocol: TcpProtocol::Tcp,
                    protocol_reason: ProtocolReason::TcpPassthrough,
                    route,
                    source,
                    process,
                    tls: None,
                    http_count: 0,
                    error: None,
                    client_wire_sample: Vec::new(),
                    server_wire_sample: Vec::new(),
                    expected_out_chunk_seq: 0,
                    expected_in_chunk_seq: 0,
                    stream_desynced: false,
                    decoder: None,
                };
                rec.refresh_protocol();
                self.tcp_conns.insert(conn_id, rec);
                self.tcp_order.push_back(conn_id);
                self.evict_tcp_if_needed();
            }
            TrafficEvent::ConnMetaUpdated {
                conn_id,
                dest_ip,
                dns_reference_ip,
                dest_host,
                route,
                process,
            } => {
                if let Some(rec) = self.tcp_conns.get_mut(&conn_id) {
                    if let Some(ip) = dest_ip
                        && !ip.is_empty()
                    {
                        rec.dest_ip = Some(ip);
                    }
                    if let Some(ref_ip) = dns_reference_ip
                        && !ref_ip.is_empty()
                    {
                        rec.dns_reference_ip = Some(ref_ip);
                    }
                    if let Some(host) = dest_host
                        && !host.is_empty()
                    {
                        rec.dest_host = host;
                    }
                    if let Some(r) = route {
                        rec.route = r;
                    }
                    if let Some(proc_info) = process.clone() {
                        rec.process = Some(proc_info);
                    }
                } else if let Some(meta) = self.evicted_conn_meta.get_mut(&conn_id) {
                    if let Some(r) = route {
                        meta.route = r;
                    }
                    if let Some(proc_info) = process.clone() {
                        meta.process = Some(proc_info);
                    }
                }
                if let Some(proc_info) = process {
                    for ex in self.http_exchanges.values_mut() {
                        if ex.conn_id == conn_id && ex.process.is_none() {
                            ex.process = Some(proc_info.clone());
                        }
                    }
                }
            }
            TrafficEvent::ConnBytes {
                conn_id,
                direction,
                bytes,
            } => {
                if bytes == 0 {
                    return;
                }
                match direction {
                    Direction::Outbound => self.total_sent_bytes += bytes,
                    Direction::Inbound => self.total_recv_bytes += bytes,
                }
                let mut should_unhide = false;
                if let Some(rec) = self.tcp_conns.get_mut(&conn_id) {
                    match direction {
                        Direction::Outbound => rec.sent_bytes += bytes,
                        Direction::Inbound => rec.recv_bytes += bytes,
                    }
                    should_unhide = rec.hidden_after_clear;
                }
                if should_unhide {
                    self.unhide_conn_if_needed(conn_id);
                }
            }
            TrafficEvent::ConnWireSample {
                conn_id,
                direction,
                data,
            } => {
                if let Some(rec) = self.tcp_conns.get_mut(&conn_id) {
                    let target = match direction {
                        Direction::Outbound => &mut rec.client_wire_sample,
                        Direction::Inbound => &mut rec.server_wire_sample,
                    };
                    if target.len() < MAX_WIRE_SAMPLE_BYTES {
                        let rem = MAX_WIRE_SAMPLE_BYTES - target.len();
                        let take = data.len().min(rem);
                        target.extend_from_slice(&data[..take]);
                        rec.refresh_protocol();
                    }
                }
            }
            TrafficEvent::ConnPlaintextChunk {
                conn_id,
                protocol,
                scheme,
                direction,
                chunk_seq,
                data,
                timestamp_ms,
            } => {
                let Some((host, port, route, source, process, already_desynced, gap_detected)) =
                    self.tcp_conns.get_mut(&conn_id).map(|r| {
                        if r.stream_desynced {
                            return (String::new(), 0, r.route, r.source, None, true, false);
                        }
                        let expected = match direction {
                            Direction::Outbound => &mut r.expected_out_chunk_seq,
                            Direction::Inbound => &mut r.expected_in_chunk_seq,
                        };
                        if chunk_seq != *expected {
                            r.stream_desynced = true;
                            return (
                                r.dest_host.clone(),
                                r.dest_port,
                                r.route,
                                r.source,
                                r.process.clone(),
                                false,
                                true,
                            );
                        }
                        *expected = chunk_seq.saturating_add(1);
                        (
                            r.dest_host.clone(),
                            r.dest_port,
                            r.route,
                            r.source,
                            r.process.clone(),
                            false,
                            false,
                        )
                    })
                else {
                    return;
                };

                if already_desynced {
                    return;
                }

                if gap_detected {
                    // Telemetry gap (pause/resume or channel saturation): abort any in-flight
                    // exchange on this connection and drop the decoder rather than corrupt framing.
                    let finish_actions = if let Some(rec) = self.tcp_conns.get_mut(&conn_id) {
                        let acts = match rec.decoder.as_mut() {
                            Some(PlaintextDecoder::Http1(d)) => d.finish(timestamp_ms, true),
                            Some(PlaintextDecoder::Http2(d)) => d.finish(timestamp_ms, true),
                            None => Vec::new(),
                        };
                        rec.decoder = None;
                        acts
                    } else {
                        Vec::new()
                    };
                    for mut action in finish_actions {
                        if let HttpAction::ResponseFinished {
                            aborted,
                            error: act_err,
                            ..
                        } = &mut action
                        {
                            *aborted = true;
                            if act_err.is_none() {
                                *act_err = Some("telemetry stream chunk gap".to_string());
                            }
                        }
                        self.apply_http_action(conn_id, route, source, &process, action);
                    }
                    self.finalize_remaining_exchanges_for_conn(
                        conn_id,
                        timestamp_ms,
                        true,
                        Some("telemetry stream chunk gap"),
                    );
                    return;
                }

                let mut next_id = self.next_exchange_id;
                let max_sse_event_bytes = self.config.max_body_bytes;
                let actions = {
                    let rec = self.tcp_conns.get_mut(&conn_id).unwrap();
                    let dec = rec.decoder.get_or_insert_with(|| match protocol {
                        PlaintextProtocol::Http1 => PlaintextDecoder::Http1(Box::new(
                            Http1ConnDecoder::new(scheme, host.clone(), port, max_sse_event_bytes),
                        )),
                        PlaintextProtocol::Http2 => PlaintextDecoder::Http2(Box::new(
                            Http2ConnDecoder::new(scheme, host.clone(), port, max_sse_event_bytes),
                        )),
                    });
                    let mut alloc = || {
                        next_id += 1;
                        next_id
                    };
                    match dec {
                        PlaintextDecoder::Http1(d) => d.feed(
                            direction,
                            &data,
                            timestamp_ms,
                            MAX_WS_FRAME_PAYLOAD,
                            &mut alloc,
                        ),
                        PlaintextDecoder::Http2(d) => {
                            d.feed(direction, &data, timestamp_ms, &mut alloc)
                        }
                    }
                };
                self.next_exchange_id = next_id;

                for action in actions {
                    self.apply_http_action(conn_id, route, source, &process, action);
                }
            }
            TrafficEvent::HttpDirectAction {
                conn_id,
                mut action,
                rewrite,
            } => {
                let (route, source, process) = self
                    .tcp_conns
                    .get(&conn_id)
                    .map(|r| (r.route, r.source, r.process.clone()))
                    .or_else(|| {
                        self.evicted_conn_meta
                            .get(&conn_id)
                            .map(|m| (m.route, m.source, m.process.clone()))
                    })
                    .unwrap_or((TrafficRoute::Proxy, TrafficSource::SystemProxy, None));

                let local_id = action.exchange_id();
                let is_start = matches!(action, HttpAction::RequestStarted { .. });
                let is_finish = matches!(action, HttpAction::ResponseFinished { .. });

                let store_id = if is_start {
                    self.next_exchange_id += 1;
                    let id = self.next_exchange_id;
                    if let Some(prev_id) = self.direct_exchange_ids.insert((conn_id, local_id), id)
                    {
                        self.direct_exchange_reverse.remove(&prev_id);
                    }
                    self.direct_exchange_reverse.insert(id, (conn_id, local_id));
                    id
                } else if let Some(&id) = self.direct_exchange_ids.get(&(conn_id, local_id)) {
                    id
                } else {
                    return;
                };

                action.set_exchange_id(store_id);
                self.apply_http_action(conn_id, route, source, &process, action);

                if let Some(summary) = rewrite
                    && !summary.is_empty()
                    && let Some(ex) = self.http_exchanges.get_mut(&store_id)
                {
                    let before = rewrite_summary_bytes(ex.rewrite.as_ref());
                    let other_bytes = exchange_payload_bytes(ex).saturating_sub(before);
                    let rewrite_cap = MAX_RETAINED_REWRITE_BYTES.min(
                        self.config
                            .max_total_payload_bytes
                            .saturating_sub(other_bytes),
                    );
                    match ex.rewrite.as_mut() {
                        Some(existing) => existing.merge(summary),
                        None => ex.rewrite = Some(summary),
                    }
                    if let Some(r) = ex.rewrite.as_mut()
                        && cap_rewrite_summary(r, rewrite_cap)
                    {
                        ex.headers_truncated = true;
                    }
                    let after = rewrite_summary_bytes(ex.rewrite.as_ref());
                    self.total_retained_payload_bytes = self
                        .total_retained_payload_bytes
                        .saturating_sub(before)
                        .saturating_add(after);
                    if after > before {
                        self.enforce_global_payload_budget(store_id);
                    }
                }

                if is_finish
                    && let Some(removed_id) = self.direct_exchange_ids.remove(&(conn_id, local_id))
                {
                    self.direct_exchange_reverse.remove(&removed_id);
                }
            }
            TrafficEvent::ConnClosed {
                conn_id,
                ended_at_ms,
                error,
            } => {
                self.evicted_conn_meta.remove(&conn_id);
                let (route, source, process, finish_actions, remove_hidden, conn_error) =
                    if let Some(rec) = self.tcp_conns.get_mut(&conn_id) {
                        rec.active = false;
                        rec.ended_at_ms = Some(ended_at_ms);
                        if let Some(err) = error {
                            let (capped, _) = cap_retained_string(err, MAX_RETAINED_ERROR_BYTES);
                            rec.error = Some(capped);
                        }
                        let force_aborted = rec.error.is_some();
                        let acts = match rec.decoder.as_mut() {
                            Some(PlaintextDecoder::Http1(d)) => {
                                d.finish(ended_at_ms, force_aborted)
                            }
                            Some(PlaintextDecoder::Http2(d)) => {
                                d.finish(ended_at_ms, force_aborted)
                            }
                            None => Vec::new(),
                        };
                        rec.decoder = None;
                        (
                            rec.route,
                            rec.source,
                            rec.process.clone(),
                            acts,
                            rec.hidden_after_clear,
                            rec.error.clone(),
                        )
                    } else {
                        let capped_err =
                            error.map(|err| cap_retained_string(err, MAX_RETAINED_ERROR_BYTES).0);
                        self.finalize_remaining_exchanges_for_conn(
                            conn_id,
                            ended_at_ms,
                            true,
                            capped_err.as_deref(),
                        );
                        let direct_rev = &mut self.direct_exchange_reverse;
                        self.direct_exchange_ids.retain(|(cid, _), sid| {
                            let keep = *cid != conn_id;
                            if !keep {
                                direct_rev.remove(sid);
                            }
                            keep
                        });
                        return;
                    };

                for mut action in finish_actions {
                    if let HttpAction::ResponseFinished {
                        aborted,
                        error: act_err,
                        ..
                    } = &mut action
                        && conn_error.is_some()
                    {
                        *aborted = true;
                        if act_err.is_none() {
                            *act_err = conn_error.clone();
                        }
                    }
                    self.apply_http_action(conn_id, route, source, &process, action);
                }
                self.finalize_remaining_exchanges_for_conn(
                    conn_id,
                    ended_at_ms,
                    true,
                    conn_error.as_deref(),
                );
                let direct_rev = &mut self.direct_exchange_reverse;
                self.direct_exchange_ids.retain(|(cid, _), sid| {
                    let keep = *cid != conn_id;
                    if !keep {
                        direct_rev.remove(sid);
                    }
                    keep
                });

                if remove_hidden {
                    self.tcp_conns.remove(&conn_id);
                    self.hidden_tcp_order.retain(|&id| id != conn_id);
                }
            }
        }
    }

    pub fn clear(&mut self) {
        // Retain still-active TCP connections (with their HTTP/1.1 & HTTP/2 decoders and chunk_seq
        // continuity) hidden from display until new post-clear activity arrives, while tracking
        // them in `hidden_tcp_order` so total `tcp_conns` strictly respects `max_tcp_connections`.
        self.tcp_conns.retain(|_, rec| rec.active);
        let prev_visible = std::mem::take(&mut self.tcp_order);
        for id in prev_visible {
            if self.tcp_conns.contains_key(&id) && !self.hidden_tcp_order.contains(&id) {
                self.hidden_tcp_order.push_back(id);
            }
        }
        self.hidden_tcp_order
            .retain(|id| self.tcp_conns.contains_key(id));
        for rec in self.tcp_conns.values_mut() {
            rec.hidden_after_clear = true;
            rec.http_count = 0;
        }
        self.http_order.clear();
        self.http_exchanges.clear();
        self.direct_exchange_ids.clear();
        self.direct_exchange_reverse.clear();
        self.sse_retained_bytes.clear();
        self.total_retained_payload_bytes = 0;
        self.total_sent_bytes = 0;
        self.total_recv_bytes = 0;
        self.evict_tcp_if_needed();
    }

    /// Fetches a single full HTTP exchange (with headers, bodies, SSE events, and WS frames) on demand.
    pub fn http_exchange(&self, id: u64) -> Option<HttpExchangeSnapshot> {
        self.http_exchanges.get(&id).cloned()
    }

    pub fn snapshot(&self, version: u64, recording: bool, dropped_events: u64) -> TrafficSnapshot {
        // Group visible TCP connections strictly by (group_addr, dest_port).
        let mut grouped: BTreeMap<(String, u16), Vec<TcpConnectionSnapshot>> = BTreeMap::new();
        let mut active_tcp_connections = 0usize;
        let mut visible_tcp_connections = 0usize;

        for &conn_id in self.tcp_order.iter().rev() {
            let Some(rec) = self.tcp_conns.get(&conn_id) else {
                continue;
            };
            if rec.hidden_after_clear {
                continue;
            }
            visible_tcp_connections += 1;
            if rec.active {
                active_tcp_connections += 1;
            }
            let snap = rec.to_snapshot();
            grouped
                .entry((snap.group_addr.clone(), snap.dest_port))
                .or_default()
                .push(snap);
        }

        let mut tcp_groups: Vec<TcpGroupSnapshot> = grouped
            .into_iter()
            .map(|((group_addr, dest_port), connections)| {
                let active_count = connections.iter().filter(|c| c.active).count();
                let error_count = connections.iter().filter(|c| c.error.is_some()).count();
                let total_count = connections.len();
                let total_sent_bytes = connections.iter().map(|c| c.sent_bytes).sum();
                let total_recv_bytes = connections.iter().map(|c| c.recv_bytes).sum();
                let ip_known = connections.iter().any(|c| c.dest_ip.is_some());
                let mut domains: Vec<String> = Vec::new();
                for c in &connections {
                    let dom = c.tls.as_ref().and_then(|t| t.sni.as_deref()).or_else(|| {
                        (!c.dest_host.is_empty() && c.dest_host != group_addr)
                            .then_some(c.dest_host.as_str())
                    });
                    if let Some(d) = dom
                        && !domains.iter().any(|existing| existing == d)
                    {
                        domains.push(d.to_string());
                    }
                }
                TcpGroupSnapshot {
                    group_key: format!("{group_addr}:{dest_port}"),
                    group_addr,
                    dest_port,
                    ip_known,
                    active_count,
                    error_count,
                    total_count,
                    total_sent_bytes,
                    total_recv_bytes,
                    domains,
                    connections,
                }
            })
            .collect();

        // Sort TCP groups: active groups first, then most recently opened connection first.
        tcp_groups.sort_by(|a, b| {
            let a_active = a.active_count > 0;
            let b_active = b.active_count > 0;
            b_active.cmp(&a_active).then_with(|| {
                let a_ts = a.connections.first().map(|c| c.started_at_ms).unwrap_or(0);
                let b_ts = b.connections.first().map(|c| c.started_at_ms).unwrap_or(0);
                b_ts.cmp(&a_ts)
            })
        });

        // Lightweight summary rows only (no bodies/headers/SSE/WS payload cloning during list refresh).
        let http_exchanges: Vec<HttpExchangeSummary> = self
            .http_order
            .iter()
            .rev()
            .filter_map(|id| {
                self.http_exchanges
                    .get(id)
                    .map(HttpExchangeSnapshot::to_summary)
            })
            .collect();

        TrafficSnapshot {
            version,
            recording,
            dropped_events,
            total_sent_bytes: self.total_sent_bytes,
            total_recv_bytes: self.total_recv_bytes,
            active_tcp_connections,
            total_tcp_connections: visible_tcp_connections,
            max_http_exchanges: self.config.max_http_exchanges,
            max_body_bytes: self.config.max_body_bytes,
            tcp_groups,
            http_exchanges,
        }
    }
}
