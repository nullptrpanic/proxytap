use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::decompress::decompress_body;
use crate::http_action::HttpAction;
use crate::http1::Http1ConnDecoder;
use crate::http2::Http2ConnDecoder;
use crate::model::*;
use crate::protocol::identify_protocol;
use crate::sse::{SseStreamParser, truncate_utf8};

const MAX_WIRE_SAMPLE_BYTES: usize = 16 * 1024;
const MAX_WS_FRAME_PAYLOAD: usize = 256 * 1024;
const MAX_EVICTED_CONN_META: usize = 4_096;
pub(crate) const MAX_RETAINED_HEADERS_BYTES_PER_SIDE: usize = 128 * 1024;
pub(crate) const MAX_RETAINED_REWRITE_BYTES: usize = 64 * 1024;
const MAX_RETAINED_META_HEADER_BYTES: usize = 256;
pub(crate) const MAX_RETAINED_PATH_BYTES: usize = 4096;
pub(crate) const MAX_RETAINED_STATUS_TEXT_BYTES: usize = 128;
pub(crate) const MAX_RETAINED_METHOD_BYTES: usize = 64;
pub(crate) const MAX_RETAINED_HOST_BYTES: usize = 255;
pub(crate) const MAX_RETAINED_ERROR_BYTES: usize = 512;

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
    protocol_reason: String,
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
                    protocol_reason: "TCP 透传".to_string(),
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

    fn finalize_remaining_exchanges_for_conn(
        &mut self,
        conn_id: u64,
        ended_at_ms: i64,
        mark_truncated_if_mid_body: bool,
        conn_error: Option<&str>,
    ) {
        for ex in self.http_exchanges.values_mut() {
            if ex.conn_id == conn_id && ex.active {
                ex.active = false;
                ex.incomplete = true;
                ex.ended_at_ms = Some(ended_at_ms);
                if ex.error.is_none()
                    && let Some(err) = conn_error
                {
                    let (capped, _) =
                        cap_retained_string(err.to_string(), MAX_RETAINED_ERROR_BYTES);
                    ex.error = Some(capped);
                }
                if mark_truncated_if_mid_body && ex.status.is_some() {
                    ex.response_body_truncated = true;
                }
            }
        }
    }

    pub(crate) fn finalize_aborted_direct_exchange(
        &mut self,
        conn_id: u64,
        exchange_id: u64,
        ended_at_ms: i64,
    ) {
        if let Some(store_id) = self.direct_exchange_ids.remove(&(conn_id, exchange_id)) {
            self.direct_exchange_reverse.remove(&store_id);
            if let Some(ex) = self.http_exchanges.get_mut(&store_id)
                && ex.active
            {
                ex.active = false;
                ex.incomplete = true;
                ex.ended_at_ms = Some(ended_at_ms);
                if ex.status.is_some() {
                    ex.response_body_truncated = true;
                }
            }
        }
    }

    pub(crate) fn finalize_active_exchanges_started_at_or_before(
        &mut self,
        cutoff_ms: i64,
        ended_at_ms: i64,
    ) {
        let mut closed_ids = Vec::new();
        for ex in self.http_exchanges.values_mut() {
            if ex.active && ex.started_at_ms <= cutoff_ms {
                ex.active = false;
                ex.incomplete = true;
                ex.ended_at_ms = Some(ended_at_ms);
                if ex.status.is_some() {
                    ex.response_body_truncated = true;
                }
                closed_ids.push(ex.id);
            }
        }
        for sid in closed_ids {
            if let Some(key) = self.direct_exchange_reverse.remove(&sid) {
                self.direct_exchange_ids.remove(&key);
            }
        }
    }

    pub(crate) fn close_active_conns_started_at_or_before(
        &mut self,
        cutoff_ms: i64,
        ended_at_ms: i64,
    ) {
        let conn_ids: Vec<u64> = self
            .tcp_conns
            .iter()
            .filter_map(|(&id, rec)| (rec.active && rec.started_at_ms <= cutoff_ms).then_some(id))
            .collect();
        for conn_id in conn_ids {
            self.apply(TrafficEvent::ConnClosed {
                conn_id,
                ended_at_ms,
                error: Some("overflow_saturated".to_string()),
            });
        }
    }

    fn unhide_conn_if_needed(&mut self, conn_id: u64) {
        let should_push = if let Some(rec) = self.tcp_conns.get_mut(&conn_id) {
            if rec.hidden_after_clear {
                rec.hidden_after_clear = false;
                true
            } else {
                false
            }
        } else {
            false
        };
        if should_push {
            self.hidden_tcp_order.retain(|&id| id != conn_id);
            self.tcp_order.push_back(conn_id);
            self.evict_tcp_if_needed();
        }
    }

    fn apply_http_action(
        &mut self,
        conn_id: u64,
        route: TrafficRoute,
        source: TrafficSource,
        process: &Option<ProcessInfo>,
        action: HttpAction,
    ) {
        match action {
            HttpAction::RequestStarted {
                exchange_id,
                stream_id,
                method,
                scheme,
                host,
                port,
                path,
                protocol,
                headers,
                header_bytes,
                timestamp_ms,
            } => {
                self.unhide_conn_if_needed(conn_id);
                if let Some(rec) = self.tcp_conns.get_mut(&conn_id) {
                    rec.http_count += 1;
                    let host_is_domain =
                        !host.is_empty() && host.parse::<std::net::IpAddr>().is_err();
                    let dest_is_missing_or_ip = rec.dest_host.is_empty()
                        || rec.dest_host.parse::<std::net::IpAddr>().is_ok();
                    if host_is_domain && dest_is_missing_or_ip {
                        rec.dest_host = host.clone();
                    }
                }
                let header_cap =
                    MAX_RETAINED_HEADERS_BYTES_PER_SIDE.min(self.config.max_total_payload_bytes);
                let (retained_headers, req_hdr_truncated) =
                    cap_retained_headers(headers, header_cap);
                let (method, _) = cap_retained_string(method, MAX_RETAINED_METHOD_BYTES);
                let (host, _) = cap_retained_string(host, MAX_RETAINED_HOST_BYTES);
                let (path, _) = cap_retained_string(path, MAX_RETAINED_PATH_BYTES);
                let added_headers = header_pairs_bytes(&retained_headers);
                let exchange = HttpExchangeSnapshot {
                    id: exchange_id,
                    conn_id,
                    stream_id,
                    kind: HttpKind::Http,
                    method,
                    scheme,
                    host,
                    port,
                    path,
                    protocol,
                    status: None,
                    status_text: String::new(),
                    active: true,
                    incomplete: false,
                    started_at_ms: timestamp_ms,
                    ttfb_ms: None,
                    ended_at_ms: None,
                    req_bytes: header_bytes,
                    resp_bytes: 0,
                    resp_wire_bytes: 0,
                    content_type: None,
                    content_encoding: None,
                    route,
                    source,
                    process: process.clone(),
                    request_headers: retained_headers,
                    request_body: Vec::new(),
                    request_body_truncated: false,
                    response_headers: Vec::new(),
                    headers_truncated: req_hdr_truncated,
                    response_body: Vec::new(),
                    response_body_truncated: false,
                    response_decompressed: false,
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    ws_frames: Vec::new(),
                    ws_truncated: false,
                    rewrite: None,
                    error: None,
                };
                self.http_exchanges.insert(exchange_id, exchange);
                self.http_order.push_back(exchange_id);
                self.total_retained_payload_bytes = self
                    .total_retained_payload_bytes
                    .saturating_add(added_headers);
                self.evict_http_if_needed();
                if added_headers > 0 {
                    self.enforce_global_payload_budget(exchange_id);
                }
            }
            HttpAction::RequestBodyChunk {
                exchange_id,
                data,
                wire_bytes,
            } => {
                let mut added = 0usize;
                if let Some(ex) = self.http_exchanges.get_mut(&exchange_id) {
                    ex.req_bytes += wire_bytes;
                    let before = ex.request_body.len();
                    append_capped(
                        &mut ex.request_body,
                        &data,
                        self.config.max_body_bytes,
                        &mut ex.request_body_truncated,
                    );
                    added = ex.request_body.len().saturating_sub(before);
                }
                if added > 0 {
                    self.total_retained_payload_bytes += added;
                    self.enforce_global_payload_budget(exchange_id);
                }
            }
            HttpAction::ResponseStarted {
                exchange_id,
                status,
                status_text,
                protocol,
                headers,
                header_bytes,
                kind,
                timestamp_ms,
            } => {
                let mut before = 0usize;
                let mut after = 0usize;
                if let Some(ex) = self.http_exchanges.get_mut(&exchange_id) {
                    before = header_pairs_bytes(&ex.response_headers) + meta_header_bytes(ex);
                    let other_bytes = exchange_payload_bytes(ex).saturating_sub(before);
                    let remaining_budget = self
                        .config
                        .max_total_payload_bytes
                        .saturating_sub(other_bytes);
                    ex.status = Some(status);
                    let (capped_status_text, _) =
                        cap_retained_string(status_text, MAX_RETAINED_STATUS_TEXT_BYTES);
                    ex.status_text = capped_status_text;
                    ex.protocol = protocol;
                    ex.kind = kind;
                    ex.ttfb_ms = Some(timestamp_ms.saturating_sub(ex.started_at_ms) as u64);
                    ex.resp_wire_bytes += header_bytes;
                    let meta_cap = MAX_RETAINED_META_HEADER_BYTES.min(remaining_budget / 4);
                    ex.content_type = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| {
                            let (capped, truncated) = cap_retained_string(v.clone(), meta_cap);
                            if truncated {
                                ex.headers_truncated = true;
                            }
                            capped
                        });
                    ex.content_encoding = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                        .map(|(_, v)| {
                            let (capped, truncated) = cap_retained_string(v.clone(), meta_cap);
                            if truncated {
                                ex.headers_truncated = true;
                            }
                            capped
                        });
                    let used_meta = meta_header_bytes(ex);
                    let header_cap = MAX_RETAINED_HEADERS_BYTES_PER_SIDE
                        .min(remaining_budget.saturating_sub(used_meta));
                    let (retained_headers, resp_hdr_truncated) =
                        cap_retained_headers(headers, header_cap);
                    if resp_hdr_truncated {
                        ex.headers_truncated = true;
                    }
                    ex.response_headers = retained_headers;
                    after = header_pairs_bytes(&ex.response_headers) + used_meta;
                }
                self.total_retained_payload_bytes = self
                    .total_retained_payload_bytes
                    .saturating_sub(before)
                    .saturating_add(after);
                if after > before {
                    self.enforce_global_payload_budget(exchange_id);
                }
            }
            HttpAction::ResponseBodyChunk {
                exchange_id,
                data,
                wire_bytes,
                sse_events,
                sse_truncated,
            } => {
                let mut added = 0usize;
                if let Some(ex) = self.http_exchanges.get_mut(&exchange_id) {
                    ex.resp_wire_bytes += wire_bytes;
                    if data.is_empty() && ex.response_body_truncated {
                        ex.resp_bytes += wire_bytes;
                    } else {
                        ex.resp_bytes += data.len() as u64;
                    }
                    let before = ex.response_body.len();
                    append_capped(
                        &mut ex.response_body,
                        &data,
                        self.config.max_body_bytes,
                        &mut ex.response_body_truncated,
                    );
                    added += ex.response_body.len().saturating_sub(before);
                    if sse_truncated {
                        ex.sse_truncated = true;
                    }
                }
                added += self.push_sse_events(exchange_id, sse_events);
                if added > 0 {
                    self.total_retained_payload_bytes += added;
                    self.enforce_global_payload_budget(exchange_id);
                }
            }
            HttpAction::ResponseFinished {
                exchange_id,
                timestamp_ms,
                sse_events,
                sse_truncated,
                aborted,
                error,
            } => {
                let mut added = 0usize;
                let mut removed = 0usize;
                let mut reparse_compressed_sse: Option<(i64, Vec<u8>)> = None;

                if let Some(ex) = self.http_exchanges.get_mut(&exchange_id) {
                    ex.active = false;
                    ex.ended_at_ms = Some(timestamp_ms);
                    if let Some(err) = error
                        && !err.is_empty()
                    {
                        let (capped, _) = cap_retained_string(err, MAX_RETAINED_ERROR_BYTES);
                        ex.error = Some(capped);
                    }
                    if aborted {
                        ex.incomplete = true;
                        if ex.status.is_some() {
                            ex.response_body_truncated = true;
                        }
                        if ex.kind == HttpKind::WebSocket {
                            ex.ws_truncated = true;
                        }
                    }
                    if sse_truncated {
                        ex.sse_truncated = true;
                    }
                    if !aborted
                        && !ex.response_body.is_empty()
                        && !ex.response_body_truncated
                        && let Some(enc) = ex.content_encoding.as_deref()
                        && let Some(decompressed) =
                            decompress_body(enc, &ex.response_body, self.config.max_body_bytes)
                    {
                        let old_len = ex.response_body.len();
                        let new_len = decompressed.bytes.len();
                        if new_len >= old_len {
                            added += new_len - old_len;
                        } else {
                            removed += old_len - new_len;
                        }
                        ex.resp_bytes = new_len as u64;
                        ex.response_body = decompressed.bytes;
                        ex.response_decompressed = true;
                        if decompressed.truncated {
                            ex.response_body_truncated = true;
                        }
                        if ex.kind == HttpKind::Sse && ex.sse_events.is_empty() {
                            reparse_compressed_sse =
                                Some((ex.started_at_ms, ex.response_body.clone()));
                        }
                    }
                }

                added += self.push_sse_events(exchange_id, sse_events);

                if let Some((started_at_ms, body)) = reparse_compressed_sse {
                    let mut sse = SseStreamParser::with_max_event_bytes(self.config.max_body_bytes);
                    let mut parsed = sse.feed(&body, started_at_ms, timestamp_ms);
                    parsed.extend(sse.finish(started_at_ms, timestamp_ms));
                    if sse.was_truncated()
                        && let Some(ex) = self.http_exchanges.get_mut(&exchange_id)
                    {
                        ex.sse_truncated = true;
                    }
                    added += self.push_sse_events(exchange_id, parsed);
                }

                self.total_retained_payload_bytes = self
                    .total_retained_payload_bytes
                    .saturating_add(added)
                    .saturating_sub(removed);
                if added > 0 {
                    self.enforce_global_payload_budget(exchange_id);
                }
            }
            HttpAction::WsFrames {
                exchange_id,
                frames,
            } => {
                let mut added = 0usize;
                if let Some(ex) = self.http_exchanges.get_mut(&exchange_id) {
                    let mut ws_retained: usize = ex
                        .ws_frames
                        .iter()
                        .map(|f| {
                            f.payload_bytes.len() + f.payload_text.as_ref().map_or(0, String::len)
                        })
                        .sum();
                    for frame in frames {
                        match frame.direction {
                            Direction::Outbound => ex.req_bytes += frame.size_bytes as u64,
                            Direction::Inbound => {
                                ex.resp_bytes += frame.size_bytes as u64;
                                ex.resp_wire_bytes += frame.size_bytes as u64;
                            }
                        }
                        let frame_bytes = frame.payload_bytes.len()
                            + frame.payload_text.as_ref().map_or(0, String::len);
                        if ex.ws_frames.len() < self.config.max_stream_events
                            && ws_retained.saturating_add(frame_bytes) <= self.config.max_body_bytes
                        {
                            ws_retained += frame_bytes;
                            added += frame_bytes;
                            ex.ws_frames.push(frame);
                        } else {
                            ex.ws_truncated = true;
                        }
                    }
                }
                if added > 0 {
                    self.total_retained_payload_bytes += added;
                    self.enforce_global_payload_budget(exchange_id);
                }
            }
        }
    }

    fn push_sse_events(&mut self, exchange_id: u64, events: Vec<SseEvent>) -> usize {
        if events.is_empty() {
            return 0;
        }
        let Some(ex) = self.http_exchanges.get_mut(&exchange_id) else {
            return 0;
        };
        let retained = self.sse_retained_bytes.entry(exchange_id).or_insert(0);
        let max_bytes = self.config.max_body_bytes;
        let max_events = self.config.max_stream_events;
        let mut added = 0usize;

        for mut evt in events {
            if ex.sse_events.len() >= max_events || *retained >= max_bytes {
                ex.sse_truncated = true;
                continue;
            }
            let remaining = max_bytes.saturating_sub(*retained);
            if evt.data.len() > remaining {
                let cut = truncate_utf8(&evt.data, remaining).to_string();
                evt.data = cut;
                ex.sse_truncated = true;
            }
            let evt_bytes = sse_event_bytes(&evt);
            *retained += evt.data.len();
            added += evt_bytes;
            ex.sse_events.push(evt);
        }
        added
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

    fn evict_tcp_if_needed(&mut self) {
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

    fn evict_http_if_needed(&mut self) {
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
    fn enforce_global_payload_budget(&mut self, protect_exchange_id: u64) {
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

fn sse_event_bytes(evt: &SseEvent) -> usize {
    evt.data.len() + evt.event_type.len() + evt.id.as_ref().map_or(0, String::len)
}

fn header_pairs_bytes(headers: &[(String, String)]) -> usize {
    headers.iter().map(|(k, v)| k.len() + v.len()).sum()
}

fn rewrite_record_bytes(rec: &HeaderRewriteRecord) -> usize {
    rec.name.len()
        + rec.value.as_ref().map_or(0, String::len)
        + rec.old_value.as_ref().map_or(0, String::len)
}

fn rewrite_summary_bytes(rewrite: Option<&HttpRewriteSummary>) -> usize {
    let Some(r) = rewrite else {
        return 0;
    };
    r.matched_rule_name.as_ref().map_or(0, String::len)
        + r.request_changes
            .iter()
            .map(rewrite_record_bytes)
            .sum::<usize>()
        + r.response_changes
            .iter()
            .map(rewrite_record_bytes)
            .sum::<usize>()
}

fn meta_header_bytes(ex: &HttpExchangeSnapshot) -> usize {
    ex.content_type.as_ref().map_or(0, String::len)
        + ex.content_encoding.as_ref().map_or(0, String::len)
}

pub(crate) fn cap_retained_string(s: String, cap: usize) -> (String, bool) {
    if s.len() <= cap {
        (s, false)
    } else {
        (truncate_utf8(&s, cap).to_string(), true)
    }
}

pub(crate) fn cap_retained_headers(
    headers: Vec<(String, String)>,
    cap: usize,
) -> (Vec<(String, String)>, bool) {
    let mut out = Vec::with_capacity(headers.len().min(64));
    let mut used = 0usize;
    let mut truncated = false;
    for (k, v) in headers {
        let remaining = cap.saturating_sub(used);
        if remaining == 0 {
            truncated = true;
            break;
        }
        let pair_len = k.len().saturating_add(v.len());
        if pair_len <= remaining {
            used += pair_len;
            out.push((k, v));
        } else if k.len() < remaining {
            let max_v = remaining - k.len();
            let truncated_v = truncate_utf8(&v, max_v).to_string();
            out.push((k, truncated_v));
            truncated = true;
            break;
        } else {
            truncated = true;
            break;
        }
    }
    (out, truncated)
}

pub(crate) fn cap_rewrite_summary(summary: &mut HttpRewriteSummary, cap: usize) -> bool {
    let mut truncated = false;
    if let Some(name) = summary.matched_rule_name.as_mut()
        && name.len() > cap
    {
        *name = truncate_utf8(name, cap).to_string();
        truncated = true;
    }
    let mut used = summary.matched_rule_name.as_ref().map_or(0, String::len);
    for list in [&mut summary.request_changes, &mut summary.response_changes] {
        let mut kept = Vec::with_capacity(list.len());
        for mut rec in std::mem::take(list) {
            let remaining = cap.saturating_sub(used);
            if remaining == 0 || rec.name.len() > remaining {
                truncated = true;
                break;
            }
            used += rec.name.len();
            if let Some(val) = rec.value.as_mut() {
                let rem = cap.saturating_sub(used);
                if val.len() > rem {
                    *val = truncate_utf8(val, rem).to_string();
                    truncated = true;
                }
                used += val.len();
            }
            if let Some(old) = rec.old_value.as_mut() {
                let rem = cap.saturating_sub(used);
                if old.len() > rem {
                    *old = truncate_utf8(old, rem).to_string();
                    truncated = true;
                }
                used += old.len();
            }
            kept.push(rec);
        }
        *list = kept;
    }
    truncated
}

fn exchange_body_and_stream_bytes(ex: &HttpExchangeSnapshot) -> usize {
    let sse_bytes: usize = ex.sse_events.iter().map(sse_event_bytes).sum();
    let ws_bytes: usize = ex
        .ws_frames
        .iter()
        .map(|f| f.payload_bytes.len() + f.payload_text.as_ref().map_or(0, String::len))
        .sum();
    ex.request_body.len() + ex.response_body.len() + sse_bytes + ws_bytes
}

fn exchange_payload_bytes(ex: &HttpExchangeSnapshot) -> usize {
    exchange_body_and_stream_bytes(ex)
        + header_pairs_bytes(&ex.request_headers)
        + header_pairs_bytes(&ex.response_headers)
        + meta_header_bytes(ex)
        + rewrite_summary_bytes(ex.rewrite.as_ref())
}

fn shed_exchange_payloads(ex: &mut HttpExchangeSnapshot) -> usize {
    let freed = exchange_body_and_stream_bytes(ex);
    if freed == 0 {
        return 0;
    }
    if !ex.request_body.is_empty() {
        ex.request_body.clear();
        ex.request_body.shrink_to_fit();
        ex.request_body_truncated = true;
    }
    if !ex.response_body.is_empty() {
        ex.response_body.clear();
        ex.response_body.shrink_to_fit();
        ex.response_body_truncated = true;
    }
    if !ex.sse_events.is_empty() {
        ex.sse_events.clear();
        ex.sse_events.shrink_to_fit();
        ex.sse_truncated = true;
    }
    if !ex.ws_frames.is_empty() {
        ex.ws_frames.clear();
        ex.ws_frames.shrink_to_fit();
        ex.ws_truncated = true;
    }
    freed
}

fn shed_exchange_headers_and_rewrite(ex: &mut HttpExchangeSnapshot) -> usize {
    let freed = header_pairs_bytes(&ex.request_headers)
        + header_pairs_bytes(&ex.response_headers)
        + meta_header_bytes(ex)
        + rewrite_summary_bytes(ex.rewrite.as_ref());
    if freed == 0 {
        return 0;
    }
    if !ex.request_headers.is_empty() {
        ex.request_headers.clear();
        ex.request_headers.shrink_to_fit();
    }
    if !ex.response_headers.is_empty() {
        ex.response_headers.clear();
        ex.response_headers.shrink_to_fit();
    }
    if ex.content_type.is_some() {
        ex.content_type = None;
    }
    if ex.content_encoding.is_some() {
        ex.content_encoding = None;
    }
    if ex.rewrite.is_some() {
        ex.rewrite = None;
    }
    ex.headers_truncated = true;
    freed
}

fn append_capped(dst: &mut Vec<u8>, chunk: &[u8], cap: usize, truncated: &mut bool) {
    if chunk.is_empty() {
        return;
    }
    let remaining = cap.saturating_sub(dst.len());
    if remaining == 0 {
        *truncated = true;
        return;
    }
    let take = chunk.len().min(remaining);
    dst.extend_from_slice(&chunk[..take]);
    if take < chunk.len() {
        *truncated = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PlaintextProtocol, TrafficEvent, TrafficRoute, TrafficSource};
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    #[test]
    fn decompresses_gzip_sse_and_counts_body_bytes_cleanly() {
        let mut store = TrafficStore::new(TrafficConfig::default());
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 1000,
            dest_host: "api.example.com".to_string(),
            dest_ip: Some("1.2.3.4".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });

        let req = b"GET /stream HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "https",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: req.to_vec(),
            timestamp_ms: 1001,
        });

        let raw_sse = b"data: hello\n\ndata: world\n\n";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(raw_sse).unwrap();
        let compressed = gz.finish().unwrap();

        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        resp.extend_from_slice(&compressed);

        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "https",
            direction: Direction::Inbound,
            chunk_seq: 0,
            data: resp,
            timestamp_ms: 1050,
        });

        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.http_exchanges.len(), 1);
        let ex = store.http_exchange(snap.http_exchanges[0].id).unwrap();
        assert!(ex.response_decompressed);
        assert!(!ex.response_body_truncated);
        assert_eq!(ex.resp_bytes, raw_sse.len() as u64);
        assert_eq!(ex.sse_events.len(), 2);
        assert_eq!(ex.sse_events[0].data, "hello");
        assert_eq!(ex.sse_events[1].data, "world");
    }

    #[test]
    fn decompression_exceeding_max_body_bytes_marks_truncated() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_body_bytes: 1024,
            ..TrafficConfig::default()
        });
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 1000,
            dest_host: "example.com".into(),
            dest_ip: Some("93.184.216.34".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "https",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: b"GET /big HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            timestamp_ms: 1001,
        });

        let big_plain = vec![b'A'; 4096];
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&big_plain).unwrap();
        let compressed = gz.finish().unwrap();
        assert!(compressed.len() < 1024);

        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        resp.extend_from_slice(&compressed);

        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "https",
            direction: Direction::Inbound,
            chunk_seq: 0,
            data: resp,
            timestamp_ms: 1050,
        });

        let id = store.snapshot(1, true, 0).http_exchanges[0].id;
        let ex = store.http_exchange(id).unwrap();
        assert!(ex.response_decompressed);
        assert_eq!(ex.response_body.len(), 1024);
        assert!(ex.response_body_truncated);
    }

    #[test]
    fn sse_event_and_global_payload_budget_are_strictly_bounded() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_body_bytes: 1024,
            max_total_payload_bytes: 2048,
            ..TrafficConfig::default()
        });
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 1000,
            dest_host: "sse.example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "https",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: b"GET /sse HTTP/1.1\r\nHost: sse.example.com\r\n\r\n".to_vec(),
            timestamp_ms: 1001,
        });

        let mut sse_body = Vec::new();
        for _ in 0..400 {
            sse_body.extend_from_slice(b"data: 0123456789abcdef0123456789abcdef\n");
        }
        sse_body.extend_from_slice(b"\n");
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
            sse_body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&sse_body);

        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "https",
            direction: Direction::Inbound,
            chunk_seq: 0,
            data: resp,
            timestamp_ms: 1050,
        });

        let id = store.snapshot(1, true, 0).http_exchanges[0].id;
        let ex = store.http_exchange(id).unwrap();
        assert!(ex.sse_truncated);
        assert_eq!(ex.sse_events.len(), 1);
        assert!(ex.sse_events[0].data.len() <= 1024);
    }

    #[test]
    fn chunk_seq_gap_aborts_inflight_exchange_instead_of_corrupting_framing() {
        let mut store = TrafficStore::new(TrafficConfig::default());
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 1000,
            dest_host: "example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 80,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: b"GET /1 HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            timestamp_ms: 1001,
        });
        // Response chunk 0: headers + first 2 bytes "ab" of Content-Length: 6.
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Inbound,
            chunk_seq: 0,
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nab".to_vec(),
            timestamp_ms: 1010,
        });
        // Chunk 1 ("cd") was dropped during pause / channel saturation; chunk 2 arrives with "ef" + next response.
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Inbound,
            chunk_seq: 2,
            data: b"efHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            timestamp_ms: 1020,
        });

        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.http_exchanges.len(), 1);
        let ex = store.http_exchange(snap.http_exchanges[0].id).unwrap();
        assert!(!ex.active);
        assert!(ex.incomplete);
        assert!(ex.response_body_truncated);
        assert_eq!(ex.response_body, b"ab");
    }

    #[test]
    fn clear_preserves_active_keepalive_decoder_for_subsequent_requests() {
        let mut store = TrafficStore::new(TrafficConfig::default());
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 1000,
            dest_host: "example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 80,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            timestamp_ms: 1001,
        });
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Inbound,
            chunk_seq: 0,
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none".to_vec(),
            timestamp_ms: 1005,
        });
        assert_eq!(store.snapshot(1, true, 0).http_exchanges.len(), 1);

        // Clear history while keep-alive connection remains open.
        store.clear();
        let after_clear = store.snapshot(2, true, 0);
        assert!(after_clear.tcp_groups.is_empty());
        assert!(after_clear.http_exchanges.is_empty());

        // Second request on the same keep-alive connection must still be captured cleanly.
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Outbound,
            chunk_seq: 1,
            data: b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            timestamp_ms: 1100,
        });
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Inbound,
            chunk_seq: 1,
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo".to_vec(),
            timestamp_ms: 1110,
        });

        let after_second = store.snapshot(3, true, 0);
        assert_eq!(after_second.tcp_groups.len(), 1);
        assert_eq!(after_second.http_exchanges.len(), 1);
        assert_eq!(after_second.http_exchanges[0].path, "/second");
        let ex = store
            .http_exchange(after_second.http_exchanges[0].id)
            .unwrap();
        assert_eq!(ex.response_body, b"two");
    }

    #[test]
    fn closing_connection_before_response_finalizes_pending_http_exchange() {
        let mut store = TrafficStore::new(TrafficConfig::default());
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 1000,
            dest_host: "example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 80,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: b"GET /never-replied HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            timestamp_ms: 1001,
        });
        store.apply(TrafficEvent::ConnClosed {
            conn_id: 1,
            ended_at_ms: 1050,
            error: Some("connection reset".into()),
        });

        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.active_tcp_connections, 0);
        assert_eq!(snap.http_exchanges.len(), 1);
        assert!(!snap.http_exchanges[0].active);
        assert!(snap.http_exchanges[0].incomplete);
        assert_eq!(snap.http_exchanges[0].ended_at_ms, Some(1050));
    }

    #[test]
    fn global_payload_budget_sheds_oldest_bodies_while_keeping_summaries() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_body_bytes: 1024,
            max_total_payload_bytes: 1500,
            ..TrafficConfig::default()
        });
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 1000,
            dest_host: "example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 80,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });

        for idx in 0..2u64 {
            let req = format!("GET /item{idx} HTTP/1.1\r\nHost: example.com\r\n\r\n");
            store.apply(TrafficEvent::ConnPlaintextChunk {
                conn_id: 1,
                protocol: PlaintextProtocol::Http1,
                scheme: "http",
                direction: Direction::Outbound,
                chunk_seq: idx,
                data: req.into_bytes(),
                timestamp_ms: 1001 + idx as i64 * 10,
            });
            let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n".to_vec();
            resp.extend(std::iter::repeat_n(b'X', 1000));
            store.apply(TrafficEvent::ConnPlaintextChunk {
                conn_id: 1,
                protocol: PlaintextProtocol::Http1,
                scheme: "http",
                direction: Direction::Inbound,
                chunk_seq: idx,
                data: resp,
                timestamp_ms: 1005 + idx as i64 * 10,
            });
        }

        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.http_exchanges.len(), 2);
        // Newest exchange (item1) retains its full 1000-byte body; oldest (item0) was shed to stay <= 1500 B.
        let newest = store.http_exchange(snap.http_exchanges[0].id).unwrap();
        let oldest = store.http_exchange(snap.http_exchanges[1].id).unwrap();
        assert_eq!(newest.response_body.len(), 1000);
        assert!(!newest.response_body_truncated);
        assert!(oldest.response_body.is_empty());
        assert!(oldest.response_body_truncated);
        assert!(store.total_retained_payload_bytes <= 1500);
    }

    #[test]
    fn global_payload_budget_bounds_large_headers_and_rewrite_records() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_total_payload_bytes: 20 * 1024,
            ..TrafficConfig::default()
        });
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 42,
            started_at_ms: 1000,
            dest_host: "hdr.example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });

        // 16 body-less exchanges each carrying ~8 KiB of headers + ~4 KiB rewrite audit data.
        let big_val = "A".repeat(4096);
        for idx in 1..=16u64 {
            store.apply(TrafficEvent::HttpDirectAction {
                conn_id: 42,
                action: HttpAction::RequestStarted {
                    exchange_id: idx,
                    stream_id: None,
                    method: "GET".into(),
                    scheme: "https".into(),
                    host: "hdr.example.com".into(),
                    port: 443,
                    path: format!("/p/{idx}"),
                    protocol: "HTTP/2".into(),
                    headers: vec![
                        ("cookie".into(), big_val.clone()),
                        ("x-blob".into(), big_val.clone()),
                    ],
                    header_bytes: 8192,
                    timestamp_ms: 1000 + idx as i64 * 10,
                },
                rewrite: Some(HttpRewriteSummary {
                    matched_rule_name: Some("Rule".into()),
                    request_changes: vec![HeaderRewriteRecord {
                        name: "x-big".into(),
                        op: TrafficRewriteOp::Set,
                        value: Some(big_val.clone()),
                        old_value: None,
                    }],
                    response_changes: Vec::new(),
                }),
            });
            store.apply(TrafficEvent::HttpDirectAction {
                conn_id: 42,
                action: HttpAction::ResponseStarted {
                    exchange_id: idx,
                    status: 200,
                    status_text: "OK".into(),
                    protocol: "HTTP/2".into(),
                    headers: vec![("x-resp-blob".into(), big_val.clone())],
                    header_bytes: 4096,
                    kind: HttpKind::Http,
                    timestamp_ms: 1005 + idx as i64 * 10,
                },
                rewrite: None,
            });
            store.apply(TrafficEvent::HttpDirectAction {
                conn_id: 42,
                action: HttpAction::ResponseFinished {
                    exchange_id: idx,
                    timestamp_ms: 1009 + idx as i64 * 10,
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: false,
                    error: None,
                },
                rewrite: None,
            });
        }

        let snap = store.snapshot(1, true, 0);
        // All 16 lightweight summary rows remain visible.
        assert_eq!(snap.http_exchanges.len(), 16);
        // Global retained bytes (headers + rewrites + bodies) stayed within budget.
        let recomputed: usize = store
            .http_exchanges
            .values()
            .map(exchange_payload_bytes)
            .sum();
        assert_eq!(store.total_retained_payload_bytes, recomputed);
        assert!(
            store.total_retained_payload_bytes <= 20 * 1024,
            "retained bytes {} exceeded 20 KiB budget",
            store.total_retained_payload_bytes
        );

        // Newest exchange retains its headers & rewrite; oldest had headers/rewrite shed.
        let newest = store.http_exchange(snap.http_exchanges[0].id).unwrap();
        let oldest = store.http_exchange(snap.http_exchanges[15].id).unwrap();
        assert!(!newest.request_headers.is_empty());
        assert!(newest.rewrite.is_some());
        assert!(oldest.request_headers.is_empty());
        assert!(oldest.response_headers.is_empty());
        assert!(oldest.rewrite.is_none());

        // Single huge header (> 128 KiB) is capped per-side while remaining valid UTF-8.
        let giant = "Z".repeat(MAX_RETAINED_HEADERS_BYTES_PER_SIDE * 2);
        let (capped, truncated) = cap_retained_headers(
            vec![("cookie".into(), giant)],
            MAX_RETAINED_HEADERS_BYTES_PER_SIDE,
        );
        assert!(truncated);
        assert!(header_pairs_bytes(&capped) <= MAX_RETAINED_HEADERS_BYTES_PER_SIDE);
    }

    #[test]
    fn global_payload_budget_bounds_header_derived_metadata_copies() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_total_payload_bytes: 1024,
            ..TrafficConfig::default()
        });
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 99,
            started_at_ms: 1000,
            dest_host: "meta.example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });

        let huge_ct = format!("text/plain; pad={}", "X".repeat(64 * 1024));
        let huge_ce = format!("identity, {}", "Y".repeat(64 * 1024));
        for idx in 1..=16u64 {
            store.apply(TrafficEvent::HttpDirectAction {
                conn_id: 99,
                action: HttpAction::RequestStarted {
                    exchange_id: idx,
                    stream_id: None,
                    method: "GET".into(),
                    scheme: "https".into(),
                    host: "meta.example.com".into(),
                    port: 443,
                    path: format!("/m/{idx}"),
                    protocol: "HTTP/2".into(),
                    headers: vec![("host".into(), "meta.example.com".into())],
                    header_bytes: 24,
                    timestamp_ms: 1000 + idx as i64 * 10,
                },
                rewrite: None,
            });
            store.apply(TrafficEvent::HttpDirectAction {
                conn_id: 99,
                action: HttpAction::ResponseStarted {
                    exchange_id: idx,
                    status: 200,
                    status_text: "OK".into(),
                    protocol: "HTTP/2".into(),
                    headers: vec![
                        ("content-type".into(), huge_ct.clone()),
                        ("content-encoding".into(), huge_ce.clone()),
                    ],
                    header_bytes: 128 * 1024,
                    kind: HttpKind::Http,
                    timestamp_ms: 1005 + idx as i64 * 10,
                },
                rewrite: None,
            });
            store.apply(TrafficEvent::HttpDirectAction {
                conn_id: 99,
                action: HttpAction::ResponseFinished {
                    exchange_id: idx,
                    timestamp_ms: 1009 + idx as i64 * 10,
                    sse_events: Vec::new(),
                    sse_truncated: false,
                    aborted: false,
                    error: None,
                },
                rewrite: None,
            });
        }

        let total_meta: usize = store.http_exchanges.values().map(meta_header_bytes).sum();
        let recomputed: usize = store
            .http_exchanges
            .values()
            .map(exchange_payload_bytes)
            .sum();
        assert_eq!(store.total_retained_payload_bytes, recomputed);
        assert!(
            store.total_retained_payload_bytes <= 1024,
            "total retained {} exceeded 1024 B budget",
            store.total_retained_payload_bytes
        );
        assert!(
            total_meta <= 1024,
            "retained content_type/content_encoding {} exceeded 1024 B budget",
            total_meta
        );

        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.http_exchanges.len(), 16);
        let newest = store.http_exchange(snap.http_exchanges[0].id).unwrap();
        let oldest = store.http_exchange(snap.http_exchanges[15].id).unwrap();
        assert!(newest.headers_truncated);
        assert!(oldest.headers_truncated);
        assert!(oldest.content_type.is_none());
        assert!(oldest.content_encoding.is_none());
    }

    #[test]
    fn dns_reference_ip_does_not_overwrite_observed_dest_ip_or_ip_grouping() {
        let mut store = TrafficStore::new(TrafficConfig::default());
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 1000,
            dest_host: "cdn.example.com".into(),
            dest_ip: None,
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        store.apply(TrafficEvent::ConnMetaUpdated {
            conn_id: 1,
            dest_ip: None,
            dns_reference_ip: Some("203.0.113.10".into()),
            dest_host: None,
            route: None,
            process: None,
        });

        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.tcp_groups.len(), 1);
        let grp = &snap.tcp_groups[0];
        assert!(
            !grp.ip_known,
            "DNS reference IP must not mark observed ip_known"
        );
        assert_eq!(grp.group_addr, "cdn.example.com");
        assert_eq!(grp.connections[0].dest_ip, None);
        assert_eq!(
            grp.connections[0].dns_reference_ip.as_deref(),
            Some("203.0.113.10")
        );
    }

    #[test]
    fn clear_preserves_active_http2_hpack_table_for_next_stream() {
        let mut store = TrafficStore::new(TrafficConfig::default());
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 7,
            started_at_ms: 1000,
            dest_host: "h2.example.com".into(),
            dest_ip: Some("1.2.3.4".into()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });

        let build_frame = |ftype: u8, flags: u8, sid: u32, payload: &[u8]| {
            let len = payload.len();
            let mut out = vec![
                ((len >> 16) & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                (len & 0xff) as u8,
                ftype,
                flags,
            ];
            out.extend_from_slice(&(sid & 0x7fff_ffff).to_be_bytes());
            out.extend_from_slice(payload);
            out
        };

        // Stream 1: preface + HEADERS inserting `:authority: www.example.com` at dynamic index 62 (0xbe).
        let mut s1 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        let h1: &[u8] = &[
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ];
        s1.extend_from_slice(&build_frame(0x1, 0x5, 1, h1));
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 7,
            protocol: PlaintextProtocol::Http2,
            scheme: "https",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: s1,
            timestamp_ms: 1001,
        });
        assert_eq!(store.snapshot(1, true, 0).http_exchanges.len(), 1);

        // Clear while HTTP/2 connection remains open.
        store.clear();
        assert!(store.snapshot(2, true, 0).http_exchanges.is_empty());

        // Stream 3 reuses dynamic index 62 (`0xbe`) from the pre-clear HPACK dynamic table!
        let h3: &[u8] = &[0x82, 0x86, 0x84, 0xbe];
        let s3 = build_frame(0x1, 0x5, 3, h3);
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 7,
            protocol: PlaintextProtocol::Http2,
            scheme: "https",
            direction: Direction::Outbound,
            chunk_seq: 1,
            data: s3,
            timestamp_ms: 1100,
        });

        let snap = store.snapshot(3, true, 0);
        assert_eq!(snap.http_exchanges.len(), 1);
        assert_eq!(snap.http_exchanges[0].host, "www.example.com");
        assert_eq!(snap.http_exchanges[0].stream_id, Some(3));
    }

    #[test]
    fn http_direct_action_merges_request_and_response_rewrite_summaries() {
        let mut store = TrafficStore::new(TrafficConfig::default());
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 99,
            started_at_ms: 500,
            dest_host: "api.example.com".to_string(),
            dest_ip: Some("1.2.3.4".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });

        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 99,
            action: HttpAction::RequestStarted {
                exchange_id: 1,
                stream_id: None,
                method: "GET".to_string(),
                scheme: "https".to_string(),
                host: "api.example.com".to_string(),
                port: 443,
                path: "/v1/items".to_string(),
                protocol: "HTTP/2".to_string(),
                headers: vec![("x-env".to_string(), "staging".to_string())],
                header_bytes: 32,
                timestamp_ms: 510,
            },
            rewrite: Some(HttpRewriteSummary {
                matched_rule_name: Some("Debug Rule".to_string()),
                request_changes: vec![HeaderRewriteRecord {
                    name: "x-env".to_string(),
                    op: TrafficRewriteOp::Set,
                    value: Some("staging".to_string()),
                    old_value: Some("prod".to_string()),
                }],
                response_changes: Vec::new(),
            }),
        });

        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 99,
            action: HttpAction::ResponseStarted {
                exchange_id: 1,
                status: 200,
                status_text: "OK".to_string(),
                protocol: "HTTP/2".to_string(),
                headers: vec![("access-control-allow-origin".to_string(), "*".to_string())],
                header_bytes: 40,
                kind: HttpKind::Http,
                timestamp_ms: 560,
            },
            rewrite: Some(HttpRewriteSummary {
                matched_rule_name: Some("Debug Rule".to_string()),
                request_changes: Vec::new(),
                response_changes: vec![
                    HeaderRewriteRecord {
                        name: "access-control-allow-origin".to_string(),
                        op: TrafficRewriteOp::Set,
                        value: Some("*".to_string()),
                        old_value: None,
                    },
                    HeaderRewriteRecord {
                        name: "content-security-policy".to_string(),
                        op: TrafficRewriteOp::Remove,
                        value: None,
                        old_value: Some("default-src 'self'".to_string()),
                    },
                ],
            }),
        });

        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 99,
            action: HttpAction::ResponseFinished {
                exchange_id: 1,
                timestamp_ms: 570,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: false,
                error: None,
            },
            rewrite: None,
        });

        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.http_exchanges.len(), 1);
        assert_eq!(snap.http_exchanges[0].rewrite_count, 3);
        let full = store
            .http_exchange(snap.http_exchanges[0].id)
            .expect("full exchange");
        let rw = full.rewrite.expect("rewrite summary");
        assert_eq!(rw.matched_rule_name.as_deref(), Some("Debug Rule"));
        assert_eq!(rw.request_changes.len(), 1);
        assert_eq!(rw.response_changes.len(), 2);
        assert_eq!(rw.request_changes[0].old_value.as_deref(), Some("prod"));
    }

    #[test]
    fn repeated_clear_bounds_hidden_active_connections_within_max_tcp_connections() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_tcp_connections: 4,
            ..TrafficConfig::default()
        });

        for round in 0..5u64 {
            for i in 0..3u64 {
                let conn_id = round * 10 + i + 1;
                store.apply(TrafficEvent::ConnOpened {
                    conn_id,
                    started_at_ms: conn_id as i64 * 10,
                    dest_host: "example.com".to_string(),
                    dest_ip: Some("1.2.3.4".to_string()),
                    dest_port: 443,
                    route: TrafficRoute::Proxy,
                    source: TrafficSource::SystemProxy,
                    process: None,
                });
            }
            assert!(
                store.tcp_conns.len() <= 4,
                "total retained tcp_conns exceeded cap: {}",
                store.tcp_conns.len()
            );
            store.clear();
            assert!(
                store.tcp_conns.len() <= 4,
                "hidden tcp_conns exceeded cap after clear: {}",
                store.tcp_conns.len()
            );
        }
    }

    #[test]
    fn conn_bytes_unhide_removes_from_hidden_order_and_tcp_eviction_finalizes_http() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_tcp_connections: 2,
            max_http_exchanges: 8,
            ..TrafficConfig::default()
        });

        // Open conn 1, clear (moving conn 1 into hidden_tcp_order), then unhide via ConnBytes.
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 100,
            dest_host: "live.example".to_string(),
            dest_ip: Some("1.1.1.1".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });
        store.clear();
        store.apply(TrafficEvent::ConnBytes {
            conn_id: 1,
            direction: Direction::Outbound,
            bytes: 64,
        });
        assert!(
            !store.hidden_tcp_order.contains(&1),
            "ConnBytes unhide must remove conn from hidden_tcp_order"
        );

        // Attach an active HTTP exchange to conn 1, then open conn 2 & conn 3 to force eviction
        // of conn 1 (max_tcp_connections = 2).
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 1,
            action: HttpAction::RequestStarted {
                exchange_id: 1,
                stream_id: None,
                method: "GET".to_string(),
                scheme: "https".to_string(),
                host: "live.example".to_string(),
                port: 443,
                path: "/stream".to_string(),
                protocol: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                header_bytes: 0,
                timestamp_ms: 110,
            },
            rewrite: None,
        });
        for cid in [2u64, 3u64] {
            store.apply(TrafficEvent::ConnOpened {
                conn_id: cid,
                started_at_ms: cid as i64 * 100,
                dest_host: "other.example".to_string(),
                dest_ip: Some("2.2.2.2".to_string()),
                dest_port: 443,
                route: TrafficRoute::Proxy,
                source: TrafficSource::SystemProxy,
                process: None,
            });
        }

        // Conn 1 was evicted -> its active HTTP exchange MUST be finalized as incomplete rather
        // than stranded `active = true` forever.
        assert!(!store.tcp_conns.contains_key(&1));
        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.http_exchanges.len(), 1);
        assert!(!snap.http_exchanges[0].active);
        assert!(snap.http_exchanges[0].incomplete);
    }

    #[test]
    fn evict_http_if_needed_cleans_direct_exchange_ids_without_leaking() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_tcp_connections: 4,
            max_http_exchanges: 3,
            ..TrafficConfig::default()
        });
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 100,
            dest_host: "h2.example.com".to_string(),
            dest_ip: Some("1.1.1.1".to_string()),
            dest_port: 443,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
        });

        // Open 20 active exchanges on a single long-lived connection without ResponseFinished.
        // `max_http_exchanges = 3` forces 17 HTTP evictions; `direct_exchange_ids` and its
        // reverse index must stay bounded at <= 3 instead of leaking all 20 entries.
        for local_id in 1..=20u64 {
            store.apply(TrafficEvent::HttpDirectAction {
                conn_id: 1,
                action: HttpAction::RequestStarted {
                    exchange_id: local_id,
                    stream_id: Some(local_id as u32 * 2 + 1),
                    method: "GET".to_string(),
                    scheme: "https".to_string(),
                    host: "h2.example.com".to_string(),
                    port: 443,
                    path: format!("/req/{local_id}"),
                    protocol: "HTTP/2".to_string(),
                    headers: Vec::new(),
                    header_bytes: 0,
                    timestamp_ms: 100 + local_id as i64,
                },
                rewrite: None,
            });
        }

        assert_eq!(store.http_exchanges.len(), 3);
        assert_eq!(
            store.direct_exchange_ids.len(),
            3,
            "evicted exchanges must be removed from direct_exchange_ids"
        );
        assert_eq!(store.direct_exchange_reverse.len(), 3);
        for retained_local in 18..=20u64 {
            assert!(store.direct_exchange_ids.contains_key(&(1, retained_local)));
        }
        assert!(!store.direct_exchange_ids.contains_key(&(1, 1)));
    }

    #[test]
    fn conn_closed_with_error_marks_until_close_http1_and_ws_as_incomplete_with_error() {
        let mut store = TrafficStore::new(TrafficConfig::default());
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 100,
            dest_host: "stream.example".to_string(),
            dest_ip: Some("1.1.1.1".to_string()),
            dest_port: 80,
            route: TrafficRoute::Direct,
            source: TrafficSource::TransparentProxy,
            process: None,
        });
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Outbound,
            chunk_seq: 0,
            data: b"GET /events HTTP/1.1\r\nHost: stream.example\r\n\r\n".to_vec(),
            timestamp_ms: 105,
        });
        // Response without Content-Length or chunked encoding -> BodyMode::UntilClose!
        store.apply(TrafficEvent::ConnPlaintextChunk {
            conn_id: 1,
            protocol: PlaintextProtocol::Http1,
            scheme: "http",
            direction: Direction::Inbound,
            chunk_seq: 0,
            data: b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npartial".to_vec(),
            timestamp_ms: 110,
        });
        store.apply(TrafficEvent::ConnClosed {
            conn_id: 1,
            ended_at_ms: 200,
            error: Some("connection reset by peer".to_string()),
        });

        let snap = store.snapshot(1, true, 0);
        assert_eq!(snap.http_exchanges.len(), 1);
        let ex = &snap.http_exchanges[0];
        assert!(!ex.active);
        assert!(
            ex.incomplete,
            "error-closed UntilClose exchange must be marked incomplete"
        );
        assert_eq!(ex.error.as_deref(), Some("connection reset by peer"));
    }

    #[test]
    fn evicted_active_tcp_conn_preserves_route_source_and_process_for_subsequent_http_actions() {
        let mut store = TrafficStore::new(TrafficConfig {
            max_tcp_connections: 2,
            ..TrafficConfig::default()
        });
        let proc_info = ProcessInfo {
            pid: Some(4242),
            name: "curl".to_string(),
            detail: None,
        };
        store.apply(TrafficEvent::ConnOpened {
            conn_id: 1,
            started_at_ms: 100,
            dest_host: "direct.internal".to_string(),
            dest_ip: Some("10.0.0.5".to_string()),
            dest_port: 443,
            route: TrafficRoute::Direct,
            source: TrafficSource::TransparentProxy,
            process: Some(proc_info.clone()),
        });
        // Force eviction of active conn 1 by opening 2 newer active connections.
        for cid in [2u64, 3u64] {
            store.apply(TrafficEvent::ConnOpened {
                conn_id: cid,
                started_at_ms: cid as i64 * 100,
                dest_host: "other.example".to_string(),
                dest_ip: Some("2.2.2.2".to_string()),
                dest_port: 443,
                route: TrafficRoute::Proxy,
                source: TrafficSource::SystemProxy,
                process: None,
            });
        }
        assert!(!store.tcp_conns.contains_key(&1));

        // New HTTP exchange arrives on evicted still-active conn 1 -> MUST keep Direct/Transparent/curl!
        store.apply(TrafficEvent::HttpDirectAction {
            conn_id: 1,
            action: HttpAction::RequestStarted {
                exchange_id: 99,
                stream_id: Some(3),
                method: "GET".to_string(),
                scheme: "https".to_string(),
                host: "direct.internal".to_string(),
                port: 443,
                path: "/after-evict".to_string(),
                protocol: "HTTP/2".to_string(),
                headers: Vec::new(),
                header_bytes: 0,
                timestamp_ms: 400,
            },
            rewrite: None,
        });

        let snap = store.snapshot(2, true, 0);
        let ex = snap
            .http_exchanges
            .iter()
            .find(|e| e.path == "/after-evict")
            .expect("exchange recorded");
        assert_eq!(ex.route, TrafficRoute::Direct);
        assert_eq!(ex.source, TrafficSource::TransparentProxy);
        assert_eq!(ex.process, Some(proc_info));

        // Closing evicted conn 1 removes tombstone and finalizes the active exchange with error.
        store.apply(TrafficEvent::ConnClosed {
            conn_id: 1,
            ended_at_ms: 500,
            error: Some("upstream closed".to_string()),
        });
        assert!(!store.evicted_conn_meta.contains_key(&1));
        let snap2 = store.snapshot(3, true, 0);
        let ex2 = snap2
            .http_exchanges
            .iter()
            .find(|e| e.path == "/after-evict")
            .unwrap();
        assert!(!ex2.active);
        assert!(ex2.incomplete);
        assert_eq!(ex2.error.as_deref(), Some("upstream closed"));
    }
}
