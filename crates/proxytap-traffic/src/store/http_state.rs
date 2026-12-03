use crate::budget::{
    MAX_RETAINED_ERROR_BYTES, MAX_RETAINED_HEADERS_BYTES_PER_SIDE, MAX_RETAINED_HOST_BYTES,
    MAX_RETAINED_META_HEADER_BYTES, MAX_RETAINED_METHOD_BYTES, MAX_RETAINED_PATH_BYTES,
    MAX_RETAINED_STATUS_TEXT_BYTES, append_capped, cap_retained_headers, cap_retained_string,
    exchange_payload_bytes, header_pairs_bytes, meta_header_bytes, sse_event_bytes,
};
use crate::decompress::decompress_body;
use crate::http_action::HttpAction;
use crate::model::*;
use crate::sse::{SseStreamParser, truncate_utf8};

use super::TrafficStore;

impl TrafficStore {
    pub(super) fn finalize_remaining_exchanges_for_conn(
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

    pub(super) fn unhide_conn_if_needed(&mut self, conn_id: u64) {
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

    pub(super) fn apply_http_action(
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
                let meta_cap =
                    MAX_RETAINED_META_HEADER_BYTES.min(self.config.max_total_payload_bytes / 4);
                let mut req_hdr_truncated = false;
                let (request_content_encoding, req_enc_truncated) =
                    join_content_encoding_headers(&headers, meta_cap);
                if req_enc_truncated {
                    req_hdr_truncated = true;
                }
                let req_enc_bytes = request_content_encoding.as_ref().map_or(0, String::len);
                let header_cap = MAX_RETAINED_HEADERS_BYTES_PER_SIDE.min(
                    self.config
                        .max_total_payload_bytes
                        .saturating_sub(req_enc_bytes),
                );
                let (retained_headers, retained_hdr_truncated) =
                    cap_retained_headers(headers, header_cap);
                req_hdr_truncated |= retained_hdr_truncated;
                let (method, _) = cap_retained_string(method, MAX_RETAINED_METHOD_BYTES);
                let (host, _) = cap_retained_string(host, MAX_RETAINED_HOST_BYTES);
                let (path, _) = cap_retained_string(path, MAX_RETAINED_PATH_BYTES);
                let added_headers = header_pairs_bytes(&retained_headers) + req_enc_bytes;
                let exchange = HttpExchangeSnapshot {
                    meta: HttpExchangeMeta {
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
                        content_type: None,
                        content_encoding: None,
                        route,
                        source,
                        process: process.clone(),
                        blocked: false,
                        error: None,
                    },
                    resp_wire_bytes: 0,
                    request_headers: retained_headers,
                    request_content_encoding,
                    request_body: Vec::new(),
                    request_body_truncated: false,
                    request_decompressed: false,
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
                    // Guard against appending raw compressed bytes if request was already decompressed.
                    if !ex.request_decompressed {
                        let before = ex.request_body.len();
                        append_capped(
                            &mut ex.request_body,
                            &data,
                            self.config.max_body_bytes,
                            &mut ex.request_body_truncated,
                        );
                        added = ex.request_body.len().saturating_sub(before);
                    }
                }
                if added > 0 {
                    self.total_retained_payload_bytes += added;
                    self.enforce_global_payload_budget(exchange_id);
                }
            }
            HttpAction::RequestFinished { exchange_id } => {
                let mut req_added = 0usize;
                let mut req_removed = 0usize;
                if let Some(ex) = self.http_exchanges.get_mut(&exchange_id) {
                    let (ra, rr) = maybe_decompress_request_body(ex, self.config.max_body_bytes);
                    req_added = ra;
                    req_removed = rr;
                }
                self.total_retained_payload_bytes = self
                    .total_retained_payload_bytes
                    .saturating_add(req_added)
                    .saturating_sub(req_removed);
                if req_added > req_removed {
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
                    let (resp_enc, resp_enc_truncated) =
                        join_content_encoding_headers(&headers, meta_cap);
                    if resp_enc_truncated {
                        ex.headers_truncated = true;
                    }
                    ex.content_encoding = resp_enc;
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
                    let (req_a, req_r) =
                        maybe_decompress_request_body(ex, self.config.max_body_bytes);
                    added += req_a;
                    removed += req_r;
                    if !aborted
                        && !ex.response_body.is_empty()
                        && !ex.response_body_truncated
                        && let Some(enc) = ex.content_encoding.as_deref()
                        && let Some(decompressed) =
                            decompress_body(enc, &ex.response_body, self.config.max_body_bytes)
                    {
                        if decompressed.bytes.is_empty() && decompressed.truncated {
                            ex.response_body_truncated = true;
                        } else {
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
}

/// Collects all `Content-Encoding` header lines in wire order (RFC 9110 §5.3) joined with `", "`.
/// Returns `(None, true)` if the joined value exceeds `meta_cap` so downstream decompression
/// never attempts to decode a body using a truncated encoding chain.
fn join_content_encoding_headers(
    headers: &[(String, String)],
    meta_cap: usize,
) -> (Option<String>, bool) {
    let mut joined = String::new();
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.push_str(", ");
        }
        joined.push_str(trimmed);
        if joined.len() > meta_cap {
            return (None, true);
        }
    }
    if joined.is_empty() {
        (None, false)
    } else {
        (Some(joined), false)
    }
}

fn maybe_decompress_request_body(
    ex: &mut HttpExchangeSnapshot,
    max_body_bytes: usize,
) -> (usize, usize) {
    if ex.request_decompressed || ex.request_body.is_empty() || ex.request_body_truncated {
        return (0, 0);
    }
    let Some(enc) = ex.request_content_encoding.as_deref() else {
        return (0, 0);
    };
    let Some(decompressed) = decompress_body(enc, &ex.request_body, max_body_bytes) else {
        return (0, 0);
    };
    if decompressed.bytes.is_empty() && decompressed.truncated {
        ex.request_body_truncated = true;
        return (0, 0);
    }
    let old_len = ex.request_body.len();
    let new_len = decompressed.bytes.len();
    ex.request_body = decompressed.bytes;
    ex.request_decompressed = true;
    if decompressed.truncated {
        ex.request_body_truncated = true;
    }
    if new_len >= old_len {
        (new_len - old_len, 0)
    } else {
        (0, old_len - new_len)
    }
}
