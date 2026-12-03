use crate::http_action::HttpAction;
use crate::model::{
    HeaderRewriteRecord, HttpExchangeSnapshot, HttpRewriteSummary, JsonBodyRewriteRecord, SseEvent,
    TrafficEvent,
};
use crate::sse::truncate_utf8;

pub const MAX_WS_FRAME_PAYLOAD: usize = 256 * 1024;
pub(crate) const MAX_RETAINED_HEADERS_BYTES_PER_SIDE: usize = 128 * 1024;
pub(crate) const MAX_RETAINED_REWRITE_BYTES: usize = 64 * 1024;
pub(crate) const MAX_RETAINED_META_HEADER_BYTES: usize = 256;
pub(crate) const MAX_RETAINED_PATH_BYTES: usize = 4096;
pub(crate) const MAX_RETAINED_STATUS_TEXT_BYTES: usize = 128;
pub(crate) const MAX_RETAINED_METHOD_BYTES: usize = 64;
pub(crate) const MAX_RETAINED_HOST_BYTES: usize = 255;
pub(crate) const MAX_RETAINED_ERROR_BYTES: usize = 512;
pub(crate) const HEADER_TRUNCATION_SENTINEL_SLACK: usize = 64;

pub(crate) fn sse_event_bytes(evt: &SseEvent) -> usize {
    evt.data.len() + evt.event_type.len() + evt.id.as_ref().map_or(0, String::len)
}

pub(crate) fn header_pairs_bytes_with_overhead(
    headers: &[(String, String)],
    per_pair_overhead: usize,
) -> usize {
    headers
        .iter()
        .map(|(k, v)| {
            k.len()
                .saturating_add(v.len())
                .saturating_add(per_pair_overhead)
        })
        .sum()
}

pub(crate) fn header_pairs_bytes(headers: &[(String, String)]) -> usize {
    header_pairs_bytes_with_overhead(headers, 0)
}

pub(crate) fn rewrite_record_bytes(rec: &HeaderRewriteRecord) -> usize {
    rec.name
        .len()
        .saturating_add(rec.value.as_ref().map_or(0, String::len))
        .saturating_add(rec.old_value.as_ref().map_or(0, String::len))
}

pub(crate) fn json_rewrite_record_bytes(rec: &JsonBodyRewriteRecord) -> usize {
    rec.path
        .len()
        .saturating_add(rec.value_type.as_ref().map_or(0, String::len))
        .saturating_add(rec.old_value.as_ref().map_or(0, String::len))
        .saturating_add(rec.new_value.as_ref().map_or(0, String::len))
        .saturating_add(rec.reason.as_ref().map_or(0, String::len))
}

pub(crate) fn rewrite_summary_bytes_with_overhead(
    rewrite: Option<&HttpRewriteSummary>,
    per_record_overhead: usize,
) -> usize {
    let Some(r) = rewrite else {
        return 0;
    };
    let rec_bytes =
        |rec: &HeaderRewriteRecord| rewrite_record_bytes(rec).saturating_add(per_record_overhead);
    let json_rec_bytes = |rec: &JsonBodyRewriteRecord| {
        json_rewrite_record_bytes(rec).saturating_add(per_record_overhead)
    };
    r.matched_rule_name
        .as_ref()
        .map_or(0, String::len)
        .saturating_add(r.matched_rule_url.as_ref().map_or(0, String::len))
        .saturating_add(r.request_body_skip_reason.as_ref().map_or(0, String::len))
        .saturating_add(r.response_body_skip_reason.as_ref().map_or(0, String::len))
        .saturating_add(r.request_changes.iter().map(rec_bytes).sum::<usize>())
        .saturating_add(r.response_changes.iter().map(rec_bytes).sum::<usize>())
        .saturating_add(
            r.request_body_changes
                .iter()
                .map(json_rec_bytes)
                .sum::<usize>(),
        )
        .saturating_add(
            r.response_body_changes
                .iter()
                .map(json_rec_bytes)
                .sum::<usize>(),
        )
}

pub(crate) fn rewrite_summary_bytes(rewrite: Option<&HttpRewriteSummary>) -> usize {
    rewrite_summary_bytes_with_overhead(rewrite, 0)
}

pub(crate) fn meta_header_bytes(ex: &HttpExchangeSnapshot) -> usize {
    ex.content_type.as_ref().map_or(0, String::len)
        + ex.content_encoding.as_ref().map_or(0, String::len)
        + ex.request_content_encoding.as_ref().map_or(0, String::len)
}

fn estimate_header_pairs_bytes(headers: &[(String, String)]) -> usize {
    header_pairs_bytes_with_overhead(headers, 48)
}

fn estimate_rewrite_bytes(rewrite: Option<&HttpRewriteSummary>) -> usize {
    rewrite_summary_bytes_with_overhead(rewrite, 64)
}

pub(crate) fn estimate_event_bytes(event: &TrafficEvent) -> usize {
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
        TrafficEvent::ConnClosed { error, .. } => {
            128usize.saturating_add(error.as_ref().map_or(0, String::len))
        }
        TrafficEvent::HttpDirectAction {
            action, rewrite, ..
        } => {
            let rw = estimate_rewrite_bytes(rewrite.as_deref());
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
                HttpAction::RequestFinished { .. } => 64,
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
pub(crate) fn cap_event_before_enqueue(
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
        if let Some(rw) = rewrite.as_deref_mut() {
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
                let orig = std::mem::take(headers);
                let total_hdr_bytes: usize = orig.iter().map(|(k, v)| k.len() + v.len()).sum();
                if total_hdr_bytes > header_pre_cap {
                    // Hoist `content-encoding` ahead of truncation so request body decompression
                    // still succeeds even when oversized request headers are capped.
                    let mut prioritized = Vec::with_capacity(orig.len().min(64));
                    let mut rest = Vec::new();
                    for (k, v) in orig {
                        if k.eq_ignore_ascii_case("content-encoding") {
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
    let mut used = 0usize;
    let mut cap_opt_str = |opt: &mut Option<String>| {
        if let Some(s) = opt.as_mut() {
            let rem = cap.saturating_sub(used);
            if s.len() > rem {
                *s = truncate_utf8(s, rem).to_string();
                truncated = true;
            }
            used += s.len();
        }
    };
    cap_opt_str(&mut summary.matched_rule_name);
    cap_opt_str(&mut summary.matched_rule_url);
    cap_opt_str(&mut summary.request_body_skip_reason);
    cap_opt_str(&mut summary.response_body_skip_reason);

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

    for list in [
        &mut summary.request_body_changes,
        &mut summary.response_body_changes,
    ] {
        let mut kept = Vec::with_capacity(list.len());
        for mut rec in std::mem::take(list) {
            let remaining = cap.saturating_sub(used);
            if remaining == 0 || rec.path.len() > remaining {
                truncated = true;
                break;
            }
            used += rec.path.len();
            for field in [
                &mut rec.value_type,
                &mut rec.old_value,
                &mut rec.new_value,
                &mut rec.reason,
            ] {
                if let Some(s) = field.as_mut() {
                    let rem = cap.saturating_sub(used);
                    if s.len() > rem {
                        *s = truncate_utf8(s, rem).to_string();
                        truncated = true;
                    }
                    used += s.len();
                }
            }
            kept.push(rec);
        }
        *list = kept;
    }
    truncated
}

pub(crate) fn exchange_body_and_stream_bytes(ex: &HttpExchangeSnapshot) -> usize {
    let sse_bytes: usize = ex.sse_events.iter().map(sse_event_bytes).sum();
    let ws_bytes: usize = ex
        .ws_frames
        .iter()
        .map(|f| f.payload_bytes.len() + f.payload_text.as_ref().map_or(0, String::len))
        .sum();
    ex.request_body.len() + ex.response_body.len() + sse_bytes + ws_bytes
}

pub(crate) fn exchange_payload_bytes(ex: &HttpExchangeSnapshot) -> usize {
    exchange_body_and_stream_bytes(ex)
        + header_pairs_bytes(&ex.request_headers)
        + header_pairs_bytes(&ex.response_headers)
        + meta_header_bytes(ex)
        + rewrite_summary_bytes(ex.rewrite.as_ref())
}

pub(crate) fn shed_exchange_payloads(ex: &mut HttpExchangeSnapshot) -> usize {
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

pub(crate) fn shed_exchange_headers_and_rewrite(ex: &mut HttpExchangeSnapshot) -> usize {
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
    if ex.request_content_encoding.is_some() {
        ex.request_content_encoding = None;
    }
    if ex.rewrite.is_some() {
        ex.rewrite = None;
    }
    ex.headers_truncated = true;
    freed
}

pub(crate) fn append_capped(dst: &mut Vec<u8>, chunk: &[u8], cap: usize, truncated: &mut bool) {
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
