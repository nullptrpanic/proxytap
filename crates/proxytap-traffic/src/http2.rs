use std::collections::HashMap;

use crate::hpack::HpackDecoder;
use crate::http_action::HttpAction;
use crate::http1::parse_host_port;
use crate::model::{Direction, HttpKind};
use crate::sse::{SseStreamParser, is_sse_content_type};

const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_H2_BUFFER: usize = 4 * 1024 * 1024;
const MAX_HEADER_FRAGMENT: usize = 256 * 1024;
const MAX_TRACKED_STREAMS: usize = 512;

// HTTP/2 Frame types
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_CONTINUATION: u8 = 0x9;

// Flags
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

#[derive(Debug)]
struct H2StreamState {
    exchange_id: u64,
    started_at_ms: i64,
    response_started: bool,
    sse: Option<SseStreamParser>,
}

#[derive(Debug, Default)]
struct PendingHeaderBlock {
    stream_id: u32,
    end_stream: bool,
    fragment: Vec<u8>,
}

#[derive(Debug)]
struct DirParser {
    buf: Vec<u8>,
    expect_preface: bool,
    hpack: HpackDecoder,
    pending_headers: Option<PendingHeaderBlock>,
    desynced: bool,
}

impl DirParser {
    fn new(expect_preface: bool) -> Self {
        Self {
            buf: Vec::new(),
            expect_preface,
            hpack: HpackDecoder::default(),
            pending_headers: None,
            desynced: false,
        }
    }
}

/// Passive HTTP/2 (RFC 7540 / RFC 9113) connection demultiplexer for decrypted `h2` streams.
#[derive(Debug)]
pub struct Http2ConnDecoder {
    default_scheme: String,
    default_host: String,
    default_port: u16,
    max_sse_event_bytes: usize,
    outbound: DirParser,
    inbound: DirParser,
    streams: HashMap<u32, H2StreamState>,
}

impl Http2ConnDecoder {
    pub fn new(
        default_scheme: &str,
        default_host: String,
        default_port: u16,
        max_sse_event_bytes: usize,
    ) -> Self {
        Self {
            default_scheme: default_scheme.to_string(),
            default_host,
            default_port,
            max_sse_event_bytes: max_sse_event_bytes.max(1),
            outbound: DirParser::new(true),
            inbound: DirParser::new(false),
            streams: HashMap::new(),
        }
    }

    pub fn feed<F>(
        &mut self,
        direction: Direction,
        data: &[u8],
        timestamp_ms: i64,
        mut alloc_exchange_id: F,
    ) -> Vec<HttpAction>
    where
        F: FnMut() -> u64,
    {
        if data.is_empty() {
            return Vec::new();
        }
        {
            let dir = match direction {
                Direction::Outbound => &mut self.outbound,
                Direction::Inbound => &mut self.inbound,
            };
            if dir.desynced {
                return Vec::new();
            }
            if dir.buf.len().saturating_add(data.len()) > MAX_H2_BUFFER {
                dir.buf.clear();
                dir.desynced = true;
                return Vec::new();
            }
            dir.buf.extend_from_slice(data);

            if dir.expect_preface {
                if dir.buf.len() < H2_CLIENT_PREFACE.len() {
                    return Vec::new();
                }
                if dir.buf.starts_with(H2_CLIENT_PREFACE) {
                    dir.buf.drain(..H2_CLIENT_PREFACE.len());
                    dir.expect_preface = false;
                } else {
                    dir.desynced = true;
                    dir.buf.clear();
                    return Vec::new();
                }
            }
        }

        let mut actions = Vec::new();
        loop {
            let next_frame = {
                let dir = match direction {
                    Direction::Outbound => &mut self.outbound,
                    Direction::Inbound => &mut self.inbound,
                };
                if dir.buf.len() < 9 {
                    None
                } else {
                    let payload_len = ((dir.buf[0] as usize) << 16)
                        | ((dir.buf[1] as usize) << 8)
                        | dir.buf[2] as usize;
                    let frame_type = dir.buf[3];
                    let flags = dir.buf[4];
                    let stream_id =
                        u32::from_be_bytes([dir.buf[5], dir.buf[6], dir.buf[7], dir.buf[8]])
                            & 0x7fff_ffff;
                    let total_len = 9 + payload_len;
                    if total_len > MAX_H2_BUFFER {
                        dir.desynced = true;
                        dir.buf.clear();
                        None
                    } else if dir.buf.len() < total_len {
                        None
                    } else {
                        let payload: Vec<u8> = dir.buf.drain(..total_len).skip(9).collect();
                        Some((frame_type, flags, stream_id, payload))
                    }
                }
            };

            let Some((frame_type, flags, stream_id, payload)) = next_frame else {
                break;
            };

            // RFC 9113 Section 6.10: while a header block lacks END_HEADERS, the ONLY legal next
            // frame on this direction is CONTINUATION for the exact same stream_id.
            let pending_sid = match direction {
                Direction::Outbound => self.outbound.pending_headers.as_ref().map(|p| p.stream_id),
                Direction::Inbound => self.inbound.pending_headers.as_ref().map(|p| p.stream_id),
            };
            if let Some(expected_sid) = pending_sid {
                if frame_type != FRAME_CONTINUATION || stream_id != expected_sid {
                    self.mark_direction_desynced(direction, timestamp_ms, &mut actions);
                    break;
                }
            } else if frame_type == FRAME_CONTINUATION {
                self.mark_direction_desynced(direction, timestamp_ms, &mut actions);
                break;
            }

            match frame_type {
                FRAME_SETTINGS => {
                    // Track peer's SETTINGS_HEADER_TABLE_SIZE (id = 0x1) for accurate HPACK decoding.
                    if (flags & 0x1) == 0 {
                        for chunk in payload.as_chunks::<6>().0 {
                            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                            if id == 0x1 {
                                let target = match direction {
                                    // Client's SETTINGS tells server max table size (server -> client HPACK).
                                    Direction::Outbound => &mut self.inbound.hpack,
                                    // Server's SETTINGS tells client max table size (client -> server HPACK).
                                    Direction::Inbound => &mut self.outbound.hpack,
                                };
                                target.set_max_table_size((val as usize).min(1024 * 1024));
                            }
                        }
                    }
                }
                FRAME_HEADERS if stream_id > 0 => {
                    let Some(frag) = strip_headers_padding_and_priority(&payload, flags) else {
                        continue;
                    };
                    let end_stream = (flags & FLAG_END_STREAM) != 0;
                    let end_headers = (flags & FLAG_END_HEADERS) != 0;

                    if end_headers {
                        let dec_res = match direction {
                            Direction::Outbound => self.outbound.hpack.decode_block(frag),
                            Direction::Inbound => self.inbound.hpack.decode_block(frag),
                        };
                        match dec_res {
                            Ok(headers) => {
                                self.handle_decoded_headers(
                                    direction,
                                    stream_id,
                                    headers,
                                    frag.len() as u64,
                                    end_stream,
                                    timestamp_ms,
                                    &mut alloc_exchange_id,
                                    &mut actions,
                                );
                            }
                            Err(_) => {
                                // HPACK decode error or anti-amplification limit hit: desync this
                                // direction so subsequent frames don't decode against a diverged table.
                                self.mark_direction_desynced(direction, timestamp_ms, &mut actions);
                                break;
                            }
                        }
                    } else {
                        let d = match direction {
                            Direction::Outbound => &mut self.outbound,
                            Direction::Inbound => &mut self.inbound,
                        };
                        if frag.len() > MAX_HEADER_FRAGMENT {
                            self.mark_direction_desynced(direction, timestamp_ms, &mut actions);
                            break;
                        }
                        d.pending_headers = Some(PendingHeaderBlock {
                            stream_id,
                            end_stream,
                            fragment: frag.to_vec(),
                        });
                    }
                }
                FRAME_CONTINUATION if stream_id > 0 => {
                    let end_headers = (flags & FLAG_END_HEADERS) != 0;
                    let mut overflowed = false;
                    let completed = {
                        let d = match direction {
                            Direction::Outbound => &mut self.outbound,
                            Direction::Inbound => &mut self.inbound,
                        };
                        if let Some(pending) = d.pending_headers.as_mut()
                            && pending.stream_id == stream_id
                        {
                            if pending.fragment.len() + payload.len() <= MAX_HEADER_FRAGMENT {
                                pending.fragment.extend_from_slice(&payload);
                                if end_headers {
                                    d.pending_headers.take()
                                } else {
                                    None
                                }
                            } else {
                                overflowed = true;
                                d.pending_headers = None;
                                None
                            }
                        } else {
                            None
                        }
                    };
                    if overflowed {
                        self.mark_direction_desynced(direction, timestamp_ms, &mut actions);
                        break;
                    }
                    if let Some(block) = completed {
                        let dec_res = match direction {
                            Direction::Outbound => {
                                self.outbound.hpack.decode_block(&block.fragment)
                            }
                            Direction::Inbound => self.inbound.hpack.decode_block(&block.fragment),
                        };
                        match dec_res {
                            Ok(headers) => {
                                self.handle_decoded_headers(
                                    direction,
                                    block.stream_id,
                                    headers,
                                    block.fragment.len() as u64,
                                    block.end_stream,
                                    timestamp_ms,
                                    &mut alloc_exchange_id,
                                    &mut actions,
                                );
                            }
                            Err(_) => {
                                self.mark_direction_desynced(direction, timestamp_ms, &mut actions);
                                break;
                            }
                        }
                    }
                }
                FRAME_DATA if stream_id > 0 => {
                    let Some(body) = strip_data_padding(&payload, flags) else {
                        continue;
                    };
                    let end_stream = (flags & FLAG_END_STREAM) != 0;
                    if let Some(st) = self.streams.get_mut(&stream_id) {
                        match direction {
                            Direction::Outbound => {
                                if !body.is_empty() {
                                    actions.push(HttpAction::RequestBodyChunk {
                                        exchange_id: st.exchange_id,
                                        data: body.to_vec(),
                                        wire_bytes: body.len() as u64,
                                    });
                                }
                            }
                            Direction::Inbound => {
                                if !body.is_empty() {
                                    let sse_events = st
                                        .sse
                                        .as_mut()
                                        .map(|s| s.feed(body, st.started_at_ms, timestamp_ms))
                                        .unwrap_or_default();
                                    let sse_truncated =
                                        st.sse.as_ref().is_some_and(SseStreamParser::was_truncated);
                                    actions.push(HttpAction::ResponseBodyChunk {
                                        exchange_id: st.exchange_id,
                                        data: body.to_vec(),
                                        wire_bytes: body.len() as u64,
                                        sse_events,
                                        sse_truncated,
                                    });
                                }
                                if end_stream {
                                    let mut finished = self.streams.remove(&stream_id).unwrap();
                                    let tail_sse = finished
                                        .sse
                                        .as_mut()
                                        .map(|s| s.finish(finished.started_at_ms, timestamp_ms))
                                        .unwrap_or_default();
                                    let sse_truncated = finished
                                        .sse
                                        .as_ref()
                                        .is_some_and(SseStreamParser::was_truncated);
                                    actions.push(HttpAction::ResponseFinished {
                                        exchange_id: finished.exchange_id,
                                        timestamp_ms,
                                        sse_events: tail_sse,
                                        sse_truncated,
                                        aborted: false,
                                        error: None,
                                    });
                                }
                            }
                        }
                    }
                }
                FRAME_RST_STREAM if stream_id > 0 => {
                    if let Some(mut finished) = self.streams.remove(&stream_id) {
                        let tail_sse = finished
                            .sse
                            .as_mut()
                            .map(|s| s.finish(finished.started_at_ms, timestamp_ms))
                            .unwrap_or_default();
                        let sse_truncated = finished
                            .sse
                            .as_ref()
                            .is_some_and(SseStreamParser::was_truncated);
                        actions.push(HttpAction::ResponseFinished {
                            exchange_id: finished.exchange_id,
                            timestamp_ms,
                            sse_events: tail_sse,
                            sse_truncated,
                            aborted: true,
                            error: Some("HTTP/2 RST_STREAM".to_string()),
                        });
                    }
                }
                _ => {}
            }
        }

        actions
    }

    fn mark_direction_desynced(
        &mut self,
        direction: Direction,
        timestamp_ms: i64,
        actions: &mut Vec<HttpAction>,
    ) {
        let d = match direction {
            Direction::Outbound => &mut self.outbound,
            Direction::Inbound => &mut self.inbound,
        };
        d.desynced = true;
        d.buf.clear();
        d.pending_headers = None;
        if direction == Direction::Inbound {
            actions.extend(self.finish(timestamp_ms, true));
        }
    }

    pub fn finish(&mut self, timestamp_ms: i64, force_aborted: bool) -> Vec<HttpAction> {
        let mut actions = Vec::new();
        for (_, mut st) in self.streams.drain() {
            let tail_sse = st
                .sse
                .as_mut()
                .map(|s| s.finish(st.started_at_ms, timestamp_ms))
                .unwrap_or_default();
            let sse_truncated = st.sse.as_ref().is_some_and(SseStreamParser::was_truncated);
            actions.push(HttpAction::ResponseFinished {
                exchange_id: st.exchange_id,
                timestamp_ms,
                sse_events: tail_sse,
                sse_truncated,
                aborted: force_aborted || true,
                error: None,
            });
        }
        actions
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_decoded_headers<F>(
        &mut self,
        direction: Direction,
        stream_id: u32,
        headers: Vec<(String, String)>,
        header_bytes: u64,
        end_stream: bool,
        timestamp_ms: i64,
        alloc_exchange_id: &mut F,
        actions: &mut Vec<HttpAction>,
    ) where
        F: FnMut() -> u64,
    {
        match direction {
            Direction::Outbound => {
                // Skip trailers if stream already opened.
                if self.streams.contains_key(&stream_id) {
                    return;
                }
                let method = find_header(&headers, ":method")
                    .unwrap_or("GET")
                    .to_string();
                let scheme = find_header(&headers, ":scheme")
                    .unwrap_or(&self.default_scheme)
                    .to_string();
                let path = find_header(&headers, ":path").unwrap_or("/").to_string();
                let authority = find_header(&headers, ":authority")
                    .or_else(|| find_header(&headers, "host"))
                    .unwrap_or(&self.default_host)
                    .to_string();
                let (host, port) = parse_host_port(&authority, self.default_port);

                // Strip HTTP/2 pseudo-headers (`:method`, `:path`, `:scheme`, `:authority`)
                // so UI headers, Raw HTTP, and `to_curl()` stay clean; synthesize `host` if absent.
                let mut clean_headers: Vec<(String, String)> = headers
                    .into_iter()
                    .filter(|(k, _)| !k.starts_with(':'))
                    .collect();
                if !authority.is_empty()
                    && !clean_headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("host"))
                {
                    clean_headers.insert(0, ("host".to_string(), authority));
                }

                if !self.streams.contains_key(&stream_id)
                    && self.streams.len() >= MAX_TRACKED_STREAMS
                {
                    self.mark_direction_desynced(Direction::Outbound, timestamp_ms, actions);
                    self.mark_direction_desynced(Direction::Inbound, timestamp_ms, actions);
                    return;
                }

                let exchange_id = alloc_exchange_id();
                self.streams.insert(
                    stream_id,
                    H2StreamState {
                        exchange_id,
                        started_at_ms: timestamp_ms,
                        response_started: false,
                        sse: None,
                    },
                );
                actions.push(HttpAction::RequestStarted {
                    exchange_id,
                    stream_id: Some(stream_id),
                    method,
                    scheme,
                    host,
                    port,
                    path,
                    protocol: "HTTP/2".to_string(),
                    headers: clean_headers,
                    header_bytes,
                    timestamp_ms,
                });
            }
            Direction::Inbound => {
                let Some(st) = self.streams.get_mut(&stream_id) else {
                    return;
                };
                if st.response_started {
                    // Trailers frame
                    if end_stream && let Some(mut finished) = self.streams.remove(&stream_id) {
                        let tail_sse = finished
                            .sse
                            .as_mut()
                            .map(|s| s.finish(finished.started_at_ms, timestamp_ms))
                            .unwrap_or_default();
                        let sse_truncated = finished
                            .sse
                            .as_ref()
                            .is_some_and(SseStreamParser::was_truncated);
                        actions.push(HttpAction::ResponseFinished {
                            exchange_id: finished.exchange_id,
                            timestamp_ms,
                            sse_events: tail_sse,
                            sse_truncated,
                            aborted: false,
                            error: None,
                        });
                    }
                    return;
                }

                let status = find_header(&headers, ":status")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(200);
                // Ignore interim 1xx headers (like 103 Early Hints)
                if (100..200).contains(&status) && status != 101 {
                    return;
                }

                let content_type = find_header(&headers, "content-type");
                let is_sse = is_sse_content_type(content_type);
                let kind = if is_sse {
                    HttpKind::Sse
                } else {
                    HttpKind::Http
                };

                st.response_started = true;
                if is_sse {
                    st.sse = Some(SseStreamParser::with_max_event_bytes(
                        self.max_sse_event_bytes,
                    ));
                }
                let exchange_id = st.exchange_id;

                let clean_headers: Vec<(String, String)> = headers
                    .into_iter()
                    .filter(|(k, _)| !k.starts_with(':'))
                    .collect();

                actions.push(HttpAction::ResponseStarted {
                    exchange_id,
                    status,
                    status_text: canonical_reason(status).to_string(),
                    protocol: "HTTP/2".to_string(),
                    headers: clean_headers,
                    header_bytes,
                    kind,
                    timestamp_ms,
                });

                if end_stream {
                    let _ = self.streams.remove(&stream_id);
                    actions.push(HttpAction::ResponseFinished {
                        exchange_id,
                        timestamp_ms,
                        sse_events: Vec::new(),
                        sse_truncated: false,
                        aborted: false,
                        error: None,
                    });
                }
            }
        }
    }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn strip_headers_padding_and_priority(payload: &[u8], flags: u8) -> Option<&[u8]> {
    let mut start = 0usize;
    let mut pad_len = 0usize;
    if (flags & FLAG_PADDED) != 0 {
        if payload.is_empty() {
            return None;
        }
        pad_len = payload[0] as usize;
        start += 1;
    }
    if (flags & FLAG_PRIORITY) != 0 {
        start += 5;
    }
    if start + pad_len > payload.len() {
        return None;
    }
    Some(&payload[start..payload.len() - pad_len])
}

fn strip_data_padding(payload: &[u8], flags: u8) -> Option<&[u8]> {
    if (flags & FLAG_PADDED) != 0 {
        if payload.is_empty() {
            return None;
        }
        let pad_len = payload[0] as usize;
        if 1 + pad_len > payload.len() {
            return None;
        }
        Some(&payload[1..payload.len() - pad_len])
    } else {
        Some(payload)
    }
}

fn canonical_reason(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = vec![
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            frame_type,
            flags,
        ];
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn demultiplexes_h2_request_and_sse_data_frames() {
        let mut dec = Http2ConnDecoder::new("https", "api.openai.com".into(), 443, 64 * 1024);
        let mut id = 0u64;
        let mut alloc = || {
            id += 1;
            id
        };

        // Client preface + HEADERS (stream 1): :method POST (0x83), :scheme https (0x87), :path / (0x84)
        let mut client_bytes = H2_CLIENT_PREFACE.to_vec();
        client_bytes.extend_from_slice(&build_h2_frame(
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &[0x83, 0x87, 0x84],
        ));
        let a1 = dec.feed(Direction::Outbound, &client_bytes, 1000, &mut alloc);
        assert!(matches!(
            a1[0],
            HttpAction::RequestStarted {
                stream_id: Some(1),
                ref method,
                ref protocol,
                ref headers,
                ..
            } if method == "POST"
                && protocol == "HTTP/2"
                && !headers.iter().any(|(k, _)| k.starts_with(':'))
                && headers.iter().any(|(k, v)| k == "host" && v == "api.openai.com")
        ));

        // Server HEADERS (stream 1): :status 200 (0x88), content-type: text/event-stream (literal idx 31)
        let mut resp_hpack = vec![0x88, 0x0f, 0x10]; // idx 31 = 15 + 16 (4-bit prefix without indexing)
        let ct = b"text/event-stream";
        resp_hpack.push(ct.len() as u8);
        resp_hpack.extend_from_slice(ct);
        let mut server_bytes = build_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, 1, &resp_hpack);
        server_bytes.extend_from_slice(&build_h2_frame(
            FRAME_DATA,
            FLAG_END_STREAM,
            1,
            b"data: token1\n\n",
        ));

        let a2 = dec.feed(Direction::Inbound, &server_bytes, 1200, &mut alloc);
        assert!(matches!(
            a2[0],
            HttpAction::ResponseStarted {
                status: 200,
                kind: HttpKind::Sse,
                ref headers,
                ..
            } if !headers.iter().any(|(k, _)| k.starts_with(':'))
        ));
        assert!(matches!(
            a2[1],
            HttpAction::ResponseBodyChunk { ref sse_events, .. } if sse_events.len() == 1 && sse_events[0].data == "token1"
        ));
        assert!(matches!(a2[2], HttpAction::ResponseFinished { .. }));
    }

    #[test]
    fn streams_cap_and_illegal_continuation_sequence_desync_cleanly() {
        let mut next_id = 1u64;
        let mut alloc = || {
            let id = next_id;
            next_id += 1;
            id
        };

        // 1. Illegal non-CONTINUATION frame interrupting pending_headers must desync direction.
        {
            let mut dec = Http2ConnDecoder::new("https", "example.com".into(), 443, 64 * 1024);
            let mut wire = H2_CLIENT_PREFACE.to_vec();
            // HEADERS without END_HEADERS on stream 1
            wire.extend_from_slice(&build_h2_frame(FRAME_HEADERS, 0, 1, &[0x82]));
            // Illegal DATA frame on stream 1 before CONTINUATION(END_HEADERS)
            wire.extend_from_slice(&build_h2_frame(FRAME_DATA, 0, 1, b"bad"));
            let _ = dec.feed(Direction::Outbound, &wire, 1000, &mut alloc);
            assert!(dec.outbound.desynced);
            assert!(dec.outbound.pending_headers.is_none());
        }

        // 2. Exceeding MAX_TRACKED_STREAMS without responses must desync & clear `streams`.
        {
            let mut dec = Http2ConnDecoder::new("https", "example.com".into(), 443, 64 * 1024);
            let req_hpack = vec![0x82, 0x87, 0x84]; // GET https /
            let mut wire = H2_CLIENT_PREFACE.to_vec();
            for i in 0..=(MAX_TRACKED_STREAMS as u32) {
                let sid = i * 2 + 1;
                wire.extend_from_slice(&build_h2_frame(
                    FRAME_HEADERS,
                    FLAG_END_HEADERS | FLAG_END_STREAM,
                    sid,
                    &req_hpack,
                ));
            }
            let actions = dec.feed(Direction::Outbound, &wire, 2000, &mut alloc);
            assert!(dec.outbound.desynced);
            assert!(dec.inbound.desynced);
            assert!(dec.streams.is_empty());
            let aborted = actions
                .iter()
                .filter(|a| matches!(a, HttpAction::ResponseFinished { aborted: true, .. }))
                .count();
            assert_eq!(aborted, MAX_TRACKED_STREAMS);
        }
    }
}
