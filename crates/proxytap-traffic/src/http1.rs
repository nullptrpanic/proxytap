use std::collections::VecDeque;

use crate::http_action::HttpAction;
use crate::model::{Direction, HttpKind};
use crate::sse::{SseStreamParser, is_sse_content_type};
use crate::ws::WebSocketDecoder;

const MAX_HEADER_BUFFER: usize = 512 * 1024;
const MAX_STREAM_BUFFER: usize = 4 * 1024 * 1024;
const MAX_PENDING_EXCHANGES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyMode {
    None,
    ContentLength(u64),
    Chunked,
    UntilClose,
}

#[derive(Debug, Default)]
struct ChunkedParser {
    expected_chunk_bytes: Option<usize>,
    expect_crlf_after_chunk: bool,
    reading_trailers: bool,
    done: bool,
}

impl ChunkedParser {
    fn feed(&mut self, buf: &mut Vec<u8>) -> (Vec<u8>, u64, bool) {
        let mut decoded = Vec::new();
        let mut consumed_wire = 0u64;

        loop {
            if self.done {
                break;
            }
            if self.reading_trailers {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    consumed_wire += 2;
                    self.done = true;
                    break;
                }
                if let Some(pos) = find_crlfcrlf(buf) {
                    let take = pos + 4;
                    buf.drain(..take);
                    consumed_wire += take as u64;
                    self.done = true;
                    break;
                }
                break;
            }

            if self.expect_crlf_after_chunk {
                if buf.len() < 2 {
                    break;
                }
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    consumed_wire += 2;
                    self.expect_crlf_after_chunk = false;
                } else if buf[0] == b'\n' {
                    buf.drain(..1);
                    consumed_wire += 1;
                    self.expect_crlf_after_chunk = false;
                } else {
                    self.done = true;
                    break;
                }
            }

            if let Some(rem) = self.expected_chunk_bytes {
                if buf.is_empty() {
                    break;
                }
                let take = rem.min(buf.len());
                decoded.extend_from_slice(&buf[..take]);
                buf.drain(..take);
                consumed_wire += take as u64;
                if take == rem {
                    self.expected_chunk_bytes = None;
                    self.expect_crlf_after_chunk = true;
                } else {
                    self.expected_chunk_bytes = Some(rem - take);
                    break;
                }
                continue;
            }

            // Read chunk size line terminated by \r\n
            let Some(line_end) = find_crlf(buf) else {
                break;
            };
            let line = String::from_utf8_lossy(&buf[..line_end]);
            let hex_part = line.split(';').next().unwrap_or("").trim();
            let Ok(size) = usize::from_str_radix(hex_part, 16) else {
                self.done = true;
                break;
            };
            buf.drain(..line_end + 2);
            consumed_wire += (line_end + 2) as u64;
            if size == 0 {
                self.reading_trailers = true;
            } else {
                self.expected_chunk_bytes = Some(size);
            }
        }

        (decoded, consumed_wire, self.done)
    }
}

#[derive(Debug)]
struct ActiveRequestBody {
    exchange_id: u64,
    mode: BodyMode,
    remaining: u64,
    chunked: ChunkedParser,
}

#[derive(Debug)]
struct PendingExchange {
    exchange_id: u64,
    method: String,
    started_at_ms: i64,
    wants_ws_upgrade: bool,
}

#[derive(Debug)]
struct ActiveResponseBody {
    exchange_id: u64,
    started_at_ms: i64,
    mode: BodyMode,
    remaining: u64,
    chunked: ChunkedParser,
    sse: Option<SseStreamParser>,
}

/// Passive HTTP/1.1 + SSE + WebSocket Upgrade decoder for one TCP connection.
#[derive(Debug)]
pub struct Http1ConnDecoder {
    default_scheme: String,
    default_host: String,
    default_port: u16,
    max_sse_event_bytes: usize,
    req_buf: Vec<u8>,
    resp_buf: Vec<u8>,
    active_req: Option<ActiveRequestBody>,
    pending_exchanges: VecDeque<PendingExchange>,
    active_resp: Option<ActiveResponseBody>,
    ws_exchange_id: Option<u64>,
    ws_decoder: Option<WebSocketDecoder>,
    desynced: bool,
}

impl Http1ConnDecoder {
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
            req_buf: Vec::new(),
            resp_buf: Vec::new(),
            active_req: None,
            pending_exchanges: VecDeque::new(),
            active_resp: None,
            ws_exchange_id: None,
            ws_decoder: None,
            desynced: false,
        }
    }

    pub fn feed<F>(
        &mut self,
        direction: Direction,
        data: &[u8],
        timestamp_ms: i64,
        max_ws_payload: usize,
        mut alloc_exchange_id: F,
    ) -> Vec<HttpAction>
    where
        F: FnMut() -> u64,
    {
        if self.desynced || data.is_empty() {
            return Vec::new();
        }

        // Once upgraded to WebSocket, route all bytes straight to RFC 6455 frame decoder.
        if let (Some(ex_id), Some(ws)) = (self.ws_exchange_id, self.ws_decoder.as_mut()) {
            let frames = ws.feed(direction, data, timestamp_ms, max_ws_payload);
            if frames.is_empty() {
                return Vec::new();
            }
            return vec![HttpAction::WsFrames {
                exchange_id: ex_id,
                frames,
            }];
        }

        match direction {
            Direction::Outbound => self.feed_outbound(data, timestamp_ms, &mut alloc_exchange_id),
            Direction::Inbound => self.feed_inbound(data, timestamp_ms, max_ws_payload),
        }
    }

    pub fn finish(&mut self, timestamp_ms: i64, force_aborted: bool) -> Vec<HttpAction> {
        let mut actions = Vec::new();
        if let Some(mut resp) = self.active_resp.take() {
            let sse_events = resp
                .sse
                .as_mut()
                .map(|s| s.finish(resp.started_at_ms, timestamp_ms))
                .unwrap_or_default();
            let sse_truncated = resp
                .sse
                .as_ref()
                .is_some_and(SseStreamParser::was_truncated);
            let aborted =
                force_aborted || !matches!(resp.mode, BodyMode::UntilClose | BodyMode::None);
            actions.push(HttpAction::ResponseFinished {
                exchange_id: resp.exchange_id,
                timestamp_ms,
                sse_events,
                sse_truncated,
                aborted,
                error: None,
            });
        }
        if let Some(ex_id) = self.ws_exchange_id.take() {
            actions.push(HttpAction::ResponseFinished {
                exchange_id: ex_id,
                timestamp_ms,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: force_aborted,
                error: None,
            });
        }
        while let Some(pending) = self.pending_exchanges.pop_front() {
            actions.push(HttpAction::ResponseFinished {
                exchange_id: pending.exchange_id,
                timestamp_ms,
                sse_events: Vec::new(),
                sse_truncated: false,
                aborted: true,
                error: None,
            });
        }
        actions
    }

    fn feed_outbound<F>(
        &mut self,
        data: &[u8],
        timestamp_ms: i64,
        alloc_exchange_id: &mut F,
    ) -> Vec<HttpAction>
    where
        F: FnMut() -> u64,
    {
        if self.req_buf.len().saturating_add(data.len()) > MAX_STREAM_BUFFER {
            self.req_buf.clear();
            self.desynced = true;
            return Vec::new();
        }
        self.req_buf.extend_from_slice(data);
        let mut actions = Vec::new();

        loop {
            if let Some(req) = self.active_req.as_mut() {
                match req.mode {
                    BodyMode::None => {
                        self.active_req = None;
                    }
                    BodyMode::ContentLength(_) => {
                        if self.req_buf.is_empty() {
                            break;
                        }
                        let take = (req.remaining as usize).min(self.req_buf.len());
                        let chunk: Vec<u8> = self.req_buf.drain(..take).collect();
                        req.remaining -= take as u64;
                        actions.push(HttpAction::RequestBodyChunk {
                            exchange_id: req.exchange_id,
                            data: chunk,
                            wire_bytes: take as u64,
                        });
                        if req.remaining == 0 {
                            self.active_req = None;
                        } else {
                            break;
                        }
                    }
                    BodyMode::Chunked => {
                        let (decoded, wire, done) = req.chunked.feed(&mut self.req_buf);
                        if !decoded.is_empty() || wire > 0 {
                            actions.push(HttpAction::RequestBodyChunk {
                                exchange_id: req.exchange_id,
                                data: decoded,
                                wire_bytes: wire,
                            });
                        }
                        if done {
                            self.active_req = None;
                        } else {
                            break;
                        }
                    }
                    BodyMode::UntilClose => {
                        if self.req_buf.is_empty() {
                            break;
                        }
                        let chunk = std::mem::take(&mut self.req_buf);
                        let wire = chunk.len() as u64;
                        actions.push(HttpAction::RequestBodyChunk {
                            exchange_id: req.exchange_id,
                            data: chunk,
                            wire_bytes: wire,
                        });
                        break;
                    }
                }
                continue;
            }

            let Some(header_end) = find_crlfcrlf(&self.req_buf) else {
                if self.req_buf.len() > MAX_HEADER_BUFFER {
                    self.req_buf.clear();
                    self.desynced = true;
                }
                break;
            };
            let head_len = header_end + 4;
            let mut parsed_headers = [httparse::EMPTY_HEADER; 256];
            let mut req = httparse::Request::new(&mut parsed_headers);
            let parsed = match req.parse(&self.req_buf[..head_len]) {
                Ok(httparse::Status::Complete(n)) => n,
                _ => {
                    self.desynced = true;
                    self.req_buf.clear();
                    break;
                }
            };

            let method = req.method.unwrap_or("GET").to_string();
            let raw_path = req.path.unwrap_or("/");
            let version = if req.version == Some(0) {
                "HTTP/1.0"
            } else {
                "HTTP/1.1"
            };
            let headers: Vec<(String, String)> = req
                .headers
                .iter()
                .map(|h| {
                    (
                        h.name.to_string(),
                        String::from_utf8_lossy(h.value).trim().to_string(),
                    )
                })
                .collect();

            let (scheme, host, port, path) = resolve_request_target(
                raw_path,
                &headers,
                &self.default_scheme,
                &self.default_host,
                self.default_port,
            );
            let wants_ws_upgrade = headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket")
            });
            let body_mode = detect_request_body_mode(&headers);

            self.req_buf.drain(..parsed);

            if self.pending_exchanges.len() >= MAX_PENDING_EXCHANGES {
                self.desynced = true;
                self.req_buf.clear();
                self.resp_buf.clear();
                self.active_req = None;
                self.active_resp = None;
                for pending in self.pending_exchanges.drain(..) {
                    actions.push(HttpAction::ResponseFinished {
                        exchange_id: pending.exchange_id,
                        timestamp_ms,
                        sse_events: Vec::new(),
                        sse_truncated: false,
                        aborted: true,
                        error: Some("pipelined HTTP/1.1 parser limit exceeded".to_string()),
                    });
                }
                break;
            }

            let exchange_id = alloc_exchange_id();
            actions.push(HttpAction::RequestStarted {
                exchange_id,
                stream_id: None,
                method: method.clone(),
                scheme: if wants_ws_upgrade {
                    if scheme == "https" {
                        "wss".to_string()
                    } else {
                        "ws".to_string()
                    }
                } else {
                    scheme
                },
                host,
                port,
                path,
                protocol: version.to_string(),
                headers,
                header_bytes: parsed as u64,
                timestamp_ms,
            });

            self.pending_exchanges.push_back(PendingExchange {
                exchange_id,
                method,
                started_at_ms: timestamp_ms,
                wants_ws_upgrade,
            });

            match body_mode {
                BodyMode::None => {}
                BodyMode::ContentLength(len) if len > 0 => {
                    self.active_req = Some(ActiveRequestBody {
                        exchange_id,
                        mode: BodyMode::ContentLength(len),
                        remaining: len,
                        chunked: ChunkedParser::default(),
                    });
                }
                BodyMode::ContentLength(_) => {}
                BodyMode::Chunked => {
                    self.active_req = Some(ActiveRequestBody {
                        exchange_id,
                        mode: BodyMode::Chunked,
                        remaining: 0,
                        chunked: ChunkedParser::default(),
                    });
                }
                BodyMode::UntilClose => {
                    self.active_req = Some(ActiveRequestBody {
                        exchange_id,
                        mode: BodyMode::UntilClose,
                        remaining: 0,
                        chunked: ChunkedParser::default(),
                    });
                }
            }
        }

        actions
    }

    fn feed_inbound(
        &mut self,
        data: &[u8],
        timestamp_ms: i64,
        max_ws_payload: usize,
    ) -> Vec<HttpAction> {
        if self.resp_buf.len().saturating_add(data.len()) > MAX_STREAM_BUFFER {
            self.resp_buf.clear();
            self.desynced = true;
            return Vec::new();
        }
        self.resp_buf.extend_from_slice(data);
        let mut actions = Vec::new();

        loop {
            if let Some(resp) = self.active_resp.as_mut() {
                match resp.mode {
                    BodyMode::None => {
                        let done_resp = self.active_resp.take().unwrap();
                        actions.push(HttpAction::ResponseFinished {
                            exchange_id: done_resp.exchange_id,
                            timestamp_ms,
                            sse_events: Vec::new(),
                            sse_truncated: false,
                            aborted: false,
                            error: None,
                        });
                    }
                    BodyMode::ContentLength(_) => {
                        if self.resp_buf.is_empty() {
                            break;
                        }
                        let take = (resp.remaining as usize).min(self.resp_buf.len());
                        let chunk: Vec<u8> = self.resp_buf.drain(..take).collect();
                        resp.remaining -= take as u64;
                        let sse_events = resp
                            .sse
                            .as_mut()
                            .map(|s| s.feed(&chunk, resp.started_at_ms, timestamp_ms))
                            .unwrap_or_default();
                        let sse_truncated = resp
                            .sse
                            .as_ref()
                            .is_some_and(SseStreamParser::was_truncated);
                        actions.push(HttpAction::ResponseBodyChunk {
                            exchange_id: resp.exchange_id,
                            data: chunk,
                            wire_bytes: take as u64,
                            sse_events,
                            sse_truncated,
                        });
                        if resp.remaining == 0 {
                            let mut done_resp = self.active_resp.take().unwrap();
                            let tail_sse = done_resp
                                .sse
                                .as_mut()
                                .map(|s| s.finish(done_resp.started_at_ms, timestamp_ms))
                                .unwrap_or_default();
                            let tail_trunc = done_resp
                                .sse
                                .as_ref()
                                .is_some_and(SseStreamParser::was_truncated);
                            actions.push(HttpAction::ResponseFinished {
                                exchange_id: done_resp.exchange_id,
                                timestamp_ms,
                                sse_events: tail_sse,
                                sse_truncated: tail_trunc,
                                aborted: false,
                                error: None,
                            });
                        } else {
                            break;
                        }
                    }
                    BodyMode::Chunked => {
                        let (decoded, wire, done) = resp.chunked.feed(&mut self.resp_buf);
                        if !decoded.is_empty() || wire > 0 {
                            let sse_events = resp
                                .sse
                                .as_mut()
                                .map(|s| s.feed(&decoded, resp.started_at_ms, timestamp_ms))
                                .unwrap_or_default();
                            let sse_truncated = resp
                                .sse
                                .as_ref()
                                .is_some_and(SseStreamParser::was_truncated);
                            actions.push(HttpAction::ResponseBodyChunk {
                                exchange_id: resp.exchange_id,
                                data: decoded,
                                wire_bytes: wire,
                                sse_events,
                                sse_truncated,
                            });
                        }
                        if done {
                            let mut done_resp = self.active_resp.take().unwrap();
                            let tail_sse = done_resp
                                .sse
                                .as_mut()
                                .map(|s| s.finish(done_resp.started_at_ms, timestamp_ms))
                                .unwrap_or_default();
                            let tail_trunc = done_resp
                                .sse
                                .as_ref()
                                .is_some_and(SseStreamParser::was_truncated);
                            actions.push(HttpAction::ResponseFinished {
                                exchange_id: done_resp.exchange_id,
                                timestamp_ms,
                                sse_events: tail_sse,
                                sse_truncated: tail_trunc,
                                aborted: false,
                                error: None,
                            });
                        } else {
                            break;
                        }
                    }
                    BodyMode::UntilClose => {
                        if self.resp_buf.is_empty() {
                            break;
                        }
                        let chunk = std::mem::take(&mut self.resp_buf);
                        let wire = chunk.len() as u64;
                        let sse_events = resp
                            .sse
                            .as_mut()
                            .map(|s| s.feed(&chunk, resp.started_at_ms, timestamp_ms))
                            .unwrap_or_default();
                        let sse_truncated = resp
                            .sse
                            .as_ref()
                            .is_some_and(SseStreamParser::was_truncated);
                        actions.push(HttpAction::ResponseBodyChunk {
                            exchange_id: resp.exchange_id,
                            data: chunk,
                            wire_bytes: wire,
                            sse_events,
                            sse_truncated,
                        });
                        break;
                    }
                }
                continue;
            }

            let Some(header_end) = find_crlfcrlf(&self.resp_buf) else {
                if self.resp_buf.len() > MAX_HEADER_BUFFER {
                    self.resp_buf.clear();
                    self.desynced = true;
                }
                break;
            };
            let head_len = header_end + 4;
            let mut parsed_headers = [httparse::EMPTY_HEADER; 256];
            let mut resp = httparse::Response::new(&mut parsed_headers);
            let parsed = match resp.parse(&self.resp_buf[..head_len]) {
                Ok(httparse::Status::Complete(n)) => n,
                _ => {
                    self.desynced = true;
                    self.resp_buf.clear();
                    break;
                }
            };

            let status = resp.code.unwrap_or(200);
            let status_text = resp.reason.unwrap_or("").to_string();
            let version = if resp.version == Some(0) {
                "HTTP/1.0"
            } else {
                "HTTP/1.1"
            };
            let headers: Vec<(String, String)> = resp
                .headers
                .iter()
                .map(|h| {
                    (
                        h.name.to_string(),
                        String::from_utf8_lossy(h.value).trim().to_string(),
                    )
                })
                .collect();
            self.resp_buf.drain(..parsed);

            // Skip interim 1xx responses except 101 Switching Protocols.
            if (100..200).contains(&status) && status != 101 {
                continue;
            }

            let Some(pending) = self.pending_exchanges.pop_front() else {
                break;
            };

            let is_ws_upgrade = status == 101
                && (pending.wants_ws_upgrade
                    || headers.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket")
                    }));
            let content_type = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.as_str());
            let is_sse = !is_ws_upgrade && is_sse_content_type(content_type);
            let kind = if is_ws_upgrade {
                HttpKind::WebSocket
            } else if is_sse {
                HttpKind::Sse
            } else {
                HttpKind::Http
            };

            actions.push(HttpAction::ResponseStarted {
                exchange_id: pending.exchange_id,
                status,
                status_text,
                protocol: if is_ws_upgrade {
                    "WebSocket".to_string()
                } else {
                    version.to_string()
                },
                headers: headers.clone(),
                header_bytes: parsed as u64,
                kind,
                timestamp_ms,
            });

            if is_ws_upgrade {
                let mut ws = WebSocketDecoder::default();
                // Drain any bytes already buffered after 101 headers in both directions.
                if !self.req_buf.is_empty() {
                    let leftover = std::mem::take(&mut self.req_buf);
                    let frames =
                        ws.feed(Direction::Outbound, &leftover, timestamp_ms, max_ws_payload);
                    if !frames.is_empty() {
                        actions.push(HttpAction::WsFrames {
                            exchange_id: pending.exchange_id,
                            frames,
                        });
                    }
                }
                if !self.resp_buf.is_empty() {
                    let leftover = std::mem::take(&mut self.resp_buf);
                    let frames =
                        ws.feed(Direction::Inbound, &leftover, timestamp_ms, max_ws_payload);
                    if !frames.is_empty() {
                        actions.push(HttpAction::WsFrames {
                            exchange_id: pending.exchange_id,
                            frames,
                        });
                    }
                }
                self.ws_exchange_id = Some(pending.exchange_id);
                self.ws_decoder = Some(ws);
                break;
            }

            let body_mode = detect_response_body_mode(&pending.method, status, &headers);
            let sse_limit = self.max_sse_event_bytes;
            match body_mode {
                BodyMode::None => {
                    actions.push(HttpAction::ResponseFinished {
                        exchange_id: pending.exchange_id,
                        timestamp_ms,
                        sse_events: Vec::new(),
                        sse_truncated: false,
                        aborted: false,
                        error: None,
                    });
                }
                BodyMode::ContentLength(0) => {
                    actions.push(HttpAction::ResponseFinished {
                        exchange_id: pending.exchange_id,
                        timestamp_ms,
                        sse_events: Vec::new(),
                        sse_truncated: false,
                        aborted: false,
                        error: None,
                    });
                }
                BodyMode::ContentLength(len) => {
                    self.active_resp = Some(ActiveResponseBody {
                        exchange_id: pending.exchange_id,
                        started_at_ms: pending.started_at_ms,
                        mode: BodyMode::ContentLength(len),
                        remaining: len,
                        chunked: ChunkedParser::default(),
                        sse: is_sse.then(|| SseStreamParser::with_max_event_bytes(sse_limit)),
                    });
                }
                BodyMode::Chunked => {
                    self.active_resp = Some(ActiveResponseBody {
                        exchange_id: pending.exchange_id,
                        started_at_ms: pending.started_at_ms,
                        mode: BodyMode::Chunked,
                        remaining: 0,
                        chunked: ChunkedParser::default(),
                        sse: is_sse.then(|| SseStreamParser::with_max_event_bytes(sse_limit)),
                    });
                }
                BodyMode::UntilClose => {
                    self.active_resp = Some(ActiveResponseBody {
                        exchange_id: pending.exchange_id,
                        started_at_ms: pending.started_at_ms,
                        mode: BodyMode::UntilClose,
                        remaining: 0,
                        chunked: ChunkedParser::default(),
                        sse: is_sse.then(|| SseStreamParser::with_max_event_bytes(sse_limit)),
                    });
                }
            }
        }

        actions
    }
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn detect_request_body_mode(headers: &[(String, String)]) -> BodyMode {
    if headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        return BodyMode::Chunked;
    }
    if let Some((_, val)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && let Ok(len) = val.trim().parse::<u64>()
    {
        return if len == 0 {
            BodyMode::None
        } else {
            BodyMode::ContentLength(len)
        };
    }
    BodyMode::None
}

fn detect_response_body_mode(
    req_method: &str,
    status: u16,
    headers: &[(String, String)],
) -> BodyMode {
    if req_method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        return BodyMode::None;
    }
    if headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    }) {
        return BodyMode::Chunked;
    }
    if let Some((_, val)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && let Ok(len) = val.trim().parse::<u64>()
    {
        return BodyMode::ContentLength(len);
    }
    BodyMode::UntilClose
}

fn resolve_request_target(
    raw_path: &str,
    headers: &[(String, String)],
    default_scheme: &str,
    default_host: &str,
    default_port: u16,
) -> (String, String, u16, String) {
    // Handle HTTP proxy absolute-URI form: `GET http://example.com:8080/foo?bar=1 HTTP/1.1`
    if let Some(rest) = raw_path
        .strip_prefix("http://")
        .or_else(|| raw_path.strip_prefix("https://"))
    {
        let scheme = if raw_path.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = parse_host_port(authority, if scheme == "https" { 443 } else { 80 });
        return (scheme.to_string(), host, port, path.to_string());
    }

    if let Some((_, host_hdr)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host"))
        && !host_hdr.is_empty()
    {
        let (host, port) = parse_host_port(host_hdr, default_port);
        return (default_scheme.to_string(), host, port, raw_path.to_string());
    }

    (
        default_scheme.to_string(),
        default_host.to_string(),
        default_port,
        raw_path.to_string(),
    )
}

pub(crate) fn parse_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ipv6, tail)) = rest.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (ipv6.to_string(), port);
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host.to_string(), port);
    }
    (trimmed.to_string(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_chunked_sse_and_websocket_upgrade() {
        let mut next_id = 0u64;
        let mut alloc = || {
            next_id += 1;
            next_id
        };

        // 1. Chunked SSE exchange
        let mut dec = Http1ConnDecoder::new("https", "api.openai.com".into(), 443, 64 * 1024);
        let req = b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 15\r\n\r\n{\"stream\":true}";
        let a1 = dec.feed(Direction::Outbound, req, 1000, 65536, &mut alloc);
        assert!(matches!(a1[0], HttpAction::RequestStarted { .. }));
        assert!(matches!(a1[1], HttpAction::RequestBodyChunk { .. }));

        let resp_head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
        let a2 = dec.feed(Direction::Inbound, resp_head, 1100, 65536, &mut alloc);
        assert!(matches!(
            a2[0],
            HttpAction::ResponseStarted {
                status: 200,
                kind: HttpKind::Sse,
                ..
            }
        ));

        let chunk = b"14\r\ndata: hello stream\n\n\r\n0\r\n\r\n";
        let a3 = dec.feed(Direction::Inbound, chunk, 1250, 65536, &mut alloc);
        let saw_sse = a3.iter().any(|a| match a {
            HttpAction::ResponseBodyChunk { sse_events, .. } => {
                sse_events.len() == 1 && sse_events[0].data == "hello stream"
            }
            _ => false,
        });
        assert!(saw_sse);

        // 2. WebSocket upgrade + frame
        let mut ws_dec = Http1ConnDecoder::new("https", "ws.example.com".into(), 443, 64 * 1024);
        let ws_req = b"GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let _ = ws_dec.feed(Direction::Outbound, ws_req, 2000, 65536, &mut alloc);
        let ws_resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x02hi";
        let wa = ws_dec.feed(Direction::Inbound, ws_resp, 2050, 65536, &mut alloc);
        assert!(matches!(
            wa[0],
            HttpAction::ResponseStarted {
                status: 101,
                kind: HttpKind::WebSocket,
                ..
            }
        ));
        assert!(
            matches!(wa[1], HttpAction::WsFrames { ref frames, .. } if frames[0].payload_text.as_deref() == Some("hi"))
        );
    }

    #[test]
    fn pending_exchanges_cap_desyncs_and_aborts_unbounded_pipelined_requests() {
        let mut dec = Http1ConnDecoder::new("http", "example.com".into(), 80, 64 * 1024);
        let mut next_id = 1u64;
        let mut alloc = || {
            let id = next_id;
            next_id += 1;
            id
        };
        let req = b"GET /p HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let mut aborted = 0usize;
        for i in 0..(MAX_PENDING_EXCHANGES + 10) {
            let actions = dec.feed(Direction::Outbound, req, 1000 + i as i64, 65536, &mut alloc);
            for a in actions {
                if matches!(a, HttpAction::ResponseFinished { aborted: true, .. }) {
                    aborted += 1;
                }
            }
        }
        assert!(dec.desynced);
        assert!(dec.pending_exchanges.is_empty());
        assert_eq!(aborted, MAX_PENDING_EXCHANGES);
    }
}
