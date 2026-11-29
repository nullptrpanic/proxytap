use crate::model::{HttpKind, SseEvent, WsFrame};

/// Protocol-agnostic HTTP/1.1 & HTTP/2 stream events emitted by passive decoders to `TrafficStore`.
#[derive(Debug)]
pub enum HttpAction {
    RequestStarted {
        exchange_id: u64,
        stream_id: Option<u32>,
        method: String,
        scheme: String,
        host: String,
        port: u16,
        path: String,
        protocol: String,
        headers: Vec<(String, String)>,
        header_bytes: u64,
        timestamp_ms: i64,
    },
    RequestBodyChunk {
        exchange_id: u64,
        data: Vec<u8>,
        wire_bytes: u64,
    },
    ResponseStarted {
        exchange_id: u64,
        status: u16,
        status_text: String,
        protocol: String,
        headers: Vec<(String, String)>,
        header_bytes: u64,
        kind: HttpKind,
        timestamp_ms: i64,
    },
    ResponseBodyChunk {
        exchange_id: u64,
        data: Vec<u8>,
        wire_bytes: u64,
        sse_events: Vec<SseEvent>,
        sse_truncated: bool,
    },
    ResponseFinished {
        exchange_id: u64,
        timestamp_ms: i64,
        sse_events: Vec<SseEvent>,
        sse_truncated: bool,
        aborted: bool,
    },
    WsFrames {
        exchange_id: u64,
        frames: Vec<WsFrame>,
    },
}
