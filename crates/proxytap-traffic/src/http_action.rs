use crate::model::{HttpKind, SseEvent, WsFrame};

/// Protocol-agnostic HTTP/1.1 & HTTP/2 stream events emitted by passive decoders or
/// HTTP-layer rewriting relays to `TrafficStore`.
#[derive(Debug, Clone)]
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
    /// Signals that the client request body stream reached EOF so deferred decompression
    /// runs cleanly without racing HTTP/2 full-duplex `ResponseStarted` events.
    RequestFinished { exchange_id: u64 },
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
        error: Option<String>,
    },
    WsFrames {
        exchange_id: u64,
        frames: Vec<WsFrame>,
    },
}

impl HttpAction {
    pub fn exchange_id(&self) -> u64 {
        match self {
            Self::RequestStarted { exchange_id, .. }
            | Self::RequestBodyChunk { exchange_id, .. }
            | Self::RequestFinished { exchange_id }
            | Self::ResponseStarted { exchange_id, .. }
            | Self::ResponseBodyChunk { exchange_id, .. }
            | Self::ResponseFinished { exchange_id, .. }
            | Self::WsFrames { exchange_id, .. } => *exchange_id,
        }
    }

    pub fn set_exchange_id(&mut self, id: u64) {
        match self {
            Self::RequestStarted { exchange_id, .. }
            | Self::RequestBodyChunk { exchange_id, .. }
            | Self::RequestFinished { exchange_id }
            | Self::ResponseStarted { exchange_id, .. }
            | Self::ResponseBodyChunk { exchange_id, .. }
            | Self::ResponseFinished { exchange_id, .. }
            | Self::WsFrames { exchange_id, .. } => *exchange_id = id,
        }
    }
}
