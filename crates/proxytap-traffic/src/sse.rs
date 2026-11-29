use crate::model::SseEvent;

const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 256 * 1024;

/// Incremental WHATWG Server-Sent Events (`text/event-stream`) parser.
/// Safe to feed arbitrary byte chunks (including mid-line splits or multi-event chunks),
/// with strict per-event and line-buffer byte limits to prevent unbounded memory growth.
#[derive(Debug)]
pub struct SseStreamParser {
    line_buf: Vec<u8>,
    event_type: Option<String>,
    last_id: Option<String>,
    retry_ms: Option<u64>,
    data_lines: Vec<String>,
    pending_data_bytes: usize,
    pending_truncated: bool,
    any_truncated: bool,
    max_event_bytes: usize,
    next_seq: u64,
}

impl Default for SseStreamParser {
    fn default() -> Self {
        Self::with_max_event_bytes(DEFAULT_MAX_SSE_EVENT_BYTES)
    }
}

impl SseStreamParser {
    pub fn with_max_event_bytes(max_event_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event_type: None,
            last_id: None,
            retry_ms: None,
            data_lines: Vec::new(),
            pending_data_bytes: 0,
            pending_truncated: false,
            any_truncated: false,
            max_event_bytes: max_event_bytes.max(1),
            next_seq: 0,
        }
    }

    pub fn was_truncated(&self) -> bool {
        self.any_truncated
    }

    pub fn feed(&mut self, chunk: &[u8], started_at_ms: i64, now_ms: i64) -> Vec<SseEvent> {
        let mut out = Vec::new();
        let max_line_buf = self.max_event_bytes.saturating_add(64);
        self.line_buf.extend_from_slice(chunk);

        let mut start = 0usize;
        let len = self.line_buf.len();
        let mut i = 0usize;
        while i < len {
            let b = self.line_buf[i];
            if b == b'\n' || b == b'\r' {
                // If trailing '\r' is at very end of buffer, wait for potential '\n' next chunk.
                if b == b'\r' && i + 1 == len {
                    break;
                }
                let line = String::from_utf8_lossy(&self.line_buf[start..i]).into_owned();
                if b == b'\r' && i + 1 < len && self.line_buf[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
                if let Some(evt) = self.process_line(&line, started_at_ms, now_ms) {
                    out.push(evt);
                }
            } else {
                i += 1;
            }
        }

        if start > 0 {
            self.line_buf.drain(..start);
        }
        // Guard against pathological unbounded single line without newlines.
        if self.line_buf.len() > max_line_buf {
            let line = String::from_utf8_lossy(&self.line_buf[..max_line_buf]).into_owned();
            self.line_buf.clear();
            self.pending_truncated = true;
            self.any_truncated = true;
            if let Some(evt) = self.process_line(&line, started_at_ms, now_ms) {
                out.push(evt);
            }
        }
        out
    }

    /// Flushes any trailing buffered event when the stream ends cleanly.
    pub fn finish(&mut self, started_at_ms: i64, now_ms: i64) -> Vec<SseEvent> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            if let Some(evt) = self.process_line(&line, started_at_ms, now_ms) {
                out.push(evt);
            }
        }
        if let Some(evt) = self.dispatch_event(started_at_ms, now_ms) {
            out.push(evt);
        }
        out
    }

    fn process_line(&mut self, line: &str, started_at_ms: i64, now_ms: i64) -> Option<SseEvent> {
        // Strip UTF-8 BOM on very first line if present.
        let line = line.strip_prefix('\u{feff}').unwrap_or(line);
        if line.is_empty() {
            return self.dispatch_event(started_at_ms, now_ms);
        }
        if line.starts_with(':') {
            // Comment / heartbeat line
            return None;
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "data" => self.push_data_line(raw_val),
            "event" => {
                if !raw_val.is_empty() {
                    self.event_type = Some(truncate_utf8(raw_val, 256).to_string());
                }
            }
            "id" => {
                if !raw_val.contains('\0') {
                    self.last_id = Some(truncate_utf8(raw_val, 256).to_string());
                }
            }
            "retry" => {
                if let Ok(ms) = raw_val.parse::<u64>() {
                    self.retry_ms = Some(ms);
                }
            }
            _ => {}
        }
        None
    }

    fn push_data_line(&mut self, raw_val: &str) {
        let sep_len = usize::from(!self.data_lines.is_empty());
        let rem = self.max_event_bytes.saturating_sub(self.pending_data_bytes);
        if rem <= sep_len {
            self.pending_truncated = true;
            self.any_truncated = true;
            return;
        }
        let avail = rem - sep_len;
        if raw_val.len() <= avail {
            self.data_lines.push(raw_val.to_string());
            self.pending_data_bytes += sep_len + raw_val.len();
        } else {
            let cut = truncate_utf8(raw_val, avail);
            self.data_lines.push(cut.to_string());
            self.pending_data_bytes += sep_len + cut.len();
            self.pending_truncated = true;
            self.any_truncated = true;
        }
    }

    fn dispatch_event(&mut self, started_at_ms: i64, now_ms: i64) -> Option<SseEvent> {
        if self.data_lines.is_empty() {
            self.event_type = None;
            self.pending_data_bytes = 0;
            self.pending_truncated = false;
            return None;
        }
        self.next_seq += 1;
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        self.pending_data_bytes = 0;
        let _truncated = std::mem::take(&mut self.pending_truncated);
        let event_type = self
            .event_type
            .take()
            .unwrap_or_else(|| "message".to_string());
        Some(SseEvent {
            seq: self.next_seq,
            offset_ms: now_ms.saturating_sub(started_at_ms) as u64,
            event_type,
            id: self.last_id.clone(),
            retry_ms: self.retry_ms.take(),
            data,
        })
    }
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Checks whether a `Content-Type` header indicates Server-Sent Events.
pub fn is_sse_content_type(ct: Option<&str>) -> bool {
    ct.is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_split_sse_chunks_incrementally() {
        let mut parser = SseStreamParser::default();
        let e1 = parser.feed(b"id: 1\nevent: token\nda", 1000, 1100);
        assert!(e1.is_empty());

        let e2 = parser.feed(b"ta: {\"delta\":\"hi\"}\n\ndata: [DONE]\n\n", 1000, 1250);
        assert_eq!(e2.len(), 2);
        assert_eq!(e2[0].seq, 1);
        assert_eq!(e2[0].event_type, "token");
        assert_eq!(e2[0].id.as_deref(), Some("1"));
        assert_eq!(e2[0].data, "{\"delta\":\"hi\"}");
        assert_eq!(e2[0].offset_ms, 250);
        assert_eq!(e2[1].seq, 2);
        assert_eq!(e2[1].event_type, "message");
        assert_eq!(e2[1].data, "[DONE]");
    }
}
