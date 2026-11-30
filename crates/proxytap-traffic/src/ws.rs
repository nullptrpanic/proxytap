use crate::model::{Direction, WsFrame, WsOpcode};

const MAX_WS_FRAME_BUFFER: usize = 4 * 1024 * 1024;

#[derive(Debug, Default)]
struct DirState {
    buf: Vec<u8>,
    frag_opcode: Option<WsOpcode>,
    frag_buf: Vec<u8>,
    frag_truncated: bool,
    frag_total_bytes: usize,
    desynced: bool,
}

/// Passive RFC 6455 WebSocket frame decoder for a single upgraded TCP connection.
#[derive(Debug, Default)]
pub struct WebSocketDecoder {
    outbound: DirState,
    inbound: DirState,
    next_seq: u64,
}

impl WebSocketDecoder {
    pub fn feed(
        &mut self,
        direction: Direction,
        data: &[u8],
        timestamp_ms: i64,
        max_payload_bytes: usize,
    ) -> Vec<WsFrame> {
        let dir_state = match direction {
            Direction::Outbound => &mut self.outbound,
            Direction::Inbound => &mut self.inbound,
        };
        if dir_state.desynced || data.is_empty() {
            return Vec::new();
        }
        if dir_state.buf.len().saturating_add(data.len()) > MAX_WS_FRAME_BUFFER {
            dir_state.buf.clear();
            dir_state.desynced = true;
            return Vec::new();
        }
        dir_state.buf.extend_from_slice(data);

        let mut out = Vec::new();
        loop {
            let hdr = match parse_frame_header(&dir_state.buf) {
                WsHeaderParse::Parsed(h) => h,
                WsHeaderParse::NeedMore => break,
                WsHeaderParse::Malformed => {
                    dir_state.buf.clear();
                    dir_state.desynced = true;
                    break;
                }
            };
            let ParsedWsHeader {
                frame_len,
                fin,
                opcode,
                masked,
                mask_key,
                payload_off,
                payload_len,
            } = hdr;

            if frame_len > MAX_WS_FRAME_BUFFER {
                dir_state.buf.clear();
                dir_state.desynced = true;
                break;
            }
            if dir_state.buf.len() < frame_len {
                break;
            }

            let raw_payload = &dir_state.buf[payload_off..payload_off + payload_len];
            let mut decoded = raw_payload[..payload_len.min(max_payload_bytes)].to_vec();
            if masked {
                for (idx, byte) in decoded.iter_mut().enumerate() {
                    *byte ^= mask_key[idx & 3];
                }
            }
            let frame_truncated = payload_len > max_payload_bytes;
            dir_state.buf.drain(..frame_len);

            if opcode.is_control() {
                self.next_seq += 1;
                let text = decode_text_if_valid(opcode, &decoded);
                out.push(WsFrame {
                    seq: self.next_seq,
                    timestamp_ms,
                    direction,
                    opcode,
                    size_bytes: payload_len,
                    payload_text: text,
                    payload_bytes: decoded,
                    truncated: frame_truncated,
                });
                continue;
            }

            if opcode != WsOpcode::Continuation {
                if fin {
                    self.next_seq += 1;
                    let text = decode_text_if_valid(opcode, &decoded);
                    out.push(WsFrame {
                        seq: self.next_seq,
                        timestamp_ms,
                        direction,
                        opcode,
                        size_bytes: payload_len,
                        payload_text: text,
                        payload_bytes: decoded,
                        truncated: frame_truncated,
                    });
                } else {
                    dir_state.frag_opcode = Some(opcode);
                    dir_state.frag_buf = decoded;
                    dir_state.frag_total_bytes = payload_len;
                    dir_state.frag_truncated = frame_truncated;
                }
            } else if let Some(orig_opcode) = dir_state.frag_opcode {
                dir_state.frag_total_bytes = dir_state.frag_total_bytes.saturating_add(payload_len);
                let remaining = max_payload_bytes.saturating_sub(dir_state.frag_buf.len());
                if remaining > 0 {
                    let take = decoded.len().min(remaining);
                    dir_state.frag_buf.extend_from_slice(&decoded[..take]);
                    if take < decoded.len() || frame_truncated {
                        dir_state.frag_truncated = true;
                    }
                } else if payload_len > 0 {
                    dir_state.frag_truncated = true;
                }
                if fin {
                    self.next_seq += 1;
                    let bytes = std::mem::take(&mut dir_state.frag_buf);
                    let size_bytes = dir_state.frag_total_bytes;
                    let truncated = dir_state.frag_truncated;
                    dir_state.frag_opcode = None;
                    dir_state.frag_total_bytes = 0;
                    dir_state.frag_truncated = false;
                    let text = decode_text_if_valid(orig_opcode, &bytes);
                    out.push(WsFrame {
                        seq: self.next_seq,
                        timestamp_ms,
                        direction,
                        opcode: orig_opcode,
                        size_bytes,
                        payload_text: text,
                        payload_bytes: bytes,
                        truncated,
                    });
                }
            }
        }
        out
    }
}

struct ParsedWsHeader {
    frame_len: usize,
    fin: bool,
    opcode: WsOpcode,
    masked: bool,
    mask_key: [u8; 4],
    payload_off: usize,
    payload_len: usize,
}

enum WsHeaderParse {
    Parsed(ParsedWsHeader),
    NeedMore,
    Malformed,
}

fn parse_frame_header(buf: &[u8]) -> WsHeaderParse {
    if buf.len() < 2 {
        return WsHeaderParse::NeedMore;
    }
    let fin = (buf[0] & 0x80) != 0;
    let opcode = match buf[0] & 0x0f {
        0x0 => WsOpcode::Continuation,
        0x1 => WsOpcode::Text,
        0x2 => WsOpcode::Binary,
        0x8 => WsOpcode::Close,
        0x9 => WsOpcode::Ping,
        0xA => WsOpcode::Pong,
        _ => return WsHeaderParse::Malformed,
    };
    let masked = (buf[1] & 0x80) != 0;
    let len_code = buf[1] & 0x7f;
    let mut off = 2usize;

    let payload_len: usize = match len_code {
        0..=125 => len_code as usize,
        126 => {
            if buf.len() < off + 2 {
                return WsHeaderParse::NeedMore;
            }
            let len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
            off += 2;
            len
        }
        127 => {
            if buf.len() < off + 8 {
                return WsHeaderParse::NeedMore;
            }
            let len = u64::from_be_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]);
            off += 8;
            if (len & (1u64 << 63)) != 0 {
                return WsHeaderParse::Malformed;
            }
            let Ok(as_usize) = usize::try_from(len) else {
                return WsHeaderParse::Malformed;
            };
            as_usize
        }
        _ => return WsHeaderParse::Malformed,
    };

    let mask_key = if masked {
        if buf.len() < off + 4 {
            return WsHeaderParse::NeedMore;
        }
        let key = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        off += 4;
        key
    } else {
        [0; 4]
    };

    let Some(total_len) = off.checked_add(payload_len) else {
        return WsHeaderParse::Malformed;
    };
    WsHeaderParse::Parsed(ParsedWsHeader {
        frame_len: total_len,
        fin,
        opcode,
        masked,
        mask_key,
        payload_off: off,
        payload_len,
    })
}

fn decode_text_if_valid(opcode: WsOpcode, bytes: &[u8]) -> Option<String> {
    match opcode {
        WsOpcode::Text | WsOpcode::Ping | WsOpcode::Pong => {
            Some(String::from_utf8_lossy(bytes).into_owned())
        }
        WsOpcode::Close => {
            if bytes.len() >= 2 {
                let code = u16::from_be_bytes([bytes[0], bytes[1]]);
                let reason = String::from_utf8_lossy(&bytes[2..]);
                if reason.is_empty() {
                    Some(format!("Close({code})"))
                } else {
                    Some(format!("Close({code}: {reason})"))
                }
            } else {
                Some("Close".to_string())
            }
        }
        WsOpcode::Binary | WsOpcode::Continuation => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_masked_client_and_unmasked_server_frames() {
        let mut dec = WebSocketDecoder::default();

        // Client -> Server masked Text frame: "hello"
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut client_frame = vec![0x81, 0x80 | 5];
        client_frame.extend_from_slice(&mask);
        for (i, b) in b"hello".iter().enumerate() {
            client_frame.push(b ^ mask[i & 3]);
        }
        let frames = dec.feed(Direction::Outbound, &client_frame, 100, 1024);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].opcode, WsOpcode::Text);
        assert_eq!(frames[0].payload_text.as_deref(), Some("hello"));
        assert_eq!(frames[0].direction, Direction::Outbound);

        // Server -> Client unmasked Ping + Text fragmented
        let mut server_bytes = vec![0x89, 0x04, b'p', b'i', b'n', b'g'];
        server_bytes.extend_from_slice(&[0x01, 0x03, b'f', b'o', b'o']); // FIN=0 Text "foo"
        server_bytes.extend_from_slice(&[0x80, 0x03, b'b', b'a', b'r']); // FIN=1 Cont "bar"
        let sframes = dec.feed(Direction::Inbound, &server_bytes, 200, 1024);
        assert_eq!(sframes.len(), 2);
        assert_eq!(sframes[0].opcode, WsOpcode::Ping);
        assert_eq!(sframes[0].payload_text.as_deref(), Some("ping"));
        assert_eq!(sframes[1].opcode, WsOpcode::Text);
        assert_eq!(sframes[1].payload_text.as_deref(), Some("foobar"));
    }

    #[test]
    fn malformed_opcode_or_overflow_length_desyncs_and_clears_buffer_immediately() {
        let mut dec = WebSocketDecoder::default();
        // Reserved/invalid opcode 0x05
        let frames = dec.feed(Direction::Inbound, &[0x85, 0x02, b'a', b'b'], 100, 1024);
        assert!(frames.is_empty());
        assert!(dec.inbound.desynced);
        assert!(dec.inbound.buf.is_empty());

        // Subsequent bytes must not re-accumulate into the desynced direction buffer.
        let frames2 = dec.feed(Direction::Inbound, &[0x81, 0x02, b'o', b'k'], 200, 1024);
        assert!(frames2.is_empty());
        assert!(dec.inbound.buf.is_empty());

        // High-bit set on 64-bit extended length (RFC 6455 violation) also desyncs immediately.
        let mut dec2 = WebSocketDecoder::default();
        let bad_len = [0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 1];
        let _ = dec2.feed(Direction::Outbound, &bad_len, 100, 1024);
        assert!(dec2.outbound.desynced);
        assert!(dec2.outbound.buf.is_empty());
    }
}
