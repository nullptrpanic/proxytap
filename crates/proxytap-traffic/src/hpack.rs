use std::collections::VecDeque;

/// Maximum number of decoded headers allowed per single HTTP/2 header block (anti-amplification).
pub const MAX_DECODED_HEADERS: usize = 256;
/// Maximum cumulative decoded header name+value bytes per single HTTP/2 header block.
pub const MAX_DECODED_HEADER_BYTES: usize = 128 * 1024;

/// Pure-Rust RFC 7541 HPACK header block decoder for passive HTTP/2 inspection.
#[derive(Debug)]
pub struct HpackDecoder {
    dynamic_table: VecDeque<(String, String)>,
    dynamic_size: usize,
    max_table_size: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl HpackDecoder {
    pub fn new(max_table_size: usize) -> Self {
        Self {
            dynamic_table: VecDeque::new(),
            dynamic_size: 0,
            max_table_size,
        }
    }

    pub fn set_max_table_size(&mut self, max_size: usize) {
        self.max_table_size = max_size;
        self.evict();
    }

    pub fn decode_block(&mut self, input: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
        let mut headers = Vec::new();
        let mut decoded_bytes = 0usize;
        let mut pos = 0usize;

        while pos < input.len() {
            let b = input[pos];
            if (b & 0x80) != 0 {
                // 6.1 Indexed Header Field Representation
                let (idx, next) = decode_int(input, pos, 7)?;
                pos = next;
                if idx == 0 {
                    return Err("invalid HPACK index 0");
                }
                let (k, v) = self.get_index(idx)?;
                push_bounded_header(&mut headers, &mut decoded_bytes, k, v)?;
            } else if (b & 0x40) != 0 {
                // 6.2.1 Literal Header Field with Incremental Indexing
                let (idx, next) = decode_int(input, pos, 6)?;
                pos = next;
                let name = if idx == 0 {
                    let (s, n) = decode_string(input, pos)?;
                    pos = n;
                    s
                } else {
                    self.get_index(idx)?.0
                };
                let (val, next) = decode_string(input, pos)?;
                pos = next;
                if name.len().saturating_add(val.len()) > MAX_DECODED_HEADER_BYTES {
                    return Err("HPACK header field exceeds byte limit");
                }
                self.insert_dynamic(name.clone(), val.clone());
                push_bounded_header(&mut headers, &mut decoded_bytes, name, val)?;
            } else if (b & 0x20) != 0 {
                // 6.3 Dynamic Table Size Update
                let (new_size, next) = decode_int(input, pos, 5)?;
                pos = next;
                self.max_table_size = new_size.min(1024 * 1024);
                self.evict();
            } else {
                // 6.2.2 Without Indexing / 6.2.3 Never Indexed
                let (idx, next) = decode_int(input, pos, 4)?;
                pos = next;
                let name = if idx == 0 {
                    let (s, n) = decode_string(input, pos)?;
                    pos = n;
                    s
                } else {
                    self.get_index(idx)?.0
                };
                let (val, next) = decode_string(input, pos)?;
                pos = next;
                push_bounded_header(&mut headers, &mut decoded_bytes, name, val)?;
            }
        }

        Ok(headers)
    }

    fn get_index(&self, index: usize) -> Result<(String, String), &'static str> {
        if index == 0 {
            return Err("zero HPACK index");
        }
        if index <= STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[index - 1];
            return Ok((k.to_string(), v.to_string()));
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.dynamic_table
            .get(dyn_idx)
            .cloned()
            .ok_or("HPACK dynamic index out of bounds")
    }

    fn insert_dynamic(&mut self, name: String, value: String) {
        let entry_size = name.len() + value.len() + 32;
        if entry_size > self.max_table_size {
            self.dynamic_table.clear();
            self.dynamic_size = 0;
            return;
        }
        self.dynamic_table.push_front((name, value));
        self.dynamic_size += entry_size;
        self.evict();
    }

    fn evict(&mut self) {
        while self.dynamic_size > self.max_table_size {
            let Some((k, v)) = self.dynamic_table.pop_back() else {
                self.dynamic_size = 0;
                break;
            };
            self.dynamic_size = self.dynamic_size.saturating_sub(k.len() + v.len() + 32);
        }
    }
}

fn push_bounded_header(
    headers: &mut Vec<(String, String)>,
    decoded_bytes: &mut usize,
    name: String,
    value: String,
) -> Result<(), &'static str> {
    if headers.len() >= MAX_DECODED_HEADERS {
        return Err("HPACK header count exceeds limit");
    }
    let next_bytes = decoded_bytes
        .saturating_add(name.len())
        .saturating_add(value.len());
    if next_bytes > MAX_DECODED_HEADER_BYTES {
        return Err("HPACK decoded header bytes exceed limit");
    }
    *decoded_bytes = next_bytes;
    headers.push((name, value));
    Ok(())
}

fn decode_int(input: &[u8], start: usize, prefix_bits: u8) -> Result<(usize, usize), &'static str> {
    if start >= input.len() {
        return Err("truncated HPACK integer");
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let first = (input[start] & mask) as usize;
    let mut pos = start + 1;
    if first < mask as usize {
        return Ok((first, pos));
    }
    let mut value = first;
    let mut shift = 0u32;
    loop {
        if pos >= input.len() {
            return Err("truncated HPACK varint");
        }
        let b = input[pos];
        pos += 1;
        let add = ((b & 0x7f) as usize)
            .checked_shl(shift)
            .ok_or("HPACK integer overflow")?;
        value = value.checked_add(add).ok_or("HPACK integer overflow")?;
        if (b & 0x80) == 0 {
            return Ok((value, pos));
        }
        shift += 7;
        if shift > 28 {
            return Err("HPACK varint too long");
        }
    }
}

fn decode_string(input: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    if start >= input.len() {
        return Err("truncated HPACK string");
    }
    let huffman = (input[start] & 0x80) != 0;
    let (len, data_start) = decode_int(input, start, 7)?;
    let end = data_start
        .checked_add(len)
        .ok_or("HPACK string length overflow")?;
    if end > input.len() {
        return Err("truncated HPACK string payload");
    }
    let raw = &input[data_start..end];
    if huffman {
        let decoded = huffman_decode(raw)?;
        Ok((String::from_utf8_lossy(&decoded).into_owned(), end))
    } else {
        Ok((String::from_utf8_lossy(raw).into_owned(), end))
    }
}

// RFC 7541 Appendix A Static Table (1-indexed 1..=61)
const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

// RFC 7541 Appendix B Huffman codes: (code, bit_len) for symbols 0..=255.
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
];

#[derive(Clone, Copy)]
struct TrieNode {
    left: u16,
    right: u16,
    symbol: i16,
}

fn huffman_trie() -> &'static [TrieNode] {
    static TRIE: std::sync::OnceLock<Vec<TrieNode>> = std::sync::OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![TrieNode {
            left: 0,
            right: 0,
            symbol: -1,
        }];
        for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
            let mut curr = 0usize;
            for bit_idx in (0..len).rev() {
                let bit = (code >> bit_idx) & 1;
                let next = if bit == 0 {
                    nodes[curr].left
                } else {
                    nodes[curr].right
                };
                if next == 0 {
                    let new_idx = nodes.len() as u16;
                    nodes.push(TrieNode {
                        left: 0,
                        right: 0,
                        symbol: -1,
                    });
                    if bit == 0 {
                        nodes[curr].left = new_idx;
                    } else {
                        nodes[curr].right = new_idx;
                    }
                    curr = new_idx as usize;
                } else {
                    curr = next as usize;
                }
            }
            nodes[curr].symbol = sym as i16;
        }
        nodes
    })
}

fn huffman_decode(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut node_idx = 0usize;
    let mut pending_bits = 0usize;
    let mut all_ones_padding = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if bit == 0 {
                all_ones_padding = false;
            }
            pending_bits += 1;
            let next = if bit == 0 {
                trie[node_idx].left
            } else {
                trie[node_idx].right
            };
            if next == 0 {
                return Err("invalid HPACK Huffman code");
            }
            node_idx = next as usize;
            let sym = trie[node_idx].symbol;
            if sym >= 0 {
                out.push(sym as u8);
                node_idx = 0;
                pending_bits = 0;
                all_ones_padding = true;
            }
        }
    }

    if pending_bits > 7 || (pending_bits > 0 && !all_ones_padding) {
        return Err("invalid HPACK Huffman EOS padding");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_rfc7541_c4_huffman_request_examples() {
        let mut dec = HpackDecoder::default();

        // RFC 7541 C.4.1 First Request:
        // :method: GET, :scheme: http, :path: /, :authority: www.example.com (Huffman)
        let block1: &[u8] = &[
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ];
        let h1 = dec.decode_block(block1).unwrap();
        assert_eq!(
            h1,
            vec![
                (":method".to_string(), "GET".to_string()),
                (":scheme".to_string(), "http".to_string()),
                (":path".to_string(), "/".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
            ]
        );

        // RFC 7541 C.4.2 Second Request (reuses dynamic index 62 + adds cache-control: no-cache)
        let block2: &[u8] = &[
            0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf,
        ];
        let h2 = dec.decode_block(block2).unwrap();
        assert_eq!(
            h2,
            vec![
                (":method".to_string(), "GET".to_string()),
                (":scheme".to_string(), "http".to_string()),
                (":path".to_string(), "/".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
                ("cache-control".to_string(), "no-cache".to_string()),
            ]
        );

        // RFC 7541 C.4.3 Third Request (custom-key: custom-value)
        let block3: &[u8] = &[
            0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f,
            0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf,
        ];
        let h3 = dec.decode_block(block3).unwrap();
        assert_eq!(
            h3,
            vec![
                (":method".to_string(), "GET".to_string()),
                (":scheme".to_string(), "https".to_string()),
                (":path".to_string(), "/index.html".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
                ("custom-key".to_string(), "custom-value".to_string()),
            ]
        );
    }

    #[test]
    fn rejects_hpack_header_amplification_bomb() {
        let mut dec = HpackDecoder::default();
        // Insert a 1 KiB header into dynamic table index 62 (`0xbe`), then reference it 200 times (~200 KiB).
        let mut payload = vec![0x40, 0x04];
        payload.extend_from_slice(b"x-id");
        // Encode 1024-byte value length with 7-bit HPACK integer prefix: 127 + (897 -> 0x81, 0x07)
        payload.push(0x7f);
        payload.push(0x81);
        payload.push(0x07);
        payload.extend(std::iter::repeat_n(b'A', 1024));
        // Repeat dynamic index 62 (1 byte each) 200 times.
        payload.extend(std::iter::repeat_n(0xbe, 200));

        let err = dec.decode_block(&payload).unwrap_err();
        assert!(err.contains("limit"), "unexpected err: {err}");
    }
}
