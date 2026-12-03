use std::io::{Cursor, Read};

use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};

/// Maximum number of stacked encodings in a comma-separated `Content-Encoding` header.
const MAX_ENCODING_LAYERS: usize = 4;
/// Minimum zstd window cap (128 KiB) so small test payloads with standard zstd blocks still decode.
const MIN_ZSTD_WINDOW_BYTES: u64 = 128 * 1024;
/// Hard ceiling on zstd decoder window size (4 MiB) to prevent single-frame memory amplification
/// beyond our 4 MiB decompression budget (`ruzstd` defaults to 128 MiB otherwise).
const MAX_ZSTD_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

/// Result of decompressing an HTTP body with explicit truncation tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecompressedBody {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

/// Returns `true` when `Content-Encoding` is empty or consists solely of `identity` tokens.
pub fn is_identity_encoding(encoding: &str) -> bool {
    encoding
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .all(|tok| tok.eq_ignore_ascii_case("identity"))
}

/// Attempts to decompress an HTTP body based on `Content-Encoding` (`gzip`, `x-gzip`, `deflate`,
/// `br`, `zstd`, or comma-separated stacked encodings applied in reverse order per RFC 9110).
///
/// Returns `Some(DecompressedBody)` on success (capped at `max_output_bytes` with `truncated` set
/// whenever additional decompressed bytes existed beyond the cap), or `None` if the header is
/// identity-only, unsupported, malformed, or exceeds `MAX_ENCODING_LAYERS`.
pub fn decompress_body(
    encoding: &str,
    raw: &[u8],
    max_output_bytes: usize,
) -> Option<DecompressedBody> {
    let layers: Vec<String> = encoding
        .rsplit(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("identity"))
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if layers.is_empty() || layers.len() > MAX_ENCODING_LAYERS {
        return None;
    }

    if raw.is_empty() {
        return Some(DecompressedBody {
            bytes: Vec::new(),
            truncated: false,
        });
    }

    if layers.len() == 1 {
        return decode_single(&layers[0], raw, max_output_bytes);
    }

    let mut current = raw.to_vec();
    let last_idx = layers.len() - 1;
    for (idx, layer) in layers.iter().enumerate() {
        let step = decode_single(layer, &current, max_output_bytes)?;
        if step.truncated && idx < last_idx {
            // An outer layer overflowed `max_output_bytes`, so inner layers cannot be cleanly decoded.
            // Signal truncation without returning misleading half-compressed inner bytes.
            return Some(DecompressedBody {
                bytes: Vec::new(),
                truncated: true,
            });
        }
        if idx == last_idx {
            return Some(step);
        }
        current = step.bytes;
    }
    None
}

fn decode_single(encoding: &str, raw: &[u8], max_output_bytes: usize) -> Option<DecompressedBody> {
    match encoding {
        "gzip" | "x-gzip" => read_capped(MultiGzDecoder::new(raw), max_output_bytes),
        "deflate" => read_capped(ZlibDecoder::new(raw), max_output_bytes)
            .or_else(|| read_capped(DeflateDecoder::new(raw), max_output_bytes)),
        "br" => decompress_brotli(raw, max_output_bytes),
        "zstd" => decompress_zstd(raw, max_output_bytes),
        _ => None,
    }
}

fn decompress_zstd(raw: &[u8], max_output_bytes: usize) -> Option<DecompressedBody> {
    let max_window_bytes =
        (max_output_bytes as u64).clamp(MIN_ZSTD_WINDOW_BYTES, MAX_ZSTD_WINDOW_BYTES);
    let mut cursor = Cursor::new(raw);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    let mut decoded_any_frame = false;

    while (cursor.position() as usize) < raw.len() {
        let mut decoder =
            match StreamingDecoder::new_with_max_window_size(&mut cursor, max_window_bytes) {
                Ok(dec) => {
                    decoded_any_frame = true;
                    dec
                }
                Err(FrameDecoderError::WindowSizeTooBig { .. }) => {
                    // Reject oversized zstd window headers before allocating RingBuffer memory and
                    // signal truncation so callers treat it as exceeding the decompression limit.
                    truncated = true;
                    decoded_any_frame = true;
                    break;
                }
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length: len,
                    ..
                })) => {
                    let next_pos = cursor.position().checked_add(u64::from(len))?;
                    if next_pos > raw.len() as u64 {
                        return None;
                    }
                    cursor.set_position(next_pos);
                    decoded_any_frame = true;
                    continue;
                }
                Err(_) => return None,
            };

        loop {
            let n = decoder.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            let remaining = max_output_bytes.saturating_sub(out.len());
            if remaining == 0 {
                truncated = true;
                break;
            }
            let take = n.min(remaining);
            out.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
                break;
            }
        }
        if truncated {
            break;
        }
        if out.len() == max_output_bytes {
            let mut probe = [0u8; 1];
            if let Ok(n) = decoder.read(&mut probe)
                && n > 0
            {
                truncated = true;
                break;
            }
        }
    }

    if !decoded_any_frame {
        return None;
    }

    Some(DecompressedBody {
        bytes: out,
        truncated,
    })
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> Option<DecompressedBody> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        let take = n.min(remaining);
        out.extend_from_slice(&buf[..take]);
        if take < n {
            truncated = true;
            break;
        }
    }
    if !truncated && out.len() == max_bytes {
        // Probe 1 extra byte to detect whether decompressed output continues past `max_bytes`.
        let mut probe = [0u8; 1];
        if let Ok(n) = reader.read(&mut probe)
            && n > 0
        {
            truncated = true;
        }
    }
    Some(DecompressedBody {
        bytes: out,
        truncated,
    })
}

#[cfg(target_os = "macos")]
fn decompress_brotli(raw: &[u8], max_output_bytes: usize) -> Option<DecompressedBody> {
    use std::ffi::c_void;

    const COMPRESSION_STREAM_DECODE: u32 = 1;
    const COMPRESSION_STREAM_FINALIZE: i32 = 0x0001;
    const COMPRESSION_BROTLI: u32 = 0xB02;
    const COMPRESSION_STATUS_OK: i32 = 0;
    const COMPRESSION_STATUS_END: i32 = 1;

    #[repr(C)]
    struct CompressionStream {
        dst_ptr: *mut u8,
        dst_size: usize,
        src_ptr: *const u8,
        src_size: usize,
        state: *mut c_void,
    }

    #[link(name = "compression")]
    unsafe extern "C" {
        fn compression_stream_init(
            stream: *mut CompressionStream,
            operation: u32,
            algorithm: u32,
        ) -> i32;
        fn compression_stream_process(stream: *mut CompressionStream, flags: i32) -> i32;
        fn compression_stream_destroy(stream: *mut CompressionStream) -> i32;
    }

    struct StreamGuard(CompressionStream);

    impl Drop for StreamGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was successfully initialized by `compression_stream_init`.
            unsafe {
                let _ = compression_stream_destroy(&mut self.0);
            }
        }
    }

    let mut stream = CompressionStream {
        dst_ptr: std::ptr::null_mut(),
        dst_size: 0,
        src_ptr: std::ptr::null(),
        src_size: 0,
        state: std::ptr::null_mut(),
    };
    // SAFETY: `stream` points to a valid `CompressionStream` struct; `compression_stream_init`
    // allocates decoder state and returns `COMPRESSION_STATUS_OK` on success.
    let init_status = unsafe {
        compression_stream_init(&mut stream, COMPRESSION_STREAM_DECODE, COMPRESSION_BROTLI)
    };
    if init_status != COMPRESSION_STATUS_OK {
        return None;
    }

    let mut guard = StreamGuard(stream);
    guard.0.src_ptr = raw.as_ptr();
    guard.0.src_size = raw.len();

    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;

    loop {
        let prev_src_size = guard.0.src_size;
        guard.0.dst_ptr = chunk.as_mut_ptr();
        guard.0.dst_size = chunk.len();

        // SAFETY: `src_ptr`/`src_size` remain within `raw` (valid for this call) and
        // `dst_ptr`/`dst_size` point into stack buffer `chunk`. Passing FINALIZE guarantees
        // libcompression never stalls on truncated/corrupt streams.
        let status =
            unsafe { compression_stream_process(&mut guard.0, COMPRESSION_STREAM_FINALIZE) };
        if status != COMPRESSION_STATUS_OK && status != COMPRESSION_STATUS_END {
            return None;
        }

        let produced = chunk.len().saturating_sub(guard.0.dst_size);
        if produced > 0 {
            if out.len() < max_output_bytes {
                let remaining = max_output_bytes - out.len();
                let take = produced.min(remaining);
                out.extend_from_slice(&chunk[..take]);
                if take < produced {
                    truncated = true;
                    break;
                }
            } else {
                truncated = true;
                break;
            }
        }

        if status == COMPRESSION_STATUS_END {
            break;
        }
        if produced == 0 && guard.0.src_size == prev_src_size {
            return None;
        }
    }

    Some(DecompressedBody {
        bytes: out,
        truncated,
    })
}

#[cfg(not(target_os = "macos"))]
fn decompress_brotli(_raw: &[u8], _max_output_bytes: usize) -> Option<DecompressedBody> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use std::io::Write;

    #[test]
    fn decompresses_gzip_and_respects_cap() {
        let payload = "hello proxytap ".repeat(200);
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload.as_bytes()).unwrap();
        let compressed = enc.finish().unwrap();

        let full = decompress_body("gzip", &compressed, 1024 * 1024).unwrap();
        assert_eq!(full.bytes, payload.as_bytes());
        assert!(!full.truncated);

        let exact = decompress_body("gzip", &compressed, payload.len()).unwrap();
        assert_eq!(exact.bytes, payload.as_bytes());
        assert!(!exact.truncated);

        let capped = decompress_body("gzip", &compressed, 32).unwrap();
        assert_eq!(capped.bytes.len(), 32);
        assert_eq!(&capped.bytes[..], &payload.as_bytes()[..32]);
        assert!(capped.truncated);
    }

    #[test]
    fn decompresses_zstd_single_multi_frame_and_chained_gzip_zstd() {
        let payload = r#"{"ok":true,"items":[1,2,3],"msg":"hello zstd!"}"#.repeat(40);
        let zstd_bytes = compress_to_vec(payload.as_bytes(), CompressionLevel::Fastest);

        let full = decompress_body("zstd", &zstd_bytes, 1024 * 1024).unwrap();
        assert_eq!(full.bytes, payload.as_bytes());
        assert!(!full.truncated);

        let exact = decompress_body("zstd", &zstd_bytes, payload.len()).unwrap();
        assert_eq!(exact.bytes, payload.as_bytes());
        assert!(!exact.truncated);

        let capped = decompress_body("zstd", &zstd_bytes, 24).unwrap();
        assert_eq!(capped.bytes, &payload.as_bytes()[..24]);
        assert!(capped.truncated);

        // Multi-frame concatenated zstd stream.
        let mut multi = compress_to_vec(&b"part1-"[..], CompressionLevel::Fastest);
        multi.extend_from_slice(&compress_to_vec(&b"part2"[..], CompressionLevel::Fastest));
        let dec_multi = decompress_body("zstd", &multi, 1024).unwrap();
        assert_eq!(dec_multi.bytes, b"part1-part2");
        assert!(!dec_multi.truncated);
        let dec_multi_cap = decompress_body("zstd", &multi, 6).unwrap();
        assert_eq!(dec_multi_cap.bytes, b"part1-");
        assert!(dec_multi_cap.truncated);

        // Chained encoding: inner gzip, outer zstd -> Content-Encoding: gzip, zstd.
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(payload.as_bytes()).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let stacked = compress_to_vec(gz_bytes.as_slice(), CompressionLevel::Fastest);
        let dec_stacked = decompress_body("gzip, zstd", &stacked, 1024 * 1024).unwrap();
        assert_eq!(dec_stacked.bytes, payload.as_bytes());
        assert!(!dec_stacked.truncated);

        // Identity & corrupt inputs.
        assert!(is_identity_encoding(""));
        assert!(is_identity_encoding("identity"));
        assert!(!is_identity_encoding("zstd"));
        assert!(decompress_body("identity", b"plain", 1024).is_none());
        assert!(decompress_body("zstd", b"not-a-zstd-frame", 1024).is_none());
    }

    #[test]
    fn decompresses_multi_member_gzip_and_rejects_oversized_zstd_window_without_allocating() {
        // Multi-member concatenated gzip JSON split across two members.
        let mut m1 = GzEncoder::new(Vec::new(), Compression::default());
        m1.write_all(br#"{"part1":1,"#).unwrap();
        let mut multi_gz = m1.finish().unwrap();
        let mut m2 = GzEncoder::new(Vec::new(), Compression::default());
        m2.write_all(br#""part2":2}"#).unwrap();
        multi_gz.extend_from_slice(&m2.finish().unwrap());

        let full = decompress_body("gzip", &multi_gz, 1024).unwrap();
        assert_eq!(full.bytes, br#"{"part1":1,"part2":2}"#);
        assert!(!full.truncated);

        // Second member pushing total past cap must flag truncated.
        let capped = decompress_body("gzip", &multi_gz, 11).unwrap();
        assert_eq!(capped.bytes, br#"{"part1":1,"#);
        assert!(capped.truncated);

        // Synthetic RFC 8878 zstd frame declaring a 128 MiB window:
        // Magic: 28 B5 2F FD, FHD: 0x00 (no FCS, not single-segment), Window_Descriptor: 0x88
        // (Exponent = 17 => 1 << (10 + 17) = 128 MiB).
        let huge_window_frame: &[u8] = &[
            0x28, 0xB5, 0x2F, 0xFD, // Zstd magic
            0x00, // Frame_Header_Descriptor
            0x88, // Window_Descriptor = 128 MiB
            0x01, 0x00, 0x00, // Last empty raw block
        ];
        let rejected = decompress_body("zstd", huge_window_frame, 4 * 1024 * 1024)
            .expect("oversized window should report truncation rather than decode 128 MiB");
        assert!(rejected.truncated);
        assert!(rejected.bytes.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn decompresses_high_ratio_brotli_and_enforces_exact_cap_and_error_handling() {
        const COMPRESSION_BROTLI: u32 = 0xB02;
        #[link(name = "compression")]
        unsafe extern "C" {
            fn compression_encode_buffer(
                dst_buffer: *mut u8,
                dst_size: usize,
                src_buffer: *const u8,
                src_size: usize,
                scratch_buffer: *mut u8,
                algorithm: u32,
            ) -> usize;
        }

        // >200x compression ratio (21,900 B -> ~92 B), which previously failed under
        // `compression_decode_buffer` because its 4x initial buffer returned 0.
        let payload =
            r#"{"status":"ok","items":[{"id":1,"name":"proxytap","desc":"hello world"}]}"#
                .repeat(300);
        let mut encoded = vec![0u8; payload.len() + 1024];
        let written = unsafe {
            compression_encode_buffer(
                encoded.as_mut_ptr(),
                encoded.len(),
                payload.as_ptr(),
                payload.len(),
                std::ptr::null_mut(),
                COMPRESSION_BROTLI,
            )
        };
        assert!(written > 0 && written * 10 < payload.len());
        encoded.truncate(written);

        let full = decompress_body("br", &encoded, 1024 * 1024).expect("high-ratio br must decode");
        assert_eq!(full.bytes, payload.as_bytes());
        assert!(!full.truncated);

        let exact =
            decompress_body("br", &encoded, payload.len()).expect("exact-fit br must decode");
        assert_eq!(exact.bytes, payload.as_bytes());
        assert!(!exact.truncated);

        let capped = decompress_body("br", &encoded, 64).expect("capped br must decode prefix");
        assert_eq!(capped.bytes, &payload.as_bytes()[..64]);
        assert!(capped.truncated);

        assert!(decompress_body("br", &[0xFF, 0xFF, 0xFF, 0xFF], 1024).is_none());
    }
}
