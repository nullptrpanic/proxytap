use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

/// Result of decompressing an HTTP body with explicit truncation tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecompressedBody {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

/// Attempts to decompress an HTTP body based on `Content-Encoding` (`gzip`, `deflate`, `br`).
/// Returns `Some(DecompressedBody)` on success (capped at `max_output_bytes` with `truncated` set
/// whenever additional decompressed bytes existed beyond the cap), or `None` if unsupported/malformed.
pub fn decompress_body(
    encoding: &str,
    raw: &[u8],
    max_output_bytes: usize,
) -> Option<DecompressedBody> {
    if raw.is_empty() {
        return Some(DecompressedBody {
            bytes: Vec::new(),
            truncated: false,
        });
    }
    let primary = encoding
        .split(',')
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();

    match primary.as_str() {
        "gzip" | "x-gzip" => read_capped(GzDecoder::new(raw), max_output_bytes),
        "deflate" => read_capped(ZlibDecoder::new(raw), max_output_bytes)
            .or_else(|| read_capped(DeflateDecoder::new(raw), max_output_bytes)),
        "br" => decompress_brotli(raw, max_output_bytes),
        _ => None,
    }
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
    const COMPRESSION_BROTLI: u32 = 0xB02;

    #[link(name = "compression")]
    unsafe extern "C" {
        fn compression_decode_buffer(
            dst_buffer: *mut u8,
            dst_size: usize,
            src_buffer: *const u8,
            src_size: usize,
            scratch_buffer: *mut u8,
            algorithm: u32,
        ) -> usize;
    }

    // Allocate up to `max_output_bytes + 1` so we can distinguish exact-fit from truncation.
    let probe_limit = max_output_bytes.saturating_add(1);
    let mut cap = (raw.len().saturating_mul(4))
        .max(4096)
        .min(probe_limit.max(1));
    loop {
        let mut out = vec![0u8; cap];
        // SAFETY: `out` and `raw` are valid buffers of `cap` and `raw.len()` bytes respectively;
        // `scratch_buffer` may be null per Apple's compression.h contract.
        let written = unsafe {
            compression_decode_buffer(
                out.as_mut_ptr(),
                out.len(),
                raw.as_ptr(),
                raw.len(),
                std::ptr::null_mut(),
                COMPRESSION_BROTLI,
            )
        };
        if written == 0 {
            return None;
        }
        if written < cap {
            let truncated = written > max_output_bytes;
            out.truncate(written.min(max_output_bytes));
            return Some(DecompressedBody {
                bytes: out,
                truncated,
            });
        }
        if cap >= probe_limit {
            out.truncate(max_output_bytes);
            return Some(DecompressedBody {
                bytes: out,
                truncated: true,
            });
        }
        cap = cap.saturating_mul(2).min(probe_limit);
    }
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
}
