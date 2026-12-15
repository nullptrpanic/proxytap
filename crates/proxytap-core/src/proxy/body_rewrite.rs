use std::borrow::Cow;
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};

use http_body_util::{BodyExt, Full};
use hyper::StatusCode;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{
    CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, EXPECT, HeaderMap,
    HeaderValue, TRANSFER_ENCODING,
};
use proxytap_mitm::{
    JsonBodyRewriteAction, JsonRewriteOp as MitmJsonRewriteOp, JsonRewriteOutcome,
    apply_json_body_rewrites,
};
use proxytap_traffic::decompress::{decompress_body, is_identity_encoding};
use proxytap_traffic::{JsonBodyRewriteOp, JsonBodyRewriteRecord, JsonBodyRewriteStatus};
use tokio::sync::Semaphore;

/// Maximum raw and decompressed body size eligible for in-flight JSON Body rewriting (4 MiB).
/// Bodies larger than this limit are passed through seamlessly without truncation or disconnect.
pub const MAX_JSON_REWRITE_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum concurrent in-flight JSON body rewrite buffers across the proxy process to bound
/// aggregate memory under HTTP/2 multiplexing (256 streams/conn). Overflow requests pass through
/// losslessly without blocking.
const MAX_CONCURRENT_JSON_REWRITES: usize = 16;

/// Total time to wait for a complete candidate, including continuously trickling streams.
const JSON_BUFFER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Maximum trailing header frames buffered per body rewrite to prevent frame-count amplification.
const MAX_TRAILER_FRAMES: usize = 16;

/// Maximum leading ASCII whitespace bytes buffered before bailing out on ambiguous (non-explicit
/// `application/json`) bodies such as `text/plain` or missing `Content-Type`.
const MAX_AMBIGUOUS_WHITESPACE_SNIFF_BYTES: usize = 4096;

static JSON_REWRITE_SEMAPHORE: Semaphore = Semaphore::const_new(MAX_CONCURRENT_JSON_REWRITES);

/// Machine-readable skip reason code when raw body exceeds the 4 MiB rewrite limit.
pub const SKIP_REASON_BODY_TOO_LARGE: &str = "body_too_large";
/// Machine-readable skip reason code when decompressed body exceeds the 4 MiB rewrite limit.
pub const SKIP_REASON_DECOMPRESSED_TOO_LARGE: &str = "decompressed_too_large";
/// Machine-readable skip reason code when Content-Encoding cannot be decoded for JSON rewriting.
pub const SKIP_REASON_UNSUPPORTED_ENCODING: &str = "unsupported_encoding";

use super::telemetry_body::{LiveAuthGate, ProxyBody};

/// Result of attempting in-flight JSON body rewriting on an HTTP request or response body.
pub struct BodyRewriteResult {
    pub body: ProxyBody,
    pub records: Vec<JsonBodyRewriteRecord>,
    pub skip_reason: Option<String>,
}

impl BodyRewriteResult {
    pub(super) fn passthrough(body: ProxyBody, skip_reason: Option<String>) -> Self {
        Self {
            body,
            records: Vec::new(),
            skip_reason,
        }
    }
}

/// Streaming body that replays already-buffered `Frame`s before draining an optional trailing
/// `hyper::body::Incoming` stream. Guarantees zero data loss when a body overflows the 4 MiB
/// rewrite buffer, fails early JSON sniffing, or has HTTPS MITM revoked mid-stream.
pub struct PrefixedHyperBody {
    buffered: VecDeque<Frame<Bytes>>,
    pending_error: Option<hyper::Error>,
    tail: Option<Incoming>,
}

impl PrefixedHyperBody {
    fn from_frames(buffered: VecDeque<Frame<Bytes>>, tail: Option<Incoming>) -> Self {
        Self {
            buffered,
            pending_error: None,
            tail,
        }
    }

    fn from_frames_with_error(buffered: VecDeque<Frame<Bytes>>, err: hyper::Error) -> Self {
        Self {
            buffered,
            pending_error: Some(err),
            tail: None,
        }
    }
}

impl Body for PrefixedHyperBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.buffered.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        if let Some(err) = self.pending_error.take() {
            return Poll::Ready(Some(Err(err)));
        }
        match self.tail.as_mut() {
            Some(tail) => Pin::new(tail).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.buffered.is_empty()
            && self.pending_error.is_none()
            && self.tail.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let buffered_len: u64 = self
            .buffered
            .iter()
            .filter_map(|f| f.data_ref().map(|d| d.len() as u64))
            .sum();
        let has_trailers = self.buffered.iter().any(Frame::is_trailers);
        if self.pending_error.is_some() || has_trailers {
            let mut hint = SizeHint::new();
            hint.set_lower(buffered_len);
            return hint;
        }
        match self.tail.as_ref() {
            None => SizeHint::with_exact(buffered_len),
            Some(tail) => {
                let tail_hint = tail.size_hint();
                let mut hint = SizeHint::new();
                hint.set_lower(buffered_len.saturating_add(tail_hint.lower()));
                if let Some(upper) = tail_hint.upper()
                    && let Some(sum) = buffered_len.checked_add(upper)
                {
                    hint.set_upper(sum);
                }
                hint
            }
        }
    }
}

/// Returns `true` when `Content-Type` explicitly declares a JSON media type (`application/json`,
/// `text/json`, or any `+json` structured suffix).
pub fn is_explicit_json_content_type(headers: &HeaderMap) -> bool {
    let Some(val) = headers.get(CONTENT_TYPE) else {
        return false;
    };
    let Ok(ct) = val.to_str() else {
        return false;
    };
    let media_type = ct
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    media_type == "application/json" || media_type == "text/json" || media_type.ends_with("+json")
}

/// Returns `true` when `Content-Type` could plausibly carry a JSON payload (explicit JSON media
/// types, `+json` suffixes, `text/plain`, or absent `Content-Type` so sniffing can confirm).
/// Explicitly rejects HTML, SSE, images, audio/video, binary downloads, multipart, CSS, JS, etc.
pub fn content_type_allows_json_rewrite(headers: &HeaderMap) -> bool {
    let Some(val) = headers.get(CONTENT_TYPE) else {
        return true;
    };
    let Ok(ct) = val.to_str() else {
        return false;
    };
    let media_type = ct
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    media_type.is_empty()
        || media_type == "application/json"
        || media_type == "text/json"
        || media_type.ends_with("+json")
        || media_type == "text/plain"
}

fn collect_content_encoding(headers: &HeaderMap) -> Option<String> {
    let values: Vec<&str> = headers
        .get_all(CONTENT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

fn looks_like_json_object_or_array(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{' || b == b'[')
}

fn build_passthrough_body(
    raw_bytes: Vec<u8>,
    trailers: Vec<HeaderMap>,
    extra_frame: Option<Frame<Bytes>>,
    tail: Option<Incoming>,
    pending_error: Option<hyper::Error>,
) -> ProxyBody {
    let mut frames = VecDeque::with_capacity(
        usize::from(!raw_bytes.is_empty()) + trailers.len() + usize::from(extra_frame.is_some()),
    );
    if !raw_bytes.is_empty() {
        frames.push_back(Frame::data(Bytes::from(raw_bytes)));
    }
    for tr in trailers {
        frames.push_back(Frame::trailers(tr));
    }
    if let Some(extra) = extra_frame {
        frames.push_back(extra);
    }
    match pending_error {
        Some(err) => PrefixedHyperBody::from_frames_with_error(frames, err).boxed(),
        None => PrefixedHyperBody::from_frames(frames, tail).boxed(),
    }
}

fn strip_stale_digest_headers(map: &mut HeaderMap) {
    map.remove("content-md5");
    map.remove("content-digest");
    map.remove("repr-digest");
}

fn convert_op(op: MitmJsonRewriteOp) -> JsonBodyRewriteOp {
    match op {
        MitmJsonRewriteOp::Add => JsonBodyRewriteOp::Add,
        MitmJsonRewriteOp::Edit => JsonBodyRewriteOp::Edit,
        MitmJsonRewriteOp::Delete => JsonBodyRewriteOp::Delete,
    }
}

fn convert_outcome(outcome: JsonRewriteOutcome) -> JsonBodyRewriteRecord {
    match outcome {
        JsonRewriteOutcome::Applied {
            path,
            op,
            value_type,
            old_value,
            new_value,
        } => JsonBodyRewriteRecord {
            path,
            op: convert_op(op),
            status: JsonBodyRewriteStatus::Applied,
            value_type: Some(value_type),
            old_value,
            new_value,
            reason: None,
        },
        JsonRewriteOutcome::Rejected {
            path,
            op,
            value_type,
            old_value,
            attempted_value,
            reason,
        } => JsonBodyRewriteRecord {
            path,
            op: convert_op(op),
            status: JsonBodyRewriteStatus::Rejected,
            value_type: Some(value_type),
            old_value: Some(old_value),
            new_value: Some(attempted_value),
            reason: Some(reason),
        },
    }
}

/// Attempts bounded in-flight JSON body rewriting up to `max_bytes` (4 MiB in production).
///
/// - Skips buffering completely when `ops` is empty, body is already EOF, `Content-Type` is
///   clearly non-JSON, `status == 206` / `Content-Range` is present, HTTPS MITM was revoked,
///   global concurrent rewrite slots are saturated, or declared `Content-Length > max_bytes`.
/// - Merges incoming `Data` frames into a single contiguous `Vec<u8>` (ignoring 0-byte frames and
///   bounding trailer count) so tiny chunks cannot amplify memory overhead.
/// - For uncompressed non-explicit-JSON bodies (`text/plain` / missing `Content-Type`), sniffs the
///   first non-whitespace byte incrementally and exits immediately into streaming passthrough if it
///   is neither `{` nor `[` (preventing stalls on chunked text logs or false 4 MiB warnings).
/// - On mid-stream overflow (`> max_bytes`), returns `PrefixedHyperBody` replaying all buffered
///   bytes + overflow frame + remaining `Incoming` seamlessly.
/// - Decompresses `gzip`/`x-gzip` (multi-member), `deflate`, `br`, `zstd` (window-capped), and
///   stacked encodings via `proxytap_traffic::decompress`.
/// - When modified, removes stale `Content-Encoding`, `Transfer-Encoding`, `ETag`, `Content-MD5`,
///   `Content-Digest`, `Repr-Digest`, and request `Expect`; preserves HTTP/1.1 trailers cleanly by
///   omitting `Content-Length` when trailers are present on HTTP/1.1.
pub async fn maybe_rewrite_json_body(
    headers: &mut HeaderMap,
    mut incoming: Incoming,
    ops: &[JsonBodyRewriteAction],
    max_bytes: usize,
    status: Option<StatusCode>,
    is_http2: bool,
    auth_gate: Option<&LiveAuthGate>,
) -> BodyRewriteResult {
    if ops.is_empty()
        || incoming.is_end_stream()
        || status == Some(StatusCode::PARTIAL_CONTENT)
        || headers.contains_key(CONTENT_RANGE)
        || !content_type_allows_json_rewrite(headers)
        || auth_gate.is_some_and(|g| !g.is_authorized())
    {
        return BodyRewriteResult::passthrough(incoming.boxed(), None);
    }

    let explicit_json = is_explicit_json_content_type(headers);

    if let Some(cl_val) = headers.get(CONTENT_LENGTH)
        && let Ok(cl_str) = cl_val.to_str()
        && let Ok(cl) = cl_str.trim().parse::<u64>()
    {
        if cl == 0 {
            return BodyRewriteResult::passthrough(incoming.boxed(), None);
        }
        if cl > max_bytes as u64 {
            return BodyRewriteResult::passthrough(
                incoming.boxed(),
                explicit_json.then(|| SKIP_REASON_BODY_TOO_LARGE.to_string()),
            );
        }
    }

    let Ok(_permit) = JSON_REWRITE_SEMAPHORE.try_acquire() else {
        return BodyRewriteResult::passthrough(incoming.boxed(), Some("rewrite_busy".into()));
    };

    let encoding = collect_content_encoding(headers);
    let was_compressed = encoding
        .as_deref()
        .is_some_and(|enc| !is_identity_encoding(enc));

    let mut raw_bytes = Vec::new();
    let mut trailers: Vec<HeaderMap> = Vec::new();
    let mut confirmed_json = false;

    let deadline = tokio::time::sleep(JSON_BUFFER_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        let next = tokio::select! {
            biased;
            _ = &mut deadline => {
                return BodyRewriteResult::passthrough(build_passthrough_body(raw_bytes, trailers, None, Some(incoming), None), Some("buffer_timeout".into()));
            }
            frame = incoming.frame() => frame,
        };
        let frame = match next {
            None => break,
            Some(Ok(frame)) => frame,
            // A consumed transport error must survive even if policy changed during the read.
            Some(Err(err)) => {
                return BodyRewriteResult::passthrough(
                    build_passthrough_body(raw_bytes, trailers, None, None, Some(err)),
                    None,
                );
            }
        };
        if auth_gate.is_some_and(|g| !g.is_authorized()) {
            return BodyRewriteResult::passthrough(
                build_passthrough_body(raw_bytes, trailers, Some(frame), Some(incoming), None),
                None,
            );
        }
        match frame.into_data() {
            Ok(data) => {
                if data.is_empty() {
                    continue;
                }
                if raw_bytes.len().saturating_add(data.len()) > max_bytes {
                    let warn = explicit_json || confirmed_json;
                    return BodyRewriteResult::passthrough(
                        build_passthrough_body(
                            raw_bytes,
                            trailers,
                            Some(Frame::data(data)),
                            Some(incoming),
                            None,
                        ),
                        warn.then(|| SKIP_REASON_BODY_TOO_LARGE.to_string()),
                    );
                }
                if !was_compressed
                    && !confirmed_json
                    && let Some(&first_non_ws) = data.iter().find(|b| !b.is_ascii_whitespace())
                {
                    if first_non_ws == b'{' || first_non_ws == b'[' {
                        confirmed_json = true;
                    } else {
                        // Uncompressed payload clearly does not start with a JSON object/array:
                        // immediately resume streaming passthrough without buffering further.
                        return BodyRewriteResult::passthrough(
                            build_passthrough_body(
                                raw_bytes,
                                trailers,
                                Some(Frame::data(data)),
                                Some(incoming),
                                None,
                            ),
                            None,
                        );
                    }
                }
                raw_bytes.extend_from_slice(&data);
                if !was_compressed
                    && !explicit_json
                    && !confirmed_json
                    && raw_bytes.len() > MAX_AMBIGUOUS_WHITESPACE_SNIFF_BYTES
                {
                    return BodyRewriteResult::passthrough(
                        build_passthrough_body(raw_bytes, trailers, None, Some(incoming), None),
                        None,
                    );
                }
            }
            Err(non_data) => match non_data.into_trailers() {
                Ok(tr) => {
                    if trailers.len() >= MAX_TRAILER_FRAMES {
                        return BodyRewriteResult::passthrough(
                            build_passthrough_body(
                                raw_bytes,
                                trailers,
                                Some(Frame::trailers(tr)),
                                Some(incoming),
                                None,
                            ),
                            None,
                        );
                    }
                    trailers.push(tr);
                }
                Err(other) => {
                    return BodyRewriteResult::passthrough(
                        build_passthrough_body(
                            raw_bytes,
                            trailers,
                            Some(other),
                            Some(incoming),
                            None,
                        ),
                        None,
                    );
                }
            },
        }
    }

    if raw_bytes.is_empty() || auth_gate.is_some_and(|g| !g.is_authorized()) {
        return BodyRewriteResult::passthrough(
            build_passthrough_body(raw_bytes, trailers, None, None, None),
            None,
        );
    }

    let working_bytes: Cow<'_, [u8]> =
        if let Some(enc) = encoding.as_deref().filter(|_| was_compressed) {
            match decompress_body(enc, &raw_bytes, max_bytes) {
                Some(dec) if dec.truncated => {
                    let warn = explicit_json || looks_like_json_object_or_array(&dec.bytes);
                    return BodyRewriteResult::passthrough(
                        build_passthrough_body(raw_bytes, trailers, None, None, None),
                        warn.then(|| SKIP_REASON_DECOMPRESSED_TOO_LARGE.to_string()),
                    );
                }
                Some(dec) => Cow::Owned(dec.bytes),
                None => {
                    return BodyRewriteResult::passthrough(
                        build_passthrough_body(raw_bytes, trailers, None, None, None),
                        explicit_json.then(|| SKIP_REASON_UNSUPPORTED_ENCODING.to_string()),
                    );
                }
            }
        } else {
            Cow::Borrowed(&raw_bytes)
        };

    if !looks_like_json_object_or_array(&working_bytes) {
        return BodyRewriteResult::passthrough(
            build_passthrough_body(raw_bytes, trailers, None, None, None),
            None,
        );
    }

    let parsed = serde_json::from_slice::<serde_json::Value>(&working_bytes);
    drop(working_bytes);
    let Ok(mut json_val) = parsed else {
        return BodyRewriteResult::passthrough(
            build_passthrough_body(raw_bytes, trailers, None, None, None),
            None,
        );
    };

    let outcomes = apply_json_body_rewrites(&mut json_val, ops);

    // Re-check HTTPS MITM authorization right before committing any mutation or telemetry record.
    if auth_gate.is_some_and(|g| !g.is_authorized()) {
        drop(json_val);
        return BodyRewriteResult::passthrough(
            build_passthrough_body(raw_bytes, trailers, None, None, None),
            None,
        );
    }

    let modified = outcomes.iter().any(JsonRewriteOutcome::is_applied);
    let records: Vec<JsonBodyRewriteRecord> = outcomes.into_iter().map(convert_outcome).collect();
    if !modified {
        drop(json_val);
        return BodyRewriteResult {
            body: build_passthrough_body(raw_bytes, trailers, None, None, None),
            records,
            skip_reason: None,
        };
    }

    let Ok(serialized) = serde_json::to_vec(&json_val) else {
        drop(json_val);
        return BodyRewriteResult::passthrough(
            build_passthrough_body(raw_bytes, trailers, None, None, None),
            None,
        );
    };
    drop(json_val);
    drop(raw_bytes);

    if was_compressed {
        headers.remove(CONTENT_ENCODING);
    }
    headers.remove(TRANSFER_ENCODING);
    headers.remove(ETAG);
    strip_stale_digest_headers(headers);
    if status.is_none() {
        // Request body is already completely buffered; never forward stale `Expect: 100-continue`.
        headers.remove(EXPECT);
    }
    for tr in &mut trailers {
        strip_stale_digest_headers(tr);
    }

    if !trailers.is_empty() && !is_http2 {
        // RFC 9112 §7.1.2: HTTP/1.1 trailers require chunked framing without `Content-Length`.
        headers.remove(CONTENT_LENGTH);
    } else if let Ok(cl) = HeaderValue::from_str(&serialized.len().to_string()) {
        headers.insert(CONTENT_LENGTH, cl);
    }

    let body = if trailers.is_empty() {
        Full::new(Bytes::from(serialized))
            .map_err(|never| match never {})
            .boxed()
    } else {
        let mut out_frames = VecDeque::with_capacity(trailers.len() + 1);
        out_frames.push_back(Frame::data(Bytes::from(serialized)));
        for tr in trailers {
            out_frames.push_back(Frame::trailers(tr));
        }
        PrefixedHyperBody::from_frames(out_frames, None).boxed()
    };

    BodyRewriteResult {
        body,
        records,
        skip_reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn open_json_stream() -> (Incoming, tokio::io::DuplexStream) {
        let (client, mut peer) = tokio::io::duplex(4096);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        tokio::spawn(connection);
        let response = sender.send_request(
            hyper::Request::get("/")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        );
        let mut request = [0; 512];
        assert!(peer.read(&mut request).await.unwrap() > 0);
        peer.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"a\":1}\n\r\n",
        )
        .await
        .unwrap();
        (response.await.unwrap().into_body(), peer)
    }

    fn edit_a() -> JsonBodyRewriteAction {
        JsonBodyRewriteAction {
            id: "edit".into(),
            enabled: true,
            target: Default::default(),
            op: MitmJsonRewriteOp::Edit,
            path: "a".into(),
            value: "2".into(),
        }
    }

    #[tokio::test]
    async fn rewrite_timeout_replays_prefix_then_live_tail() {
        let (body, mut peer) = open_json_stream().await;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            maybe_rewrite_json_body(
                &mut headers,
                body,
                &[edit_a()],
                1024,
                Some(StatusCode::OK),
                false,
                None,
            ),
        )
        .await
        .expect("open stream must return to passthrough");
        assert_eq!(out.skip_reason.as_deref(), Some("buffer_timeout"));
        assert!(out.records.is_empty());
        peer.write_all(b"4\r\ntail\r\n0\r\n\r\n").await.unwrap();
        assert_eq!(
            out.body.collect().await.unwrap().to_bytes(),
            &b"{\"a\":1}\ntail"[..]
        );
    }

    #[tokio::test]
    async fn authorization_revocation_does_not_swallow_truncated_body_error() {
        use crate::MitmRuntime;
        use proxytap_mitm::{MitmCaManager, MitmFlowContext};
        let dir = tempfile::tempdir().unwrap();
        let rt = MitmRuntime::new(
            std::sync::Arc::new(MitmCaManager::new(dir.path().into())),
            Default::default(),
            "test".into(),
        );
        let gate = LiveAuthGate::with_epoch(
            rt.clone(),
            MitmFlowContext::default(),
            true,
            rt.policy_epoch(),
        );
        let (body, mut peer) = open_json_stream().await;
        let mut headers = HeaderMap::new();
        let ops = [edit_a()];
        let rewrite = maybe_rewrite_json_body(
            &mut headers,
            body,
            &ops,
            1024,
            Some(StatusCode::OK),
            false,
            Some(&gate),
        );
        tokio::pin!(rewrite);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), rewrite.as_mut())
                .await
                .is_err()
        );
        rt.set_ca_trusted(false);
        peer.shutdown().await.unwrap();
        let mut out = rewrite.await;
        assert!(out.records.is_empty());
        assert_eq!(
            out.body
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            &b"{\"a\":1}\n"[..]
        );
        assert!(out.body.frame().await.unwrap().is_err());
    }

    #[test]
    fn content_type_filter_allows_json_and_skips_binary_html_and_sse() {
        let mut h = HeaderMap::new();
        assert!(content_type_allows_json_rewrite(&h));
        assert!(!is_explicit_json_content_type(&h));

        for allowed in [
            "application/json",
            "application/json; charset=utf-8",
            "application/problem+json",
            "application/vnd.api+json; charset=utf-8",
            "text/json",
            "text/plain",
        ] {
            h.insert(CONTENT_TYPE, HeaderValue::from_str(allowed).unwrap());
            assert!(
                content_type_allows_json_rewrite(&h),
                "should allow {allowed}"
            );
            assert_eq!(
                is_explicit_json_content_type(&h),
                allowed != "text/plain",
                "explicit json mismatch for {allowed}"
            );
        }

        for skipped in [
            "text/html; charset=utf-8",
            "text/event-stream",
            "image/png",
            "video/mp4",
            "application/octet-stream",
            "application/javascript",
            "multipart/form-data; boundary=abc",
        ] {
            h.insert(CONTENT_TYPE, HeaderValue::from_str(skipped).unwrap());
            assert!(
                !content_type_allows_json_rewrite(&h),
                "should skip {skipped}"
            );
        }
    }

    #[test]
    fn prefixed_hyper_body_omits_exact_upper_hint_when_trailers_present() {
        let mut tr = HeaderMap::new();
        tr.insert("x-trailer", HeaderValue::from_static("1"));
        let mut frames = VecDeque::new();
        frames.push_back(Frame::data(Bytes::from_static(b"{\"ok\":true}")));
        frames.push_back(Frame::trailers(tr));
        let body = PrefixedHyperBody::from_frames(frames, None);
        let hint = body.size_hint();
        assert_eq!(hint.lower(), 11);
        assert_eq!(hint.upper(), None);
    }
}
