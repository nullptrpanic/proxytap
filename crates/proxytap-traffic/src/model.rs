use serde::{Deserialize, Serialize};

/// Direction of network traffic relative to the local client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    /// Client -> Proxy -> Server (upload / request).
    Outbound,
    /// Server -> Proxy -> Client (download / response).
    Inbound,
}

/// Outbound route taken by a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TrafficRoute {
    #[default]
    Proxy,
    Direct,
}

impl TrafficRoute {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "Proxy",
            Self::Direct => "Direct",
        }
    }
}

/// How traffic entered ProxyTap's data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum TrafficSource {
    #[default]
    SystemProxy,
    TransparentProxy,
}

/// Protocol running inside a decrypted or plaintext HTTP stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlaintextProtocol {
    Http1,
    Http2,
}

/// Process identity attributed to a TCP connection and its HTTP exchanges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProcessInfo {
    pub pid: Option<u32>,
    /// Friendly short display name (e.g. "Cursor", "Google Chrome", "curl").
    pub name: String,
    /// Optional executable path or signing/bundle identifier.
    pub detail: Option<String>,
}

impl ProcessInfo {
    pub fn display_label(&self) -> String {
        match self.pid {
            Some(pid) if pid > 0 => format!("{} (pid {})", self.name, pid),
            _ => self.name.clone(),
        }
    }
}

/// High-level transport/application protocol identified for a TCP connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TcpProtocol {
    Tls,
    Http,
    Ssh,
    Dns,
    Smtp,
    Imap,
    Pop3,
    Mysql,
    Postgresql,
    Redis,
    Mongodb,
    Socks,
    Mqtt,
    Rdp,
    Ldap,
    #[default]
    Tcp,
}

impl TcpProtocol {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Tls => "TLS",
            Self::Http => "HTTP",
            Self::Ssh => "SSH",
            Self::Dns => "DNS",
            Self::Smtp => "SMTP",
            Self::Imap => "IMAP",
            Self::Pop3 => "POP3",
            Self::Mysql => "MySQL",
            Self::Postgresql => "PostgreSQL",
            Self::Redis => "Redis",
            Self::Mongodb => "MongoDB",
            Self::Socks => "SOCKS",
            Self::Mqtt => "MQTT",
            Self::Rdp => "RDP",
            Self::Ldap => "LDAP",
            Self::Tcp => "TCP",
        }
    }
}

/// X.509 certificate metadata passively extracted when visible in the TLS handshake (e.g. TLS 1.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertSummary {
    pub subject_cn: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub sha256_fingerprint: String,
}

/// Passive TLS handshake metadata extracted from ClientHello / ServerHello wire bytes.
/// Presentation is identical whether MITM is enabled or disabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TlsHandshakeInfo {
    pub sni: Option<String>,
    /// ClientHello negotiated/offered max TLS version (e.g. "TLS 1.3", "TLS 1.2").
    pub tls_version: String,
    pub client_alpns: Vec<String>,
    pub negotiated_alpn: Option<String>,
    pub cipher_suite: Option<String>,
    pub client_cipher_count: usize,
    pub supported_groups: Vec<String>,
    /// Present for TLS 1.2 when ServerCertificate is passively captured in plaintext.
    pub cert: Option<TlsCertSummary>,
}

/// Classification of an HTTP-layer exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum HttpKind {
    #[default]
    Http,
    Sse,
    WebSocket,
}

/// A single decoded Server-Sent Event (`text/event-stream`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseEvent {
    pub seq: u64,
    pub offset_ms: u64,
    pub event_type: String,
    pub id: Option<String>,
    pub retry_ms: Option<u64>,
    pub data: String,
}

/// RFC 6455 WebSocket frame opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WsOpcode {
    Text,
    Binary,
    Ping,
    Pong,
    Close,
    Continuation,
}

impl WsOpcode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Text => "Text",
            Self::Binary => "Binary",
            Self::Ping => "Ping",
            Self::Pong => "Pong",
            Self::Close => "Close",
            Self::Continuation => "Cont",
        }
    }

    pub const fn is_control(self) -> bool {
        matches!(self, Self::Ping | Self::Pong | Self::Close)
    }
}

/// A single decoded WebSocket message/frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsFrame {
    pub seq: u64,
    pub timestamp_ms: i64,
    pub direction: Direction,
    pub opcode: WsOpcode,
    pub size_bytes: usize,
    /// UTF-8 text payload when `Text` / valid UTF-8, or hex preview / raw bytes for `Binary`.
    pub payload_text: Option<String>,
    pub payload_bytes: Vec<u8>,
    pub truncated: bool,
}

/// Snapshot of a single TCP connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpConnectionSnapshot {
    pub conn_id: u64,
    /// Group key address: destination IP if known, otherwise destination hostname.
    pub group_addr: String,
    /// Actual peer IP observed on the connection (direct socket `peer_addr`, literal IP target, or
    /// macOS Transparent Proxy kernel-captured destination IP). Never populated from speculative DNS.
    pub dest_ip: Option<String>,
    /// Optional best-effort remote DNS reference IP queried over Shadowsocks when the real peer IP
    /// is not locally observable. Shown separately from `dest_ip` and never used for IP grouping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_reference_ip: Option<String>,
    pub dest_host: String,
    pub dest_port: u16,
    pub active: bool,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    pub protocol: TcpProtocol,
    pub protocol_reason: String,
    pub route: TrafficRoute,
    pub source: TrafficSource,
    pub process: Option<ProcessInfo>,
    pub tls: Option<TlsHandshakeInfo>,
    pub http_count: usize,
    pub error: Option<String>,
}

impl TcpConnectionSnapshot {
    pub fn duration_ms(&self, now_ms: i64) -> u64 {
        let end = self.ended_at_ms.unwrap_or(now_ms);
        end.saturating_sub(self.started_at_ms) as u64
    }

    /// Best human-readable domain/label for the TCP child row.
    pub fn display_target(&self) -> String {
        if let Some(sni) = self.tls.as_ref().and_then(|t| t.sni.as_deref())
            && !sni.is_empty()
        {
            return sni.to_string();
        }
        if !self.dest_host.is_empty() && self.dest_host != self.group_addr {
            return self.dest_host.clone();
        }
        format!("{}:{}", self.group_addr, self.dest_port)
    }
}

/// Aggregated group of TCP connections sharing `(group_addr, dest_port)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpGroupSnapshot {
    pub group_key: String,
    pub group_addr: String,
    pub dest_port: u16,
    pub ip_known: bool,
    pub active_count: usize,
    #[serde(default)]
    pub error_count: usize,
    pub total_count: usize,
    pub total_sent_bytes: u64,
    pub total_recv_bytes: u64,
    pub domains: Vec<String>,
    pub connections: Vec<TcpConnectionSnapshot>,
}

/// Operation type recorded when ProxyTap rewrites an HTTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficRewriteOp {
    Set,
    Replace,
    Append,
    Remove,
}

/// Record of a single header mutation performed on an HTTP request or response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderRewriteRecord {
    pub name: String,
    pub op: TrafficRewriteOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Previous value(s) before `Set`/`Replace` overwrite or `Remove` deletion (shown as muted reference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value: Option<String>,
}

/// Summary of all header rewrites actually applied to an HTTP exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRewriteSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_name: Option<String>,
    #[serde(default)]
    pub request_changes: Vec<HeaderRewriteRecord>,
    #[serde(default)]
    pub response_changes: Vec<HeaderRewriteRecord>,
}

impl HttpRewriteSummary {
    pub fn total_changes(&self) -> usize {
        self.request_changes.len() + self.response_changes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.request_changes.is_empty() && self.response_changes.is_empty()
    }

    pub fn merge(&mut self, other: Self) {
        if self.matched_rule_name.is_none() {
            self.matched_rule_name = other.matched_rule_name;
        }
        self.request_changes.extend(other.request_changes);
        self.response_changes.extend(other.response_changes);
    }
}

/// Snapshot of a single HTTP/1.1, HTTP/2, SSE, or WebSocket exchange (full detail payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpExchangeSnapshot {
    pub id: u64,
    pub conn_id: u64,
    pub stream_id: Option<u32>,
    pub kind: HttpKind,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// e.g. "HTTP/1.1", "HTTP/2", "WebSocket".
    pub protocol: String,
    pub status: Option<u16>,
    pub status_text: String,
    /// True while response / SSE stream / WebSocket session is still open.
    pub active: bool,
    /// True when the connection closed or lost telemetry chunks before the exchange finished cleanly.
    pub incomplete: bool,
    pub started_at_ms: i64,
    pub ttfb_ms: Option<u64>,
    pub ended_at_ms: Option<i64>,
    pub req_bytes: u64,
    pub resp_bytes: u64,
    pub resp_wire_bytes: u64,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub route: TrafficRoute,
    pub source: TrafficSource,
    pub process: Option<ProcessInfo>,
    pub request_headers: Vec<(String, String)>,
    pub request_body: Vec<u8>,
    pub request_body_truncated: bool,
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub headers_truncated: bool,
    /// Decompressed response body when `content_encoding` is gzip/deflate/br, else raw bytes.
    pub response_body: Vec<u8>,
    pub response_body_truncated: bool,
    pub response_decompressed: bool,
    pub sse_events: Vec<SseEvent>,
    pub sse_truncated: bool,
    pub ws_frames: Vec<WsFrame>,
    pub ws_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<HttpRewriteSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Lightweight summary of an HTTP/SSE/WebSocket exchange for list & domain-tree rendering
/// without cloning request/response bodies, headers, SSE events, or WebSocket frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpExchangeSummary {
    pub id: u64,
    pub conn_id: u64,
    pub stream_id: Option<u32>,
    pub kind: HttpKind,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub protocol: String,
    pub status: Option<u16>,
    pub status_text: String,
    pub active: bool,
    pub incomplete: bool,
    pub started_at_ms: i64,
    pub ttfb_ms: Option<u64>,
    pub ended_at_ms: Option<i64>,
    pub req_bytes: u64,
    pub resp_bytes: u64,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub route: TrafficRoute,
    pub source: TrafficSource,
    pub process: Option<ProcessInfo>,
    pub sse_event_count: usize,
    pub ws_frame_count: usize,
    #[serde(default)]
    pub rewrite_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl HttpExchangeSummary {
    pub fn origin(&self) -> String {
        format_origin(&self.scheme, &self.host, self.port)
    }

    pub fn full_url(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }

    pub fn duration_ms(&self, now_ms: i64) -> u64 {
        let end = self.ended_at_ms.unwrap_or(now_ms);
        end.saturating_sub(self.started_at_ms) as u64
    }

    /// Returns `true` for transport/TLS/CONNECT/proxy errors or aborted/incomplete exchanges
    /// (excluding normal HTTP 4xx/5xx responses returned cleanly by an upstream server).
    pub fn has_network_error(&self) -> bool {
        self.error.is_some()
            || (self.incomplete && !self.active)
            || (self.status.is_none() && !self.active)
    }

    /// Returns `true` for 4xx/5xx responses, explicit proxy/TLS errors, or aborted/incomplete exchanges.
    pub fn has_error(&self) -> bool {
        self.has_network_error() || self.status.is_some_and(|s| s >= 400)
    }
}

fn format_url_host(host: &str) -> std::borrow::Cow<'_, str> {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        std::borrow::Cow::Owned(format!("[{host}]"))
    } else {
        std::borrow::Cow::Borrowed(host)
    }
}

fn format_origin(scheme: &str, host: &str, port: u16) -> String {
    let url_host = format_url_host(host);
    let is_default_port = matches!((scheme, port), ("http" | "ws", 80) | ("https" | "wss", 443));
    if is_default_port || port == 0 {
        format!("{scheme}://{url_host}")
    } else {
        format!("{scheme}://{url_host}:{port}")
    }
}

/// Result of exporting an HTTP exchange as a copy-pasteable `curl` shell command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlCommand {
    pub command: String,
    /// `true` when the request body was omitted because it is oversized/truncated binary data.
    pub body_omitted_binary: bool,
    /// `true` when the captured request body exceeded the capture limit and was truncated.
    pub body_truncated: bool,
}

impl HttpExchangeSnapshot {
    pub fn origin(&self) -> String {
        format_origin(&self.scheme, &self.host, self.port)
    }

    pub fn full_url(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }

    pub fn duration_ms(&self, now_ms: i64) -> u64 {
        let end = self.ended_at_ms.unwrap_or(now_ms);
        end.saturating_sub(self.started_at_ms) as u64
    }

    /// Returns `true` for transport/TLS/CONNECT/proxy errors or aborted/incomplete exchanges
    /// (excluding normal HTTP 4xx/5xx responses returned cleanly by an upstream server).
    pub fn has_network_error(&self) -> bool {
        self.error.is_some()
            || (self.incomplete && !self.active)
            || (self.status.is_none() && !self.active)
    }

    /// Returns `true` for 4xx/5xx responses, explicit proxy/TLS errors, or aborted/incomplete exchanges.
    pub fn has_error(&self) -> bool {
        self.has_network_error() || self.status.is_some_and(|s| s >= 400)
    }

    pub fn to_summary(&self) -> HttpExchangeSummary {
        HttpExchangeSummary {
            id: self.id,
            conn_id: self.conn_id,
            stream_id: self.stream_id,
            kind: self.kind,
            method: self.method.clone(),
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            path: self.path.clone(),
            protocol: self.protocol.clone(),
            status: self.status,
            status_text: self.status_text.clone(),
            active: self.active,
            incomplete: self.incomplete,
            started_at_ms: self.started_at_ms,
            ttfb_ms: self.ttfb_ms,
            ended_at_ms: self.ended_at_ms,
            req_bytes: self.req_bytes,
            resp_bytes: self.resp_bytes,
            content_type: self.content_type.clone(),
            content_encoding: self.content_encoding.clone(),
            route: self.route,
            source: self.source,
            process: self.process.clone(),
            sse_event_count: self.sse_events.len(),
            ws_frame_count: self.ws_frames.len(),
            rewrite_count: self
                .rewrite
                .as_ref()
                .map_or(0, HttpRewriteSummary::total_changes),
            error: self.error.clone(),
        }
    }

    /// Generates a copy-pasteable `curl` command reproducing this request with strict shell quoting.
    pub fn to_curl(&self) -> String {
        self.to_curl_detailed().command
    }

    /// Generates a copy-pasteable `curl` command along with metadata indicating whether the
    /// request body was truncated or omitted (for oversized/truncated binary payloads).
    pub fn to_curl_detailed(&self) -> CurlCommand {
        const MAX_INLINE_BASE64_BODY: usize = 64 * 1024;

        let mut parts = vec![format!(
            "curl -X '{}' '{}'",
            shell_single_quote_escape(&self.method),
            shell_single_quote_escape(&self.full_url())
        )];
        let is_default_port = matches!(
            (self.scheme.as_str(), self.port),
            ("http" | "ws", 80) | ("https" | "wss", 443)
        );
        let url_host = format_url_host(&self.host);
        let expected_host_port = format!("{url_host}:{}", self.port);
        for (k, v) in &self.request_headers {
            if k.starts_with(':')
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            if k.eq_ignore_ascii_case("host") {
                let trimmed = v.trim();
                let matches_origin = trimmed.eq_ignore_ascii_case(&expected_host_port)
                    || ((is_default_port || self.port == 0)
                        && (trimmed.eq_ignore_ascii_case(url_host.as_ref())
                            || trimmed.eq_ignore_ascii_case(&self.host)));
                if matches_origin {
                    continue;
                }
            }
            parts.push(format!(
                "  -H '{}: {}'",
                shell_single_quote_escape(k),
                shell_single_quote_escape(v)
            ));
        }

        let mut body_omitted_binary = false;
        let mut prefix_pipe: Option<String> = None;
        if !self.request_body.is_empty() {
            let has_nul = self.request_body.contains(&0);
            match (!has_nul)
                .then(|| std::str::from_utf8(&self.request_body).ok())
                .flatten()
            {
                Some(text) => {
                    parts.push(format!(
                        "  --data-raw '{}'",
                        shell_single_quote_escape(text)
                    ));
                }
                None => {
                    if !self.request_body_truncated
                        && self.request_body.len() <= MAX_INLINE_BASE64_BODY
                    {
                        let b64 = encode_base64_standard(&self.request_body);
                        prefix_pipe = Some(format!("printf '%s' '{b64}' | base64 -d | "));
                        parts.push("  --data-binary @-".to_string());
                    } else {
                        body_omitted_binary = true;
                    }
                }
            }
        }

        let mut command = parts.join(" \\\n");
        if let Some(prefix) = prefix_pipe {
            command.insert_str(0, &prefix);
        }
        CurlCommand {
            command,
            body_omitted_binary,
            body_truncated: self.request_body_truncated,
        }
    }
}

fn shell_single_quote_escape(s: &str) -> String {
    s.replace('\0', "").replace('\'', "'\\''")
}

fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Complete immutable snapshot queried by the UI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub version: u64,
    pub recording: bool,
    pub dropped_events: u64,
    pub total_sent_bytes: u64,
    pub total_recv_bytes: u64,
    pub active_tcp_connections: usize,
    pub total_tcp_connections: usize,
    pub max_http_exchanges: usize,
    pub max_body_bytes: usize,
    pub tcp_groups: Vec<TcpGroupSnapshot>,
    pub http_exchanges: Vec<HttpExchangeSummary>,
}

/// Non-blocking OTel-style telemetry events emitted by proxy data planes into `TrafficHub`.
#[derive(Debug, Clone)]
pub enum TrafficEvent {
    ConnOpened {
        conn_id: u64,
        started_at_ms: i64,
        dest_host: String,
        dest_ip: Option<String>,
        dest_port: u16,
        route: TrafficRoute,
        source: TrafficSource,
        process: Option<ProcessInfo>,
    },
    ConnMetaUpdated {
        conn_id: u64,
        dest_ip: Option<String>,
        dns_reference_ip: Option<String>,
        dest_host: Option<String>,
        route: Option<TrafficRoute>,
        process: Option<ProcessInfo>,
    },
    ConnBytes {
        conn_id: u64,
        direction: Direction,
        bytes: u64,
    },
    /// Initial wire bytes (bounded sample) for passive TLS / banner protocol sniffing.
    ConnWireSample {
        conn_id: u64,
        direction: Direction,
        data: Vec<u8>,
    },
    /// Decrypted MITM or plaintext HTTP stream chunk for passive HTTP/1.1, HTTP/2, SSE & WS decoding.
    ConnPlaintextChunk {
        conn_id: u64,
        protocol: PlaintextProtocol,
        scheme: &'static str,
        direction: Direction,
        /// Per-connection, per-direction monotonic sequence number starting at 0; gaps indicate
        /// dropped chunks (pause or channel saturation) so decoders never corrupt framing.
        chunk_seq: u64,
        data: Vec<u8>,
        timestamp_ms: i64,
    },
    /// Structured HTTP/SSE/WS event emitted directly by an HTTP-layer rewriting relay so
    /// post-rewrite headers and per-header diffs stay exact without stream correlation drift.
    HttpDirectAction {
        conn_id: u64,
        action: crate::http_action::HttpAction,
        rewrite: Option<HttpRewriteSummary>,
    },
    ConnClosed {
        conn_id: u64,
        ended_at_ms: i64,
        error: Option<String>,
    },
    ClearAll,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_curl_single_quotes_method_url_headers_and_body_against_shell_injection() {
        let ex = HttpExchangeSnapshot {
            id: 1,
            conn_id: 1,
            stream_id: None,
            kind: HttpKind::Http,
            method: "`review_probe`$(id)'x".to_string(),
            scheme: "https".to_string(),
            host: "example.com".to_string(),
            port: 443,
            path: "/test?a='1'".to_string(),
            protocol: "HTTP/1.1".to_string(),
            status: Some(200),
            status_text: "OK".to_string(),
            active: false,
            incomplete: false,
            started_at_ms: 0,
            ttfb_ms: None,
            ended_at_ms: Some(10),
            req_bytes: 0,
            resp_bytes: 0,
            resp_wire_bytes: 0,
            content_type: None,
            content_encoding: None,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
            request_headers: vec![("X-Test".into(), "$(uname)'".into())],
            request_body: b"a'b".to_vec(),
            request_body_truncated: false,
            response_headers: Vec::new(),
            headers_truncated: false,
            response_body: Vec::new(),
            response_body_truncated: false,
            response_decompressed: false,
            sse_events: Vec::new(),
            sse_truncated: false,
            ws_frames: Vec::new(),
            ws_truncated: false,
            rewrite: None,
            error: None,
        };
        let curl = ex.to_curl();
        assert!(
            curl.starts_with(
                "curl -X '`review_probe`$(id)'\\''x' 'https://example.com/test?a='\\''1'\\'''"
            ),
            "unexpected curl: {curl}"
        );
    }

    #[test]
    fn to_curl_preserves_overridden_host_header_and_omits_default_host() {
        let mut ex = HttpExchangeSnapshot {
            id: 2,
            conn_id: 2,
            stream_id: None,
            kind: HttpKind::Http,
            method: "GET".to_string(),
            scheme: "https".to_string(),
            host: "10.0.0.5".to_string(),
            port: 443,
            path: "/v1".to_string(),
            protocol: "HTTP/1.1".to_string(),
            status: Some(200),
            status_text: "OK".to_string(),
            active: false,
            incomplete: false,
            started_at_ms: 0,
            ttfb_ms: None,
            ended_at_ms: Some(5),
            req_bytes: 0,
            resp_bytes: 0,
            resp_wire_bytes: 0,
            content_type: None,
            content_encoding: None,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
            request_headers: vec![("Host".into(), "virtual.internal.example".into())],
            request_body: Vec::new(),
            request_body_truncated: false,
            response_headers: Vec::new(),
            headers_truncated: false,
            response_body: Vec::new(),
            response_body_truncated: false,
            response_decompressed: false,
            sse_events: Vec::new(),
            sse_truncated: false,
            ws_frames: Vec::new(),
            ws_truncated: false,
            rewrite: None,
            error: None,
        };
        let overridden = ex.to_curl();
        assert!(
            overridden.contains("-H 'Host: virtual.internal.example'"),
            "rewritten Host header must be emitted in cURL: {overridden}"
        );

        ex.request_headers = vec![("Host".into(), "10.0.0.5".into())];
        let default_host = ex.to_curl();
        assert!(
            !default_host.contains("-H 'Host:"),
            "matching origin Host header should stay omitted: {default_host}"
        );
    }

    #[test]
    fn has_network_error_distinguishes_transport_failures_from_http_4xx_5xx() {
        let base = HttpExchangeSummary {
            id: 1,
            conn_id: 1,
            stream_id: None,
            kind: HttpKind::Http,
            method: "GET".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
            path: "/".into(),
            protocol: "HTTP/1.1".into(),
            status: Some(200),
            status_text: "OK".into(),
            active: false,
            incomplete: false,
            started_at_ms: 0,
            ttfb_ms: Some(10),
            ended_at_ms: Some(20),
            req_bytes: 0,
            resp_bytes: 12,
            content_type: None,
            content_encoding: None,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
            sse_event_count: 0,
            ws_frame_count: 0,
            rewrite_count: 0,
            error: None,
        };
        assert!(!base.has_network_error());
        assert!(!base.has_error());

        // Clean HTTP 404 is an HTTP error (`has_error`), NOT a network/transport error.
        let mut not_found = base.clone();
        not_found.status = Some(404);
        assert!(!not_found.has_network_error());
        assert!(not_found.has_error());

        // Proxy 502 with explicit error string IS both a network error and an error.
        let mut bad_gw = base.clone();
        bad_gw.status = Some(502);
        bad_gw.error = Some("connect upstream failed: timed out".into());
        assert!(bad_gw.has_network_error());
        assert!(bad_gw.has_error());

        // Aborted before response (status None, !active) IS a network error.
        let mut aborted = base.clone();
        aborted.status = None;
        assert!(aborted.has_network_error());
        assert!(aborted.has_error());

        // Incomplete response body IS a network error.
        let mut incomplete = base;
        incomplete.incomplete = true;
        assert!(incomplete.has_network_error());
        assert!(incomplete.has_error());
    }

    #[test]
    fn to_curl_brackets_ipv6_and_handles_binary_nul_and_truncated_bodies_safely() {
        let mut ex = HttpExchangeSnapshot {
            id: 10,
            conn_id: 1,
            stream_id: None,
            kind: HttpKind::Http,
            method: "POST".to_string(),
            scheme: "https".to_string(),
            host: "2001:db8::1".to_string(),
            port: 8443,
            path: "/upload".to_string(),
            protocol: "HTTP/1.1".to_string(),
            status: Some(200),
            status_text: "OK".to_string(),
            active: false,
            incomplete: false,
            started_at_ms: 0,
            ttfb_ms: None,
            ended_at_ms: Some(10),
            req_bytes: 0,
            resp_bytes: 0,
            resp_wire_bytes: 0,
            content_type: None,
            content_encoding: None,
            route: TrafficRoute::Proxy,
            source: TrafficSource::SystemProxy,
            process: None,
            request_headers: vec![("Host".into(), "[2001:db8::1]:8443".into())],
            request_body: b"abc\x00\xffdef".to_vec(),
            request_body_truncated: false,
            response_headers: Vec::new(),
            headers_truncated: false,
            response_body: Vec::new(),
            response_body_truncated: false,
            response_decompressed: false,
            sse_events: Vec::new(),
            sse_truncated: false,
            ws_frames: Vec::new(),
            ws_truncated: false,
            rewrite: None,
            error: None,
        };

        assert_eq!(ex.origin(), "https://[2001:db8::1]:8443");
        assert_eq!(ex.full_url(), "https://[2001:db8::1]:8443/upload");

        // Small binary/NUL payload -> safely base64-piped with zero NULs in command.
        let small_bin = ex.to_curl_detailed();
        assert!(!small_bin.body_omitted_binary);
        assert!(!small_bin.body_truncated);
        assert!(!small_bin.command.contains('\0'));
        assert!(
            small_bin
                .command
                .starts_with("printf '%s' 'YWJjAP9kZWY=' | base64 -d | curl -X 'POST' 'https://[2001:db8::1]:8443/upload'"),
            "unexpected binary curl: {}",
            small_bin.command
        );
        assert!(
            !small_bin.command.contains("-H 'Host:"),
            "matching bracketed IPv6 Host should be omitted: {}",
            small_bin.command
        );
        assert!(small_bin.command.contains("--data-binary @-"));

        // Truncated binary payload -> body omitted & flagged instead of emitting partial/corrupt data.
        ex.request_body_truncated = true;
        let trunc_bin = ex.to_curl_detailed();
        assert!(trunc_bin.body_omitted_binary);
        assert!(trunc_bin.body_truncated);
        assert!(!trunc_bin.command.contains("--data-raw"));
        assert!(!trunc_bin.command.contains("--data-binary"));

        // Truncated UTF-8 text payload -> emitted with body_truncated = true warning flag.
        ex.request_body = b"{\"partial\":1}".to_vec();
        let trunc_txt = ex.to_curl_detailed();
        assert!(!trunc_txt.body_omitted_binary);
        assert!(trunc_txt.body_truncated);
        assert!(trunc_txt.command.contains("--data-raw '{\"partial\":1}'"));
    }
}
