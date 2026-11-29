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
    pub dest_ip: Option<String>,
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
    pub total_count: usize,
    pub total_sent_bytes: u64,
    pub total_recv_bytes: u64,
    pub domains: Vec<String>,
    pub connections: Vec<TcpConnectionSnapshot>,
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
    /// Decompressed response body when `content_encoding` is gzip/deflate/br, else raw bytes.
    pub response_body: Vec<u8>,
    pub response_body_truncated: bool,
    pub response_decompressed: bool,
    pub sse_events: Vec<SseEvent>,
    pub sse_truncated: bool,
    pub ws_frames: Vec<WsFrame>,
    pub ws_truncated: bool,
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
}

fn format_origin(scheme: &str, host: &str, port: u16) -> String {
    let is_default_port = matches!((scheme, port), ("http" | "ws", 80) | ("https" | "wss", 443));
    if is_default_port || port == 0 {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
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
        }
    }

    /// Generates a copy-pasteable `curl` command reproducing this request with strict shell quoting.
    pub fn to_curl(&self) -> String {
        let mut parts = vec![format!(
            "curl -X '{}' '{}'",
            shell_single_quote_escape(&self.method),
            shell_single_quote_escape(&self.full_url())
        )];
        for (k, v) in &self.request_headers {
            if k.starts_with(':')
                || k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            parts.push(format!(
                "  -H '{}: {}'",
                shell_single_quote_escape(k),
                shell_single_quote_escape(v)
            ));
        }
        if !self.request_body.is_empty()
            && let Ok(text) = std::str::from_utf8(&self.request_body)
        {
            parts.push(format!(
                "  --data-raw '{}'",
                shell_single_quote_escape(text)
            ));
        }
        parts.join(" \\\n")
    }
}

fn shell_single_quote_escape(s: &str) -> String {
    s.replace('\'', "'\\''")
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
            response_body: Vec::new(),
            response_body_truncated: false,
            response_decompressed: false,
            sse_events: Vec::new(),
            sse_truncated: false,
            ws_frames: Vec::new(),
            ws_truncated: false,
        };
        let curl = ex.to_curl();
        assert!(
            curl.starts_with(
                "curl -X '`review_probe`$(id)'\\''x' 'https://example.com/test?a='\\''1'\\'''"
            ),
            "unexpected curl: {curl}"
        );
    }
}
