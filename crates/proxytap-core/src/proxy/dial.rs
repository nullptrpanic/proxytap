use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use proxytap_mitm::net_match::strip_brackets;
use shadowsocks::relay::socks5::Address;
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::loadbalancing::PingBalancer;
use shadowsocks_service::local::net::AutoProxyClientStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, lookup_host};

use super::connect::{
    MAX_CONNECT_HEADER_BYTES, MAX_TLS_CLIENT_HELLO_RECORD_BYTES, MAX_TLS_CLIENT_HELLO_TOTAL_BYTES,
    SELF_LOOP_DIAL_ERR, UpstreamDialMode, UpstreamHttpProxy, find_header_end, is_self_proxy_socket,
};
use super::runtime::{TLS_HANDSHAKE_TIMEOUT, UPSTREAM_CONNECT_TIMEOUT};

/// Async stream wrapper that replays already-read prefix bytes before reading from `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                self.prefix.clear();
                self.prefix.shrink_to_fit();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) enum UpstreamStream {
    Shadowsocks(Box<AutoProxyClientStream>),
    HttpTunnel(PrefixedStream<TcpStream>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Shadowsocks(s) => Pin::new(s).poll_read(cx, buf),
            Self::HttpTunnel(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Shadowsocks(s) => Pin::new(s).poll_write(cx, buf),
            Self::HttpTunnel(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Shadowsocks(s) => Pin::new(s).poll_flush(cx),
            Self::HttpTunnel(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Shadowsocks(s) => Pin::new(s).poll_shutdown(cx),
            Self::HttpTunnel(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Reads consecutive TLS Handshake (`0x16`) records (up to `MAX_TLS_CLIENT_HELLO_TOTAL_BYTES`)
/// until the complete `ClientHello` handshake message is assembled so SNI carried in multi-record
/// handshakes (e.g. PQ/ML-KEM key shares) is inspected before committing to `LazyConfigAcceptor`,
/// while preserving the exact raw wire records for lossless bypass replay.
pub(crate) async fn read_tls_client_hello_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, String> {
    let deadline = tokio::time::Instant::now() + TLS_HANDSHAKE_TIMEOUT;
    let mut out = Vec::with_capacity(512);
    let mut hs_hdr = [0u8; 4];
    let mut hs_hdr_len = 0usize;
    let mut payload_seen = 0usize;
    let mut expected_hs_total: Option<usize> = None;

    loop {
        let mut header = [0u8; 5];
        let mut hdr_read = 0usize;
        while hdr_read < 5 {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or_else(|| "client TLS ClientHello timed out".to_string())?;
            let n = tokio::time::timeout(remaining, stream.read(&mut header[hdr_read..]))
                .await
                .map_err(|_| "client TLS ClientHello header timed out".to_string())?
                .map_err(|e| format!("read client TLS record header failed: {e}"))?;
            if n == 0 {
                // Client half-closed or closed early; preserve already-read prefix bytes verbatim
                // so caller can still relay short non-TLS payloads + half-close losslessly.
                out.extend_from_slice(&header[..hdr_read]);
                return Ok(out);
            }
            hdr_read += n;
        }

        out.extend_from_slice(&header);
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] != 0x16
            || header[1] != 0x03
            || header[2] > 0x04
            || record_len == 0
            || record_len > MAX_TLS_CLIENT_HELLO_RECORD_BYTES
            || out.len() + record_len > MAX_TLS_CLIENT_HELLO_TOTAL_BYTES
        {
            return Ok(out);
        }

        let body_start = out.len();
        out.resize(body_start + record_len, 0);
        let mut body_read = 0usize;
        while body_read < record_len {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .ok_or_else(|| "client TLS ClientHello body timed out".to_string())?;
            let n = tokio::time::timeout(
                remaining,
                stream.read(&mut out[body_start + body_read..body_start + record_len]),
            )
            .await
            .map_err(|_| "client TLS ClientHello body timed out".to_string())?
            .map_err(|e| format!("read client TLS ClientHello failed: {e}"))?;
            if n == 0 {
                out.truncate(body_start + body_read);
                return Ok(out);
            }
            body_read += n;
        }

        let payload = &out[body_start..];
        if hs_hdr_len < 4 {
            let take = (4 - hs_hdr_len).min(payload.len());
            hs_hdr[hs_hdr_len..hs_hdr_len + take].copy_from_slice(&payload[..take]);
            hs_hdr_len += take;
            if hs_hdr_len == 4 {
                if hs_hdr[0] != 0x01 {
                    return Ok(out);
                }
                let hs_len = ((hs_hdr[1] as usize) << 16)
                    | ((hs_hdr[2] as usize) << 8)
                    | (hs_hdr[3] as usize);
                expected_hs_total = Some(4 + hs_len);
            }
        }
        payload_seen += record_len;

        if expected_hs_total
            .is_some_and(|need| payload_seen >= need || need > MAX_TLS_CLIENT_HELLO_TOTAL_BYTES)
        {
            return Ok(out);
        }
    }
}

pub(crate) fn interleave_ipv4_ipv6(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() {
            if !v6.contains(&addr) {
                v6.push(addr);
            }
        } else if !v4.contains(&addr) {
            v4.push(addr);
        }
    }
    let mut out = Vec::with_capacity(v4.len() + v6.len());
    let mut i4 = v4.into_iter();
    let mut i6 = v6.into_iter();
    loop {
        match (i4.next(), i6.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

pub(crate) async fn connect_via_upstream_http_proxy(
    proxy: &UpstreamHttpProxy,
    target_host: &str,
    target_port: u16,
    local_addr: SocketAddr,
) -> Result<(UpstreamStream, Option<String>), String> {
    let proxy_host = strip_brackets(proxy.host.trim());
    let mut proxy_tcp: Option<TcpStream> = None;
    let mut last_err: Option<String> = None;

    if let Ok(ip) = proxy_host.parse::<IpAddr>() {
        let sock = SocketAddr::new(ip, proxy.port);
        if is_self_proxy_socket(sock, local_addr) {
            return Err(SELF_LOOP_DIAL_ERR.to_string());
        }
        match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(sock)).await {
            Ok(Ok(tcp)) => proxy_tcp = Some(tcp),
            Ok(Err(e)) => {
                last_err = Some(format!(
                    "connect upstream HTTP proxy {}:{} failed: {e}",
                    proxy.host, proxy.port
                ));
            }
            Err(_) => {
                last_err = Some(format!(
                    "connect upstream HTTP proxy {}:{} timed out",
                    proxy.host, proxy.port
                ));
            }
        }
    } else if let Ok(iter) = lookup_host((proxy_host, proxy.port)).await {
        let candidates = interleave_ipv4_ipv6(iter.collect());
        for sock in candidates.into_iter().take(6) {
            if is_self_proxy_socket(sock, local_addr) {
                last_err = Some(SELF_LOOP_DIAL_ERR.to_string());
                continue;
            }
            match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(sock)).await {
                Ok(Ok(tcp)) => {
                    proxy_tcp = Some(tcp);
                    break;
                }
                Ok(Err(e)) => {
                    last_err = Some(format!(
                        "connect upstream HTTP proxy {}:{} ({sock}) failed: {e}",
                        proxy.host, proxy.port
                    ));
                }
                Err(_) => {
                    last_err = Some(format!(
                        "connect upstream HTTP proxy {}:{} ({sock}) timed out",
                        proxy.host, proxy.port
                    ));
                }
            }
        }
    }

    let mut tcp = match proxy_tcp {
        Some(t) => t,
        None => {
            return Err(last_err.unwrap_or_else(|| {
                format!(
                    "failed to resolve upstream HTTP proxy {}:{}",
                    proxy.host, proxy.port
                )
            }));
        }
    };
    let _ = tcp.set_nodelay(true);

    let stripped_target = strip_brackets(target_host.trim());
    let formatted_target = proxytap_mitm::net_match::format_host_port(stripped_target, target_port);

    let mut req = format!(
        "CONNECT {formatted_target} HTTP/1.1\r\nHost: {formatted_target}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = proxy.basic_auth.as_deref()
        && !auth.is_empty()
        && !auth.contains('\r')
        && !auth.contains('\n')
    {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, tcp.write_all(req.as_bytes()))
        .await
        .map_err(|_| {
            format!(
                "upstream HTTP proxy {}:{} CONNECT write timed out",
                proxy.host, proxy.port
            )
        })?
        .map_err(|e| {
            format!(
                "upstream HTTP proxy {}:{} CONNECT write failed: {e}",
                proxy.host, proxy.port
            )
        })?;

    let mut resp_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, tcp.read(&mut tmp))
            .await
            .map_err(|_| {
                format!(
                    "upstream HTTP proxy {}:{} CONNECT response timed out",
                    proxy.host, proxy.port
                )
            })?
            .map_err(|e| {
                format!(
                    "upstream HTTP proxy {}:{} CONNECT read failed: {e}",
                    proxy.host, proxy.port
                )
            })?;
        if n == 0 {
            return Err(format!(
                "upstream HTTP proxy {}:{} closed before CONNECT response",
                proxy.host, proxy.port
            ));
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&resp_buf) {
            break end;
        }
        if resp_buf.len() > MAX_CONNECT_HEADER_BYTES {
            return Err(format!(
                "upstream HTTP proxy {}:{} returned oversized CONNECT response",
                proxy.host, proxy.port
            ));
        }
    };

    let status_line = std::str::from_utf8(&resp_buf[..header_end])
        .ok()
        .and_then(|s| s.split("\r\n").next())
        .unwrap_or("");
    let ok_200 = {
        let mut parts = status_line.split_whitespace();
        parts.next().is_some_and(|v| {
            v.eq_ignore_ascii_case("HTTP/1.1") || v.eq_ignore_ascii_case("HTTP/1.0")
        }) && parts.next() == Some("200")
    };
    if !ok_200 {
        return Err(format!(
            "upstream HTTP proxy {}:{} rejected CONNECT to {formatted_target}: {status_line}",
            proxy.host, proxy.port
        ));
    }

    let leftover = resp_buf.split_off(header_end);
    let literal_ip = stripped_target
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_string());
    Ok((
        UpstreamStream::HttpTunnel(PrefixedStream::new(leftover, tcp)),
        literal_ip,
    ))
}

pub(crate) async fn connect_upstream_tcp(
    ss_context: Arc<ServiceContext>,
    ss_balancer: &PingBalancer,
    host: &str,
    port: u16,
    mode: &UpstreamDialMode,
    local_addr: SocketAddr,
) -> Result<(UpstreamStream, Option<String>), String> {
    if let UpstreamDialMode::HttpProxy(proxy) = mode {
        return connect_via_upstream_http_proxy(proxy, host, port, local_addr).await;
    }

    let stripped = strip_brackets(host.trim());
    if matches!(mode, UpstreamDialMode::Direct) || ss_balancer.is_empty() {
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            let sock = SocketAddr::new(ip, port);
            if is_self_proxy_socket(sock, local_addr) {
                return Err(SELF_LOOP_DIAL_ERR.to_string());
            }
            let addr = Address::SocketAddress(sock);
            let stream = AutoProxyClientStream::connect_bypassed(ss_context, &addr)
                .await
                .map_err(|e| format!("direct connect to {host}:{port} failed: {e}"))?;
            return Ok((
                UpstreamStream::Shadowsocks(Box::new(stream)),
                Some(ip.to_string()),
            ));
        }

        if let Ok(iter) = lookup_host((stripped, port)).await {
            // Interleave IPv4 and IPv6 candidates so unreachable IPv4s never starve reachable IPv6.
            let addrs = interleave_ipv4_ipv6(iter.collect());

            let mut last_err = None;
            for sock in addrs.into_iter().take(6) {
                if is_self_proxy_socket(sock, local_addr) {
                    last_err = Some(SELF_LOOP_DIAL_ERR.to_string());
                    continue;
                }
                let addr = Address::SocketAddress(sock);
                match AutoProxyClientStream::connect_bypassed(Arc::clone(&ss_context), &addr).await
                {
                    Ok(stream) => {
                        return Ok((
                            UpstreamStream::Shadowsocks(Box::new(stream)),
                            Some(sock.ip().to_string()),
                        ));
                    }
                    Err(err) => {
                        last_err = Some(format!(
                            "direct connect to {host}:{port} ({sock}) failed: {err}"
                        ));
                    }
                }
            }
            if let Some(err) = last_err {
                return Err(err);
            }
        }

        let addr = build_socks_address(host, port);
        let stream = AutoProxyClientStream::connect_bypassed(ss_context, &addr)
            .await
            .map_err(|e| format!("direct connect to {host}:{port} failed: {e}"))?;
        Ok((UpstreamStream::Shadowsocks(Box::new(stream)), None))
    } else {
        let addr = build_socks_address(host, port);
        let literal_ip = stripped.parse::<IpAddr>().ok().map(|ip| ip.to_string());
        let server = ss_balancer.best_tcp_server();
        let stream = AutoProxyClientStream::connect_with_opts(
            ss_context,
            server.as_ref(),
            &addr,
            server.connect_opts_ref(),
        )
        .await
        .map_err(|e| format!("shadowsocks connect to {host}:{port} failed: {e}"))?;
        Ok((UpstreamStream::Shadowsocks(Box::new(stream)), literal_ip))
    }
}

pub(crate) fn build_socks_address(host: &str, port: u16) -> Address {
    let stripped = strip_brackets(host.trim());
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        Address::SocketAddress(SocketAddr::new(ip, port))
    } else {
        Address::DomainNameAddress(stripped.to_string(), port)
    }
}

pub(crate) fn is_benign_tls_close(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    ) {
        return true;
    }
    is_benign_close_msg(&err.to_string())
}

pub(crate) fn is_benign_close_msg(raw: &str) -> bool {
    let msg = raw.to_ascii_lowercase();
    msg.contains("close_notify")
        || msg.contains("unexpected eof")
        || msg.contains("broken pipe")
        || msg.contains("connection reset")
        || msg.contains("connection closed before message completed")
        || msg.contains("local proxy stopped")
        || msg.contains("half-closed tunnel idle timeout")
}
