use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proxytap_traffic::{TrafficEvent, TrafficReporter};
use shadowsocks::relay::socks5::Address;
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::loadbalancing::PingBalancer;
use shadowsocks_service::local::net::AutoProxyClientStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const POSITIVE_TTL: Duration = Duration::from_secs(300);
const NEGATIVE_TTL: Duration = Duration::from_secs(30);
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CACHE_ENTRIES: usize = 2048;
const MAX_IN_FLIGHT_HOSTS: usize = 128;
const MAX_WAITERS_PER_HOST: usize = 64;

const DNS_UPSTREAMS: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
];

#[derive(Debug, Clone)]
struct CacheEntry {
    ip: Option<String>,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct CacheState {
    entries: HashMap<String, CacheEntry>,
    in_flight: HashMap<String, Vec<(u64, TrafficReporter)>>,
}

/// Async, cached, in-flight-deduplicated remote DNS reference resolver used strictly as an
/// optional auxiliary hint in Traffic Dashboard when connections are forwarded by domain name
/// through Shadowsocks and the true remote peer IP cannot be observed locally. Disabled by
/// default so ProxyTap never sends unsolicited domain lookups to public DNS resolvers
/// (`1.1.1.1`/`8.8.8.8`). Never populates observed `dest_ip`, never blocks the proxy forwarding
/// hot path, and never alters what Shadowsocks dials.
#[derive(Debug, Default)]
pub struct RemoteDnsCache {
    enabled: AtomicBool,
    state: Mutex<CacheState>,
}

impl RemoteDnsCache {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Resolves `host` in the background exclusively through the remote Shadowsocks server via
    /// RFC 1035 DNS-over-TCP (never leaking proxied domain names to local ISP DNS) and emits
    /// `ConnMetaUpdated { dns_reference_ip }` (leaving observed `dest_ip` untouched) for `conn_id`
    /// once resolved. Disabled by default; returns immediately unless explicitly enabled.
    /// Cancels promptly when `cancel` fires on proxy shutdown.
    pub fn resolve_in_background(
        self: &Arc<Self>,
        host: String,
        conn_id: u64,
        ss_context: Arc<ServiceContext>,
        ss_balancer: PingBalancer,
        reporter: TrafficReporter,
        cancel: CancellationToken,
    ) {
        if !self.is_enabled() || cancel.is_cancelled() {
            return;
        }
        let Some(key) = normalize_host(&host) else {
            return;
        };
        if key.parse::<IpAddr>().is_ok() || is_non_public_hostname(&key) {
            return;
        }

        let now = Instant::now();
        {
            let Ok(mut guard) = self.state.lock() else {
                return;
            };
            if let Some(entry) = guard.entries.get(&key)
                && entry.expires_at > now
            {
                if let Some(ip) = entry.ip.clone() {
                    reporter.emit(TrafficEvent::ConnMetaUpdated {
                        conn_id,
                        dest_ip: None,
                        dns_reference_ip: Some(ip),
                        dest_host: None,
                        route: None,
                        process: None,
                    });
                }
                return;
            }
            if let Some(waiters) = guard.in_flight.get_mut(&key) {
                if waiters.len() < MAX_WAITERS_PER_HOST {
                    waiters.push((conn_id, reporter));
                }
                return;
            }
            if guard.in_flight.len() >= MAX_IN_FLIGHT_HOSTS {
                return;
            }
            guard
                .in_flight
                .insert(key.clone(), vec![(conn_id, reporter)]);
        }

        let cache = Arc::clone(self);
        tokio::spawn(async move {
            let resolved = tokio::select! {
                _ = cancel.cancelled() => {
                    if let Ok(mut guard) = cache.state.lock() {
                        guard.in_flight.remove(&key);
                    }
                    return;
                }
                res = resolve_domain_ip(&key, ss_context, ss_balancer) => res,
            };
            let ttl = if resolved.is_some() {
                POSITIVE_TTL
            } else {
                NEGATIVE_TTL
            };
            let waiters = {
                let Ok(mut guard) = cache.state.lock() else {
                    return;
                };
                if guard.entries.len() >= MAX_CACHE_ENTRIES {
                    let now = Instant::now();
                    guard.entries.retain(|_, v| v.expires_at > now);
                    if guard.entries.len() >= MAX_CACHE_ENTRIES {
                        guard.entries.clear();
                    }
                }
                guard.entries.insert(
                    key.clone(),
                    CacheEntry {
                        ip: resolved.clone(),
                        expires_at: Instant::now() + ttl,
                    },
                );
                guard.in_flight.remove(&key).unwrap_or_default()
            };

            if let Some(ip) = resolved {
                for (cid, rep) in waiters {
                    rep.emit(TrafficEvent::ConnMetaUpdated {
                        conn_id: cid,
                        dest_ip: None,
                        dns_reference_ip: Some(ip.clone()),
                        dest_host: None,
                        route: None,
                        process: None,
                    });
                }
            }
        });
    }
}

fn is_non_public_hostname(host: &str) -> bool {
    !host.contains('.')
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".lan")
        || host.ends_with(".home.arpa")
        || host.ends_with(".corp")
}

fn normalize_host(host: &str) -> Option<String> {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

async fn resolve_domain_ip(
    host: &str,
    ss_context: Arc<ServiceContext>,
    ss_balancer: PingBalancer,
) -> Option<String> {
    // Query DNS-over-TCP strictly through Shadowsocks (1.1.1.1:53 / 8.8.8.8:53) so we obtain
    // unpoisoned remote IPs matching the Shadowsocks server's network view without ever leaking
    // proxied domain names to the local ISP resolver.
    for dns_server in DNS_UPSTREAMS {
        if let Some(ip) =
            query_dns_over_ss(host, 1 /* A */, dns_server, &ss_context, &ss_balancer).await
        {
            return Some(ip.to_string());
        }
    }
    query_dns_over_ss(
        host,
        28, /* AAAA */
        DNS_UPSTREAMS[0],
        &ss_context,
        &ss_balancer,
    )
    .await
    .map(|ip| ip.to_string())
}

async fn query_dns_over_ss(
    host: &str,
    qtype: u16,
    dns_server: SocketAddr,
    ss_context: &Arc<ServiceContext>,
    ss_balancer: &PingBalancer,
) -> Option<IpAddr> {
    if ss_balancer.is_empty() {
        return None;
    }
    let query = build_dns_query(host, qtype)?;
    let server = ss_balancer.best_tcp_server();

    let fut = async {
        let addr = Address::SocketAddress(dns_server);
        let mut stream = AutoProxyClientStream::connect_with_opts(
            Arc::clone(ss_context),
            server.as_ref(),
            &addr,
            server.connect_opts_ref(),
        )
        .await
        .ok()?;

        let len_prefix = (query.len() as u16).to_be_bytes();
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len_prefix);
        framed.extend_from_slice(&query);
        stream.write_all(&framed).await.ok()?;
        stream.flush().await.ok()?;

        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await.ok()?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if !(12..=4096).contains(&resp_len) {
            return None;
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await.ok()?;
        parse_dns_response_ip(&resp)
    };

    tokio::time::timeout(DNS_TIMEOUT, fut).await.ok().flatten()
}

/// Builds a minimal RFC 1035 DNS query packet (RD=1, 1 question, class IN).
fn build_dns_query(host: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    // Transaction ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, AN/NS/AR=0
    out.extend_from_slice(&[
        0x50, 0x54, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0); // Root label
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(out)
}

/// Parses an RFC 1035 DNS response packet and returns the first A (preferred) or AAAA IP.
fn parse_dns_response_ip(msg: &[u8]) -> Option<IpAddr> {
    if msg.len() < 12 {
        return None;
    }
    let rcode = msg[3] & 0x0f;
    if rcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(msg, pos)?;
        if pos + 4 > msg.len() {
            return None;
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut ipv6_fallback: Option<IpAddr> = None;
    for _ in 0..ancount {
        pos = skip_dns_name(msg, pos)?;
        if pos + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
        let rdlength = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > msg.len() {
            return None;
        }
        let rdata = &msg[pos..pos + rdlength];
        pos += rdlength;

        if rclass != 1 {
            continue;
        }
        if rtype == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
            if !ip.is_unspecified() {
                return Some(IpAddr::V4(ip));
            }
        } else if rtype == 28 && rdlength == 16 && ipv6_fallback.is_none() {
            let octets: [u8; 16] = rdata.try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            if !ip.is_unspecified() {
                ipv6_fallback = Some(IpAddr::V6(ip));
            }
        }
    }

    ipv6_fallback
}

fn skip_dns_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while pos < msg.len() {
        let len = msg[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            // Compression pointer (2 bytes).
            if pos + 2 > msg.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_dns_query_and_parses_cname_plus_a_response() {
        let query = build_dns_query("chat.openai.com", 1).expect("query");
        assert_eq!(&query[0..6], &[0x50, 0x54, 0x01, 0x00, 0x00, 0x01]);

        // Synthetic DNS response: 1 question (`chat.openai.com`), 2 answers:
        // 1) CNAME pointer -> `edge.cdn`
        // 2) A record -> 172.64.155.209
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80; // Standard response, NOERROR
        resp[7] = 0x02; // ANCOUNT = 2

        // Answer 1: pointer to 0x0c, TYPE=CNAME(5), CLASS=IN(1), TTL=60, RDLEN=10, RDATA=\x04edge\x03cdn\x00
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x0a, 0x04, b'e',
            b'd', b'g', b'e', 0x03, b'c', b'd', b'n', 0x00,
        ]);
        // Answer 2: pointer to 0x0c, TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, RDATA=172.64.155.209
        resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 172, 64, 155,
            209,
        ]);

        assert_eq!(
            parse_dns_response_ip(&resp),
            Some(IpAddr::V4(Ipv4Addr::new(172, 64, 155, 209)))
        );
    }

    #[test]
    fn remote_dns_cache_is_disabled_by_default_and_skips_private_hostnames() {
        let cache = RemoteDnsCache::new();
        assert!(
            !cache.is_enabled(),
            "background public DNS lookups must be disabled by default"
        );
        assert!(is_non_public_hostname("localhost"));
        assert!(is_non_public_hostname("db.internal"));
        assert!(is_non_public_hostname("printer.local"));
        assert!(is_non_public_hostname("intranet"));
        assert!(!is_non_public_hostname("api.github.com"));

        cache.set_enabled(true);
        assert!(cache.is_enabled());
        cache.set_enabled(false);
        assert!(!cache.is_enabled());
    }
}
