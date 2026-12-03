use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use crate::model::{ProtocolReason, TcpProtocol, TlsCertSummary, TlsHandshakeInfo};

/// Classifies a TCP connection's protocol from initial client/server wire samples and destination port.
/// Returns `(protocol, reason, optional_tls_handshake_info)`.
pub fn identify_protocol(
    dest_port: u16,
    client_sample: &[u8],
    server_sample: &[u8],
) -> (TcpProtocol, ProtocolReason, Option<TlsHandshakeInfo>) {
    // 1. Passive TLS ClientHello / ServerHello / TLS 1.2 Certificate parsing.
    if let Some(mut tls) = parse_tls_client_hello(client_sample) {
        if !server_sample.is_empty() {
            enrich_tls_from_server_handshake(&mut tls, server_sample);
        }
        let reason = ProtocolReason::TlsHandshake {
            version: tls.tls_version.clone(),
        };
        return (TcpProtocol::Tls, reason, Some(tls));
    }

    // 2. Plaintext HTTP request prefix sniffing.
    if looks_like_plaintext_http(client_sample) {
        return (TcpProtocol::Http, ProtocolReason::PlaintextHttp, None);
    }

    // 3. SSH banner sniffing (either direction).
    if client_sample.starts_with(b"SSH-") || server_sample.starts_with(b"SSH-") {
        let banner = extract_first_line(if server_sample.starts_with(b"SSH-") {
            server_sample
        } else {
            client_sample
        });
        return (TcpProtocol::Ssh, ProtocolReason::SshBanner { banner }, None);
    }

    // 4. Well-known port mapping.
    if let Some(proto) = protocol_from_well_known_port(dest_port) {
        return (
            proto,
            ProtocolReason::WellKnownPort { port: dest_port },
            None,
        );
    }

    (TcpProtocol::Tcp, ProtocolReason::TcpPassthrough, None)
}

pub fn protocol_from_well_known_port(port: u16) -> Option<TcpProtocol> {
    match port {
        22 => Some(TcpProtocol::Ssh),
        25 | 465 | 587 => Some(TcpProtocol::Smtp),
        53 | 853 => Some(TcpProtocol::Dns),
        80 | 8000 | 8080 | 8081 | 8888 => Some(TcpProtocol::Http),
        110 | 995 => Some(TcpProtocol::Pop3),
        143 | 993 => Some(TcpProtocol::Imap),
        389 | 636 => Some(TcpProtocol::Ldap),
        443 | 8443 => Some(TcpProtocol::Tls),
        1080 | 1086 => Some(TcpProtocol::Socks),
        1883 | 8883 => Some(TcpProtocol::Mqtt),
        3306 => Some(TcpProtocol::Mysql),
        3389 => Some(TcpProtocol::Rdp),
        5432 => Some(TcpProtocol::Postgresql),
        6379 => Some(TcpProtocol::Redis),
        27017 => Some(TcpProtocol::Mongodb),
        _ => None,
    }
}

fn looks_like_plaintext_http(sample: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"TRACE ",
        b"PRI * HTTP/2.0",
    ];
    METHODS.iter().any(|m| sample.starts_with(m))
}

fn extract_first_line(sample: &[u8]) -> String {
    let end = sample
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(sample.len())
        .min(64);
    String::from_utf8_lossy(&sample[..end]).trim().to_string()
}

/// Parses a TLS ClientHello (including multi-record fragmented ClientHellos such as PQ/ML-KEM
/// handshakes) passively without consuming or altering the stream.
pub fn parse_tls_client_hello(data: &[u8]) -> Option<TlsHandshakeInfo> {
    // TLS record header: ContentType(0x16 = Handshake), LegacyVersion(0x03 0x00..=0x04), Length(2)
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04 {
        return None;
    }
    let first_record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if first_record_len == 0 || first_record_len > 18_432 {
        return None;
    }
    let first_record_end = (5 + first_record_len).min(data.len());

    // Fast path: single record holds the full ClientHello (or no subsequent record is present).
    // Slow path: reassemble consecutive `0x16` Handshake record payloads (up to 64 KiB) so SNI
    // carried in later records is still parsed accurately.
    const MAX_REASSEMBLED_CLIENT_HELLO: usize = 64 * 1024;
    let reassembled_owned: Vec<u8>;
    let hs: &[u8] = if first_record_end == data.len()
        || (first_record_end >= 9
            && data[5] == 0x01
            && 4 + (((data[6] as usize) << 16) | ((data[7] as usize) << 8) | (data[8] as usize))
                <= first_record_len)
    {
        &data[5..first_record_end]
    } else {
        let mut buf = Vec::with_capacity(data.len().min(MAX_REASSEMBLED_CLIENT_HELLO));
        let mut pos = 0usize;
        while pos + 5 <= data.len() && buf.len() < MAX_REASSEMBLED_CLIENT_HELLO {
            if data[pos] != 0x16 || data[pos + 1] != 0x03 || data[pos + 2] > 0x04 {
                break;
            }
            let rec_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
            if rec_len == 0 || rec_len > 18_432 {
                break;
            }
            let payload_start = pos + 5;
            let payload_end = (payload_start + rec_len).min(data.len());
            let take = (payload_end - payload_start).min(MAX_REASSEMBLED_CLIENT_HELLO - buf.len());
            buf.extend_from_slice(&data[payload_start..payload_start + take]);
            pos = payload_end;
            if buf.len() >= 4 {
                if buf[0] != 0x01 {
                    return None;
                }
                let need =
                    4 + (((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize));
                if buf.len() >= need {
                    break;
                }
            }
            if payload_end < payload_start + rec_len {
                break;
            }
        }
        reassembled_owned = buf;
        &reassembled_owned
    };

    let mut off = 0usize;
    if hs.len() < 4 || hs[off] != 0x01 {
        // HandshakeType 0x01 = ClientHello
        return None;
    }
    let hs_len =
        ((hs[off + 1] as usize) << 16) | ((hs[off + 2] as usize) << 8) | hs[off + 3] as usize;
    off += 4;
    let hs_end = (off + hs_len).min(hs.len());

    // Legacy client version (2) + Random (32)
    if off + 34 > hs_end {
        return None;
    }
    let legacy_ver = u16::from_be_bytes([hs[off], hs[off + 1]]);
    off += 34;

    // Session ID
    if off + 1 > hs_end {
        return None;
    }
    let sid_len = hs[off] as usize;
    off += 1 + sid_len;
    if off + 2 > hs_end {
        return None;
    }

    // Cipher Suites
    let cs_len = u16::from_be_bytes([hs[off], hs[off + 1]]) as usize;
    off += 2;
    if off + cs_len > hs_end || !cs_len.is_multiple_of(2) {
        return None;
    }
    let cipher_slice = &hs[off..off + cs_len];
    let mut client_cipher_count = 0usize;
    let mut first_real_cipher: Option<String> = None;
    for pair in cipher_slice.as_chunks::<2>().0 {
        let id = u16::from_be_bytes([pair[0], pair[1]]);
        if is_grease(id) {
            continue;
        }
        client_cipher_count += 1;
        if first_real_cipher.is_none() {
            first_real_cipher = Some(cipher_suite_name(id));
        }
    }
    off += cs_len;

    // Compression methods
    if off + 1 > hs_end {
        return None;
    }
    let comp_len = hs[off] as usize;
    off += 1 + comp_len;

    let mut sni: Option<String> = None;
    let mut client_alpns: Vec<String> = Vec::new();
    let mut supported_groups: Vec<String> = Vec::new();
    let mut max_supported_ver: u16 = legacy_ver;

    // Extensions (optional)
    if off + 2 <= hs_end {
        let ext_len = u16::from_be_bytes([hs[off], hs[off + 1]]) as usize;
        off += 2;
        let ext_end = (off + ext_len).min(hs_end);

        while off + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([hs[off], hs[off + 1]]);
            let len = u16::from_be_bytes([hs[off + 2], hs[off + 3]]) as usize;
            off += 4;
            if off + len > ext_end {
                break;
            }
            let ext = &hs[off..off + len];
            off += len;

            match ext_type {
                0x0000 => {
                    // server_name (SNI)
                    if ext.len() >= 2 {
                        let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                        let mut p = 2;
                        let limit = (2 + list_len).min(ext.len());
                        while p + 3 <= limit {
                            let name_type = ext[p];
                            let name_len = u16::from_be_bytes([ext[p + 1], ext[p + 2]]) as usize;
                            p += 3;
                            if p + name_len > limit {
                                break;
                            }
                            if name_type == 0
                                && let Ok(host) = std::str::from_utf8(&ext[p..p + name_len])
                            {
                                let trimmed = host.trim();
                                if !trimmed.is_empty() {
                                    sni = Some(trimmed.to_string());
                                    break;
                                }
                            }
                            p += name_len;
                        }
                    }
                }
                0x0010 => {
                    // application_layer_protocol_negotiation (ALPN)
                    if ext.len() >= 2 {
                        let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                        let mut p = 2;
                        let limit = (2 + list_len).min(ext.len());
                        while p < limit {
                            let plen = ext[p] as usize;
                            p += 1;
                            if p + plen > limit {
                                break;
                            }
                            if let Ok(proto) = std::str::from_utf8(&ext[p..p + plen])
                                && !proto.is_empty()
                            {
                                client_alpns.push(proto.to_string());
                            }
                            p += plen;
                        }
                    }
                }
                0x000a => {
                    // supported_groups
                    if ext.len() >= 2 {
                        let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                        let limit = (2 + list_len).min(ext.len());
                        for pair in ext[2..limit].as_chunks::<2>().0 {
                            let gid = u16::from_be_bytes([pair[0], pair[1]]);
                            if !is_grease(gid)
                                && let Some(name) = named_group_name(gid)
                                && supported_groups.len() < 6
                            {
                                supported_groups.push(name.to_string());
                            }
                        }
                    }
                }
                0x002b => {
                    // supported_versions (ClientHello format: 1-byte list len + 2-byte versions)
                    if !ext.is_empty() {
                        let list_len = ext[0] as usize;
                        let limit = (1 + list_len).min(ext.len());
                        for pair in ext[1..limit].as_chunks::<2>().0 {
                            let ver = u16::from_be_bytes([pair[0], pair[1]]);
                            if !is_grease(ver) && ver > max_supported_ver {
                                max_supported_ver = ver;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Some(TlsHandshakeInfo {
        sni,
        tls_version: tls_version_name(max_supported_ver).to_string(),
        client_alpns,
        negotiated_alpn: None,
        cipher_suite: first_real_cipher,
        client_cipher_count,
        supported_groups,
        cert: None,
    })
}

/// Passively parses TLS ServerHello (and plaintext TLS 1.2 Certificate record when present)
/// to populate negotiated TLS version, cipher suite, ALPN, and server X.509 certificate summary.
pub fn enrich_tls_from_server_handshake(info: &mut TlsHandshakeInfo, data: &[u8]) {
    // Reassemble handshake messages across one or more TLS Handshake records (0x16).
    let mut handshake_stream = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= data.len() {
        let content_type = data[pos];
        if data[pos + 1] != 0x03 || data[pos + 2] > 0x04 {
            break;
        }
        let rec_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        pos += 5;
        let rec_end = (pos + rec_len).min(data.len());
        if content_type == 0x16 {
            handshake_stream.extend_from_slice(&data[pos..rec_end]);
        } else if content_type == 0x14 || content_type == 0x17 {
            // ChangeCipherSpec / ApplicationData (TLS 1.3 encrypted handshake follows)
            break;
        }
        pos = rec_end;
        if handshake_stream.len() >= 16_384 {
            break;
        }
    }

    let mut hs_off = 0usize;
    while hs_off + 4 <= handshake_stream.len() {
        let hs_type = handshake_stream[hs_off];
        let hs_len = ((handshake_stream[hs_off + 1] as usize) << 16)
            | ((handshake_stream[hs_off + 2] as usize) << 8)
            | handshake_stream[hs_off + 3] as usize;
        hs_off += 4;
        if hs_off + hs_len > handshake_stream.len() {
            break;
        }
        let body = &handshake_stream[hs_off..hs_off + hs_len];
        hs_off += hs_len;

        match hs_type {
            0x02 => parse_server_hello(info, body),
            0x0b => {
                // TLS 1.2 plaintext Certificate message (in TLS 1.3 this is encrypted so won't appear here).
                if info.cert.is_none()
                    && let Some(cert) = parse_tls12_certificate_message(body)
                {
                    info.cert = Some(cert);
                }
            }
            _ => {}
        }
    }
}

fn parse_server_hello(info: &mut TlsHandshakeInfo, body: &[u8]) {
    if body.len() < 35 {
        return;
    }
    let legacy_ver = u16::from_be_bytes([body[0], body[1]]);
    let mut off = 34; // version(2) + random(32)
    let sid_len = body[off] as usize;
    off += 1 + sid_len;
    if off + 3 > body.len() {
        return;
    }
    let cipher = u16::from_be_bytes([body[off], body[off + 1]]);
    info.cipher_suite = Some(cipher_suite_name(cipher));
    off += 3; // cipher(2) + compression(1)

    let mut negotiated_ver = legacy_ver;
    if off + 2 <= body.len() {
        let ext_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 2;
        let ext_end = (off + ext_len).min(body.len());
        while off + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[off], body[off + 1]]);
            let len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
            off += 4;
            if off + len > ext_end {
                break;
            }
            let ext = &body[off..off + len];
            off += len;
            match ext_type {
                0x002b if ext.len() == 2 => {
                    negotiated_ver = u16::from_be_bytes([ext[0], ext[1]]);
                }
                0x0010 if ext.len() >= 3 => {
                    let plen = ext[2] as usize;
                    if 3 + plen <= ext.len()
                        && let Ok(alpn) = std::str::from_utf8(&ext[3..3 + plen])
                    {
                        info.negotiated_alpn = Some(alpn.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    info.tls_version = tls_version_name(negotiated_ver).to_string();
}

fn parse_tls12_certificate_message(body: &[u8]) -> Option<TlsCertSummary> {
    if body.len() < 6 {
        return None;
    }
    let list_len = ((body[0] as usize) << 16) | ((body[1] as usize) << 8) | body[2] as usize;
    if 3 + list_len > body.len() || list_len < 3 {
        return None;
    }
    let first_cert_len = ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | body[5] as usize;
    if 6 + first_cert_len > body.len() {
        return None;
    }
    parse_x509_der(&body[6..6 + first_cert_len])
}

pub fn parse_x509_der(der: &[u8]) -> Option<TlsCertSummary> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| cert.subject().to_string());
    let issuer = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| cert.issuer().to_string());

    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push((*dns).to_string()),
                GeneralName::IPAddress(ip) if ip.len() == 4 => {
                    sans.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                }
                _ => {}
            }
        }
    }

    let validity = cert.validity();
    let not_before = validity.not_before.to_string();
    let not_after = validity.not_after.to_string();

    let digest = Sha256::digest(der);
    let sha256_fingerprint = digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    Some(TlsCertSummary {
        subject_cn,
        issuer,
        sans,
        not_before,
        not_after,
        sha256_fingerprint,
    })
}

fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) == (val & 0xff))
}

fn tls_version_name(ver: u16) -> &'static str {
    match ver {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        _ => "TLS",
    }
}

fn named_group_name(id: u16) -> Option<&'static str> {
    match id {
        0x001d => Some("X25519"),
        0x0017 => Some("secp256r1"),
        0x0018 => Some("secp384r1"),
        0x0019 => Some("secp521r1"),
        0x001e => Some("X448"),
        0x11ec => Some("X25519MLKEM768"),
        0x6399 => Some("X25519Kyber768"),
        _ => None,
    }
}

fn cipher_suite_name(id: u16) -> String {
    match id {
        0x1301 => "TLS_AES_128_GCM_SHA256".to_string(),
        0x1302 => "TLS_AES_256_GCM_SHA384".to_string(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".to_string(),
        0x1304 => "TLS_AES_128_CCM_SHA256".to_string(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        other => format!("0x{other:04X}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_client_hello(sni: &str, alpns: &[&str], tls13: bool) -> Vec<u8> {
        let mut exts = Vec::new();

        // SNI extension (0x0000)
        let sni_bytes = sni.as_bytes();
        let entry_len = 1 + 2 + sni_bytes.len();
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        // ALPN extension (0x0010)
        let mut alpn_list = Vec::new();
        for a in alpns {
            alpn_list.push(a.len() as u8);
            alpn_list.extend_from_slice(a.as_bytes());
        }
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&((alpn_list.len() + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_list);

        // supported_groups (0x000a): X25519 + secp256r1
        exts.extend_from_slice(&0x000au16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());
        exts.extend_from_slice(&0x0017u16.to_be_bytes());

        if tls13 {
            // supported_versions (0x002b): TLS 1.3 + TLS 1.2
            exts.extend_from_slice(&0x002bu16.to_be_bytes());
            exts.extend_from_slice(&5u16.to_be_bytes());
            exts.push(4);
            exts.extend_from_slice(&0x0304u16.to_be_bytes());
            exts.extend_from_slice(&0x0303u16.to_be_bytes());
        }

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
        ch.extend_from_slice(&[0xAA; 32]); // random
        ch.push(0); // session id len
        ch.extend_from_slice(&4u16.to_be_bytes()); // 2 cipher suites
        ch.extend_from_slice(&0x1302u16.to_be_bytes()); // TLS_AES_256_GCM_SHA384
        ch.extend_from_slice(&0xc02fu16.to_be_bytes());
        ch.push(1);
        ch.push(0);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let len = ch.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&ch);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_tls13_client_hello_sni_alpn_and_groups() {
        let ch = build_sample_client_hello("api.openai.com", &["h2", "http/1.1"], true);
        let (proto, _, tls) = identify_protocol(443, &ch, &[]);
        assert_eq!(proto, TcpProtocol::Tls);
        let tls = tls.expect("tls info");
        assert_eq!(tls.sni.as_deref(), Some("api.openai.com"));
        assert_eq!(tls.tls_version, "TLS 1.3");
        assert_eq!(tls.client_alpns, vec!["h2", "http/1.1"]);
        assert_eq!(tls.client_cipher_count, 2);
        assert_eq!(tls.cipher_suite.as_deref(), Some("TLS_AES_256_GCM_SHA384"));
        assert_eq!(tls.supported_groups, vec!["X25519", "secp256r1"]);
    }

    #[test]
    fn identifies_ssh_banner_and_well_known_ports() {
        let (proto, reason, tls) = identify_protocol(22, b"", b"SSH-2.0-OpenSSH_9.7\r\n");
        assert_eq!(proto, TcpProtocol::Ssh);
        assert_eq!(
            reason,
            ProtocolReason::SshBanner {
                banner: "SSH-2.0-OpenSSH_9.7".to_string(),
            }
        );
        assert!(tls.is_none());

        let (pg, pg_reason, _) = identify_protocol(5432, b"\x00\x00\x00\x08", b"");
        assert_eq!(pg, TcpProtocol::Postgresql);
        assert_eq!(pg_reason, ProtocolReason::WellKnownPort { port: 5432 });
    }

    #[test]
    fn parses_multi_record_fragmented_client_hello_sni() {
        let single = build_sample_client_hello("pinned.apple.com", &["h2"], true);
        let hs = &single[5..];
        assert!(hs.len() > 40);
        // Split the single ClientHello handshake message across 3 TLS records so SNI falls in record #3.
        let split1 = 10;
        let split2 = 42;
        let mut fragmented = Vec::new();
        for chunk in [&hs[..split1], &hs[split1..split2], &hs[split2..]] {
            fragmented.extend_from_slice(&[0x16, 0x03, 0x01]);
            fragmented.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            fragmented.extend_from_slice(chunk);
        }
        let info =
            parse_tls_client_hello(&fragmented).expect("reassembled multi-record ClientHello");
        assert_eq!(info.sni.as_deref(), Some("pinned.apple.com"));
        assert_eq!(info.client_alpns, vec!["h2"]);
    }
}
