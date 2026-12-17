use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use thiserror::Error;
use uuid::Uuid;

use super::model::{CipherMethod, ServerConfig, UpstreamProtocol, format_host_port};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SsUrlFormatReason {
    #[error("empty content")]
    Empty,
    #[error("missing '@' separator")]
    MissingAtSeparator,
    #[error("missing method:password separator")]
    MissingMethodPasswordSeparator,
    #[error("empty password")]
    EmptyPassword,
    #[error("IPv6 address missing closing ']'")]
    Ipv6MissingClosingBracket,
    #[error("missing port")]
    MissingPort,
    #[error("empty server host")]
    EmptyHost,
    #[error("base64 decode failed: {0}")]
    Base64Decode(String),
    #[error("UTF-8 decode failed: {0}")]
    Utf8Decode(String),
}

#[derive(Debug, Error)]
pub enum SsUrlError {
    #[error("URL must start with ss://")]
    InvalidScheme,
    #[error("Shadowsocks URLs with plugins are not supported")]
    PluginUnsupported,
    #[error("invalid Shadowsocks URL format: {0}")]
    InvalidFormat(SsUrlFormatReason),
    #[error("unsupported cipher method: {0}")]
    UnsupportedCipher(String),
    #[error("invalid port: {0}")]
    InvalidPort(String),
}

pub fn parse_ss_url(input: &str) -> Result<ServerConfig, SsUrlError> {
    let trimmed = input.trim();
    let rest = trimmed
        .strip_prefix("ss://")
        .ok_or(SsUrlError::InvalidScheme)?;
    if rest.is_empty() {
        return Err(SsUrlError::InvalidFormat(SsUrlFormatReason::Empty));
    }

    let (without_fragment, raw_remark) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (rest, None),
    };

    let (authority_and_path, raw_query) = match without_fragment.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (without_fragment, None),
    };

    if let Some(query) = raw_query {
        for pair in query.split('&') {
            let key = pair.split('=').next().unwrap_or("").trim();
            if key.eq_ignore_ascii_case("plugin") {
                return Err(SsUrlError::PluginUnsupported);
            }
        }
    }

    let authority = authority_and_path.trim_end_matches('/');

    let (method, password, host, port) =
        if let Some((userinfo_part, host_port_part)) = authority.rsplit_once('@') {
            let (method, password) = parse_userinfo(userinfo_part)?;
            let (host, port) = parse_host_port(host_port_part)?;
            (method, password, host, port)
        } else {
            // Legacy format: ss://base64(method:password@host:port)
            let decoded = decode_base64_utf8(authority)?;
            let (userinfo_part, host_port_part) = decoded.rsplit_once('@').ok_or(
                SsUrlError::InvalidFormat(SsUrlFormatReason::MissingAtSeparator),
            )?;
            let (method, password) = parse_method_password(userinfo_part)?;
            let (host, port) = parse_host_port(host_port_part)?;
            (method, password, host, port)
        };

    let decoded_remark = raw_remark
        .map(|f| percent_decode_str(f).decode_utf8_lossy().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format_host_port(&host, port));

    Ok(ServerConfig {
        id: Uuid::new_v4().to_string(),
        remark: decoded_remark,
        host,
        port,
        protocol: UpstreamProtocol::Shadowsocks { method, password },
    })
}

fn parse_userinfo(raw: &str) -> Result<(CipherMethod, String), SsUrlError> {
    // AEAD-2022 allows plaintext `method:password` (percent-encoded) before `@`.
    let pct_decoded = percent_decode_str(raw).decode_utf8_lossy();
    if let Some((method_str, password)) = pct_decoded.split_once(':')
        && let Ok(method) = CipherMethod::from_str(method_str)
    {
        if password.is_empty() {
            return Err(SsUrlError::InvalidFormat(SsUrlFormatReason::EmptyPassword));
        }
        return Ok((method, password.to_string()));
    }

    let decoded = decode_base64_utf8(raw)?;
    parse_method_password(&decoded)
}

fn parse_method_password(raw: &str) -> Result<(CipherMethod, String), SsUrlError> {
    let (method_str, password) = raw.split_once(':').ok_or(SsUrlError::InvalidFormat(
        SsUrlFormatReason::MissingMethodPasswordSeparator,
    ))?;
    let method = CipherMethod::from_str(method_str)
        .map_err(|_| SsUrlError::UnsupportedCipher(method_str.to_string()))?;
    if password.is_empty() {
        return Err(SsUrlError::InvalidFormat(SsUrlFormatReason::EmptyPassword));
    }
    Ok((method, password.to_string()))
}

fn parse_host_port(raw: &str) -> Result<(String, u16), SsUrlError> {
    let trimmed = raw.trim();
    let (host, port_str) = if let Some(after_open) = trimmed.strip_prefix('[') {
        let (ipv6, rest) = after_open.split_once(']').ok_or(SsUrlError::InvalidFormat(
            SsUrlFormatReason::Ipv6MissingClosingBracket,
        ))?;
        let port_str = rest
            .strip_prefix(':')
            .ok_or(SsUrlError::InvalidFormat(SsUrlFormatReason::MissingPort))?;
        (ipv6.trim(), port_str.trim())
    } else {
        let (h, p) = trimmed
            .rsplit_once(':')
            .ok_or(SsUrlError::InvalidFormat(SsUrlFormatReason::MissingPort))?;
        (h.trim(), p.trim())
    };

    if host.is_empty() {
        return Err(SsUrlError::InvalidFormat(SsUrlFormatReason::EmptyHost));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| SsUrlError::InvalidPort(port_str.to_string()))?;
    if port == 0 {
        return Err(SsUrlError::InvalidPort("0".to_string()));
    }
    Ok((host.to_string(), port))
}

fn decode_base64_utf8(raw: &str) -> Result<String, SsUrlError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let bytes = STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|e| SsUrlError::InvalidFormat(SsUrlFormatReason::Base64Decode(e.to_string())))?;
    String::from_utf8(bytes)
        .map_err(|e| SsUrlError::InvalidFormat(SsUrlFormatReason::Utf8Decode(e.to_string())))
}
