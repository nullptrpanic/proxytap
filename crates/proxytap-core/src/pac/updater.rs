use std::time::Duration;

use proxytap_logger::{LoggerEntry, info};

use super::{PacError, decode_gfwlist};

/// Hard cap on downloaded raw GFWList size (4 MiB) to prevent OOM from rogue/corrupt mirrors.
pub const MAX_GFWLIST_RAW_BYTES: usize = 4 * 1024 * 1024;

pub async fn fetch_gfwlist(url: &str, http_proxy: Option<&str>) -> Result<String, PacError> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(20));
    if let Some(proxy_url) = http_proxy {
        let proxy =
            reqwest::Proxy::all(proxy_url).map_err(|e| PacError::InvalidProxyUrl(e.to_string()))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    let client = builder
        .build()
        .map_err(|e| PacError::Download(e.to_string()))?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| PacError::Download(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(PacError::HttpStatus(resp.status().as_u16()));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_GFWLIST_RAW_BYTES as u64
    {
        return Err(PacError::ResponseTooLarge {
            actual: Some(len),
            limit: MAX_GFWLIST_RAW_BYTES,
        });
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| PacError::Download(e.to_string()))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_GFWLIST_RAW_BYTES {
            return Err(PacError::ResponseTooLarge {
                actual: None,
                limit: MAX_GFWLIST_RAW_BYTES,
            });
        }
        bytes.extend_from_slice(&chunk);
    }
    let raw = String::from_utf8(bytes).map_err(|e| PacError::InvalidUtf8(e.to_string()))?;

    // Validate that the downloaded content is valid base64 UTF-8 AutoProxy text before accepting.
    let _ = decode_gfwlist(&raw)?;

    let entry = LoggerEntry::new()
        .with_entry("url", url.to_string())
        .with_entry("bytes", raw.len());
    info!(entry = entry, "gfwlist downloaded");

    Ok(raw)
}
