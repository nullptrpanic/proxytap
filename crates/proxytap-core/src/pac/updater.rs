use std::time::Duration;

use proxytap_logger::{LoggerEntry, info};

use super::{PacError, decode_gfwlist};

pub async fn fetch_gfwlist(url: &str, http_proxy: Option<&str>) -> Result<String, PacError> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(20));
    if let Some(proxy_url) = http_proxy {
        let proxy = reqwest::Proxy::all(proxy_url)
            .map_err(|e| PacError::Download(format!("代理地址无效：{e}")))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    let client = builder
        .build()
        .map_err(|e| PacError::Download(e.to_string()))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| PacError::Download(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(PacError::Download(format!("HTTP {}", resp.status())));
    }

    let raw = resp
        .text()
        .await
        .map_err(|e| PacError::Download(e.to_string()))?;
    // Validate that the downloaded content is valid base64 UTF-8 AutoProxy text before accepting.
    let _ = decode_gfwlist(&raw)?;

    let entry = LoggerEntry::new()
        .with_entry("url", url.to_string())
        .with_entry("bytes", raw.len());
    info!(entry = entry, "gfwlist downloaded");

    Ok(raw)
}
