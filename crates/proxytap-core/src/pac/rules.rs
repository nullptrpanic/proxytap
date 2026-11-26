use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use proxytap_logger::{LoggerEntry, debug};

use super::PacError;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledRules {
    pub proxy_domains: BTreeSet<String>,
    pub direct_domains: BTreeSet<String>,
    pub skipped_count: usize,
}

impl CompiledRules {
    pub fn rule_count(&self) -> usize {
        self.proxy_domains.len() + self.direct_domains.len()
    }
}

pub fn decode_gfwlist(raw: &str) -> Result<String, PacError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(PacError::InvalidBase64("内容为空".to_string()));
    }
    let decoded = STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|e| PacError::InvalidBase64(e.to_string()))?;
    String::from_utf8(decoded).map_err(|e| PacError::InvalidUtf8(e.to_string()))
}

pub fn compile_rules(gfwlist_text: &str, user_rules_text: &str) -> CompiledRules {
    let (gfw_proxy, gfw_direct, gfw_skipped) = parse_autoproxy_list(gfwlist_text);
    let (user_proxy, user_direct, user_skipped) = parse_autoproxy_list(user_rules_text);

    let mut proxy_domains = gfw_proxy;
    let mut direct_domains = gfw_direct;

    // Within GFWList, @@ direct exceptions beat proxy entries for the same exact domain.
    for domain in &direct_domains {
        proxy_domains.remove(domain);
    }

    // User proxy rules override GFWList direct exceptions.
    for domain in user_proxy {
        direct_domains.remove(&domain);
        proxy_domains.insert(domain);
    }

    // User direct exceptions override both GFWList and user proxy rules for the same domain.
    for domain in user_direct {
        proxy_domains.remove(&domain);
        direct_domains.insert(domain);
    }

    let skipped_count = gfw_skipped + user_skipped;
    let entry = LoggerEntry::new()
        .with_entry("proxy_domains", proxy_domains.len())
        .with_entry("direct_domains", direct_domains.len())
        .with_entry("skipped", skipped_count);
    debug!(entry = entry, "compiled autoproxy rules");

    CompiledRules {
        proxy_domains,
        direct_domains,
        skipped_count,
    }
}

fn parse_autoproxy_list(text: &str) -> (BTreeSet<String>, BTreeSet<String>, usize) {
    let mut proxy = BTreeSet::new();
    let mut direct = BTreeSet::new();
    let mut skipped = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let (is_direct, body) = if let Some(rest) = line.strip_prefix("@@") {
            (true, rest.trim())
        } else {
            (false, line)
        };
        if body.is_empty() {
            continue;
        }
        if let Some(domain) = extract_domain(body) {
            if is_direct {
                direct.insert(domain);
            } else {
                proxy.insert(domain);
            }
        } else {
            skipped += 1;
        }
    }

    (proxy, direct, skipped)
}

fn extract_domain(rule: &str) -> Option<String> {
    // Regex rules cannot be reduced to a hostname table entry.
    if rule.starts_with('/') && rule.ends_with('/') && rule.len() >= 2 {
        return None;
    }

    let mut s = rule;
    if let Some(rest) = s.strip_prefix("||") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix('|') {
        s = rest;
    }

    if let Some(rest) = s.strip_prefix("https://") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest;
    }

    // Strip leading dots (e.g. `.example.com`)
    s = s.trim_start_matches('.');

    // Strip path, query, fragment, and AutoProxy separator `^`
    let host_and_port = s.split(['/', '?', '#', '^']).next().unwrap_or("").trim();

    if host_and_port.is_empty() || host_and_port.contains('*') {
        return None;
    }

    // Strip optional :port (non-IPv6)
    let host = if host_and_port.starts_with('[') {
        return None;
    } else {
        host_and_port.split(':').next().unwrap_or("")
    };

    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if is_valid_domain(&normalized) {
        Some(normalized)
    } else {
        None
    }
}

fn is_valid_domain(host: &str) -> bool {
    if host.is_empty() || !host.contains('.') || host.len() > 253 {
        return false;
    }
    // Reject bare IPv4 literals
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}
