use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use proxytap_logger::{LoggerEntry, debug};

use super::PacError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacRuleAction {
    Proxy,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacRuleSource {
    User,
    GfwList,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacRuleEntry {
    pub domain: String,
    pub action: PacRuleAction,
    pub source: PacRuleSource,
}

impl PacRuleEntry {
    pub fn expression(&self) -> String {
        match self.action {
            PacRuleAction::Proxy => format!("||{}", self.domain),
            PacRuleAction::Direct => format!("@@||{}", self.domain),
        }
    }
}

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledRulesDetailed {
    pub compiled: CompiledRules,
    pub entries: Vec<PacRuleEntry>,
    pub user_count: usize,
    pub gfwlist_count: usize,
}

pub fn decode_gfwlist(raw: &str) -> Result<String, PacError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(PacError::EmptyContent);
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
    compile_rules_detailed(gfwlist_text, user_rules_text).compiled
}

pub fn compile_rules_detailed(gfwlist_text: &str, user_rules_text: &str) -> CompiledRulesDetailed {
    let (gfw_proxy, gfw_direct, gfw_skipped) = parse_autoproxy_list(gfwlist_text);
    let (user_proxy, user_direct, user_skipped) = parse_autoproxy_list(user_rules_text);

    let mut merged: BTreeMap<String, (PacRuleAction, PacRuleSource)> = BTreeMap::new();

    for domain in gfw_proxy {
        merged.insert(domain, (PacRuleAction::Proxy, PacRuleSource::GfwList));
    }
    // Within GFWList, @@ direct exceptions beat proxy entries for the same exact domain.
    for domain in gfw_direct {
        merged.insert(domain, (PacRuleAction::Direct, PacRuleSource::GfwList));
    }
    // User proxy rules override GFWList direct exceptions and proxy entries.
    for domain in user_proxy {
        merged.insert(domain, (PacRuleAction::Proxy, PacRuleSource::User));
    }
    // User direct exceptions override both GFWList and user proxy rules for the same domain.
    for domain in user_direct {
        merged.insert(domain, (PacRuleAction::Direct, PacRuleSource::User));
    }

    let mut proxy_domains = BTreeSet::new();
    let mut direct_domains = BTreeSet::new();
    let mut user_entries = Vec::new();
    let mut gfw_entries = Vec::new();

    for (domain, (action, source)) in merged {
        match action {
            PacRuleAction::Proxy => {
                proxy_domains.insert(domain.clone());
            }
            PacRuleAction::Direct => {
                direct_domains.insert(domain.clone());
            }
        }
        let entry = PacRuleEntry {
            domain,
            action,
            source,
        };
        match source {
            PacRuleSource::User => user_entries.push(entry),
            PacRuleSource::GfwList => gfw_entries.push(entry),
        }
    }

    let user_count = user_entries.len();
    let gfwlist_count = gfw_entries.len();
    let mut entries = Vec::with_capacity(user_count + gfwlist_count);
    entries.extend(user_entries);
    entries.extend(gfw_entries);

    let skipped_count = gfw_skipped + user_skipped;
    let log_entry = LoggerEntry::new()
        .with_entry("proxy_domains", proxy_domains.len())
        .with_entry("direct_domains", direct_domains.len())
        .with_entry("user_rules", user_count)
        .with_entry("skipped", skipped_count);
    debug!(entry = log_entry, "compiled autoproxy rules");

    CompiledRulesDetailed {
        compiled: CompiledRules {
            proxy_domains,
            direct_domains,
            skipped_count,
        },
        entries,
        user_count,
        gfwlist_count,
    }
}

/// Parses a single AutoProxy rule line into its normalized `(PacRuleAction, domain)` pair.
/// Returns `None` for empty lines, comments, headers, regex rules, IP literals, or unsupported
/// patterns, matching the exact parser used when compiling PAC rules.
pub fn parse_autoproxy_rule_line(raw_line: &str) -> Option<(PacRuleAction, String)> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
        return None;
    }
    let (action, body) = if let Some(rest) = line.strip_prefix("@@") {
        (PacRuleAction::Direct, rest.trim())
    } else {
        (PacRuleAction::Proxy, line)
    };
    if body.is_empty() {
        return None;
    }
    extract_domain(body).map(|domain| (action, domain))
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
        let body = line.strip_prefix("@@").map_or(line, str::trim);
        if body.is_empty() {
            continue;
        }
        if let Some((action, domain)) = parse_autoproxy_rule_line(raw_line) {
            match action {
                PacRuleAction::Direct => {
                    direct.insert(domain);
                }
                PacRuleAction::Proxy => {
                    proxy.insert(domain);
                }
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
    let domain_anchored = if let Some(rest) = s.strip_prefix("||") {
        s = rest;
        true
    } else if let Some(rest) = s.strip_prefix('|') {
        s = rest;
        false
    } else {
        false
    };

    let had_scheme = if let Some(rest) = s.strip_prefix("https://") {
        s = rest;
        true
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest;
        true
    } else {
        false
    };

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
    if is_valid_domain(&normalized)
        || (domain_anchored && !had_scheme && is_valid_single_label_tld(&normalized))
    {
        Some(normalized)
    } else {
        None
    }
}

/// Accepts explicit AutoProxy `||<tld>` brand-TLD domain anchors (e.g. `||google`, `||goog`,
/// `||gle` in official GFWList) without admitting unanchored plain keywords.
fn is_valid_single_label_tld(label: &str) -> bool {
    (2..=63).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_lowercase())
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
