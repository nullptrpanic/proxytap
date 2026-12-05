pub mod rules;
pub mod updater;

use thiserror::Error;

pub const BUNDLED_GFWLIST_B64: &str = include_str!("../../assets/gfwlist.txt");

pub use rules::{
    CompiledRules, CompiledRulesDetailed, PacRuleAction, PacRuleEntry, PacRuleSource,
    compile_rules, compile_rules_detailed, decode_gfwlist, parse_autoproxy_rule_line,
};
pub use updater::fetch_gfwlist;

pub fn effective_connect_host(listen_addr: &str) -> &str {
    match listen_addr.trim() {
        "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1",
        other => other,
    }
}

#[derive(Debug, Error)]
pub enum PacError {
    #[error("GFWList content is empty")]
    EmptyContent,
    #[error("failed to decode GFWList Base64: {0}")]
    InvalidBase64(String),
    #[error("GFWList content is not valid UTF-8: {0}")]
    InvalidUtf8(String),
    #[error("invalid proxy URL for GFWList download: {0}")]
    InvalidProxyUrl(String),
    #[error("GFWList download failed with HTTP {0}")]
    HttpStatus(u16),
    #[error("GFWList response exceeds size limit ({limit} bytes)")]
    ResponseTooLarge { actual: Option<u64>, limit: usize },
    #[error("GFWList update superseded by a newer request")]
    Superseded,
    #[error("failed to download GFWList: {0}")]
    Download(String),
}
