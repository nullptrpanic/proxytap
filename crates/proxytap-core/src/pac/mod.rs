pub mod generator;
pub mod rules;
pub mod server;
pub mod updater;

use thiserror::Error;

pub const BUNDLED_GFWLIST_B64: &str = include_str!("../../assets/gfwlist.txt");

pub use generator::{
    effective_connect_host, effective_pac_proxy_host, generate_pac, generate_pac_with_mitm,
};
pub use rules::{
    CompiledRules, CompiledRulesDetailed, PacRuleAction, PacRuleEntry, PacRuleSource,
    compile_rules, compile_rules_detailed, decode_gfwlist, parse_autoproxy_rule_line,
};
pub use server::PacServer;
pub use updater::fetch_gfwlist;

#[derive(Debug, Error)]
pub enum PacError {
    #[error("GFWList Base64 解码失败：{0}")]
    InvalidBase64(String),
    #[error("GFWList 内容不是有效的 UTF-8 文本：{0}")]
    InvalidUtf8(String),
    #[error("启动 PAC 服务失败：{0}")]
    Io(#[from] std::io::Error),
    #[error("下载 GFWList 失败：{0}")]
    Download(String),
}
