use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use proxytap_logger::{LoggerEntry, error, info};
use serde::{Deserialize, Serialize};
use shadowsocks::ServerConfig as SsServerConfig;
use shadowsocks::config::{Mode, ServerAddr};
use shadowsocks::crypto::CipherKind;
use shadowsocks_service::config::ServerInstanceConfig;
use shadowsocks_service::local::context::ServiceContext;
use shadowsocks_service::local::http::HttpBuilder;
use shadowsocks_service::local::loadbalancing::PingBalancerBuilder;
use thiserror::Error;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShadowsocksCipher {
    #[serde(rename = "2022-blake3-aes-128-gcm")]
    Aes128Gcm2022,
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Aes256Gcm2022,
    #[serde(rename = "2022-blake3-chacha20-poly1305")]
    Chacha20Poly13052022,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20-ietf-poly1305")]
    Chacha20IetfPoly1305,
}

impl ShadowsocksCipher {
    pub const ALL: &'static [Self] = &[
        Self::Aes128Gcm2022,
        Self::Aes256Gcm2022,
        Self::Chacha20Poly13052022,
        Self::Aes128Gcm,
        Self::Aes256Gcm,
        Self::Chacha20IetfPoly1305,
    ];

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Aes128Gcm2022 => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm2022 => "2022-blake3-aes-256-gcm",
            Self::Chacha20Poly13052022 => "2022-blake3-chacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20IetfPoly1305 => "chacha20-ietf-poly1305",
        }
    }

    pub(crate) fn to_cipher_kind(self) -> CipherKind {
        match self {
            Self::Aes128Gcm2022 => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            Self::Aes256Gcm2022 => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            Self::Chacha20Poly13052022 => CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
            Self::Aes128Gcm => CipherKind::AES_128_GCM,
            Self::Aes256Gcm => CipherKind::AES_256_GCM,
            Self::Chacha20IetfPoly1305 => CipherKind::CHACHA20_POLY1305,
        }
    }
}

impl fmt::Display for ShadowsocksCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ShadowsocksCipher {
    type Err = ShadowsocksError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm2022),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm2022),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Chacha20Poly13052022),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" => Ok(Self::Chacha20IetfPoly1305),
            other => Err(ShadowsocksError::UnsupportedCipher(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointConfig {
    pub host: String,
    pub port: u16,
    pub cipher: ShadowsocksCipher,
    pub password: String,
}

#[derive(Debug, Error)]
pub enum ShadowsocksError {
    #[error("不支持的加密方法：{0}")]
    UnsupportedCipher(String),
    #[error("无效的监听地址：{0}")]
    InvalidListenAddr(String),
    #[error("无效的服务器配置：{0}")]
    InvalidServerConfig(String),
    #[error("启动本地 HTTP 代理失败：{0}")]
    Io(#[from] std::io::Error),
}

pub struct ShadowsocksHttpServer {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl ShadowsocksHttpServer {
    pub async fn start(
        listen_addr: &str,
        port: u16,
        endpoint: &EndpointConfig,
    ) -> Result<Self, ShadowsocksError> {
        let listen_ip = parse_listen_addr(listen_addr, port)?;
        let remote = build_server_addr(&endpoint.host, endpoint.port)?;
        let mut ss_cfg = SsServerConfig::new(
            remote,
            endpoint.password.clone(),
            endpoint.cipher.to_cipher_kind(),
        )
        .map_err(|e| ShadowsocksError::InvalidServerConfig(e.to_string()))?;
        ss_cfg.set_mode(Mode::TcpOnly);

        let context = Arc::new(ServiceContext::new());
        let mut balancer_builder = PingBalancerBuilder::new(Arc::clone(&context), Mode::TcpOnly);
        balancer_builder.add_server(ServerInstanceConfig::with_server_config(ss_cfg));
        let balancer = balancer_builder.build().await?;

        let http = HttpBuilder::with_context(context, listen_ip, balancer)
            .build()
            .await?;
        let local_addr = http.local_addr()?;

        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = child_cancel.cancelled() => {}
                res = http.run() => {
                    if let Err(err) = res {
                        let entry = LoggerEntry::new().with_error(err);
                        error!(entry = entry, "local http proxy exited with error");
                    }
                }
            }
        });

        let entry = LoggerEntry::new()
            .with_entry("addr", local_addr.to_string())
            .with_entry("server", format!("{}:{}", endpoint.host, endpoint.port));
        info!(entry = entry, "local http proxy listening");

        Ok(Self {
            local_addr,
            cancel,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
        let entry = LoggerEntry::new().with_entry("addr", self.local_addr.to_string());
        info!(entry = entry, "local http proxy stopped");
    }
}

fn parse_listen_addr(host: &str, port: u16) -> Result<ServerAddr, ShadowsocksError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(ShadowsocksError::InvalidListenAddr(host.to_string()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerAddr::SocketAddr(SocketAddr::new(ip, port)));
    }
    let formatted = if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    };
    ServerAddr::from_str(&formatted).map_err(|_| ShadowsocksError::InvalidListenAddr(formatted))
}

fn build_server_addr(host: &str, port: u16) -> Result<ServerAddr, ShadowsocksError> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() || port == 0 {
        return Err(ShadowsocksError::InvalidServerConfig(format!(
            "{host}:{port}"
        )));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerAddr::SocketAddr(SocketAddr::new(ip, port)));
    }
    Ok(ServerAddr::DomainName(trimmed.to_string(), port))
}
