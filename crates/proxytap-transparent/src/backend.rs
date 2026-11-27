use thiserror::Error;

use crate::bridge;
use crate::model::{TransparentRuntimeSnapshot, TransparentStatus};

#[derive(Debug, Error)]
pub enum TransparentError {
    #[error("请先将 ProxyTap.app 移动到「/Applications（应用程序）」目录后再启用透明代理")]
    NotInApplications,
    #[error("请在「系统设置 → 登录项与扩展 → 网络扩展」中批准 ProxyTap 系统扩展，然后重新开启")]
    NeedsApproval,
    #[error("透明代理配置序列化失败：{0}")]
    Serialization(#[from] serde_json::Error),
    #[error("透明代理操作失败：{0}")]
    Bridge(String),
}

pub trait TransparentProxyBackend: Send + Sync {
    fn status(&self) -> TransparentStatus;
    fn install_extension(&self) -> Result<TransparentStatus, TransparentError>;
    fn start(
        &self,
        snapshot: &TransparentRuntimeSnapshot,
    ) -> Result<TransparentStatus, TransparentError>;
    fn sync_config(&self, snapshot: &TransparentRuntimeSnapshot) -> Result<(), TransparentError>;
    fn stop(&self) -> Result<(), TransparentError>;
    fn open_extension_settings(&self);
}

#[derive(Debug, Default, Clone)]
pub struct RealTransparentProxyBackend;

impl RealTransparentProxyBackend {
    pub fn new() -> Self {
        Self
    }
}

impl TransparentProxyBackend for RealTransparentProxyBackend {
    fn status(&self) -> TransparentStatus {
        bridge::status()
    }

    fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
        bridge::install_extension()
    }

    fn start(
        &self,
        snapshot: &TransparentRuntimeSnapshot,
    ) -> Result<TransparentStatus, TransparentError> {
        let json = snapshot.to_json_string()?;
        bridge::start(&json)
    }

    fn sync_config(&self, snapshot: &TransparentRuntimeSnapshot) -> Result<(), TransparentError> {
        let json = snapshot.to_json_string()?;
        bridge::sync_config(&json)
    }

    fn stop(&self) -> Result<(), TransparentError> {
        bridge::stop()
    }

    fn open_extension_settings(&self) {
        bridge::open_extension_settings();
    }
}

/// No-op backend for unit tests and non-macOS environments.
#[derive(Debug, Default, Clone)]
pub struct NoopTransparentProxyBackend;

impl TransparentProxyBackend for NoopTransparentProxyBackend {
    fn status(&self) -> TransparentStatus {
        TransparentStatus::Stopped
    }

    fn install_extension(&self) -> Result<TransparentStatus, TransparentError> {
        Ok(TransparentStatus::Stopped)
    }

    fn start(
        &self,
        _snapshot: &TransparentRuntimeSnapshot,
    ) -> Result<TransparentStatus, TransparentError> {
        Ok(TransparentStatus::Running)
    }

    fn sync_config(&self, _snapshot: &TransparentRuntimeSnapshot) -> Result<(), TransparentError> {
        Ok(())
    }

    fn stop(&self) -> Result<(), TransparentError> {
        Ok(())
    }

    fn open_extension_settings(&self) {}
}
