use thiserror::Error;

use crate::bridge;
use crate::model::{TransparentBridgeError, TransparentRuntimeSnapshot, TransparentStatus};

#[derive(Debug, Error)]
pub enum TransparentError {
    #[error("ProxyTap.app must be moved to /Applications before enabling Transparent Proxy")]
    NotInApplications,
    #[error("ProxyTap Network Extension requires approval in System Settings")]
    NeedsApproval,
    #[error("failed to serialize transparent proxy configuration: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("transparent proxy bridge failed: {0}")]
    Bridge(TransparentBridgeError),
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
