use objc2_foundation::NSString;
use objc2_service_management::{SMAppService, SMAppServiceStatus};
use proxytap_logger::{LoggerEntry, info, warn};

use crate::xpc::send_request;
use crate::{DAEMON_PLIST_NAME, DaemonMode, DaemonRequest, SysProxyError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStatus {
    NotRegistered,
    Enabled,
    RequiresApproval,
    NotFound,
}

impl From<SMAppServiceStatus> for DaemonStatus {
    fn from(status: SMAppServiceStatus) -> Self {
        match status {
            SMAppServiceStatus::NotRegistered => Self::NotRegistered,
            SMAppServiceStatus::Enabled => Self::Enabled,
            SMAppServiceStatus::RequiresApproval => Self::RequiresApproval,
            _ => Self::NotFound,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct SysProxyClient;

impl SysProxyClient {
    pub fn new() -> Self {
        Self
    }

    pub fn daemon_status(&self) -> DaemonStatus {
        unsafe {
            let plist = NSString::from_str(DAEMON_PLIST_NAME);
            let svc = SMAppService::daemonServiceWithPlistName(&plist);
            DaemonStatus::from(svc.status())
        }
    }

    pub fn register_daemon(&self) -> Result<DaemonStatus, SysProxyError> {
        unsafe {
            let plist = NSString::from_str(DAEMON_PLIST_NAME);
            let svc = SMAppService::daemonServiceWithPlistName(&plist);
            let status_before = DaemonStatus::from(svc.status());
            if status_before == DaemonStatus::Enabled {
                return Ok(DaemonStatus::Enabled);
            }
            if let Err(err) = svc.registerAndReturnError() {
                let current = DaemonStatus::from(svc.status());
                if current == DaemonStatus::RequiresApproval {
                    warn!("daemon registered and awaiting user approval in System Settings");
                    return Ok(DaemonStatus::RequiresApproval);
                }
                return Err(SysProxyError::ServiceManagement(
                    err.localizedDescription().to_string(),
                ));
            }
            let status_after = DaemonStatus::from(svc.status());
            let entry = LoggerEntry::new().with_entry("status", format!("{status_after:?}"));
            info!(entry = entry, "daemon service registered");
            Ok(status_after)
        }
    }

    pub fn open_login_items_settings(&self) {
        unsafe {
            SMAppService::openSystemSettingsLoginItems();
        }
    }

    pub fn is_login_item_enabled(&self) -> bool {
        unsafe {
            let svc = SMAppService::mainAppService();
            svc.status() == SMAppServiceStatus::Enabled
        }
    }

    pub fn set_login_item(&self, enabled: bool) -> Result<(), SysProxyError> {
        unsafe {
            let svc = SMAppService::mainAppService();
            let res = if enabled {
                svc.registerAndReturnError()
            } else {
                svc.unregisterAndReturnError()
            };
            res.map_err(|err| {
                SysProxyError::ServiceManagement(err.localizedDescription().to_string())
            })
        }
    }

    pub fn apply_pac(&self, pac_url: &str) -> Result<(), SysProxyError> {
        let req = DaemonRequest::Apply {
            mode: DaemonMode::Pac,
            pac_url: Some(pac_url.to_string()),
            http_host: "127.0.0.1".to_string(),
            http_port: 0,
        };
        let resp = send_request(&req)?;
        if resp.ok {
            Ok(())
        } else {
            Err(SysProxyError::SystemConfiguration(
                resp.error.unwrap_or_else(|| "应用 PAC 失败".to_string()),
            ))
        }
    }

    pub fn apply_global(&self, http_host: &str, http_port: u16) -> Result<(), SysProxyError> {
        let req = DaemonRequest::Apply {
            mode: DaemonMode::Global,
            pac_url: None,
            http_host: http_host.to_string(),
            http_port,
        };
        let resp = send_request(&req)?;
        if resp.ok {
            Ok(())
        } else {
            Err(SysProxyError::SystemConfiguration(
                resp.error.unwrap_or_else(|| "应用全局代理失败".to_string()),
            ))
        }
    }

    pub fn clear(&self) -> Result<(), SysProxyError> {
        let resp = send_request(&DaemonRequest::Clear)?;
        if resp.ok {
            Ok(())
        } else {
            Err(SysProxyError::SystemConfiguration(
                resp.error.unwrap_or_else(|| "清除系统代理失败".to_string()),
            ))
        }
    }

    pub fn clear_if_approved(&self) -> Result<(), SysProxyError> {
        if self.daemon_status() == DaemonStatus::Enabled {
            self.clear()
        } else {
            Ok(())
        }
    }
}
