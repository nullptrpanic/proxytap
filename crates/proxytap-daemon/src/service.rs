use std::time::Duration;

use objc2_foundation::NSString;
use objc2_service_management::{SMAppService, SMAppServiceStatus};
use proxytap_logger::{LoggerEntry, info, warn};

use crate::xpc::send_request;
use crate::{
    DAEMON_PLIST_NAME, DAEMON_VERSION, DaemonErrorCode, DaemonMode, DaemonRequest, DaemonResponse,
    SysProxyError,
};

const DAEMON_RECYCLE_WAIT: Duration = Duration::from_millis(150);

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

    pub fn daemon_version(&self) -> Result<String, SysProxyError> {
        let resp = send_request(&DaemonRequest::Version)?;
        if !resp.ok {
            return Err(SysProxyError::from_response(resp, DaemonErrorCode::Unknown));
        }
        resp.version
            .ok_or_else(|| SysProxyError::xpc(DaemonErrorCode::HelperMissingPayload))
    }

    pub fn apply_global(&self, http_host: &str, http_port: u16) -> Result<(), SysProxyError> {
        apply_global_with_transport(
            http_host,
            http_port,
            DAEMON_VERSION,
            send_request,
            std::thread::sleep,
        )
    }

    pub fn clear(&self) -> Result<(), SysProxyError> {
        let resp = send_request(&DaemonRequest::Clear)?;
        if resp.ok {
            Ok(())
        } else {
            Err(SysProxyError::from_response(
                resp,
                DaemonErrorCode::ClearSystemProxyFailed,
            ))
        }
    }

    pub fn clear_if_approved(&self) -> Result<(), SysProxyError> {
        if self.daemon_status() == DaemonStatus::Enabled {
            self.clear()
        } else {
            Err(SysProxyError::ServiceManagement(
                "System proxy cleanup pending helper approval".into(),
            ))
        }
    }
}

fn apply_global_with_transport<F, S>(
    http_host: &str,
    http_port: u16,
    expected_version: &str,
    mut send: F,
    mut sleep_fn: S,
) -> Result<(), SysProxyError>
where
    F: FnMut(&DaemonRequest) -> Result<DaemonResponse, SysProxyError>,
    S: FnMut(Duration),
{
    let req = DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: http_host.to_string(),
        http_port,
    };
    let resp = send(&req)?;
    if !resp.ok {
        return Err(SysProxyError::from_response(
            resp,
            DaemonErrorCode::ApplyGlobalFailed,
        ));
    }
    if resp.version.as_deref() == Some(expected_version) {
        return Ok(());
    }

    let first_running = resp
        .version
        .as_deref()
        .unwrap_or("<legacy/unknown>")
        .to_string();
    let entry = LoggerEntry::new()
        .with_entry("running", first_running.clone())
        .with_entry("expected", expected_version.to_string());
    warn!(
        entry = entry,
        "system proxy daemon version mismatch; clearing to trigger launchd recycle and retrying once"
    );

    // Sending Clear causes the older daemon to revert owned settings and self-exit cleanly via
    // `run_clear_exit_barrier`, so launchd respawns the updated binary on the next XPC call.
    let _ = send(&DaemonRequest::Clear);
    sleep_fn(DAEMON_RECYCLE_WAIT);

    let retry = send(&req)?;
    if !retry.ok {
        return Err(SysProxyError::from_response(
            retry,
            DaemonErrorCode::ApplyGlobalFailed,
        ));
    }
    if retry.version.as_deref() == Some(expected_version) {
        let entry = LoggerEntry::new()
            .with_entry("previous", first_running)
            .with_entry("current", expected_version.to_string());
        info!(
            entry = entry,
            "system proxy daemon recycled to matching version"
        );
        return Ok(());
    }

    let running = retry.version.as_deref().unwrap_or("<legacy/unknown>");
    // Fail closed so a stale daemon binary does not hold macOS System Proxy settings silently.
    let _ = send(&DaemonRequest::Clear);
    Err(SysProxyError::sys_config_with_detail(
        DaemonErrorCode::DaemonVersionMismatch,
        format!("running={running}, expected={expected_version}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_global_accepts_matching_daemon_version_in_single_roundtrip() {
        let mut calls = Vec::new();
        let mut slept = false;
        let res = apply_global_with_transport(
            "127.0.0.1",
            1087,
            "0.1.0-deadbeef",
            |req| {
                calls.push(req.clone());
                Ok(DaemonResponse::ok_with_version("0.1.0-deadbeef"))
            },
            |_| slept = true,
        );
        assert!(res.is_ok());
        assert_eq!(calls.len(), 1);
        assert!(!slept);
    }

    #[test]
    fn apply_global_recovers_stale_daemon_via_clear_and_retry() {
        let mut calls = Vec::new();
        let mut sleeps = Vec::new();
        let mut apply_count = 0usize;
        let res = apply_global_with_transport(
            "127.0.0.1",
            1087,
            "0.1.0-newbuild",
            |req| {
                calls.push(req.clone());
                match req {
                    DaemonRequest::Apply { .. } => {
                        apply_count += 1;
                        if apply_count == 1 {
                            // Simulates legacy pre-handshake daemon returning version: None.
                            Ok(DaemonResponse::ok())
                        } else {
                            Ok(DaemonResponse::ok_with_version("0.1.0-newbuild"))
                        }
                    }
                    DaemonRequest::Clear => Ok(DaemonResponse::ok()),
                    DaemonRequest::Version => unreachable!(),
                }
            },
            |d| sleeps.push(d),
        );
        assert!(res.is_ok());
        assert_eq!(calls.len(), 3);
        assert!(matches!(calls[0], DaemonRequest::Apply { .. }));
        assert_eq!(calls[1], DaemonRequest::Clear);
        assert!(matches!(calls[2], DaemonRequest::Apply { .. }));
        assert_eq!(sleeps, vec![DAEMON_RECYCLE_WAIT]);
    }

    #[test]
    fn apply_global_fails_closed_when_daemon_version_mismatch_persists() {
        let mut calls = Vec::new();
        let res = apply_global_with_transport(
            "127.0.0.1",
            1087,
            "0.1.0-newbuild",
            |req| {
                calls.push(req.clone());
                match req {
                    DaemonRequest::Apply { .. } => {
                        Ok(DaemonResponse::ok_with_version("0.1.0-oldbuild"))
                    }
                    DaemonRequest::Clear => Ok(DaemonResponse::ok()),
                    DaemonRequest::Version => unreachable!(),
                }
            },
            |_| {},
        );
        match res {
            Err(SysProxyError::SystemConfiguration {
                code: DaemonErrorCode::DaemonVersionMismatch,
                detail,
            }) => {
                let d = detail.expect("mismatch detail");
                assert!(d.contains("running=0.1.0-oldbuild"));
                assert!(d.contains("expected=0.1.0-newbuild"));
            }
            other => panic!("expected DaemonVersionMismatch, got {other:?}"),
        }
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[1], DaemonRequest::Clear);
        assert_eq!(calls[3], DaemonRequest::Clear);
    }
}
