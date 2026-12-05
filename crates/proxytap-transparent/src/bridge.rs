use std::ffi::{CStr, CString, c_char};
use std::ptr;

use crate::backend::TransparentError;
use crate::model::{TransparentBridgeError, TransparentBridgeErrorCode, TransparentStatus};

pub const STATUS_OK: i32 = 0;
pub const STATUS_NOT_IN_APPLICATIONS: i32 = 1;
pub const STATUS_NOT_INSTALLED: i32 = 2;
pub const STATUS_NEEDS_APPROVAL: i32 = 3;
pub const STATUS_STOPPED: i32 = 4;
pub const STATUS_STARTING: i32 = 5;
pub const STATUS_RUNNING: i32 = 6;

pub const ERR_UNKNOWN: i32 = -1;
pub const ERR_ACTIVATE_TIMEOUT: i32 = -2;
pub const ERR_ACTIVATE_FAILED: i32 = -3;
pub const ERR_LOAD_CONFIG_TIMEOUT: i32 = -4;
pub const ERR_LOAD_CONFIG_FAILED: i32 = -5;
pub const ERR_PERMISSION_DENIED: i32 = -6;
pub const ERR_SAVE_PREFS_TIMEOUT: i32 = -7;
pub const ERR_SAVE_PREFS_FAILED: i32 = -8;
pub const ERR_RELOAD_PREFS_TIMEOUT: i32 = -9;
pub const ERR_RELOAD_PREFS_FAILED: i32 = -10;
pub const ERR_SYNC_TIMEOUT: i32 = -11;
pub const ERR_SYNC_NO_ACK: i32 = -12;
pub const ERR_SYNC_INVALID_RESPONSE: i32 = -13;
pub const ERR_SYNC_REJECTED: i32 = -14;
pub const ERR_SYNC_FAILED: i32 = -15;
pub const ERR_EMPTY_CONFIG: i32 = -16;
pub const ERR_INVALID_UTF8: i32 = -17;
pub const ERR_START_TUNNEL_FAILED: i32 = -18;
pub const ERR_TUNNEL_DISCONNECTED: i32 = -19;
pub const ERR_STOP_UNHEALTHY_TIMEOUT: i32 = -20;
pub const ERR_WAIT_DISCONNECT_TIMEOUT: i32 = -21;
pub const ERR_NOT_CONFIGURED: i32 = -22;
pub const ERR_NOT_CONNECTED: i32 = -23;
pub const ERR_STOP_TIMEOUT: i32 = -24;
pub const ERR_EXTENSION_VERSION_MISMATCH: i32 = -25;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proxytap_transparent_status(out_error: *mut *mut c_char) -> i32;
    fn proxytap_transparent_install(out_error: *mut *mut c_char) -> i32;
    fn proxytap_transparent_start(config_json: *const c_char, out_error: *mut *mut c_char) -> i32;
    fn proxytap_transparent_sync(config_json: *const c_char, out_error: *mut *mut c_char) -> i32;
    fn proxytap_transparent_stop(out_error: *mut *mut c_char) -> i32;
    fn proxytap_open_network_extension_settings();
    fn proxytap_free_c_string(ptr: *mut c_char);
}

fn decode_error_code(code: i32) -> TransparentBridgeErrorCode {
    match code {
        ERR_ACTIVATE_TIMEOUT => TransparentBridgeErrorCode::ActivateTimeout,
        ERR_ACTIVATE_FAILED => TransparentBridgeErrorCode::ActivateFailed,
        ERR_LOAD_CONFIG_TIMEOUT => TransparentBridgeErrorCode::LoadConfigTimeout,
        ERR_LOAD_CONFIG_FAILED => TransparentBridgeErrorCode::LoadConfigFailed,
        ERR_PERMISSION_DENIED => TransparentBridgeErrorCode::PermissionDenied,
        ERR_SAVE_PREFS_TIMEOUT => TransparentBridgeErrorCode::SavePrefsTimeout,
        ERR_SAVE_PREFS_FAILED => TransparentBridgeErrorCode::SavePrefsFailed,
        ERR_RELOAD_PREFS_TIMEOUT => TransparentBridgeErrorCode::ReloadPrefsTimeout,
        ERR_RELOAD_PREFS_FAILED => TransparentBridgeErrorCode::ReloadPrefsFailed,
        ERR_SYNC_TIMEOUT => TransparentBridgeErrorCode::SyncTimeout,
        ERR_SYNC_NO_ACK => TransparentBridgeErrorCode::SyncNoAck,
        ERR_SYNC_INVALID_RESPONSE => TransparentBridgeErrorCode::SyncInvalidResponse,
        ERR_SYNC_REJECTED => TransparentBridgeErrorCode::SyncRejected,
        ERR_SYNC_FAILED => TransparentBridgeErrorCode::SyncFailed,
        ERR_EMPTY_CONFIG => TransparentBridgeErrorCode::EmptyConfig,
        ERR_INVALID_UTF8 => TransparentBridgeErrorCode::InvalidUtf8,
        ERR_START_TUNNEL_FAILED => TransparentBridgeErrorCode::StartTunnelFailed,
        ERR_TUNNEL_DISCONNECTED => TransparentBridgeErrorCode::TunnelDisconnected,
        ERR_STOP_UNHEALTHY_TIMEOUT => TransparentBridgeErrorCode::StopUnhealthyTimeout,
        ERR_WAIT_DISCONNECT_TIMEOUT => TransparentBridgeErrorCode::WaitDisconnectTimeout,
        ERR_NOT_CONFIGURED => TransparentBridgeErrorCode::NotConfigured,
        ERR_NOT_CONNECTED => TransparentBridgeErrorCode::NotConnected,
        ERR_STOP_TIMEOUT => TransparentBridgeErrorCode::StopTimeout,
        ERR_EXTENSION_VERSION_MISMATCH => TransparentBridgeErrorCode::ExtensionVersionMismatch,
        _ => TransparentBridgeErrorCode::Unknown,
    }
}

#[cfg(target_os = "macos")]
unsafe fn take_error(code: i32, err_ptr: *mut c_char) -> TransparentBridgeError {
    let err_code = decode_error_code(code);
    if err_ptr.is_null() {
        return TransparentBridgeError::new(err_code);
    }
    let detail = unsafe { CStr::from_ptr(err_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { proxytap_free_c_string(err_ptr) };
    TransparentBridgeError::with_detail(err_code, detail)
}

#[cfg(target_os = "macos")]
fn decode_status(code: i32, err_ptr: *mut c_char) -> TransparentStatus {
    match code {
        STATUS_NOT_IN_APPLICATIONS => {
            if !err_ptr.is_null() {
                unsafe { proxytap_free_c_string(err_ptr) };
            }
            TransparentStatus::NotInApplications
        }
        STATUS_NOT_INSTALLED => {
            if !err_ptr.is_null() {
                unsafe { proxytap_free_c_string(err_ptr) };
            }
            TransparentStatus::NotInstalled
        }
        STATUS_NEEDS_APPROVAL => {
            if !err_ptr.is_null() {
                unsafe { proxytap_free_c_string(err_ptr) };
            }
            TransparentStatus::NeedsApproval
        }
        STATUS_STOPPED => {
            if !err_ptr.is_null() {
                unsafe { proxytap_free_c_string(err_ptr) };
            }
            TransparentStatus::Stopped
        }
        STATUS_STARTING => {
            if !err_ptr.is_null() {
                unsafe { proxytap_free_c_string(err_ptr) };
            }
            TransparentStatus::Starting
        }
        STATUS_RUNNING => {
            if !err_ptr.is_null() {
                unsafe { proxytap_free_c_string(err_ptr) };
            }
            TransparentStatus::Running
        }
        _ => TransparentStatus::Error(unsafe { take_error(code, err_ptr) }),
    }
}

pub fn status() -> TransparentStatus {
    #[cfg(target_os = "macos")]
    unsafe {
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let code = proxytap_transparent_status(&mut err_ptr);
        decode_status(code, err_ptr)
    }
    #[cfg(not(target_os = "macos"))]
    {
        TransparentStatus::Stopped
    }
}

pub fn install_extension() -> Result<TransparentStatus, TransparentError> {
    #[cfg(target_os = "macos")]
    unsafe {
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let code = proxytap_transparent_install(&mut err_ptr);
        match code {
            STATUS_OK | STATUS_STOPPED => {
                if !err_ptr.is_null() {
                    proxytap_free_c_string(err_ptr);
                }
                Ok(TransparentStatus::Stopped)
            }
            STATUS_NOT_IN_APPLICATIONS => {
                if !err_ptr.is_null() {
                    proxytap_free_c_string(err_ptr);
                }
                Err(TransparentError::NotInApplications)
            }
            STATUS_NEEDS_APPROVAL => {
                if !err_ptr.is_null() {
                    proxytap_free_c_string(err_ptr);
                }
                Ok(TransparentStatus::NeedsApproval)
            }
            _ => Err(TransparentError::Bridge(take_error(code, err_ptr))),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(TransparentStatus::Stopped)
    }
}

pub fn start(config_json: &str) -> Result<TransparentStatus, TransparentError> {
    #[cfg(target_os = "macos")]
    {
        let c_json = CString::new(config_json).map_err(|_| {
            TransparentError::Bridge(TransparentBridgeError::new(
                TransparentBridgeErrorCode::NulByte,
            ))
        })?;
        unsafe {
            let mut err_ptr: *mut c_char = ptr::null_mut();
            let code = proxytap_transparent_start(c_json.as_ptr(), &mut err_ptr);
            match code {
                STATUS_RUNNING => {
                    if !err_ptr.is_null() {
                        proxytap_free_c_string(err_ptr);
                    }
                    Ok(TransparentStatus::Running)
                }
                STATUS_STARTING => {
                    if !err_ptr.is_null() {
                        proxytap_free_c_string(err_ptr);
                    }
                    Ok(TransparentStatus::Starting)
                }
                STATUS_NEEDS_APPROVAL => {
                    if !err_ptr.is_null() {
                        proxytap_free_c_string(err_ptr);
                    }
                    Ok(TransparentStatus::NeedsApproval)
                }
                STATUS_NOT_IN_APPLICATIONS => {
                    if !err_ptr.is_null() {
                        proxytap_free_c_string(err_ptr);
                    }
                    Err(TransparentError::NotInApplications)
                }
                _ => Err(TransparentError::Bridge(take_error(code, err_ptr))),
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = config_json;
        Ok(TransparentStatus::Running)
    }
}

pub fn sync_config(config_json: &str) -> Result<(), TransparentError> {
    #[cfg(target_os = "macos")]
    {
        let c_json = CString::new(config_json).map_err(|_| {
            TransparentError::Bridge(TransparentBridgeError::new(
                TransparentBridgeErrorCode::NulByte,
            ))
        })?;
        unsafe {
            let mut err_ptr: *mut c_char = ptr::null_mut();
            let code = proxytap_transparent_sync(c_json.as_ptr(), &mut err_ptr);
            if code == STATUS_OK {
                if !err_ptr.is_null() {
                    proxytap_free_c_string(err_ptr);
                }
                Ok(())
            } else {
                Err(TransparentError::Bridge(take_error(code, err_ptr)))
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = config_json;
        Ok(())
    }
}

pub fn stop() -> Result<(), TransparentError> {
    #[cfg(target_os = "macos")]
    unsafe {
        let mut err_ptr: *mut c_char = ptr::null_mut();
        let code = proxytap_transparent_stop(&mut err_ptr);
        if code == STATUS_OK {
            if !err_ptr.is_null() {
                proxytap_free_c_string(err_ptr);
            }
            Ok(())
        } else {
            Err(TransparentError::Bridge(take_error(code, err_ptr)))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(())
    }
}

pub fn open_extension_settings() {
    #[cfg(target_os = "macos")]
    unsafe {
        proxytap_open_network_extension_settings();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    use super::*;

    #[test]
    fn objc_header_constants_match_rust_bridge_codes_exactly() {
        let header_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("objc/TransparentBridge.h");
        let header = fs::read_to_string(&header_path).expect("read TransparentBridge.h");
        let mut parsed = BTreeMap::new();
        for line in header.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("#define ") {
                let mut parts = rest.split_whitespace();
                if let (Some(name), Some(val_raw)) = (parts.next(), parts.next())
                    && (name.starts_with("PT_STATUS_") || name.starts_with("PT_ERR_"))
                {
                    let val: i32 = val_raw
                        .trim_matches(['(', ')'])
                        .parse()
                        .unwrap_or_else(|e| panic!("invalid value for {name}: {val_raw} ({e})"));
                    parsed.insert(name.to_string(), val);
                }
            }
        }

        let expected: &[(&str, i32)] = &[
            ("PT_STATUS_OK", STATUS_OK),
            ("PT_STATUS_NOT_IN_APPLICATIONS", STATUS_NOT_IN_APPLICATIONS),
            ("PT_STATUS_NOT_INSTALLED", STATUS_NOT_INSTALLED),
            ("PT_STATUS_NEEDS_APPROVAL", STATUS_NEEDS_APPROVAL),
            ("PT_STATUS_STOPPED", STATUS_STOPPED),
            ("PT_STATUS_STARTING", STATUS_STARTING),
            ("PT_STATUS_RUNNING", STATUS_RUNNING),
            ("PT_ERR_UNKNOWN", ERR_UNKNOWN),
            ("PT_ERR_ACTIVATE_TIMEOUT", ERR_ACTIVATE_TIMEOUT),
            ("PT_ERR_ACTIVATE_FAILED", ERR_ACTIVATE_FAILED),
            ("PT_ERR_LOAD_CONFIG_TIMEOUT", ERR_LOAD_CONFIG_TIMEOUT),
            ("PT_ERR_LOAD_CONFIG_FAILED", ERR_LOAD_CONFIG_FAILED),
            ("PT_ERR_PERMISSION_DENIED", ERR_PERMISSION_DENIED),
            ("PT_ERR_SAVE_PREFS_TIMEOUT", ERR_SAVE_PREFS_TIMEOUT),
            ("PT_ERR_SAVE_PREFS_FAILED", ERR_SAVE_PREFS_FAILED),
            ("PT_ERR_RELOAD_PREFS_TIMEOUT", ERR_RELOAD_PREFS_TIMEOUT),
            ("PT_ERR_RELOAD_PREFS_FAILED", ERR_RELOAD_PREFS_FAILED),
            ("PT_ERR_SYNC_TIMEOUT", ERR_SYNC_TIMEOUT),
            ("PT_ERR_SYNC_NO_ACK", ERR_SYNC_NO_ACK),
            ("PT_ERR_SYNC_INVALID_RESPONSE", ERR_SYNC_INVALID_RESPONSE),
            ("PT_ERR_SYNC_REJECTED", ERR_SYNC_REJECTED),
            ("PT_ERR_SYNC_FAILED", ERR_SYNC_FAILED),
            ("PT_ERR_EMPTY_CONFIG", ERR_EMPTY_CONFIG),
            ("PT_ERR_INVALID_UTF8", ERR_INVALID_UTF8),
            ("PT_ERR_START_TUNNEL_FAILED", ERR_START_TUNNEL_FAILED),
            ("PT_ERR_TUNNEL_DISCONNECTED", ERR_TUNNEL_DISCONNECTED),
            ("PT_ERR_STOP_UNHEALTHY_TIMEOUT", ERR_STOP_UNHEALTHY_TIMEOUT),
            (
                "PT_ERR_WAIT_DISCONNECT_TIMEOUT",
                ERR_WAIT_DISCONNECT_TIMEOUT,
            ),
            ("PT_ERR_NOT_CONFIGURED", ERR_NOT_CONFIGURED),
            ("PT_ERR_NOT_CONNECTED", ERR_NOT_CONNECTED),
            ("PT_ERR_STOP_TIMEOUT", ERR_STOP_TIMEOUT),
            (
                "PT_ERR_EXTENSION_VERSION_MISMATCH",
                ERR_EXTENSION_VERSION_MISMATCH,
            ),
        ];

        assert_eq!(parsed.len(), expected.len(), "header define count mismatch");
        for &(name, val) in expected {
            assert_eq!(
                parsed.get(name).copied(),
                Some(val),
                "header constant {name} diverged from Rust bridge.rs"
            );
            if val < 0 && val != ERR_UNKNOWN {
                assert_ne!(
                    decode_error_code(val),
                    TransparentBridgeErrorCode::Unknown,
                    "{name} ({val}) must map to a dedicated TransparentBridgeErrorCode"
                );
            }
        }
    }
}
