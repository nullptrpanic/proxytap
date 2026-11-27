use std::ffi::{CStr, CString, c_char};
use std::ptr;

use crate::backend::TransparentError;
use crate::model::TransparentStatus;

const STATUS_OK: i32 = 0;
const STATUS_NOT_IN_APPLICATIONS: i32 = 1;
const STATUS_NOT_INSTALLED: i32 = 2;
const STATUS_NEEDS_APPROVAL: i32 = 3;
const STATUS_STOPPED: i32 = 4;
const STATUS_STARTING: i32 = 5;
const STATUS_RUNNING: i32 = 6;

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

#[cfg(target_os = "macos")]
unsafe fn take_error(err_ptr: *mut c_char) -> String {
    if err_ptr.is_null() {
        return "未知系统错误".to_string();
    }
    let msg = unsafe { CStr::from_ptr(err_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { proxytap_free_c_string(err_ptr) };
    msg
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
        _ => TransparentStatus::Error(unsafe { take_error(err_ptr) }),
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
            _ => Err(TransparentError::Bridge(take_error(err_ptr))),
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
        let c_json = CString::new(config_json)
            .map_err(|_| TransparentError::Bridge("配置 JSON 包含非法空字节".to_string()))?;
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
                _ => Err(TransparentError::Bridge(take_error(err_ptr))),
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
        let c_json = CString::new(config_json)
            .map_err(|_| TransparentError::Bridge("配置 JSON 包含非法空字节".to_string()))?;
        unsafe {
            let mut err_ptr: *mut c_char = ptr::null_mut();
            let code = proxytap_transparent_sync(c_json.as_ptr(), &mut err_ptr);
            if code == STATUS_OK {
                if !err_ptr.is_null() {
                    proxytap_free_c_string(err_ptr);
                }
                Ok(())
            } else {
                Err(TransparentError::Bridge(take_error(err_ptr)))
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
            Err(TransparentError::Bridge(take_error(err_ptr)))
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
