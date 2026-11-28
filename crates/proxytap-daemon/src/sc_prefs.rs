use std::collections::BTreeMap;
use std::ffi::c_void;
use std::thread;
use std::time::Duration;

use objc2_core_foundation::{
    CFArray, CFDictionary, CFMutableDictionary, CFNumber, CFRetained, CFString, CFType,
};
use objc2_system_configuration::{
    SCNetworkService, SCNetworkSet, SCPreferences, kSCNetworkProtocolTypeProxies,
};
use proxytap_logger::{LoggerEntry, info, warn};

use crate::SysProxyError;
use crate::mutation::{
    AppliedProxyOwnership, ProxyPatch, ProxyValue, clear_patch, map_matches_ownership,
};

const SC_LOCK_MAX_ATTEMPTS: usize = 5;
const SC_LOCK_RETRY_DELAY: Duration = Duration::from_millis(100);

pub fn apply_patch_to_system(patch: &ProxyPatch) -> Result<usize, SysProxyError> {
    let app_name = CFString::from_str("ProxyTapDaemon");
    let prefs = SCPreferences::new(None, &app_name, None)
        .ok_or_else(|| SysProxyError::SystemConfiguration("无法打开 SCPreferences".to_string()))?;

    let mut locked = false;
    for attempt in 0..SC_LOCK_MAX_ATTEMPTS {
        if prefs.lock(false) {
            locked = true;
            break;
        }
        if attempt + 1 < SC_LOCK_MAX_ATTEMPTS {
            thread::sleep(SC_LOCK_RETRY_DELAY);
        }
    }
    if !locked {
        return Err(SysProxyError::SystemConfiguration(
            "获取 SCPreferences 锁超时（可能正被系统设置占用或缺少 root 权限）".to_string(),
        ));
    }

    let result = apply_while_locked(&prefs, patch, None);
    let _ = prefs.unlock();
    result
}

/// Clears system proxy ONLY on enabled network services whose current configuration still matches
/// `ownership` (the exact proxy settings ProxyTap previously applied). Used for host-crash
/// recovery so we never clobber another proxy tool the user switched to before the crash.
pub fn clear_owned_proxy_from_system(
    ownership: &AppliedProxyOwnership,
) -> Result<usize, SysProxyError> {
    let app_name = CFString::from_str("ProxyTapDaemon");
    let prefs = SCPreferences::new(None, &app_name, None)
        .ok_or_else(|| SysProxyError::SystemConfiguration("无法打开 SCPreferences".to_string()))?;

    let mut locked = false;
    for attempt in 0..SC_LOCK_MAX_ATTEMPTS {
        if prefs.lock(false) {
            locked = true;
            break;
        }
        if attempt + 1 < SC_LOCK_MAX_ATTEMPTS {
            thread::sleep(SC_LOCK_RETRY_DELAY);
        }
    }
    if !locked {
        return Err(SysProxyError::SystemConfiguration(
            "获取 SCPreferences 锁超时（可能正被系统设置占用或缺少 root 权限）".to_string(),
        ));
    }

    let patch = clear_patch();
    let result = apply_while_locked(&prefs, &patch, Some(ownership));
    let _ = prefs.unlock();
    result
}

fn apply_while_locked(
    prefs: &SCPreferences,
    patch: &ProxyPatch,
    ownership_filter: Option<&AppliedProxyOwnership>,
) -> Result<usize, SysProxyError> {
    let current_set = SCNetworkSet::current(prefs).ok_or_else(|| {
        SysProxyError::SystemConfiguration("未找到当前网络位置 (SCNetworkSet)".to_string())
    })?;

    let services = current_set.services().ok_or_else(|| {
        SysProxyError::SystemConfiguration("读取当前网络服务列表失败".to_string())
    })?;

    let mut updated = 0usize;
    let mut failed = 0usize;
    let count = services.count();
    for idx in 0..count {
        let raw_ptr = unsafe { services.value_at_index(idx) };
        if raw_ptr.is_null() {
            continue;
        }
        let service: &SCNetworkService = unsafe { &*(raw_ptr.cast::<SCNetworkService>()) };
        if !service.enabled() {
            continue;
        }
        let Some(protocol) = service.protocol(unsafe { kSCNetworkProtocolTypeProxies }) else {
            continue;
        };

        let existing = protocol.configuration();
        if let Some(ownership) = ownership_filter {
            let current_map = extract_proxy_map(existing.as_deref());
            if !map_matches_ownership(&current_map, ownership) {
                continue;
            }
        }
        let mutable = clone_or_empty_mutable_dict(existing.as_deref());
        apply_patch_to_cf_dict(&mutable, patch);

        let dict_ref: &CFDictionary = mutable.as_opaque();
        let ok = unsafe { protocol.set_configuration(Some(dict_ref)) };
        if !ok {
            failed += 1;
            let entry = LoggerEntry::new().with_entry("service_index", idx);
            warn!(
                entry = entry,
                "skipped network service that rejected proxy configuration"
            );
            continue;
        }
        updated += 1;
    }

    if updated == 0 && failed > 0 {
        return Err(SysProxyError::SystemConfiguration(
            "写入网络服务代理配置失败".to_string(),
        ));
    }

    if updated == 0 && ownership_filter.is_some() {
        info!("crash recovery skipped: no network services still matched ProxyTap settings");
        return Ok(0);
    }

    if !prefs.commit_changes() {
        return Err(SysProxyError::SystemConfiguration(
            "SCPreferencesCommitChanges 失败".to_string(),
        ));
    }
    if !prefs.apply_changes() {
        return Err(SysProxyError::SystemConfiguration(
            "SCPreferencesApplyChanges 失败".to_string(),
        ));
    }
    prefs.synchronize();

    let entry = LoggerEntry::new().with_entry("services_updated", updated);
    info!(entry = entry, "system proxy configuration committed");

    Ok(updated)
}

fn extract_proxy_map(existing: Option<&CFDictionary>) -> BTreeMap<String, ProxyValue> {
    let mut out = BTreeMap::new();
    let Some(dict) = existing else {
        return out;
    };
    let count = dict.count();
    if count <= 0 {
        return out;
    }
    let len = count as usize;
    let mut keys: Vec<*const c_void> = vec![std::ptr::null(); len];
    let mut vals: Vec<*const c_void> = vec![std::ptr::null(); len];
    unsafe {
        dict.keys_and_values(keys.as_mut_ptr(), vals.as_mut_ptr());
        for (k, v) in keys.into_iter().zip(vals) {
            if k.is_null() || v.is_null() {
                continue;
            }
            let cf_k = &*(k.cast::<CFString>());
            let key_str = cf_k.to_string();
            let cf_v = &*(v.cast::<CFType>());
            if let Some(num) = cf_v.downcast_ref::<CFNumber>()
                && let Some(val) = num.as_i32()
            {
                out.insert(key_str, ProxyValue::Int(val));
            } else if let Some(s) = cf_v.downcast_ref::<CFString>() {
                out.insert(key_str, ProxyValue::String(s.to_string()));
            }
        }
    }
    out
}

fn clone_or_empty_mutable_dict(
    existing: Option<&CFDictionary>,
) -> CFRetained<CFMutableDictionary<CFString, CFType>> {
    let mutable = CFMutableDictionary::<CFString, CFType>::empty();
    let Some(dict) = existing else {
        return mutable;
    };
    let count = dict.count();
    if count <= 0 {
        return mutable;
    }
    let len = count as usize;
    let mut keys: Vec<*const c_void> = vec![std::ptr::null(); len];
    let mut vals: Vec<*const c_void> = vec![std::ptr::null(); len];
    unsafe {
        dict.keys_and_values(keys.as_mut_ptr(), vals.as_mut_ptr());
        for (k, v) in keys.into_iter().zip(vals) {
            if !k.is_null() && !v.is_null() {
                let cf_k = &*(k.cast::<CFString>());
                let cf_v = &*(v.cast::<CFType>());
                mutable.set(cf_k, cf_v);
            }
        }
    }
    mutable
}

fn apply_patch_to_cf_dict(dict: &CFMutableDictionary<CFString, CFType>, patch: &ProxyPatch) {
    for key in &patch.remove {
        let cf_key = CFString::from_str(key);
        dict.remove(&cf_key);
    }

    for (key, value) in &patch.set {
        let cf_key = CFString::from_str(key);
        match value {
            ProxyValue::Int(v) => {
                let num = CFNumber::new_i32(*v);
                let cf_val: &CFType = num.as_ref();
                dict.set(&cf_key, cf_val);
            }
            ProxyValue::String(s) => {
                let cf_str = CFString::from_str(s);
                let cf_val: &CFType = cf_str.as_ref();
                dict.set(&cf_key, cf_val);
            }
            ProxyValue::StringArray(items) => {
                let strings: Vec<CFRetained<CFString>> =
                    items.iter().map(|s| CFString::from_str(s)).collect();
                let arr = CFArray::from_retained_objects(&strings);
                let cf_val: &CFType = arr.as_ref();
                dict.set(&cf_key, cf_val);
            }
        }
    }
}
