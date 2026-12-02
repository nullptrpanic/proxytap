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

use super::ScWriteOutcome;
use crate::mutation::{ProxyPatch, ProxyValue};
use crate::{DaemonErrorCode, SysProxyError};

const SC_LOCK_MAX_ATTEMPTS: usize = 5;
const SC_LOCK_RETRY_DELAY: Duration = Duration::from_millis(100);

pub(super) fn run_with_locked_prefs<F>(f: F) -> (ScWriteOutcome, Result<usize, SysProxyError>)
where
    F: FnOnce(
        &SCPreferences,
    ) -> Result<(ScWriteOutcome, Result<usize, SysProxyError>), SysProxyError>,
{
    let app_name = CFString::from_str("ProxyTapDaemon");
    let Some(prefs) = SCPreferences::new(None, &app_name, None) else {
        return (
            ScWriteOutcome::default(),
            Err(SysProxyError::sys_config(
                DaemonErrorCode::OpenScPrefsFailed,
            )),
        );
    };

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
        return (
            ScWriteOutcome::default(),
            Err(SysProxyError::sys_config(
                DaemonErrorCode::ScPrefsLockTimeout,
            )),
        );
    }

    let result = match f(&prefs) {
        Ok(res) => res,
        Err(err) => (ScWriteOutcome::default(), Err(err)),
    };
    let _ = prefs.unlock();
    result
}

pub(super) trait ScSession {
    fn service_count(&self) -> usize;
    fn service_snapshot(&self, idx: usize) -> Option<(String, BTreeMap<String, ProxyValue>)>;
    fn set_service_patch(&mut self, idx: usize, patch: &ProxyPatch) -> bool;
    fn commit_changes(&mut self) -> bool;
    fn apply_changes(&mut self) -> bool;
    fn synchronize(&mut self);
}

pub(super) struct RealScSession<'a> {
    prefs: &'a SCPreferences,
    services: CFRetained<CFArray>,
    include_disabled: bool,
}

impl<'a> RealScSession<'a> {
    /// Apply targets enabled services in the current Network Location (`SCNetworkSet`).
    pub(super) fn new_for_apply(prefs: &'a SCPreferences) -> Result<Self, SysProxyError> {
        let current_set = SCNetworkSet::current(prefs)
            .ok_or_else(|| SysProxyError::sys_config(DaemonErrorCode::NoNetworkSet))?;
        let services = current_set
            .services()
            .ok_or_else(|| SysProxyError::sys_config(DaemonErrorCode::ReadActiveServicesFailed))?;
        Ok(Self {
            prefs,
            services,
            include_disabled: false,
        })
    }

    /// Clear enumerates ALL `SCNetworkService` entries in `SCPreferences` — across every
    /// Network Location and including disabled interfaces — so switching locations or toggling
    /// a NIC off never strands ProxyTap proxy settings behind.
    pub(super) fn new_for_clear(prefs: &'a SCPreferences) -> Result<Self, SysProxyError> {
        let services = SCNetworkService::all(prefs)
            .ok_or_else(|| SysProxyError::sys_config(DaemonErrorCode::ReadAllServicesFailed))?;
        Ok(Self {
            prefs,
            services,
            include_disabled: true,
        })
    }

    fn target_service_at(&self, idx: usize) -> Option<&SCNetworkService> {
        let raw_ptr = unsafe { self.services.value_at_index(idx as isize) };
        if raw_ptr.is_null() {
            return None;
        }
        let service: &SCNetworkService = unsafe { &*(raw_ptr.cast::<SCNetworkService>()) };
        (self.include_disabled || service.enabled()).then_some(service)
    }
}

impl ScSession for RealScSession<'_> {
    fn service_count(&self) -> usize {
        self.services.count().max(0) as usize
    }

    fn service_snapshot(&self, idx: usize) -> Option<(String, BTreeMap<String, ProxyValue>)> {
        let service = self.target_service_at(idx)?;
        let protocol = service.protocol(unsafe { kSCNetworkProtocolTypeProxies })?;
        let existing = protocol.configuration();
        let current_map = extract_proxy_map(existing.as_deref());
        let service_key = service
            .service_id()
            .map(|id| id.to_string())
            .unwrap_or_else(|| format!("svc-{idx}"));
        Some((service_key, current_map))
    }

    fn set_service_patch(&mut self, idx: usize, patch: &ProxyPatch) -> bool {
        let Some(service) = self.target_service_at(idx) else {
            return false;
        };
        let Some(protocol) = service.protocol(unsafe { kSCNetworkProtocolTypeProxies }) else {
            return false;
        };
        let existing = protocol.configuration();
        let mutable = clone_or_empty_mutable_dict(existing.as_deref());
        apply_patch_to_cf_dict(&mutable, patch);
        let dict_ref: &CFDictionary = mutable.as_opaque();
        unsafe { protocol.set_configuration(Some(dict_ref)) }
    }

    fn commit_changes(&mut self) -> bool {
        self.prefs.commit_changes()
    }

    fn apply_changes(&mut self) -> bool {
        self.prefs.apply_changes()
    }

    fn synchronize(&mut self) {
        self.prefs.synchronize();
    }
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
            } else if let Some(arr) = cf_v.downcast_ref::<CFArray>() {
                let arr_count = arr.count();
                let mut items = Vec::with_capacity(arr_count.max(0) as usize);
                for idx in 0..arr_count {
                    let elem_ptr = arr.value_at_index(idx);
                    if elem_ptr.is_null() {
                        continue;
                    }
                    let cf_elem = &*(elem_ptr.cast::<CFType>());
                    if let Some(s) = cf_elem.downcast_ref::<CFString>() {
                        items.push(s.to_string());
                    }
                }
                out.insert(key_str, ProxyValue::StringArray(items));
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
