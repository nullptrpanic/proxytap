use std::collections::BTreeMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};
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
    AppliedProxyOwnership, ExceptionsBackup, ExceptionsBackupCommit, ProxyPatch, ProxyValue,
    build_owned_clear_patch_for_any,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScWriteOutcome {
    pub updated: usize,
    pub failed: usize,
    pub committed: bool,
    pub applied: bool,
}

impl ScWriteOutcome {
    /// Returns `true` when at least one network service change was durably committed to
    /// `SCPreferences`, even if `apply_changes()` or another service failed.
    pub fn has_side_effects(&self) -> bool {
        self.committed && self.updated > 0
    }

    /// Returns `true` only when no service failed and `SCPreferencesApplyChanges` succeeded.
    pub fn fully_succeeded(&self) -> bool {
        self.failed == 0 && self.applied
    }
}

#[derive(Debug, Default)]
struct ScPersistenceState {
    backup: ExceptionsBackup,
    /// Set when `SCPreferencesCommitChanges` succeeded but `SCPreferencesApplyChanges` failed,
    /// so a subsequent retry flushes `apply_changes()` even when persisted prefs already match.
    pending_apply: bool,
    deferred_backup_clears: Vec<ExceptionsBackupCommit>,
}

static SC_PERSISTENCE_STATE: OnceLock<Mutex<ScPersistenceState>> = OnceLock::new();

fn persistence_state() -> &'static Mutex<ScPersistenceState> {
    SC_PERSISTENCE_STATE.get_or_init(|| Mutex::new(ScPersistenceState::default()))
}

pub fn has_pending_apply() -> bool {
    persistence_state()
        .lock()
        .map(|s| s.pending_apply)
        .unwrap_or(false)
}

const SC_LOCK_MAX_ATTEMPTS: usize = 5;
const SC_LOCK_RETRY_DELAY: Duration = Duration::from_millis(100);

pub fn apply_patch_to_system(patch: &ProxyPatch) -> Result<usize, SysProxyError> {
    apply_patch_to_system_with_outcome(patch).1
}

pub fn apply_patch_to_system_with_outcome(
    patch: &ProxyPatch,
) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
    let (outcome, _, res) = apply_patch_to_system_with_services(patch);
    (outcome, res)
}

pub fn apply_patch_to_system_with_services(
    patch: &ProxyPatch,
) -> (ScWriteOutcome, Vec<String>, Result<usize, SysProxyError>) {
    let mut updated_services = Vec::new();
    let (outcome, res) = run_with_locked_prefs(|prefs| {
        let mut session = RealScSession::new(prefs)?;
        let mut state = persistence_state()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Ok(execute_sc_operation_tracking_services(
            &mut session,
            Some(patch),
            None,
            &mut state,
            Some(&mut updated_services),
        ))
    });
    if !outcome.committed {
        updated_services.clear();
    }
    (outcome, updated_services, res)
}

/// Clears system proxy ONLY on enabled network services whose current configuration still matches
/// `ownership` (the exact proxy settings ProxyTap previously applied), clearing each protocol
/// (HTTP, HTTPS, PAC) independently so we never clobber another proxy tool.
pub fn clear_owned_proxy_from_system(
    ownership: &AppliedProxyOwnership,
) -> Result<usize, SysProxyError> {
    clear_owned_proxies_from_system_with_outcome(std::slice::from_ref(ownership)).1
}

/// Clears system proxy ONLY on enabled network services matching any of `owners`, and flushes any
/// pending `SCPreferencesApplyChanges` left over from a prior committed-but-unapplied write.
pub fn clear_owned_proxies_from_system_with_outcome(
    owners: &[AppliedProxyOwnership],
) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
    if owners.is_empty() && !has_pending_apply() {
        return (
            ScWriteOutcome {
                updated: 0,
                failed: 0,
                committed: false,
                applied: true,
            },
            Ok(0),
        );
    }
    run_with_locked_prefs(|prefs| {
        let mut session = RealScSession::new(prefs)?;
        let mut state = persistence_state()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Ok(execute_sc_operation(
            &mut session,
            None,
            Some(owners),
            &mut state,
        ))
    })
}

fn run_with_locked_prefs<F>(f: F) -> (ScWriteOutcome, Result<usize, SysProxyError>)
where
    F: FnOnce(
        &SCPreferences,
    ) -> Result<(ScWriteOutcome, Result<usize, SysProxyError>), SysProxyError>,
{
    let app_name = CFString::from_str("ProxyTapDaemon");
    let Some(prefs) = SCPreferences::new(None, &app_name, None) else {
        return (
            ScWriteOutcome::default(),
            Err(SysProxyError::SystemConfiguration(
                "无法打开 SCPreferences".to_string(),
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
            Err(SysProxyError::SystemConfiguration(
                "获取 SCPreferences 锁超时（可能正被系统设置占用或缺少 root 权限）".to_string(),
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

trait ScSession {
    fn service_count(&self) -> usize;
    fn service_snapshot(&self, idx: usize) -> Option<(String, BTreeMap<String, ProxyValue>)>;
    fn set_service_patch(&mut self, idx: usize, patch: &ProxyPatch) -> bool;
    fn commit_changes(&mut self) -> bool;
    fn apply_changes(&mut self) -> bool;
    fn synchronize(&mut self);
}

struct RealScSession<'a> {
    prefs: &'a SCPreferences,
    services: CFRetained<CFArray>,
}

impl<'a> RealScSession<'a> {
    fn new(prefs: &'a SCPreferences) -> Result<Self, SysProxyError> {
        let current_set = SCNetworkSet::current(prefs).ok_or_else(|| {
            SysProxyError::SystemConfiguration("未找到当前网络位置 (SCNetworkSet)".to_string())
        })?;
        let services = current_set.services().ok_or_else(|| {
            SysProxyError::SystemConfiguration("读取当前网络服务列表失败".to_string())
        })?;
        Ok(Self { prefs, services })
    }

    fn enabled_service_at(&self, idx: usize) -> Option<&SCNetworkService> {
        let raw_ptr = unsafe { self.services.value_at_index(idx as isize) };
        if raw_ptr.is_null() {
            return None;
        }
        let service: &SCNetworkService = unsafe { &*(raw_ptr.cast::<SCNetworkService>()) };
        service.enabled().then_some(service)
    }
}

impl ScSession for RealScSession<'_> {
    fn service_count(&self) -> usize {
        self.services.count().max(0) as usize
    }

    fn service_snapshot(&self, idx: usize) -> Option<(String, BTreeMap<String, ProxyValue>)> {
        let service = self.enabled_service_at(idx)?;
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
        let Some(service) = self.enabled_service_at(idx) else {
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

fn execute_sc_operation<S: ScSession>(
    session: &mut S,
    base_patch: Option<&ProxyPatch>,
    ownership_filter: Option<&[AppliedProxyOwnership]>,
    state: &mut ScPersistenceState,
) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
    execute_sc_operation_tracking_services(session, base_patch, ownership_filter, state, None)
}

fn execute_sc_operation_tracking_services<S: ScSession>(
    session: &mut S,
    base_patch: Option<&ProxyPatch>,
    ownership_filter: Option<&[AppliedProxyOwnership]>,
    state: &mut ScPersistenceState,
    mut updated_services_out: Option<&mut Vec<String>>,
) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
    let mut updated = 0usize;
    let mut failed = 0usize;
    let mut pending_commits: Vec<ExceptionsBackupCommit> = Vec::new();
    let count = session.service_count();

    for idx in 0..count {
        let Some((service_key, current_map)) = session.service_snapshot(idx) else {
            continue;
        };

        let target_patch = if let Some(owners) = ownership_filter {
            let Some(owned_patch) = build_owned_clear_patch_for_any(&current_map, owners) else {
                continue;
            };
            owned_patch
        } else if let Some(patch) = base_patch {
            patch.clone()
        } else {
            continue;
        };

        let (adapted_patch, pending_commit) =
            state
                .backup
                .prepare_patch_for_service(&service_key, &current_map, &target_patch);

        if !session.set_service_patch(idx, &adapted_patch) {
            failed += 1;
            let entry = LoggerEntry::new().with_entry("service_index", idx.to_string());
            warn!(
                entry = entry,
                "skipped network service that rejected proxy configuration"
            );
            continue;
        }
        if let Some(commit) = pending_commit {
            pending_commits.push(commit);
        }
        if let Some(out) = updated_services_out.as_deref_mut() {
            out.push(service_key);
        }
        updated += 1;
    }

    if updated == 0 && failed > 0 {
        return (
            ScWriteOutcome {
                updated: 0,
                failed,
                committed: false,
                applied: false,
            },
            Err(SysProxyError::SystemConfiguration(
                "写入网络服务代理配置失败".to_string(),
            )),
        );
    }

    if updated == 0 && ownership_filter.is_some() {
        if state.pending_apply {
            if !session.apply_changes() {
                return (
                    ScWriteOutcome {
                        updated: 0,
                        failed: 0,
                        committed: false,
                        applied: false,
                    },
                    Err(SysProxyError::SystemConfiguration(
                        "SCPreferencesApplyChanges 失败".to_string(),
                    )),
                );
            }
            session.synchronize();
            state.pending_apply = false;
            let deferred = std::mem::take(&mut state.deferred_backup_clears);
            state.backup.commit_clears(&deferred);
            info!("flushed pending SCPreferencesApplyChanges on retry");
            return (
                ScWriteOutcome {
                    updated: 0,
                    failed: 0,
                    committed: false,
                    applied: true,
                },
                Ok(0),
            );
        }
        info!("owned proxy clear skipped: no network services still matched ProxyTap settings");
        return (
            ScWriteOutcome {
                updated: 0,
                failed: 0,
                committed: false,
                applied: true,
            },
            Ok(0),
        );
    }

    if !session.commit_changes() {
        return (
            ScWriteOutcome {
                updated,
                failed,
                committed: false,
                applied: false,
            },
            Err(SysProxyError::SystemConfiguration(
                "SCPreferencesCommitChanges 失败".to_string(),
            )),
        );
    }

    // `commit_changes()` durably wrote the staged proxy dictionaries into persisted preferences.
    // Record ProxyTap's newly added `ExceptionsList` ownership immediately so a retry after an
    // `apply_changes()` failure does not mistake those persisted entries for pre-existing user rules.
    state.backup.commit_records(&pending_commits);
    for commit in pending_commits {
        match commit {
            ExceptionsBackupCommit::Record { service_key, .. } => {
                // A newly committed `GLOBAL_EXCEPTIONS` record supersedes any stale deferred
                // `Clear` left behind by an earlier committed-but-unapplied Clear/PAC write.
                state.deferred_backup_clears.retain(|c| {
                    !matches!(
                        c,
                        ExceptionsBackupCommit::Clear { service_key: existing }
                            if existing == &service_key
                    )
                });
            }
            ExceptionsBackupCommit::Clear { service_key } => {
                if !state.deferred_backup_clears.iter().any(|c| {
                    matches!(
                        c,
                        ExceptionsBackupCommit::Clear { service_key: existing }
                            if existing == &service_key
                    )
                }) {
                    state
                        .deferred_backup_clears
                        .push(ExceptionsBackupCommit::Clear { service_key });
                }
            }
        }
    }
    state.pending_apply = true;

    if !session.apply_changes() {
        return (
            ScWriteOutcome {
                updated,
                failed,
                committed: true,
                applied: false,
            },
            Err(SysProxyError::SystemConfiguration(
                "SCPreferencesApplyChanges 失败".to_string(),
            )),
        );
    }

    session.synchronize();
    state.pending_apply = false;
    let deferred = std::mem::take(&mut state.deferred_backup_clears);
    state.backup.commit_clears(&deferred);

    if failed > 0 {
        return (
            ScWriteOutcome {
                updated,
                failed,
                committed: true,
                applied: true,
            },
            Err(SysProxyError::SystemConfiguration(format!(
                "部分网络服务更新代理配置失败（成功 {updated}，失败 {failed}）"
            ))),
        );
    }

    let entry = LoggerEntry::new().with_entry("services_updated", updated);
    info!(entry = entry, "system proxy configuration committed");

    (
        ScWriteOutcome {
            updated,
            failed: 0,
            committed: true,
            applied: true,
        },
        Ok(updated),
    )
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::mutation::{apply_patch_to_map, build_patch};
    use crate::{DaemonMode, DaemonRequest};

    #[derive(Clone)]
    struct MockService {
        id: String,
        enabled: bool,
        map: BTreeMap<String, ProxyValue>,
    }

    struct MockScStore {
        persisted: Vec<MockService>,
        active: Vec<MockService>,
    }

    impl MockScStore {
        fn new(services: Vec<MockService>) -> Self {
            Self {
                active: services.clone(),
                persisted: services,
            }
        }

        fn session(&mut self) -> MockScSession<'_> {
            let staged = self.persisted.clone();
            MockScSession {
                store: self,
                staged,
                fail_set: BTreeSet::new(),
                fail_commit: false,
                fail_apply: false,
                apply_calls: 0,
            }
        }

        fn persisted_map(&self, id: &str) -> &BTreeMap<String, ProxyValue> {
            &self.persisted.iter().find(|s| s.id == id).unwrap().map
        }

        fn active_map(&self, id: &str) -> &BTreeMap<String, ProxyValue> {
            &self.active.iter().find(|s| s.id == id).unwrap().map
        }
    }

    struct MockScSession<'a> {
        store: &'a mut MockScStore,
        staged: Vec<MockService>,
        fail_set: BTreeSet<String>,
        fail_commit: bool,
        fail_apply: bool,
        apply_calls: usize,
    }

    impl ScSession for MockScSession<'_> {
        fn service_count(&self) -> usize {
            self.staged.len()
        }

        fn service_snapshot(&self, idx: usize) -> Option<(String, BTreeMap<String, ProxyValue>)> {
            let svc = self.staged.get(idx)?;
            svc.enabled.then(|| (svc.id.clone(), svc.map.clone()))
        }

        fn set_service_patch(&mut self, idx: usize, patch: &ProxyPatch) -> bool {
            let Some(svc) = self.staged.get_mut(idx) else {
                return false;
            };
            if self.fail_set.contains(&svc.id) {
                return false;
            }
            apply_patch_to_map(&mut svc.map, patch);
            true
        }

        fn commit_changes(&mut self) -> bool {
            if self.fail_commit {
                return false;
            }
            self.store.persisted = self.staged.clone();
            true
        }

        fn apply_changes(&mut self) -> bool {
            self.apply_calls += 1;
            if self.fail_apply {
                return false;
            }
            self.store.active = self.store.persisted.clone();
            true
        }

        fn synchronize(&mut self) {
            self.staged = self.store.persisted.clone();
        }
    }

    fn global_req(port: u16) -> DaemonRequest {
        DaemonRequest::Apply {
            mode: DaemonMode::Global,
            pac_url: None,
            http_host: "127.0.0.1".to_string(),
            http_port: port,
        }
    }

    #[test]
    fn partial_service_apply_reports_side_effects_and_multi_owner_clear_recovers_both_ports() {
        let mut store = MockScStore::new(vec![
            MockService {
                id: "wifi".to_string(),
                enabled: true,
                map: BTreeMap::new(),
            },
            MockService {
                id: "eth".to_string(),
                enabled: true,
                map: BTreeMap::new(),
            },
            MockService {
                id: "thirdparty".to_string(),
                enabled: true,
                map: BTreeMap::from([
                    ("HTTPEnable".to_string(), ProxyValue::Int(1)),
                    (
                        "HTTPProxy".to_string(),
                        ProxyValue::String("127.0.0.1".to_string()),
                    ),
                    ("HTTPPort".to_string(), ProxyValue::Int(7890)),
                ]),
            },
        ]);
        let mut state = ScPersistenceState::default();

        // Step 1: Apply port 1087 to wifi+eth (thirdparty rejects so it remains untouched).
        let patch_a = build_patch(&global_req(1087)).unwrap();
        let (outcome_a, res_a) = {
            let mut s = store.session();
            s.fail_set.insert("thirdparty".to_string());
            execute_sc_operation(&mut s, Some(&patch_a), None, &mut state)
        };
        assert!(res_a.is_err());
        assert!(outcome_a.has_side_effects());
        assert_eq!(outcome_a.updated, 2);
        assert_eq!(outcome_a.failed, 1);

        // Step 2: Port switch 1087 -> 1088 succeeds on wifi, fails on eth and thirdparty.
        let patch_b = build_patch(&global_req(1088)).unwrap();
        let (outcome_b, res_b) = {
            let mut s = store.session();
            s.fail_set.insert("eth".to_string());
            s.fail_set.insert("thirdparty".to_string());
            execute_sc_operation(&mut s, Some(&patch_b), None, &mut state)
        };
        assert!(res_b.is_err());
        assert!(outcome_b.has_side_effects());
        assert_eq!(
            store.active_map("wifi").get("HTTPPort"),
            Some(&ProxyValue::Int(1088))
        );
        assert_eq!(
            store.active_map("eth").get("HTTPPort"),
            Some(&ProxyValue::Int(1087))
        );

        // Step 3: Owned clear with both recorded owners cleans wifi (1088) AND eth (1087),
        // while never touching thirdparty (7890).
        let owners = vec![
            AppliedProxyOwnership::from_request(&global_req(1087)).unwrap(),
            AppliedProxyOwnership::from_request(&global_req(1088)).unwrap(),
        ];
        let (clear_out, clear_res) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, None, Some(&owners), &mut state)
        };
        assert!(clear_res.is_ok());
        assert!(clear_out.fully_succeeded());
        assert_eq!(clear_out.updated, 2);
        assert_eq!(
            store.active_map("wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(0))
        );
        assert_eq!(
            store.active_map("eth").get("HTTPEnable"),
            Some(&ProxyValue::Int(0))
        );
        assert_eq!(
            store.active_map("thirdparty").get("HTTPPort"),
            Some(&ProxyValue::Int(7890))
        );
    }

    #[test]
    fn clear_commit_ok_apply_fail_retry_must_flush_apply_before_reporting_ok() {
        let mut store = MockScStore::new(vec![MockService {
            id: "wifi".to_string(),
            enabled: true,
            map: BTreeMap::new(),
        }]);
        let mut state = ScPersistenceState::default();
        let req = global_req(1087);
        let owner = AppliedProxyOwnership::from_request(&req).unwrap();

        // Apply succeeds cleanly.
        let patch = build_patch(&req).unwrap();
        let (_, res) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, Some(&patch), None, &mut state)
        };
        assert!(res.is_ok());
        assert_eq!(
            store.active_map("wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(1))
        );

        // Clear: commit succeeds (persisted=0), apply fails (active still=1).
        let (out1, res1) = {
            let mut s = store.session();
            s.fail_apply = true;
            execute_sc_operation(&mut s, None, Some(std::slice::from_ref(&owner)), &mut state)
        };
        assert!(res1.is_err());
        assert!(out1.committed);
        assert!(!out1.applied);
        assert!(state.pending_apply);
        assert_eq!(
            store.persisted_map("wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(0))
        );
        assert_eq!(
            store.active_map("wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(1))
        );

        // Retry #1 while apply still fails: persisted already has 0 (updated=0), MUST still call
        // apply_changes and MUST NOT falsely return Ok(0).
        let (out2, res2, apply_calls_2) = {
            let mut s = store.session();
            s.fail_apply = true;
            let (o, r) =
                execute_sc_operation(&mut s, None, Some(std::slice::from_ref(&owner)), &mut state);
            (o, r, s.apply_calls)
        };
        assert!(res2.is_err());
        assert!(!out2.applied);
        assert_eq!(apply_calls_2, 1);
        assert!(state.pending_apply);
        assert_eq!(
            store.active_map("wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(1))
        );

        // Retry #2 once apply recovers: flushes active config to 0 and clears pending_apply.
        let (out3, res3, apply_calls_3) = {
            let mut s = store.session();
            let (o, r) =
                execute_sc_operation(&mut s, None, Some(std::slice::from_ref(&owner)), &mut state);
            (o, r, s.apply_calls)
        };
        assert!(res3.is_ok());
        assert!(out3.fully_succeeded());
        assert_eq!(apply_calls_3, 1);
        assert!(!state.pending_apply);
        assert_eq!(
            store.active_map("wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(0))
        );
        assert!(!store.active_map("wifi").contains_key("ExceptionsList"));
    }

    #[test]
    fn global_apply_commit_ok_apply_fail_preserves_exceptions_ownership_on_retry_and_clear() {
        let mut store = MockScStore::new(vec![MockService {
            id: "wifi".to_string(),
            enabled: true,
            map: BTreeMap::new(),
        }]);
        let mut state = ScPersistenceState::default();
        let req = global_req(1087);
        let owner = AppliedProxyOwnership::from_request(&req).unwrap();
        let patch = build_patch(&req).unwrap();

        // First Global Apply: commit writes 8 default exceptions to persisted, then apply fails.
        let (_, res1) = {
            let mut s = store.session();
            s.fail_apply = true;
            execute_sc_operation(&mut s, Some(&patch), None, &mut state)
        };
        assert!(res1.is_err());
        assert!(store.persisted_map("wifi").contains_key("ExceptionsList"));

        // Retry Global Apply succeeds.
        let (_, res2) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, Some(&patch), None, &mut state)
        };
        assert!(res2.is_ok());

        // User adds an external bypass rule while proxy is active.
        if let Some(ProxyValue::StringArray(list)) =
            store.persisted[0].map.get_mut("ExceptionsList")
        {
            list.push("*.corp.internal".to_string());
        }

        // Owned Clear must remove all 8 ProxyTap-added bypasses while keeping the user's rule.
        let (_, res3) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, None, Some(std::slice::from_ref(&owner)), &mut state)
        };
        assert!(res3.is_ok());
        assert_eq!(
            store.active_map("wifi").get("ExceptionsList"),
            Some(&ProxyValue::StringArray(vec![
                "*.corp.internal".to_string()
            ]))
        );
    }

    #[test]
    fn commit_failure_before_persisting_does_not_corrupt_exceptions_backup() {
        let mut store = MockScStore::new(vec![MockService {
            id: "wifi".to_string(),
            enabled: true,
            map: BTreeMap::new(),
        }]);
        let mut state = ScPersistenceState::default();
        let req = global_req(1087);
        let owner = AppliedProxyOwnership::from_request(&req).unwrap();
        let patch = build_patch(&req).unwrap();

        // Global Apply succeeds.
        let (_, res1) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, Some(&patch), None, &mut state)
        };
        assert!(res1.is_ok());

        // Clear fails at commit stage: backup must NOT be consumed.
        let (_, res2) = {
            let mut s = store.session();
            s.fail_commit = true;
            execute_sc_operation(&mut s, None, Some(std::slice::from_ref(&owner)), &mut state)
        };
        assert!(res2.is_err());

        // Retry Clear succeeds and deletes ExceptionsList completely (since it did not exist before).
        let (_, res3) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, None, Some(std::slice::from_ref(&owner)), &mut state)
        };
        assert!(res3.is_ok());
        assert!(!store.active_map("wifi").contains_key("ExceptionsList"));
    }

    #[test]
    fn clear_apply_failure_followed_by_new_global_apply_does_not_wipe_new_exceptions_backup() {
        let mut store = MockScStore::new(vec![MockService {
            id: "wifi".to_string(),
            enabled: true,
            map: BTreeMap::from([(
                "ExceptionsList".to_string(),
                ProxyValue::StringArray(vec!["*.existing.corp".to_string()]),
            )]),
        }]);
        let mut state = ScPersistenceState::default();
        let req = global_req(1087);
        let owner = AppliedProxyOwnership::from_request(&req).unwrap();
        let patch = build_patch(&req).unwrap();

        // 1. Initial Global Apply succeeds -> records backup for `wifi`.
        let (_, res1) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, Some(&patch), None, &mut state)
        };
        assert!(res1.is_ok());

        // 2. Clear commits (restoring persisted ExceptionsList) then fails at apply_changes(),
        //    leaving a deferred Clear in `state.deferred_backup_clears`.
        let (_, res2) = {
            let mut s = store.session();
            s.fail_apply = true;
            execute_sc_operation(&mut s, None, Some(std::slice::from_ref(&owner)), &mut state)
        };
        assert!(res2.is_err());
        assert!(state.pending_apply);

        // 3. Before Clear is retried, user re-enables Global proxy and Apply succeeds.
        //    The stale deferred Clear MUST NOT wipe the newly recorded Global backup!
        let (_, res3) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, Some(&patch), None, &mut state)
        };
        assert!(res3.is_ok());
        assert!(!state.pending_apply);

        // 4. Subsequent Clear must still strip all 8 ProxyTap exceptions and keep only user rule.
        let (_, res4) = {
            let mut s = store.session();
            execute_sc_operation(&mut s, None, Some(std::slice::from_ref(&owner)), &mut state)
        };
        assert!(res4.is_ok());
        assert_eq!(
            store.active_map("wifi").get("ExceptionsList"),
            Some(&ProxyValue::StringArray(vec![
                "*.existing.corp".to_string()
            ]))
        );
    }
}
