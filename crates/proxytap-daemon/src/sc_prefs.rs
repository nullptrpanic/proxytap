use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
use serde::{Deserialize, Serialize};

use crate::SysProxyError;
use crate::mutation::{
    AppliedProxyOwnership, ExceptionsBackup, ExceptionsBackupCommit, ProxyPatch, ProxyValue,
    build_owned_clear_patch,
};

const DEFAULT_DAEMON_STATE_PATH: &str = "/var/db/proxytap-daemon/state.json";
const MAX_RETAINED_UNREACHABLE_OWNERS: usize = 64;
static STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

#[derive(Debug, Default, Serialize, Deserialize)]
struct ScPersistenceState {
    /// Authoritative per-network-service ownership map (`SCNetworkServiceID -> last value ProxyTap wrote`),
    /// persisted across daemon restarts so `Clear` / crash recovery never forgets owned services
    /// and never touches unrelated services sharing the same endpoint.
    #[serde(default)]
    service_owners: BTreeMap<String, AppliedProxyOwnership>,
    #[serde(default)]
    backup: ExceptionsBackup,
    /// Set when `SCPreferencesCommitChanges` succeeded but `SCPreferencesApplyChanges` failed,
    /// so a subsequent retry flushes `apply_changes()` even when persisted prefs already match.
    #[serde(default)]
    pending_apply: bool,
    #[serde(default)]
    deferred_backup_clears: Vec<ExceptionsBackupCommit>,
    /// Services whose proxy settings were cleared in `commit_changes()` (or observed diverged)
    /// while `apply_changes()` is still pending. Removed from `service_owners` only once
    /// `apply_changes()` succeeds.
    #[serde(default)]
    deferred_owner_clears: Vec<String>,
    #[serde(skip)]
    state_path: Option<PathBuf>,
}

impl ScPersistenceState {
    fn load_or_default(path: PathBuf) -> Self {
        let mut loaded = match fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<Self>(&raw) {
                Ok(state) => state,
                Err(err) => {
                    let entry = LoggerEntry::new()
                        .with_entry("path", path.display().to_string())
                        .with_error(&err);
                    warn!(entry = entry, "corrupt daemon state file; starting fresh");
                    Self::default()
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                let entry = LoggerEntry::new()
                    .with_entry("path", path.display().to_string())
                    .with_error(&err);
                warn!(entry = entry, "failed to read daemon state file");
                Self::default()
            }
        };
        loaded.state_path = Some(path);
        loaded
    }

    fn is_completely_clean(&self) -> bool {
        self.service_owners.is_empty()
            && self.backup.is_empty()
            && !self.pending_apply
            && self.deferred_backup_clears.is_empty()
            && self.deferred_owner_clears.is_empty()
    }

    fn persist_best_effort(&self) {
        let Some(path) = self.state_path.as_deref() else {
            return;
        };
        if self.is_completely_clean() {
            if let Err(err) = fs::remove_file(path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                let entry = LoggerEntry::new()
                    .with_entry("path", path.display().to_string())
                    .with_error(&err);
                warn!(entry = entry, "failed to remove clean daemon state file");
            }
            return;
        }
        if let Err(err) = write_state_atomic(path, self) {
            let entry = LoggerEntry::new()
                .with_entry("path", path.display().to_string())
                .with_error(&err);
            warn!(entry = entry, "failed to persist daemon ownership state");
        }
    }
}

fn write_state_atomic(path: &Path, state: &ScPersistenceState) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let seq = STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.json");
    let tmp = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));
    let res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

static SC_PERSISTENCE_STATE: OnceLock<Mutex<ScPersistenceState>> = OnceLock::new();

fn persistence_state() -> &'static Mutex<ScPersistenceState> {
    SC_PERSISTENCE_STATE.get_or_init(|| {
        Mutex::new(ScPersistenceState::load_or_default(PathBuf::from(
            DEFAULT_DAEMON_STATE_PATH,
        )))
    })
}

pub fn has_pending_apply() -> bool {
    persistence_state()
        .lock()
        .map(|s| s.pending_apply)
        .unwrap_or(false)
}

pub fn has_owned_services() -> bool {
    persistence_state()
        .lock()
        .map(|s| !s.service_owners.is_empty() || s.pending_apply)
        .unwrap_or(false)
}

const SC_LOCK_MAX_ATTEMPTS: usize = 5;
const SC_LOCK_RETRY_DELAY: Duration = Duration::from_millis(100);

pub fn apply_patch_to_system_with_ownership(
    patch: &ProxyPatch,
    ownership: &AppliedProxyOwnership,
) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
    run_with_locked_prefs(|prefs| {
        let mut session = RealScSession::new_for_apply(prefs)?;
        let mut state = persistence_state()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Ok(execute_sc_operation(
            &mut session,
            ScOperation::Apply { patch, ownership },
            &mut state,
        ))
    })
}

/// Clears system proxy ONLY on network services explicitly owned by ProxyTap (across ALL network
/// locations and disabled services), matching each service strictly against its own last-written
/// ownership record, and flushes any pending `SCPreferencesApplyChanges`.
pub fn clear_owned_proxies_from_system_with_outcome()
-> (ScWriteOutcome, Result<usize, SysProxyError>) {
    let needs_work = persistence_state()
        .lock()
        .map(|s| !s.service_owners.is_empty() || s.pending_apply)
        .unwrap_or(true);
    if !needs_work {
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
        let mut session = RealScSession::new_for_clear(prefs)?;
        let mut state = persistence_state()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Ok(execute_sc_operation(
            &mut session,
            ScOperation::Clear,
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

enum ScOperation<'a> {
    Apply {
        patch: &'a ProxyPatch,
        ownership: &'a AppliedProxyOwnership,
    },
    Clear,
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
    include_disabled: bool,
}

impl<'a> RealScSession<'a> {
    /// Apply targets enabled services in the current Network Location (`SCNetworkSet`).
    fn new_for_apply(prefs: &'a SCPreferences) -> Result<Self, SysProxyError> {
        let current_set = SCNetworkSet::current(prefs).ok_or_else(|| {
            SysProxyError::SystemConfiguration("未找到当前网络位置 (SCNetworkSet)".to_string())
        })?;
        let services = current_set.services().ok_or_else(|| {
            SysProxyError::SystemConfiguration("读取当前网络服务列表失败".to_string())
        })?;
        Ok(Self {
            prefs,
            services,
            include_disabled: false,
        })
    }

    /// Clear enumerates ALL `SCNetworkService` entries in `SCPreferences` — across every
    /// Network Location and including disabled interfaces — so switching locations or toggling
    /// a NIC off never strands ProxyTap proxy settings behind.
    fn new_for_clear(prefs: &'a SCPreferences) -> Result<Self, SysProxyError> {
        let services = SCNetworkService::all(prefs).ok_or_else(|| {
            SysProxyError::SystemConfiguration("读取全部网络服务列表失败".to_string())
        })?;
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

fn push_unique_str(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

fn execute_sc_operation<S: ScSession>(
    session: &mut S,
    op: ScOperation<'_>,
    state: &mut ScPersistenceState,
) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
    let mut updated = 0usize;
    let mut failed = 0usize;
    let mut pending_commits: Vec<ExceptionsBackupCommit> = Vec::new();
    let mut updated_services: Vec<String> = Vec::new();
    let mut diverged_services: Vec<String> = Vec::new();
    let count = session.service_count();

    for idx in 0..count {
        let Some((service_key, current_map)) = session.service_snapshot(idx) else {
            continue;
        };

        let target_patch = match op {
            ScOperation::Clear => {
                // Strictly look up ownership for THIS exact service ID; unrelated services are
                // never touched even if they happen to share the same proxy host:port.
                let Some(owner) = state.service_owners.get(&service_key) else {
                    continue;
                };
                match build_owned_clear_patch(&current_map, owner) {
                    Some(owned_patch) => owned_patch,
                    None => {
                        // Service was reachable and no longer matches ProxyTap's recorded value
                        // (user changed or already cleared it). Release ownership without editing.
                        diverged_services.push(service_key);
                        continue;
                    }
                }
            }
            ScOperation::Apply { patch, .. } => patch.clone(),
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
        updated_services.push(service_key);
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

    if updated == 0 && matches!(op, ScOperation::Clear) {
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
            let deferred_backups = std::mem::take(&mut state.deferred_backup_clears);
            state.backup.commit_clears(&deferred_backups);
            let deferred_owners = std::mem::take(&mut state.deferred_owner_clears);
            for svc in deferred_owners.into_iter().chain(diverged_services) {
                state.service_owners.remove(&svc);
            }
            state.persist_best_effort();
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
        // No staged changes needed; release ownership ONLY for reachable services whose config
        // already diverged from ProxyTap, keeping unreachable/detached services pending.
        let mut dirty = false;
        for svc in diverged_services {
            if state.service_owners.remove(&svc).is_some() {
                dirty = true;
            }
            state
                .backup
                .commit_clears(&[ExceptionsBackupCommit::Clear { service_key: svc }]);
        }
        if dirty {
            state.persist_best_effort();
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
    // Update ownership & `ExceptionsList` backup records immediately and persist to disk so a
    // daemon restart or `apply_changes()` failure never loses cleanup tracking.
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

    match op {
        ScOperation::Apply { ownership, .. } => {
            for svc in &updated_services {
                state.service_owners.insert(svc.clone(), ownership.clone());
                state.deferred_owner_clears.retain(|s| s != svc);
            }
            // Cap retained unreachable historical entries defensively.
            while state.service_owners.len() > MAX_RETAINED_UNREACHABLE_OWNERS {
                if let Some(oldest) = state.service_owners.keys().next().cloned() {
                    state.service_owners.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        ScOperation::Clear => {
            for svc in updated_services {
                push_unique_str(&mut state.deferred_owner_clears, svc);
            }
            for svc in diverged_services {
                push_unique_str(&mut state.deferred_owner_clears, svc.clone());
                if !state.deferred_backup_clears.iter().any(|c| {
                    matches!(
                        c,
                        ExceptionsBackupCommit::Clear { service_key: existing }
                            if existing == &svc
                    )
                }) {
                    state
                        .deferred_backup_clears
                        .push(ExceptionsBackupCommit::Clear { service_key: svc });
                }
            }
        }
    }
    state.pending_apply = true;
    state.persist_best_effort();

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
    let deferred_backups = std::mem::take(&mut state.deferred_backup_clears);
    state.backup.commit_clears(&deferred_backups);
    let deferred_owners = std::mem::take(&mut state.deferred_owner_clears);
    for svc in deferred_owners {
        state.service_owners.remove(&svc);
    }
    state.persist_best_effort();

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
            self.session_with_scope(false)
        }

        fn clear_session(&mut self) -> MockScSession<'_> {
            self.session_with_scope(true)
        }

        fn session_with_scope(&mut self, include_disabled: bool) -> MockScSession<'_> {
            let staged = self.persisted.clone();
            MockScSession {
                store: self,
                staged,
                include_disabled,
                hidden_ids: BTreeSet::new(),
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
        include_disabled: bool,
        hidden_ids: BTreeSet<String>,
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
            if self.hidden_ids.contains(&svc.id) {
                return None;
            }
            (self.include_disabled || svc.enabled).then(|| (svc.id.clone(), svc.map.clone()))
        }

        fn set_service_patch(&mut self, idx: usize, patch: &ProxyPatch) -> bool {
            let Some(svc) = self.staged.get_mut(idx) else {
                return false;
            };
            if self.hidden_ids.contains(&svc.id) || self.fail_set.contains(&svc.id) {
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
        let req_a = global_req(1087);
        let owner_a = AppliedProxyOwnership::from_request(&req_a).unwrap();
        let patch_a = build_patch(&req_a).unwrap();
        let (outcome_a, res_a) = {
            let mut s = store.session();
            s.fail_set.insert("thirdparty".to_string());
            execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch_a,
                    ownership: &owner_a,
                },
                &mut state,
            )
        };
        assert!(res_a.is_err());
        assert!(outcome_a.has_side_effects());
        assert_eq!(outcome_a.updated, 2);
        assert_eq!(outcome_a.failed, 1);

        // Step 2: Port switch 1087 -> 1088 succeeds on wifi, fails on eth and thirdparty.
        let req_b = global_req(1088);
        let owner_b = AppliedProxyOwnership::from_request(&req_b).unwrap();
        let patch_b = build_patch(&req_b).unwrap();
        let (outcome_b, res_b) = {
            let mut s = store.session();
            s.fail_set.insert("eth".to_string());
            s.fail_set.insert("thirdparty".to_string());
            execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch_b,
                    ownership: &owner_b,
                },
                &mut state,
            )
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

        // Step 3: Per-service owned clear cleans wifi (1088) AND eth (1087),
        // while never touching thirdparty (7890).
        let (clear_out, clear_res) = {
            let mut s = store.clear_session();
            execute_sc_operation(&mut s, ScOperation::Clear, &mut state)
        };
        assert!(clear_res.is_ok());
        assert!(clear_out.fully_succeeded());
        assert_eq!(clear_out.updated, 2);
        assert!(state.service_owners.is_empty());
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
            execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch,
                    ownership: &owner,
                },
                &mut state,
            )
        };
        assert!(res.is_ok());
        assert_eq!(
            store.active_map("wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(1))
        );

        // Clear: commit succeeds (persisted=0), apply fails (active still=1).
        let (out1, res1) = {
            let mut s = store.clear_session();
            s.fail_apply = true;
            execute_sc_operation(&mut s, ScOperation::Clear, &mut state)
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
            let mut s = store.clear_session();
            s.fail_apply = true;
            let (o, r) = execute_sc_operation(&mut s, ScOperation::Clear, &mut state);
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
            let mut s = store.clear_session();
            let (o, r) = execute_sc_operation(&mut s, ScOperation::Clear, &mut state);
            (o, r, s.apply_calls)
        };
        assert!(res3.is_ok());
        assert!(out3.fully_succeeded());
        assert_eq!(apply_calls_3, 1);
        assert!(!state.pending_apply);
        assert!(state.service_owners.is_empty());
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
            execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch,
                    ownership: &owner,
                },
                &mut state,
            )
        };
        assert!(res1.is_err());
        assert!(store.persisted_map("wifi").contains_key("ExceptionsList"));

        // Retry Global Apply succeeds.
        let (_, res2) = {
            let mut s = store.session();
            execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch,
                    ownership: &owner,
                },
                &mut state,
            )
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
            let mut s = store.clear_session();
            execute_sc_operation(&mut s, ScOperation::Clear, &mut state)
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
            execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch,
                    ownership: &owner,
                },
                &mut state,
            )
        };
        assert!(res1.is_ok());

        // Clear fails at commit stage: backup and ownership must NOT be consumed.
        let (_, res2) = {
            let mut s = store.clear_session();
            s.fail_commit = true;
            execute_sc_operation(&mut s, ScOperation::Clear, &mut state)
        };
        assert!(res2.is_err());
        assert!(state.service_owners.contains_key("wifi"));

        // Retry Clear succeeds and deletes ExceptionsList completely (since it did not exist before).
        let (_, res3) = {
            let mut s = store.clear_session();
            execute_sc_operation(&mut s, ScOperation::Clear, &mut state)
        };
        assert!(res3.is_ok());
        assert!(state.service_owners.is_empty());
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
            execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch,
                    ownership: &owner,
                },
                &mut state,
            )
        };
        assert!(res1.is_ok());

        // 2. Clear commits (restoring persisted ExceptionsList) then fails at apply_changes(),
        //    leaving a deferred Clear in `state.deferred_backup_clears`.
        let (_, res2) = {
            let mut s = store.clear_session();
            s.fail_apply = true;
            execute_sc_operation(&mut s, ScOperation::Clear, &mut state)
        };
        assert!(res2.is_err());
        assert!(state.pending_apply);

        // 3. Before Clear is retried, user re-enables Global proxy and Apply succeeds.
        //    The stale deferred Clear MUST NOT wipe the newly recorded Global backup!
        let (_, res3) = {
            let mut s = store.session();
            execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch,
                    ownership: &owner,
                },
                &mut state,
            )
        };
        assert!(res3.is_ok());
        assert!(!state.pending_apply);

        // 4. Subsequent Clear must still strip all 8 ProxyTap exceptions and keep only user rule.
        let (_, res4) = {
            let mut s = store.clear_session();
            execute_sc_operation(&mut s, ScOperation::Clear, &mut state)
        };
        assert!(res4.is_ok());
        assert_eq!(
            store.active_map("wifi").get("ExceptionsList"),
            Some(&ProxyValue::StringArray(vec![
                "*.existing.corp".to_string()
            ]))
        );
    }

    #[test]
    fn daemon_restart_reloads_persisted_ownership_clears_owned_and_preserves_user_edits() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");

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
        ]);

        // Daemon process #1 applies Global 127.0.0.1:1087 and persists state to disk.
        let req = global_req(1087);
        let owner = AppliedProxyOwnership::from_request(&req).unwrap();
        let patch = build_patch(&req).unwrap();
        {
            let mut state1 = ScPersistenceState::load_or_default(state_path.clone());
            let mut s = store.session();
            let (_, res) = execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch,
                    ownership: &owner,
                },
                &mut state1,
            );
            assert!(res.is_ok());
            assert!(
                state_path.exists(),
                "ownership state must be persisted on disk"
            );
        }

        // Meanwhile user manually reconfigures `eth` to a corporate proxy on port 8080.
        store.persisted[1]
            .map
            .insert("HTTPPort".to_string(), ProxyValue::Int(8080));
        store.persisted[1]
            .map
            .insert("HTTPSPort".to_string(), ProxyValue::Int(8080));
        store.active = store.persisted.clone();

        // Daemon process #2 starts fresh from disk (simulating daemon restart / launchd respawn).
        let mut state2 = ScPersistenceState::load_or_default(state_path.clone());
        assert_eq!(state2.service_owners.len(), 2);
        let (out, res) = {
            let mut s = store.clear_session();
            execute_sc_operation(&mut s, ScOperation::Clear, &mut state2)
        };
        assert!(res.is_ok());
        assert!(out.fully_succeeded());
        assert_eq!(out.updated, 1);

        // `wifi` (still ProxyTap-owned) was cleared; `eth` (user-modified) was preserved untouched;
        // state file is removed once all owned services are resolved.
        assert_eq!(
            store.active_map("wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(0))
        );
        assert_eq!(
            store.active_map("eth").get("HTTPPort"),
            Some(&ProxyValue::Int(8080))
        );
        assert!(state2.service_owners.is_empty());
        assert!(
            !state_path.exists(),
            "clean daemon state file should be deleted after all ownership clears"
        );
    }

    #[test]
    fn clear_preserves_per_service_scope_cleans_disabled_or_other_location_and_retains_unreachable()
    {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");

        // `unrelated` was NEVER written by ProxyTap (it was disabled during Apply), yet happens
        // to use the exact same proxy endpoint `127.0.0.1:1087`!
        let mut store = MockScStore::new(vec![
            MockService {
                id: "locA-wifi".to_string(),
                enabled: true,
                map: BTreeMap::new(),
            },
            MockService {
                id: "locA-usb".to_string(),
                enabled: true,
                map: BTreeMap::new(),
            },
            MockService {
                id: "unrelated-same-endpoint".to_string(),
                enabled: false,
                map: BTreeMap::from([
                    ("HTTPEnable".to_string(), ProxyValue::Int(1)),
                    (
                        "HTTPProxy".to_string(),
                        ProxyValue::String("127.0.0.1".to_string()),
                    ),
                    ("HTTPPort".to_string(), ProxyValue::Int(1087)),
                    ("HTTPSEnable".to_string(), ProxyValue::Int(1)),
                    (
                        "HTTPSProxy".to_string(),
                        ProxyValue::String("127.0.0.1".to_string()),
                    ),
                    ("HTTPSPort".to_string(), ProxyValue::Int(1087)),
                ]),
            },
        ]);

        let mut state = ScPersistenceState::load_or_default(state_path.clone());
        let req = global_req(1087);
        let owner = AppliedProxyOwnership::from_request(&req).unwrap();
        let patch = build_patch(&req).unwrap();

        // 1. Apply in Location A writes to `locA-wifi` and `locA-usb` (skips disabled `unrelated`).
        {
            let mut s = store.session();
            let (_, res) = execute_sc_operation(
                &mut s,
                ScOperation::Apply {
                    patch: &patch,
                    ownership: &owner,
                },
                &mut state,
            );
            assert!(res.is_ok());
        }
        assert!(state.service_owners.contains_key("locA-wifi"));
        assert!(state.service_owners.contains_key("locA-usb"));
        assert!(!state.service_owners.contains_key("unrelated-same-endpoint"));

        // 2. Simulate: `locA-wifi` is disabled (or moved to an inactive Network Location),
        //    `locA-usb` is transiently unreachable (hidden), AND `unrelated` is now enabled!
        store.persisted[0].enabled = false;
        store.persisted[2].enabled = true;
        store.active = store.persisted.clone();

        {
            let mut s = store.clear_session();
            s.hidden_ids.insert("locA-usb".to_string());
            let (out, res) = execute_sc_operation(&mut s, ScOperation::Clear, &mut state);
            assert!(res.is_ok());
            assert_eq!(out.updated, 1);
        }

        // Disabled `locA-wifi` WAS cleared!
        assert_eq!(
            store.active_map("locA-wifi").get("HTTPEnable"),
            Some(&ProxyValue::Int(0))
        );
        // Unrelated service with identical 127.0.0.1:1087 endpoint was NEVER touched!
        assert_eq!(
            store
                .active_map("unrelated-same-endpoint")
                .get("HTTPEnable"),
            Some(&ProxyValue::Int(1))
        );
        assert_eq!(
            store.active_map("unrelated-same-endpoint").get("HTTPPort"),
            Some(&ProxyValue::Int(1087))
        );
        // Transiently unreachable `locA-usb` RETAINS pending ownership on disk!
        assert!(!state.service_owners.contains_key("locA-wifi"));
        assert!(state.service_owners.contains_key("locA-usb"));

        // 3. Later `locA-usb` becomes reachable again (even after daemon restart): Clear cleans it!
        let mut reloaded = ScPersistenceState::load_or_default(state_path.clone());
        {
            let mut s = store.clear_session();
            let (out, res) = execute_sc_operation(&mut s, ScOperation::Clear, &mut reloaded);
            assert!(res.is_ok());
            assert_eq!(out.updated, 1);
        }
        assert_eq!(
            store.active_map("locA-usb").get("HTTPEnable"),
            Some(&ProxyValue::Int(0))
        );
        assert!(reloaded.service_owners.is_empty());
        assert!(!state_path.exists());
    }
}
