mod persistence;
mod session;
#[cfg(test)]
mod tests;

use proxytap_logger::{LoggerEntry, info, warn};

use persistence::{MAX_RETAINED_UNREACHABLE_OWNERS, ScPersistenceState, persistence_state};
pub use persistence::{has_owned_services, has_pending_apply};
use session::{RealScSession, ScSession, run_with_locked_prefs};

use crate::mutation::{
    AppliedProxyOwnership, ExceptionsBackupCommit, ProxyPatch, build_owned_clear_patch,
};
use crate::{DaemonErrorCode, SysProxyError};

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

enum ScOperation<'a> {
    Apply {
        patch: &'a ProxyPatch,
        ownership: &'a AppliedProxyOwnership,
    },
    Clear,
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
            Err(SysProxyError::sys_config(
                DaemonErrorCode::WriteProxySettingsFailed,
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
                    Err(SysProxyError::sys_config(DaemonErrorCode::ScApplyFailed)),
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
            Err(SysProxyError::sys_config(DaemonErrorCode::ScCommitFailed)),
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
            Err(SysProxyError::sys_config(DaemonErrorCode::ScApplyFailed)),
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
            Err(SysProxyError::sys_config_with_detail(
                DaemonErrorCode::PartialServiceUpdateFailed,
                format!("updated={updated}, failed={failed}"),
            )),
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
