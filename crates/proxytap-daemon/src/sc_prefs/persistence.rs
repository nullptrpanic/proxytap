use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use proxytap_logger::{LoggerEntry, warn};
use serde::{Deserialize, Serialize};

use crate::mutation::{AppliedProxyOwnership, ExceptionsBackup, ExceptionsBackupCommit};

const DEFAULT_DAEMON_STATE_PATH: &str = "/var/db/proxytap-daemon/state.json";
pub(super) const MAX_RETAINED_UNREACHABLE_OWNERS: usize = 64;
static STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct ScPersistenceState {
    /// Authoritative per-network-service ownership map (`SCNetworkServiceID -> last value ProxyTap wrote`),
    /// persisted across daemon restarts so `Clear` / crash recovery never forgets owned services
    /// and never touches unrelated services sharing the same endpoint.
    #[serde(default)]
    pub(super) service_owners: BTreeMap<String, AppliedProxyOwnership>,
    #[serde(default)]
    pub(super) backup: ExceptionsBackup,
    /// Set when `SCPreferencesCommitChanges` succeeded but `SCPreferencesApplyChanges` failed,
    /// so a subsequent retry flushes `apply_changes()` even when persisted prefs already match.
    #[serde(default)]
    pub(super) pending_apply: bool,
    #[serde(default)]
    pub(super) deferred_backup_clears: Vec<ExceptionsBackupCommit>,
    /// Services whose proxy settings were cleared in `commit_changes()` (or observed diverged)
    /// while `apply_changes()` is still pending. Removed from `service_owners` only once
    /// `apply_changes()` succeeds.
    #[serde(default)]
    pub(super) deferred_owner_clears: Vec<String>,
    #[serde(skip)]
    pub(super) state_path: Option<PathBuf>,
}

impl ScPersistenceState {
    pub(super) fn load_or_default(path: PathBuf) -> Self {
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

    pub(super) fn is_completely_clean(&self) -> bool {
        self.service_owners.is_empty()
            && self.backup.is_empty()
            && !self.pending_apply
            && self.deferred_backup_clears.is_empty()
            && self.deferred_owner_clears.is_empty()
    }

    pub(super) fn persist_best_effort(&self) {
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

pub(super) fn persistence_state() -> &'static Mutex<ScPersistenceState> {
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
