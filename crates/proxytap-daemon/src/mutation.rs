use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{DaemonErrorCode, DaemonMode, DaemonRequest, GLOBAL_EXCEPTIONS, SysProxyError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyValue {
    Int(i32),
    String(String),
    StringArray(Vec<String>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyPatch {
    pub set: BTreeMap<String, ProxyValue>,
    pub remove: Vec<String>,
}

pub fn normalize_connect_host(host: &str) -> String {
    match host.trim() {
        "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1".to_string(),
        other => other.to_string(),
    }
}

pub fn build_patch(req: &DaemonRequest) -> Result<ProxyPatch, SysProxyError> {
    let mut patch = ProxyPatch::default();
    match req {
        DaemonRequest::Apply {
            mode: DaemonMode::Pac,
            pac_url,
            ..
        } => {
            let url = pac_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| SysProxyError::invalid_request(DaemonErrorCode::MissingPacUrl))?;
            patch
                .set
                .insert("ProxyAutoConfigEnable".to_string(), ProxyValue::Int(1));
            patch.set.insert(
                "ProxyAutoConfigURLString".to_string(),
                ProxyValue::String(url.to_string()),
            );
            patch
                .set
                .insert("HTTPEnable".to_string(), ProxyValue::Int(0));
            patch
                .set
                .insert("HTTPSEnable".to_string(), ProxyValue::Int(0));
            patch.remove.extend([
                "ProxyAutoConfigJavaScript".to_string(),
                "HTTPProxy".to_string(),
                "HTTPPort".to_string(),
                "HTTPSProxy".to_string(),
                "HTTPSPort".to_string(),
            ]);
        }
        DaemonRequest::Apply {
            mode: DaemonMode::Global,
            http_host,
            http_port,
            ..
        } => {
            if *http_port == 0 {
                return Err(SysProxyError::invalid_request(
                    DaemonErrorCode::ZeroHttpPort,
                ));
            }
            let host = normalize_connect_host(http_host);
            let port = i32::from(*http_port);
            patch
                .set
                .insert("HTTPEnable".to_string(), ProxyValue::Int(1));
            patch
                .set
                .insert("HTTPProxy".to_string(), ProxyValue::String(host.clone()));
            patch
                .set
                .insert("HTTPPort".to_string(), ProxyValue::Int(port));
            patch
                .set
                .insert("HTTPSEnable".to_string(), ProxyValue::Int(1));
            patch
                .set
                .insert("HTTPSProxy".to_string(), ProxyValue::String(host));
            patch
                .set
                .insert("HTTPSPort".to_string(), ProxyValue::Int(port));
            patch
                .set
                .insert("ProxyAutoConfigEnable".to_string(), ProxyValue::Int(0));
            patch.set.insert(
                "ExceptionsList".to_string(),
                ProxyValue::StringArray(
                    GLOBAL_EXCEPTIONS.iter().map(|s| (*s).to_string()).collect(),
                ),
            );
            patch.remove.extend([
                "ProxyAutoConfigURLString".to_string(),
                "ProxyAutoConfigJavaScript".to_string(),
            ]);
        }
        DaemonRequest::Clear => {
            patch
                .set
                .insert("HTTPEnable".to_string(), ProxyValue::Int(0));
            patch
                .set
                .insert("HTTPSEnable".to_string(), ProxyValue::Int(0));
            patch
                .set
                .insert("ProxyAutoConfigEnable".to_string(), ProxyValue::Int(0));
            patch.remove.extend([
                "HTTPProxy".to_string(),
                "HTTPPort".to_string(),
                "HTTPSProxy".to_string(),
                "HTTPSPort".to_string(),
                "ProxyAutoConfigURLString".to_string(),
                "ProxyAutoConfigJavaScript".to_string(),
            ]);
        }
        DaemonRequest::Version => {
            return Err(SysProxyError::invalid_request(
                DaemonErrorCode::VersionNoMutation,
            ));
        }
    }
    Ok(patch)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppliedProxyOwnership {
    Pac { pac_url: String },
    Global { http_host: String, http_port: u16 },
}

impl AppliedProxyOwnership {
    pub fn from_request(req: &DaemonRequest) -> Option<Self> {
        match req {
            DaemonRequest::Apply {
                mode: DaemonMode::Pac,
                pac_url,
                ..
            } => {
                let url = pac_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                Some(Self::Pac {
                    pac_url: url.to_string(),
                })
            }
            DaemonRequest::Apply {
                mode: DaemonMode::Global,
                http_host,
                http_port,
                ..
            } if *http_port > 0 => Some(Self::Global {
                http_host: normalize_connect_host(http_host),
                http_port: *http_port,
            }),
            _ => None,
        }
    }
}

/// Merges `required` bypass entries into an existing `ExceptionsList` while preserving the user's
/// original entries and order (deduplicating case-insensitively).
pub fn merge_exceptions_list(existing: Option<&[String]>, required: &[String]) -> Vec<String> {
    let mut merged: Vec<String> = existing.map(|slice| slice.to_vec()).unwrap_or_default();
    for item in required {
        if !merged.iter().any(|e| e.eq_ignore_ascii_case(item)) {
            merged.push(item.clone());
        }
    }
    merged
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ServiceExceptionsRecord {
    /// Whether `ExceptionsList` existed on this service before ProxyTap first inserted bypasses.
    existed_before: bool,
    /// Exact bypass entries that ProxyTap itself inserted (not already configured by the user).
    added_entries: Vec<String>,
}

/// Deferred state transition for `ExceptionsBackup`, applied ONLY after `SCPreferences` commits
/// and applies successfully so failed writes never lose recovery information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExceptionsBackupCommit {
    Record {
        service_key: String,
        existed_before: bool,
        added_entries: Vec<String>,
    },
    Clear {
        service_key: String,
    },
}

/// Tracks the exact `ExceptionsList` entries that ProxyTap itself added per network service so
/// `Global` mode merges loopback/LAN bypasses without erasing user rules, and `Pac`/`Clear`/crash
/// recovery removes ONLY ProxyTap's added entries while preserving external edits made in between.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionsBackup {
    records: BTreeMap<String, ServiceExceptionsRecord>,
}

impl ExceptionsBackup {
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    /// Prepares an adapted patch for `service_key` WITHOUT mutating `self`. Call
    /// [`Self::commit`] only after `SCPreferencesCommitChanges` and `SCPreferencesApplyChanges`
    /// both succeed.
    pub fn prepare_patch_for_service(
        &self,
        service_key: &str,
        current_map: &BTreeMap<String, ProxyValue>,
        patch: &ProxyPatch,
    ) -> (ProxyPatch, Option<ExceptionsBackupCommit>) {
        let mut out = patch.clone();
        let current_list = match current_map.get("ExceptionsList") {
            Some(ProxyValue::StringArray(items)) => Some(items.as_slice()),
            _ => None,
        };

        if let Some(ProxyValue::StringArray(required)) = patch.set.get("ExceptionsList") {
            let existing_record = self.records.get(service_key);
            let existed_before = existing_record
                .map(|r| r.existed_before)
                .unwrap_or_else(|| current_list.is_some());

            let mut added_entries = existing_record
                .map(|r| r.added_entries.clone())
                .unwrap_or_default();
            for item in required {
                let already_on_service = current_list
                    .is_some_and(|list| list.iter().any(|e| e.eq_ignore_ascii_case(item)));
                let already_tracked = added_entries.iter().any(|e| e.eq_ignore_ascii_case(item));
                if !already_on_service && !already_tracked {
                    added_entries.push(item.clone());
                }
            }

            let merged = merge_exceptions_list(current_list, required);
            out.set.insert(
                "ExceptionsList".to_string(),
                ProxyValue::StringArray(merged),
            );
            let commit = ExceptionsBackupCommit::Record {
                service_key: service_key.to_string(),
                existed_before,
                added_entries,
            };
            (out, Some(commit))
        } else if let Some(record) = self.records.get(service_key) {
            if !record.added_entries.is_empty()
                && let Some(items) = current_list
            {
                let remaining: Vec<String> = items
                    .iter()
                    .filter(|item| {
                        !record
                            .added_entries
                            .iter()
                            .any(|added| item.eq_ignore_ascii_case(added))
                    })
                    .cloned()
                    .collect();
                if remaining.is_empty() && !record.existed_before {
                    out.remove.push("ExceptionsList".to_string());
                } else {
                    out.set.insert(
                        "ExceptionsList".to_string(),
                        ProxyValue::StringArray(remaining),
                    );
                }
            }
            let commit = ExceptionsBackupCommit::Clear {
                service_key: service_key.to_string(),
            };
            (out, Some(commit))
        } else {
            (out, None)
        }
    }

    /// Commits only `Record` transitions right after `SCPreferencesCommitChanges` succeeds,
    /// because the persisted preferences already contain ProxyTap's added `ExceptionsList` entries.
    pub fn commit_records(&mut self, commits: &[ExceptionsBackupCommit]) {
        for action in commits {
            if let ExceptionsBackupCommit::Record {
                service_key,
                existed_before,
                added_entries,
            } = action
            {
                self.records.insert(
                    service_key.clone(),
                    ServiceExceptionsRecord {
                        existed_before: *existed_before,
                        added_entries: added_entries.clone(),
                    },
                );
            }
        }
    }

    /// Commits `Clear` transitions only after both `SCPreferencesCommitChanges` and
    /// `SCPreferencesApplyChanges` succeed, so retries after an apply failure keep recovery info.
    pub fn commit_clears(&mut self, commits: &[ExceptionsBackupCommit]) {
        for action in commits {
            if let ExceptionsBackupCommit::Clear { service_key } = action {
                self.records.remove(service_key);
            }
        }
    }

    /// Commits deferred backup updates after the corresponding system configuration changes have
    /// been durably committed and applied.
    pub fn commit(&mut self, commits: &[ExceptionsBackupCommit]) {
        self.commit_records(commits);
        self.commit_clears(commits);
    }

    /// Convenience helper for single-service callers/tests that immediately commit.
    pub fn adapt_patch_for_service(
        &mut self,
        service_key: &str,
        current_map: &BTreeMap<String, ProxyValue>,
        patch: &ProxyPatch,
    ) -> ProxyPatch {
        let (out, commit) = self.prepare_patch_for_service(service_key, current_map, patch);
        if let Some(action) = commit {
            self.commit(&[action]);
        }
        out
    }
}

/// Builds a targeted clear patch containing ONLY the protocol keys (PAC, HTTP, HTTPS) that still
/// match ProxyTap's recorded `ownership`. Returns `None` if no protocol on this service matches.
pub fn build_owned_clear_patch(
    map: &BTreeMap<String, ProxyValue>,
    ownership: &AppliedProxyOwnership,
) -> Option<ProxyPatch> {
    let mut patch = ProxyPatch::default();
    match ownership {
        AppliedProxyOwnership::Pac { pac_url } => {
            let pac_matches = map.get("ProxyAutoConfigEnable") == Some(&ProxyValue::Int(1))
                && map.get("ProxyAutoConfigURLString")
                    == Some(&ProxyValue::String(pac_url.clone()));
            if !pac_matches {
                return None;
            }
            patch
                .set
                .insert("ProxyAutoConfigEnable".to_string(), ProxyValue::Int(0));
            patch.remove.extend([
                "ProxyAutoConfigURLString".to_string(),
                "ProxyAutoConfigJavaScript".to_string(),
            ]);
            Some(patch)
        }
        AppliedProxyOwnership::Global {
            http_host,
            http_port,
        } => {
            let port = i32::from(*http_port);
            let http_matches = map.get("HTTPEnable") == Some(&ProxyValue::Int(1))
                && map.get("HTTPProxy") == Some(&ProxyValue::String(http_host.clone()))
                && map.get("HTTPPort") == Some(&ProxyValue::Int(port));
            let https_matches = map.get("HTTPSEnable") == Some(&ProxyValue::Int(1))
                && map.get("HTTPSProxy") == Some(&ProxyValue::String(http_host.clone()))
                && map.get("HTTPSPort") == Some(&ProxyValue::Int(port));
            if !http_matches && !https_matches {
                return None;
            }
            if http_matches {
                patch
                    .set
                    .insert("HTTPEnable".to_string(), ProxyValue::Int(0));
                patch
                    .remove
                    .extend(["HTTPProxy".to_string(), "HTTPPort".to_string()]);
            }
            if https_matches {
                patch
                    .set
                    .insert("HTTPSEnable".to_string(), ProxyValue::Int(0));
                patch
                    .remove
                    .extend(["HTTPSProxy".to_string(), "HTTPSPort".to_string()]);
            }
            Some(patch)
        }
    }
}

/// Builds a targeted clear patch matching any of `owners` (supporting partial port/mode switch
/// recovery where different services may hold old vs. new ProxyTap endpoints). Returns `None` if
/// no protocol on this service matches any recorded owner.
pub fn build_owned_clear_patch_for_any(
    map: &BTreeMap<String, ProxyValue>,
    owners: &[AppliedProxyOwnership],
) -> Option<ProxyPatch> {
    let mut merged = ProxyPatch::default();
    let mut matched = false;
    for owner in owners {
        let Some(sub) = build_owned_clear_patch(map, owner) else {
            continue;
        };
        matched = true;
        for (k, v) in sub.set {
            merged.set.insert(k, v);
        }
        for k in sub.remove {
            if !merged.remove.contains(&k) {
                merged.remove.push(k);
            }
        }
    }
    matched.then_some(merged)
}

/// Returns `true` only when a network service's current proxy configuration still matches
/// at least one protocol setting ProxyTap itself wrote, so crash recovery never clobbers another
/// proxy tool.
pub fn map_matches_ownership(
    map: &BTreeMap<String, ProxyValue>,
    ownership: &AppliedProxyOwnership,
) -> bool {
    build_owned_clear_patch(map, ownership).is_some()
}

pub fn clear_patch() -> ProxyPatch {
    build_patch(&DaemonRequest::Clear).expect("clear patch is always valid")
}

pub fn apply_patch_to_map(map: &mut BTreeMap<String, ProxyValue>, patch: &ProxyPatch) {
    for key in &patch.remove {
        map.remove(key);
    }
    for (key, value) in &patch.set {
        map.insert(key.clone(), value.clone());
    }
}
