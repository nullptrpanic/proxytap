use std::collections::BTreeSet;

use super::persistence::ScPersistenceState;
use super::session::ScSession;
use super::*;
use crate::mutation::{ProxyPatch, ProxyValue};
use crate::mutation::{apply_patch_to_map, build_patch};
use crate::{DaemonMode, DaemonRequest};
use std::collections::BTreeMap;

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
    if let Some(ProxyValue::StringArray(list)) = store.persisted[0].map.get_mut("ExceptionsList") {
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
fn clear_preserves_per_service_scope_cleans_disabled_or_other_location_and_retains_unreachable() {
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
