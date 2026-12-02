use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use super::server::{
    CrashRecoveryOutcome, DaemonBackendOps, DaemonRuntime, MutationTransition,
    execute_crash_recovery_attempts, exit_code_for_recovery, record_request_outcome,
    should_exit_after_request, should_exit_for_clear, should_exit_for_generation,
};
use crate::mutation::{AppliedProxyOwnership, ProxyPatch};
use crate::sc_prefs::ScWriteOutcome;
use crate::{DaemonErrorCode, DaemonMode, DaemonRequest, SysProxyError};

#[test]
fn only_successful_clear_requests_daemon_exit() {
    assert!(should_exit_after_request(&DaemonRequest::Clear, true));
    assert!(!should_exit_after_request(&DaemonRequest::Clear, false));
    assert!(!should_exit_after_request(&DaemonRequest::Version, true));
    assert!(!should_exit_after_request(
        &DaemonRequest::Apply {
            mode: DaemonMode::Global,
            pac_url: None,
            http_host: "127.0.0.1".to_string(),
            http_port: 1087,
        },
        true
    ));
}

#[test]
fn concurrent_request_cancels_pending_daemon_exit() {
    assert!(should_exit_for_generation(5, 5));
    assert!(!should_exit_for_generation(5, 6));
}

#[test]
fn crash_recovery_retries_transient_failure_until_recovered() {
    let backoffs = [
        Duration::from_millis(10),
        Duration::from_millis(20),
        Duration::from_millis(30),
    ];
    let mut attempts = 0usize;
    let mut sleeps = Vec::new();
    let outcome = execute_crash_recovery_attempts(
        7,
        &backoffs,
        |expected| should_exit_for_generation(expected, 7),
        |_| {
            attempts += 1;
            if attempts < 3 {
                Err("SCPreferences locked".to_string())
            } else {
                Ok(())
            }
        },
        |d| sleeps.push(d),
    );
    assert_eq!(outcome, CrashRecoveryOutcome::Recovered);
    assert_eq!(exit_code_for_recovery(outcome, 0), Some(0));
    assert_eq!(exit_code_for_recovery(outcome, 1), None);
    assert_eq!(attempts, 3);
    assert_eq!(
        sleeps,
        vec![Duration::from_millis(10), Duration::from_millis(20)]
    );
}

#[test]
fn crash_recovery_aborts_cleanly_when_superseded_by_new_host() {
    let backoffs = [Duration::from_millis(10), Duration::from_millis(20)];
    let current_gen = AtomicU64::new(5);
    let mut attempts = 0usize;
    let outcome = execute_crash_recovery_attempts(
        5,
        &backoffs,
        |expected| should_exit_for_generation(expected, current_gen.load(Ordering::SeqCst)),
        |_| {
            attempts += 1;
            Err("transient lock".to_string())
        },
        |_| {
            current_gen.store(6, Ordering::SeqCst);
        },
    );
    assert_eq!(outcome, CrashRecoveryOutcome::Superseded);
    assert_eq!(exit_code_for_recovery(outcome, 0), None);
    assert_eq!(
        attempts, 1,
        "must not retry clear after new host superseded"
    );
}

#[test]
fn crash_recovery_returns_exhausted_and_never_exits_zero_on_persistent_failure() {
    let backoffs = [Duration::from_millis(10), Duration::from_millis(20)];
    let mut attempts = 0usize;
    let outcome = execute_crash_recovery_attempts(
        9,
        &backoffs,
        |expected| should_exit_for_generation(expected, 9),
        |_| {
            attempts += 1;
            Err("persistent commit error".to_string())
        },
        |_| {},
    );
    assert_eq!(outcome, CrashRecoveryOutcome::Exhausted);
    assert_eq!(exit_code_for_recovery(outcome, 0), Some(1));
    assert_eq!(exit_code_for_recovery(outcome, 1), None);
    assert_eq!(attempts, 3);
}

#[test]
fn failed_apply_version_and_invalid_requests_do_not_cancel_crash_recovery() {
    let applied_counter = AtomicU64::new(0);
    let apply_req = DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    };
    let full_ok = ScWriteOutcome {
        updated: 1,
        failed: 0,
        committed: true,
        applied: true,
    };
    let no_effect_fail = ScWriteOutcome::default();

    let applied_gen = match record_request_outcome(&apply_req, full_ok, &applied_counter) {
        MutationTransition::ArmWatchdog {
            applied_gen,
            replace_existing: true,
            ..
        } => applied_gen,
        other => panic!("expected ArmWatchdog(replace_existing=true), got {other:?}"),
    };
    assert_eq!(applied_gen, 1);

    assert_eq!(
        record_request_outcome(&DaemonRequest::Version, full_ok, &applied_counter),
        MutationTransition::NoChange
    );
    assert_eq!(
        record_request_outcome(&apply_req, no_effect_fail, &applied_counter),
        MutationTransition::NoChange
    );
    assert_eq!(
        record_request_outcome(&DaemonRequest::Clear, no_effect_fail, &applied_counter),
        MutationTransition::NoChange
    );
    assert_eq!(applied_counter.load(Ordering::SeqCst), 1);

    let mut clears = 0usize;
    let outcome = execute_crash_recovery_attempts(
        applied_gen,
        &[Duration::from_millis(1)],
        |expected| should_exit_for_generation(expected, applied_counter.load(Ordering::SeqCst)),
        |_| {
            clears += 1;
            Ok(())
        },
        |_| {},
    );
    assert_eq!(outcome, CrashRecoveryOutcome::Recovered);
    assert_eq!(clears, 1);

    let next_transition = record_request_outcome(&apply_req, full_ok, &applied_counter);
    assert!(matches!(
        next_transition,
        MutationTransition::ArmWatchdog {
            applied_gen: 2,
            replace_existing: true,
            ..
        }
    ));
    let mut stale_clears = 0usize;
    let stale_outcome = execute_crash_recovery_attempts(
        applied_gen,
        &[Duration::from_millis(1)],
        |expected| should_exit_for_generation(expected, applied_counter.load(Ordering::SeqCst)),
        |_| {
            stale_clears += 1;
            Ok(())
        },
        |_| {},
    );
    assert_eq!(stale_outcome, CrashRecoveryOutcome::Superseded);
    assert_eq!(stale_clears, 0);
}

#[test]
fn partial_apply_arms_watchdog_preserving_previous_owners_and_partial_clear_keeps_watchdog() {
    let applied_counter = AtomicU64::new(0);
    let req_a = DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    };
    let req_b = DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "127.0.0.1".to_string(),
        http_port: 1088,
    };

    let full_ok = ScWriteOutcome {
        updated: 2,
        failed: 0,
        committed: true,
        applied: true,
    };
    assert!(matches!(
        record_request_outcome(&req_a, full_ok, &applied_counter),
        MutationTransition::ArmWatchdog {
            applied_gen: 1,
            replace_existing: true,
        }
    ));

    let partial_outcome = ScWriteOutcome {
        updated: 1,
        failed: 1,
        committed: true,
        applied: true,
    };
    assert_eq!(
        record_request_outcome(&req_b, partial_outcome, &applied_counter),
        MutationTransition::ArmWatchdog {
            applied_gen: 2,
            replace_existing: false,
        }
    );

    let clear_apply_failed = ScWriteOutcome {
        updated: 2,
        failed: 0,
        committed: true,
        applied: false,
    };
    assert_eq!(
        record_request_outcome(&DaemonRequest::Clear, clear_apply_failed, &applied_counter),
        MutationTransition::NoChange
    );
    assert_eq!(applied_counter.load(Ordering::SeqCst), 2);

    let clear_ok = ScWriteOutcome {
        updated: 0,
        failed: 0,
        committed: false,
        applied: true,
    };
    assert_eq!(
        record_request_outcome(&DaemonRequest::Clear, clear_ok, &applied_counter),
        MutationTransition::DisarmWatchdog
    );
    assert_eq!(applied_counter.load(Ordering::SeqCst), 3);
}

#[test]
fn clear_exit_barrier_respects_active_peers_and_pending_state() {
    assert!(should_exit_for_clear(3, 3, 1, false, false));
    assert!(should_exit_for_clear(3, 3, 0, true, false));
    assert!(!should_exit_for_clear(3, 3, 1, true, false));
    assert!(!should_exit_for_clear(3, 3, 2, false, false));
    assert!(!should_exit_for_clear(3, 4, 1, false, false));
    assert!(!should_exit_for_clear(3, 3, 1, false, true));
}

#[test]
fn injectable_daemon_runtime_handles_apply_clear_watchdog_and_peer_exit_lifecycle() {
    struct MockBackend {
        fail_clear: Mutex<bool>,
        pid_exited: Mutex<bool>,
        owned: Mutex<bool>,
        pending_apply: Mutex<bool>,
        installed_sources: Mutex<Vec<i32>>,
        cancelled_sources: Mutex<Vec<usize>>,
        spawned_recoveries: Mutex<Vec<(i32, u64)>>,
    }

    impl DaemonBackendOps for MockBackend {
        fn apply_patch(
            &self,
            _patch: &ProxyPatch,
            _ownership: &AppliedProxyOwnership,
        ) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
            *self.owned.lock().unwrap() = true;
            (
                ScWriteOutcome {
                    updated: 1,
                    failed: 0,
                    committed: true,
                    applied: true,
                },
                Ok(1),
            )
        }

        fn clear_owned(&self) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
            if *self.fail_clear.lock().unwrap() {
                return (
                    ScWriteOutcome::default(),
                    Err(SysProxyError::sys_config(
                        DaemonErrorCode::ScPrefsLockTimeout,
                    )),
                );
            }
            *self.owned.lock().unwrap() = false;
            (
                ScWriteOutcome {
                    updated: 1,
                    failed: 0,
                    committed: true,
                    applied: true,
                },
                Ok(1),
            )
        }

        fn has_pending_apply(&self) -> bool {
            *self.pending_apply.lock().unwrap()
        }

        fn has_owned_services(&self) -> bool {
            *self.owned.lock().unwrap()
        }

        fn is_pid_exited(&self, _pid: i32) -> bool {
            *self.pid_exited.lock().unwrap()
        }

        fn install_proc_exit_source(&self, pid: i32) -> Option<usize> {
            let mut sources = self.installed_sources.lock().unwrap();
            sources.push(pid);
            Some(sources.len())
        }

        fn cancel_proc_exit_source(&self, source_addr: usize) {
            self.cancelled_sources.lock().unwrap().push(source_addr);
        }

        fn spawn_crash_recovery(&self, pid: i32, applied_gen: u64) {
            self.spawned_recoveries
                .lock()
                .unwrap()
                .push((pid, applied_gen));
        }

        fn spawn_pid_exit_poll_fallback(&self, _pid: i32, _applied_gen: u64) {}
    }

    let rt = DaemonRuntime::default();
    let backend = MockBackend {
        fail_clear: Mutex::new(true),
        pid_exited: Mutex::new(false),
        owned: Mutex::new(false),
        pending_apply: Mutex::new(false),
        installed_sources: Mutex::new(Vec::new()),
        cancelled_sources: Mutex::new(Vec::new()),
        spawned_recoveries: Mutex::new(Vec::new()),
    };

    rt.on_peer_accepted();
    let apply_req = DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    };

    // 1. Apply arms host watchdog and installs proc exit source for peer PID 4242.
    let (resp, exit_gen) = rt.handle_request(&apply_req, 4242, &backend);
    assert!(resp.ok);
    assert!(exit_gen.is_none());
    assert!(rt.has_live_watchdog());
    assert_eq!(rt.applied_generation(), 1);
    assert_eq!(*backend.installed_sources.lock().unwrap(), vec![4242]);

    // 2. Failed Clear preserves watchdog and never schedules daemon exit.
    let (resp, exit_gen) = rt.handle_request(&DaemonRequest::Clear, 4242, &backend);
    assert!(!resp.ok);
    assert!(exit_gen.is_none());
    assert!(rt.has_live_watchdog());

    // 3. Successful Clear disarms watchdog, cancels proc source, and schedules exit barrier.
    *backend.fail_clear.lock().unwrap() = false;
    let (resp, exit_gen) = rt.handle_request(&DaemonRequest::Clear, 4242, &backend);
    assert!(resp.ok);
    let expected_gen = exit_gen.expect("clear must schedule exit barrier");
    assert!(!rt.has_live_watchdog());
    assert_eq!(*backend.cancelled_sources.lock().unwrap(), vec![1]);

    // Exit barrier approves exit when only this peer is connected; rejects if another peer joins.
    let first_closed = AtomicBool::new(false);
    assert!(rt.run_clear_exit_barrier(expected_gen, &first_closed, &backend, || {}));
    rt.on_peer_accepted();
    assert!(!rt.run_clear_exit_barrier(expected_gen, &first_closed, &backend, || {}));
    let second_closed = AtomicBool::new(false);
    rt.on_peer_disconnected(&second_closed);
    assert!(rt.run_clear_exit_barrier(expected_gen, &first_closed, &backend, || {}));

    // 4. If host exits immediately during Apply, runtime claims crash recovery right away.
    *backend.pid_exited.lock().unwrap() = true;
    let (resp, _) = rt.handle_request(&apply_req, 5151, &backend);
    assert!(resp.ok);
    assert_eq!(
        *backend.spawned_recoveries.lock().unwrap(),
        vec![(5151, rt.applied_generation())]
    );
    assert!(rt.is_recovery_generation_current(rt.applied_generation()));
}
