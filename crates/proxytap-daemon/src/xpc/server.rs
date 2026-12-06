use std::ffi::{CStr, CString, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use block2::RcBlock;
use proxytap_logger::{LoggerEntry, error, info, warn};

use super::ffi::{
    _dispatch_source_type_proc, DISPATCH_PROC_EXIT, DispatchSource, PAYLOAD_KEY,
    XPC_CONNECTION_MACH_SERVICE_LISTENER, XpcObject, dispatch_get_global_queue, dispatch_main,
    dispatch_release, dispatch_resume, dispatch_source_cancel, dispatch_source_create,
    dispatch_source_set_event_handler_f, is_pid_exited, xpc_connection_cancel,
    xpc_connection_create_mach_service, xpc_connection_get_pid, xpc_connection_resume,
    xpc_connection_send_barrier, xpc_connection_send_message, xpc_connection_set_event_handler,
    xpc_connection_set_peer_code_signing_requirement, xpc_dictionary_create_reply,
    xpc_dictionary_get_string, xpc_dictionary_set_string, xpc_get_type, xpc_release,
    xpc_type_connection, xpc_type_dictionary, xpc_type_error,
};
use crate::mutation::{AppliedProxyOwnership, ProxyPatch, build_patch};
use crate::sc_prefs::{
    ScWriteOutcome, apply_patch_to_system_with_ownership,
    clear_owned_proxies_from_system_with_outcome, has_owned_services, has_pending_apply,
};
use crate::{
    APP_BUNDLE_ID, DAEMON_LABEL, DAEMON_VERSION, DaemonErrorCode, DaemonRequest, DaemonResponse,
    SysProxyError, TEAM_ID,
};

#[derive(Default)]
struct PeerTracker {
    active_peers: usize,
    accept_seq: u64,
}

#[derive(Default)]
struct HostWatchdog {
    watched_pid: i32,
    source_addr: Option<usize>,
    /// True while this daemon instance holds active host-applied ownership waiting on the host PID.
    active_host_ownership: bool,
    /// True while a crash-recovery background loop is actively retrying cleanup.
    recovery_in_progress: bool,
    applied_gen: u64,
}

impl HostWatchdog {
    fn has_live_watchdog(&self) -> bool {
        self.active_host_ownership || self.recovery_in_progress
    }
}

/// Injectable daemon backend operations so `DaemonRuntime` request handling and watchdog state
/// transitions can be unit-tested end-to-end without touching live macOS `SCPreferences` or
/// `libdispatch` proc-exit sources.
pub(super) trait DaemonBackendOps {
    fn apply_patch(
        &self,
        patch: &ProxyPatch,
        ownership: &AppliedProxyOwnership,
    ) -> (ScWriteOutcome, Result<usize, SysProxyError>);
    fn clear_owned(&self) -> (ScWriteOutcome, Result<usize, SysProxyError>);
    fn has_pending_apply(&self) -> bool;
    fn has_owned_services(&self) -> bool;
    fn is_pid_exited(&self, pid: i32) -> bool;
    fn install_proc_exit_source(&self, pid: i32) -> Option<usize>;
    fn cancel_proc_exit_source(&self, source_addr: usize);
    fn spawn_crash_recovery(&self, pid: i32, applied_gen: u64);
    fn spawn_pid_exit_poll_fallback(&self, pid: i32, applied_gen: u64);
}

struct RealDaemonBackendOps;

impl DaemonBackendOps for RealDaemonBackendOps {
    fn apply_patch(
        &self,
        patch: &ProxyPatch,
        ownership: &AppliedProxyOwnership,
    ) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
        apply_patch_to_system_with_ownership(patch, ownership)
    }

    fn clear_owned(&self) -> (ScWriteOutcome, Result<usize, SysProxyError>) {
        clear_owned_proxies_from_system_with_outcome()
    }

    fn has_pending_apply(&self) -> bool {
        has_pending_apply()
    }

    fn has_owned_services(&self) -> bool {
        has_owned_services()
    }

    fn is_pid_exited(&self, pid: i32) -> bool {
        is_pid_exited(pid)
    }

    fn install_proc_exit_source(&self, pid: i32) -> Option<usize> {
        unsafe {
            let queue = dispatch_get_global_queue(0, 0);
            let src = dispatch_source_create(
                ptr::addr_of!(_dispatch_source_type_proc),
                pid as usize,
                DISPATCH_PROC_EXIT,
                queue,
            );
            if src.is_null() {
                return None;
            }
            dispatch_source_set_event_handler_f(src, on_host_process_exit);
            dispatch_resume(src);
            Some(src as usize)
        }
    }

    fn cancel_proc_exit_source(&self, source_addr: usize) {
        let src = source_addr as DispatchSource;
        unsafe {
            dispatch_source_cancel(src);
            dispatch_release(src);
        }
    }

    fn spawn_crash_recovery(&self, pid: i32, applied_gen: u64) {
        let _ = std::thread::Builder::new()
            .name("proxytap-crash-recovery".to_string())
            .spawn(move || run_crash_recovery(global_runtime(), pid, applied_gen));
    }

    fn spawn_pid_exit_poll_fallback(&self, pid: i32, applied_gen: u64) {
        let _ = std::thread::Builder::new()
            .name("proxytap-pid-watchdog".to_string())
            .spawn(move || {
                let rt = global_runtime();
                loop {
                    std::thread::sleep(Duration::from_millis(250));
                    if rt.applied_generation.load(Ordering::SeqCst) != applied_gen {
                        return;
                    }
                    if is_pid_exited(pid) {
                        let pending = {
                            let _op_guard = rt.op_lock.lock().unwrap_or_else(|e| e.into_inner());
                            rt.take_pending_crash_recovery_locked(&RealDaemonBackendOps)
                        };
                        if let Some((pid, gen_val)) = pending {
                            run_crash_recovery(rt, pid, gen_val);
                        }
                        return;
                    }
                }
            });
    }
}

/// Encapsulates all mutable LaunchDaemon server state (generations, peer count, host PID watchdog,
/// and operation lock). Production XPC callbacks route through a single `OnceLock<DaemonRuntime>`,
/// while unit tests construct isolated `DaemonRuntime::default()` instances with mock backends.
///
/// Lock order invariant: `op_lock` -> `watchdog` -> `peers`.
#[derive(Default)]
pub(super) struct DaemonRuntime {
    /// Incremented ONLY when a mutating request (`Apply` or `Clear`) arrives, so read-only `Version`
    /// probes and malformed payloads do not prevent an idle daemon from exiting cleanly after `Clear`.
    mutation_request_generation: AtomicU64,
    /// Incremented ONLY under `op_lock` when a mutating request (`Apply` or `Clear`) actually
    /// commits side effects to SystemConfiguration. Read-only `Version` queries, malformed payloads,
    /// and side-effect-free failed attempts never advance this counter, so they can never cancel crash
    /// recovery for the still-active ownership.
    applied_generation: AtomicU64,
    peers: Mutex<PeerTracker>,
    watchdog: Mutex<HostWatchdog>,
    op_lock: Mutex<()>,
}

static GLOBAL_RUNTIME: OnceLock<DaemonRuntime> = OnceLock::new();

fn global_runtime() -> &'static DaemonRuntime {
    GLOBAL_RUNTIME.get_or_init(DaemonRuntime::default)
}

impl DaemonRuntime {
    pub(super) fn on_peer_accepted(&self) {
        let mut tracker = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        tracker.active_peers = tracker.active_peers.saturating_add(1);
        tracker.accept_seq = tracker.accept_seq.wrapping_add(1);
    }

    pub(super) fn on_peer_disconnected(&self, peer_closed: &AtomicBool) {
        let mut tracker = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if !peer_closed.swap(true, Ordering::SeqCst) {
            tracker.active_peers = tracker.active_peers.saturating_sub(1);
        }
    }

    #[cfg(test)]
    pub(super) fn has_live_watchdog(&self) -> bool {
        self.watchdog
            .lock()
            .is_ok_and(|state| state.has_live_watchdog())
    }

    #[cfg(test)]
    pub(super) fn applied_generation(&self) -> u64 {
        self.applied_generation.load(Ordering::SeqCst)
    }

    fn cancel_watchdog_source_locked<B: DaemonBackendOps>(state: &mut HostWatchdog, backend: &B) {
        if let Some(addr) = state.source_addr.take() {
            backend.cancel_proc_exit_source(addr);
        }
        state.watched_pid = 0;
    }

    fn disarm_host_watchdog<B: DaemonBackendOps>(&self, backend: &B) {
        if let Ok(mut state) = self.watchdog.lock() {
            state.active_host_ownership = false;
            state.recovery_in_progress = false;
            state.applied_gen = 0;
            Self::cancel_watchdog_source_locked(&mut state, backend);
        }
    }

    fn arm_host_watchdog_locked<B: DaemonBackendOps>(
        &self,
        peer_pid: i32,
        applied_gen: u64,
        backend: &B,
    ) {
        let (already_exited, needs_poll_fallback) = {
            let Ok(mut state) = self.watchdog.lock() else {
                return;
            };
            state.active_host_ownership = true;
            state.recovery_in_progress = false;
            state.applied_gen = applied_gen;

            if peer_pid <= 1 {
                return;
            }

            let mut source_created = state.watched_pid == peer_pid && state.source_addr.is_some();
            if !source_created {
                Self::cancel_watchdog_source_locked(&mut state, backend);
                // Always record `watched_pid` BEFORE `dispatch_source_create`: if the host exited
                // right after `Apply`, Darwin returns NULL for `DISPATCH_PROC_EXIT`, and
                // `take_pending_crash_recovery_locked()` still needs `watched_pid == peer_pid`.
                state.watched_pid = peer_pid;
                if let Some(src_addr) = backend.install_proc_exit_source(peer_pid) {
                    state.source_addr = Some(src_addr);
                    source_created = true;
                }
            }
            let exited = backend.is_pid_exited(peer_pid);
            (exited, !exited && !source_created)
        };

        if already_exited
            && let Some((pid, applied_gen)) = self.take_pending_crash_recovery_locked(backend)
        {
            backend.spawn_crash_recovery(pid, applied_gen);
        } else if needs_poll_fallback {
            backend.spawn_pid_exit_poll_fallback(peer_pid, applied_gen);
        }
    }

    /// Must be called while holding `self.op_lock`. Claims the pending crash recovery state once
    /// and disarms the proc-exit dispatch source while retaining persisted per-service ownership in
    /// `ScPersistenceState` so a concurrent `Clear` or partial `Apply` during backoff sees all owners.
    pub(super) fn take_pending_crash_recovery_locked<B: DaemonBackendOps>(
        &self,
        backend: &B,
    ) -> Option<(i32, u64)> {
        let Ok(mut state) = self.watchdog.lock() else {
            return None;
        };
        let pid = state.watched_pid;
        if pid <= 1 || !backend.is_pid_exited(pid) {
            return None;
        }
        state.active_host_ownership = false;
        let applied_gen = state.applied_gen;
        Self::cancel_watchdog_source_locked(&mut state, backend);
        if !backend.has_owned_services() {
            return None;
        }
        state.recovery_in_progress = true;
        Some((pid, applied_gen))
    }

    pub(super) fn is_recovery_generation_current(&self, applied_gen: u64) -> bool {
        if !should_exit_for_generation(applied_gen, self.applied_generation.load(Ordering::SeqCst))
        {
            return false;
        }
        self.watchdog
            .lock()
            .is_ok_and(|state| state.watched_pid == 0 && !state.active_host_ownership)
    }

    /// Runs the clear-exit check under `op_lock -> watchdog -> peers` and invokes `on_exit`
    /// while still holding `peers` so `listener_handler` cannot accept a new peer between the
    /// check and `std::process::exit(0)`. Loads `peer_closed` strictly AFTER locking `self.peers`
    /// so `peer_closed` and `tracker.active_peers` stay mutually consistent with `on_peer_disconnected`.
    pub(super) fn run_clear_exit_barrier<B: DaemonBackendOps>(
        &self,
        expected_mut_gen: u64,
        peer_closed: &AtomicBool,
        backend: &B,
        on_exit: impl FnOnce(),
    ) -> bool {
        let _op_guard = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        let has_ownership_or_pending = backend.has_pending_apply()
            || self.watchdog.lock().is_ok_and(|s| s.has_live_watchdog());
        let tracker = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let closed_now = peer_closed.load(Ordering::SeqCst);
        if should_exit_for_clear(
            expected_mut_gen,
            self.mutation_request_generation.load(Ordering::SeqCst),
            tracker.active_peers,
            closed_now,
            has_ownership_or_pending,
        ) {
            on_exit();
            return true;
        }
        false
    }

    pub(super) fn handle_request<B: DaemonBackendOps>(
        &self,
        req: &DaemonRequest,
        peer_pid: i32,
        backend: &B,
    ) -> (DaemonResponse, Option<u64>) {
        match req {
            DaemonRequest::Version => (DaemonResponse::ok_with_version(DAEMON_VERSION), None),
            DaemonRequest::Clear => {
                let mut_gen = self
                    .mutation_request_generation
                    .fetch_add(1, Ordering::SeqCst)
                    + 1;
                let _op_guard = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
                let (outcome, res) = backend.clear_owned();
                match record_request_outcome(req, outcome, &self.applied_generation) {
                    MutationTransition::DisarmWatchdog => self.disarm_host_watchdog(backend),
                    MutationTransition::ArmWatchdog { .. } | MutationTransition::NoChange => {}
                }
                match res {
                    Ok(_) if outcome.fully_succeeded() => {
                        let exit = should_exit_after_request(req, true).then_some(mut_gen);
                        (DaemonResponse::ok_with_version(DAEMON_VERSION), exit)
                    }
                    Ok(_) => (
                        DaemonResponse::err_code(DaemonErrorCode::ClearApplyIncomplete),
                        None,
                    ),
                    Err(err) => {
                        let entry = LoggerEntry::new().with_error(&err);
                        error!(entry = entry, "daemon failed to clear owned system proxy");
                        (err.to_daemon_response(), None)
                    }
                }
            }
            other => {
                let _mut_gen = self
                    .mutation_request_generation
                    .fetch_add(1, Ordering::SeqCst)
                    + 1;
                let _op_guard = self.op_lock.lock().unwrap_or_else(|e| e.into_inner());
                let patch = match build_patch(other) {
                    Ok(p) => p,
                    Err(err) => {
                        let entry = LoggerEntry::new().with_error(&err);
                        error!(entry = entry, "daemon received invalid apply request");
                        return (err.to_daemon_response(), None);
                    }
                };
                let Some(ownership) = AppliedProxyOwnership::from_request(other) else {
                    return (
                        DaemonResponse::err_code(DaemonErrorCode::InvalidRequest),
                        None,
                    );
                };
                let (outcome, res) = backend.apply_patch(&patch, &ownership);
                match record_request_outcome(req, outcome, &self.applied_generation) {
                    MutationTransition::ArmWatchdog { applied_gen, .. } => {
                        self.arm_host_watchdog_locked(peer_pid, applied_gen, backend);
                    }
                    MutationTransition::DisarmWatchdog => self.disarm_host_watchdog(backend),
                    MutationTransition::NoChange => {}
                }
                match res {
                    Ok(_) => (DaemonResponse::ok_with_version(DAEMON_VERSION), None),
                    Err(err) => {
                        let entry = LoggerEntry::new().with_error(&err);
                        error!(entry = entry, "daemon failed to apply system proxy");
                        (err.to_daemon_response(), None)
                    }
                }
            }
        }
    }
}

pub fn run_daemon_server() -> ! {
    let c_service = CString::new(DAEMON_LABEL).expect("valid daemon label");
    let requirement_str = format!(
        "identifier \"{APP_BUNDLE_ID}\" and anchor apple generic and certificate leaf[subject.OU] = \"{TEAM_ID}\""
    );
    let c_requirement = CString::new(requirement_str).expect("valid signing requirement");
    let rt = global_runtime();

    unsafe {
        let listener = xpc_connection_create_mach_service(
            c_service.as_ptr(),
            ptr::null_mut(),
            XPC_CONNECTION_MACH_SERVICE_LISTENER,
        );
        assert!(!listener.is_null(), "failed to create XPC Mach listener");

        let listener_handler = RcBlock::new(move |event: XpcObject| {
            if event.is_null() {
                return;
            }
            if xpc_get_type(event) != xpc_type_connection() {
                warn!("xpc listener received non-connection event");
                return;
            }

            let peer = event;
            let rc = xpc_connection_set_peer_code_signing_requirement(peer, c_requirement.as_ptr());
            if rc != 0 {
                let entry = LoggerEntry::new().with_entry("code", rc);
                error!(entry = entry, "failed to set peer code signing requirement");
                xpc_connection_cancel(peer);
                return;
            }

            rt.on_peer_accepted();
            let peer_closed = Arc::new(AtomicBool::new(false));
            let peer_closed_for_handler = Arc::clone(&peer_closed);
            let peer_handler = RcBlock::new(move |msg: XpcObject| {
                if msg.is_null() {
                    return;
                }
                let kind = xpc_get_type(msg);
                if kind == xpc_type_error() {
                    rt.on_peer_disconnected(&peer_closed_for_handler);
                    // Cancel disconnected/invalid peer so XPC releases peer resources cleanly.
                    xpc_connection_cancel(peer);
                    return;
                }
                if kind != xpc_type_dictionary() {
                    return;
                }
                let peer_pid = xpc_connection_get_pid(peer);
                let (response, exit_mut_gen) = handle_xpc_message(rt, msg, peer_pid);
                let reply = xpc_dictionary_create_reply(msg);
                if reply.is_null() {
                    return;
                }
                if let Ok(json) = serde_json::to_string(&response)
                    && let Ok(c_json) = CString::new(json)
                {
                    xpc_dictionary_set_string(reply, PAYLOAD_KEY.as_ptr().cast(), c_json.as_ptr());
                }
                xpc_connection_send_message(peer, reply);
                xpc_release(reply);

                if let Some(expected_mut_gen) = exit_mut_gen {
                    let peer_closed_for_barrier = Arc::clone(&peer_closed_for_handler);
                    let exit_barrier = RcBlock::new(move || {
                        rt.run_clear_exit_barrier(
                            expected_mut_gen,
                            &peer_closed_for_barrier,
                            &RealDaemonBackendOps,
                            || {
                                info!(
                                    "proxytap-daemon exiting cleanly after clearing system proxy"
                                );
                                std::process::exit(0);
                            },
                        );
                    });
                    xpc_connection_send_barrier(peer, &exit_barrier);
                }
            });

            xpc_connection_set_event_handler(peer, &peer_handler);
            xpc_connection_resume(peer);
        });

        xpc_connection_set_event_handler(listener, &listener_handler);
        xpc_connection_resume(listener);

        let entry = LoggerEntry::new()
            .with_entry("service", DAEMON_LABEL)
            .with_entry("version", DAEMON_VERSION);
        info!(entry = entry, "proxytap-daemon listening on mach service");

        // Leak block handles intentionally because dispatch_main() never returns.
        std::mem::forget(listener_handler);
        dispatch_main();
    }
}

extern "C" fn on_host_process_exit(_ctx: *mut c_void) {
    let rt = global_runtime();
    let pending = {
        let _op_guard = rt.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        rt.take_pending_crash_recovery_locked(&RealDaemonBackendOps)
    };
    if let Some((pid, applied_gen)) = pending {
        run_crash_recovery(rt, pid, applied_gen);
    }
}

unsafe fn handle_xpc_message(
    rt: &DaemonRuntime,
    msg: XpcObject,
    peer_pid: i32,
) -> (DaemonResponse, Option<u64>) {
    let raw = unsafe { xpc_dictionary_get_string(msg, PAYLOAD_KEY.as_ptr().cast()) };
    if raw.is_null() {
        return (
            DaemonResponse::err_code(DaemonErrorCode::MissingPayloadField),
            None,
        );
    }
    let Ok(text) = unsafe { CStr::from_ptr(raw) }.to_str() else {
        return (
            DaemonResponse::err_code(DaemonErrorCode::PayloadNotUtf8),
            None,
        );
    };
    let req: DaemonRequest = match serde_json::from_str(text) {
        Ok(r) => r,
        Err(err) => {
            return (
                DaemonResponse::err_code_with_detail(
                    DaemonErrorCode::RequestParseFailed,
                    err.to_string(),
                ),
                None,
            );
        }
    };
    rt.handle_request(&req, peer_pid, &RealDaemonBackendOps)
}

pub(super) fn should_exit_after_request(req: &DaemonRequest, ok: bool) -> bool {
    ok && matches!(req, DaemonRequest::Clear)
}

pub(super) fn should_exit_for_generation(expected_gen: u64, current_gen: u64) -> bool {
    expected_gen == current_gen
}

pub(super) fn should_exit_for_clear(
    expected_mut_gen: u64,
    current_mut_gen: u64,
    active_peers: usize,
    peer_closed: bool,
    has_ownership_or_pending: bool,
) -> bool {
    let other_peers = if peer_closed {
        active_peers
    } else {
        active_peers.saturating_sub(1)
    };
    expected_mut_gen == current_mut_gen && other_peers == 0 && !has_ownership_or_pending
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CrashRecoveryOutcome {
    Recovered,
    Superseded,
    Exhausted,
}

/// Fast exponential backoff for transient `SCPreferencesLock` contention (~12.75s), followed by
/// bounded periodic retries so a temporarily locked system configuration never leaves stale proxy
/// settings behind after a host crash.
const CRASH_RECOVERY_FAST_BACKOFFS: &[Duration] = &[
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(5),
];
const CRASH_RECOVERY_SLOW_RETRY_COUNT: usize = 30;
const CRASH_RECOVERY_SLOW_RETRY_INTERVAL: Duration = Duration::from_secs(10);

fn crash_recovery_backoff_schedule() -> Vec<Duration> {
    let mut delays =
        Vec::with_capacity(CRASH_RECOVERY_FAST_BACKOFFS.len() + CRASH_RECOVERY_SLOW_RETRY_COUNT);
    delays.extend_from_slice(CRASH_RECOVERY_FAST_BACKOFFS);
    delays.extend(std::iter::repeat_n(
        CRASH_RECOVERY_SLOW_RETRY_INTERVAL,
        CRASH_RECOVERY_SLOW_RETRY_COUNT,
    ));
    delays
}

pub(super) fn exit_code_for_recovery(
    outcome: CrashRecoveryOutcome,
    active_peers: usize,
) -> Option<i32> {
    if active_peers > 0 {
        return None;
    }
    match outcome {
        CrashRecoveryOutcome::Recovered => Some(0),
        CrashRecoveryOutcome::Superseded => None,
        CrashRecoveryOutcome::Exhausted => Some(1),
    }
}

pub(super) fn execute_crash_recovery_attempts<FCheck, FClear, FSleep>(
    applied_gen: u64,
    backoffs: &[Duration],
    mut is_current: FCheck,
    mut attempt_clear: FClear,
    mut sleep_fn: FSleep,
) -> CrashRecoveryOutcome
where
    FCheck: FnMut(u64) -> bool,
    FClear: FnMut(usize) -> Result<(), String>,
    FSleep: FnMut(Duration),
{
    for attempt in 0..=backoffs.len() {
        if !is_current(applied_gen) {
            return CrashRecoveryOutcome::Superseded;
        }
        match attempt_clear(attempt) {
            Ok(()) => {
                return if is_current(applied_gen) {
                    CrashRecoveryOutcome::Recovered
                } else {
                    CrashRecoveryOutcome::Superseded
                };
            }
            Err(_) => {
                if let Some(&delay) = backoffs.get(attempt) {
                    sleep_fn(delay);
                }
            }
        }
    }
    if is_current(applied_gen) {
        CrashRecoveryOutcome::Exhausted
    } else {
        CrashRecoveryOutcome::Superseded
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MutationTransition {
    ArmWatchdog {
        applied_gen: u64,
        replace_existing: bool,
    },
    DisarmWatchdog,
    NoChange,
}

pub(super) fn record_request_outcome(
    req: &DaemonRequest,
    outcome: ScWriteOutcome,
    applied_gen_counter: &AtomicU64,
) -> MutationTransition {
    match req {
        DaemonRequest::Version => MutationTransition::NoChange,
        DaemonRequest::Clear => {
            if outcome.fully_succeeded() {
                applied_gen_counter.fetch_add(1, Ordering::SeqCst);
                MutationTransition::DisarmWatchdog
            } else {
                MutationTransition::NoChange
            }
        }
        DaemonRequest::Apply { .. } => {
            if !outcome.fully_succeeded() && !outcome.has_side_effects() {
                return MutationTransition::NoChange;
            }
            let applied_gen = applied_gen_counter.fetch_add(1, Ordering::SeqCst) + 1;
            if AppliedProxyOwnership::from_request(req).is_some() {
                MutationTransition::ArmWatchdog {
                    applied_gen,
                    replace_existing: outcome.fully_succeeded(),
                }
            } else {
                MutationTransition::NoChange
            }
        }
    }
}

/// Retries clearing ProxyTap-owned system proxy settings without holding `rt.op_lock` across
/// backoff sleeps so a relaunched host can immediately supersede recovery. Never exits `0` unless
/// cleanup actually succeeded while `applied_gen` remained current and no XPC peers are connected.
fn run_crash_recovery(rt: &DaemonRuntime, pid: i32, applied_gen: u64) {
    let entry = LoggerEntry::new().with_entry("host_pid", pid);
    warn!(
        entry = entry,
        "host ProxyTap exited unexpectedly; restoring ProxyTap-owned system proxy settings"
    );

    let backoffs = crash_recovery_backoff_schedule();
    let total_attempts = backoffs.len() + 1;

    let outcome = execute_crash_recovery_attempts(
        applied_gen,
        &backoffs,
        |gen_val| rt.is_recovery_generation_current(gen_val),
        |attempt| {
            let _op_guard = rt.op_lock.lock().unwrap_or_else(|e| e.into_inner());
            if !rt.is_recovery_generation_current(applied_gen) {
                return Ok(());
            }
            let (write_outcome, res) = clear_owned_proxies_from_system_with_outcome();
            match res {
                Ok(_) if write_outcome.fully_succeeded() => Ok(()),
                Ok(_) => Err("SCPreferencesApplyChanges incomplete".to_string()),
                Err(err) => {
                    let entry = LoggerEntry::new()
                        .with_entry("host_pid", pid)
                        .with_entry("attempt", (attempt + 1).to_string())
                        .with_entry("max_attempts", total_attempts.to_string())
                        .with_error(&err);
                    error!(
                        entry = entry,
                        "failed to clear ProxyTap-owned system proxy after host crash; will retry"
                    );
                    Err(err.to_string())
                }
            }
        },
        std::thread::sleep,
    );

    // Lock order: op_lock -> watchdog -> peers.
    let _op_guard = rt.op_lock.lock().unwrap_or_else(|e| e.into_inner());
    let final_outcome = if rt.is_recovery_generation_current(applied_gen) {
        if let Ok(mut state) = rt.watchdog.lock() {
            state.recovery_in_progress = false;
        }
        outcome
    } else {
        CrashRecoveryOutcome::Superseded
    };

    let tracker = rt.peers.lock().unwrap_or_else(|e| e.into_inner());
    match exit_code_for_recovery(final_outcome, tracker.active_peers) {
        Some(0) => {
            info!("proxytap-daemon exiting cleanly after crash recovery");
            std::process::exit(0);
        }
        Some(code) => {
            let entry = LoggerEntry::new()
                .with_entry("host_pid", pid)
                .with_entry("attempts", total_attempts.to_string());
            error!(
                entry = entry,
                "exhausted crash recovery retries without clearing system proxy; exiting non-zero"
            );
            std::process::exit(code);
        }
        None => {
            info!("crash recovery superseded or peer connected; keeping daemon alive");
        }
    }
}
