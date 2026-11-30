use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;

use block2::{Block, RcBlock};
use proxytap_logger::{LoggerEntry, error, info, warn};

use crate::mutation::{AppliedProxyOwnership, build_patch};
use crate::sc_prefs::{
    ScWriteOutcome, apply_patch_to_system_with_services,
    clear_owned_proxies_from_system_with_outcome, has_pending_apply,
};
use crate::{
    APP_BUNDLE_ID, DAEMON_LABEL, DAEMON_VERSION, DaemonRequest, DaemonResponse, SysProxyError,
    TEAM_ID,
};

type XpcObject = *mut c_void;
type XpcConnection = *mut c_void;
type XpcType = *const c_void;
type DispatchQueue = *mut c_void;
type DispatchSource = *mut c_void;

const XPC_CONNECTION_MACH_SERVICE_LISTENER: u64 = 1 << 0;
const XPC_CONNECTION_MACH_SERVICE_PRIVILEGED: u64 = 1 << 1;
const DISPATCH_PROC_EXIT: usize = 0x8000_0000;
const ESRCH_ERRNO: i32 = 3;
const PAYLOAD_KEY: &[u8] = b"payload\0";
const XPC_REPLY_TIMEOUT: Duration = Duration::from_secs(3);

/// Incremented ONLY when a mutating request (`Apply` or `Clear`) arrives, so read-only `Version`
/// probes and malformed payloads do not prevent an idle daemon from exiting cleanly after `Clear`.
static MUTATION_REQUEST_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Incremented ONLY under `daemon_op_lock()` when a mutating request (`Apply` or `Clear`) actually
/// commits side effects to SystemConfiguration. Read-only `Version` queries, malformed payloads,
/// and side-effect-free failed attempts never advance this counter, so they can never cancel crash
/// recovery for the still-active ownership.
static APPLIED_GENERATION: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct PeerTracker {
    active_peers: usize,
    accept_seq: u64,
}

static PEER_TRACKER: OnceLock<Mutex<PeerTracker>> = OnceLock::new();

fn peer_tracker() -> &'static Mutex<PeerTracker> {
    PEER_TRACKER.get_or_init(|| Mutex::new(PeerTracker::default()))
}

fn push_unique_owner(owners: &mut Vec<AppliedProxyOwnership>, next: AppliedProxyOwnership) {
    if !owners.contains(&next) {
        owners.push(next);
    }
}

#[derive(Default)]
struct HostWatchdog {
    watched_pid: i32,
    source_addr: Option<usize>,
    /// Per-network-service active ownership so repeated partial failures on one service can update
    /// healthy services without ever evicting the still-active ownership on the failing service.
    service_owners: BTreeMap<String, AppliedProxyOwnership>,
    /// Fallback ownership entries not scoped to a single service key (e.g., carried over across
    /// recovery handoff or unit-test helpers). Deduplicated without silent eviction.
    fallback_owners: Vec<AppliedProxyOwnership>,
    /// Retained across crash-recovery backoff retries so a concurrent relaunched host issuing
    /// `Clear` or a partial `Apply` still sees and cleans up prior ownership before cancelling
    /// the recovery thread.
    pending_recovery_owners: Vec<AppliedProxyOwnership>,
    applied_gen: u64,
}

impl HostWatchdog {
    fn record_applied(
        &mut self,
        ownership: AppliedProxyOwnership,
        committed_services: &[String],
        replace_existing: bool,
    ) {
        if replace_existing {
            self.service_owners.clear();
            self.fallback_owners.clear();
            self.pending_recovery_owners.clear();
            if committed_services.is_empty() {
                self.fallback_owners.push(ownership);
            } else {
                for svc in committed_services {
                    self.service_owners.insert(svc.clone(), ownership.clone());
                }
            }
            return;
        }

        // Partial apply: fold any in-flight recovery owners into active ownership under the new
        // host's watchdog so they remain protected against both Clear and subsequent crashes.
        for pending in std::mem::take(&mut self.pending_recovery_owners) {
            push_unique_owner(&mut self.fallback_owners, pending);
        }
        if committed_services.is_empty() {
            push_unique_owner(&mut self.fallback_owners, ownership);
        } else {
            for svc in committed_services {
                self.service_owners.insert(svc.clone(), ownership.clone());
            }
        }
    }

    fn all_owners_dedup(&self) -> Vec<AppliedProxyOwnership> {
        let mut out = Vec::new();
        for owner in self.service_owners.values() {
            push_unique_owner(&mut out, owner.clone());
        }
        for owner in &self.fallback_owners {
            push_unique_owner(&mut out, owner.clone());
        }
        for owner in &self.pending_recovery_owners {
            push_unique_owner(&mut out, owner.clone());
        }
        out
    }

    fn has_any_owners(&self) -> bool {
        !self.service_owners.is_empty()
            || !self.fallback_owners.is_empty()
            || !self.pending_recovery_owners.is_empty()
    }

    fn has_active_owners(&self) -> bool {
        !self.service_owners.is_empty() || !self.fallback_owners.is_empty()
    }

    /// Transfers active ownership into `pending_recovery_owners` (kept in shared state until
    /// recovery succeeds or is fully superseded) and returns the deduplicated cleanup set.
    fn claim_owners_for_recovery(&mut self) -> Vec<AppliedProxyOwnership> {
        for (_, owner) in std::mem::take(&mut self.service_owners) {
            push_unique_owner(&mut self.pending_recovery_owners, owner);
        }
        for owner in std::mem::take(&mut self.fallback_owners) {
            push_unique_owner(&mut self.pending_recovery_owners, owner);
        }
        self.pending_recovery_owners.clone()
    }

    fn clear_all_owners(&mut self) {
        self.service_owners.clear();
        self.fallback_owners.clear();
        self.pending_recovery_owners.clear();
    }
}

#[cfg(test)]
fn merge_ownership(
    owners: &mut Vec<AppliedProxyOwnership>,
    next: AppliedProxyOwnership,
    replace_existing: bool,
) {
    if replace_existing {
        owners.clear();
        owners.push(next);
    } else {
        push_unique_owner(owners, next);
    }
}

static HOST_WATCHDOG: OnceLock<Mutex<HostWatchdog>> = OnceLock::new();
static DAEMON_OP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn watchdog_state() -> &'static Mutex<HostWatchdog> {
    HOST_WATCHDOG.get_or_init(|| Mutex::new(HostWatchdog::default()))
}

fn daemon_op_lock() -> &'static Mutex<()> {
    DAEMON_OP_LOCK.get_or_init(|| Mutex::new(()))
}

#[link(name = "System", kind = "dylib")]
unsafe extern "C" {
    static _xpc_type_connection: c_void;
    static _xpc_type_dictionary: c_void;
    static _xpc_type_error: c_void;
    static _dispatch_source_type_proc: c_void;

    fn xpc_connection_create_mach_service(
        name: *const c_char,
        targetq: DispatchQueue,
        flags: u64,
    ) -> XpcConnection;
    fn xpc_connection_get_pid(connection: XpcConnection) -> i32;
    fn xpc_connection_set_event_handler(
        connection: XpcConnection,
        handler: &Block<dyn Fn(XpcObject)>,
    );
    fn xpc_connection_set_peer_code_signing_requirement(
        connection: XpcConnection,
        requirement: *const c_char,
    ) -> c_int;
    fn xpc_connection_resume(connection: XpcConnection);
    fn xpc_connection_cancel(connection: XpcConnection);
    fn xpc_connection_send_message(connection: XpcConnection, message: XpcObject);
    fn xpc_connection_send_barrier(connection: XpcConnection, barrier: &Block<dyn Fn()>);
    fn xpc_connection_send_message_with_reply(
        connection: XpcConnection,
        message: XpcObject,
        replyq: DispatchQueue,
        handler: &Block<dyn Fn(XpcObject)>,
    );

    fn xpc_dictionary_create(
        keys: *const *const c_char,
        values: *const XpcObject,
        count: usize,
    ) -> XpcObject;
    fn xpc_dictionary_create_reply(original: XpcObject) -> XpcObject;
    fn xpc_dictionary_set_string(xdict: XpcObject, key: *const c_char, string: *const c_char);
    fn xpc_dictionary_get_string(xdict: XpcObject, key: *const c_char) -> *const c_char;
    fn xpc_get_type(object: XpcObject) -> XpcType;
    fn xpc_release(object: XpcObject);

    fn dispatch_get_global_queue(identifier: isize, flags: usize) -> DispatchQueue;
    fn dispatch_source_create(
        source_type: *const c_void,
        handle: usize,
        mask: usize,
        queue: DispatchQueue,
    ) -> DispatchSource;
    fn dispatch_source_set_event_handler_f(
        source: DispatchSource,
        handler: extern "C" fn(*mut c_void),
    );
    fn dispatch_source_cancel(source: DispatchSource);
    fn dispatch_resume(object: *mut c_void);
    fn dispatch_release(object: *mut c_void);
    fn kill(pid: i32, sig: c_int) -> c_int;

    fn dispatch_main() -> !;
}

fn xpc_type_connection() -> XpcType {
    ptr::addr_of!(_xpc_type_connection)
}

fn xpc_type_dictionary() -> XpcType {
    ptr::addr_of!(_xpc_type_dictionary)
}

fn xpc_type_error() -> XpcType {
    ptr::addr_of!(_xpc_type_error)
}

pub fn send_request(req: &DaemonRequest) -> Result<DaemonResponse, SysProxyError> {
    let payload_json = serde_json::to_string(req)?;
    let c_payload = CString::new(payload_json)
        .map_err(|_| SysProxyError::Xpc("请求 JSON 包含非法空字节".to_string()))?;
    let c_service = CString::new(DAEMON_LABEL)
        .map_err(|_| SysProxyError::Xpc("无效的 Mach 服务名".to_string()))?;

    unsafe {
        let conn = xpc_connection_create_mach_service(
            c_service.as_ptr(),
            ptr::null_mut(),
            XPC_CONNECTION_MACH_SERVICE_PRIVILEGED,
        );
        if conn.is_null() {
            return Err(SysProxyError::Xpc("创建 XPC 连接失败".to_string()));
        }

        let noop = RcBlock::new(|_event: XpcObject| {});
        xpc_connection_set_event_handler(conn, &noop);
        xpc_connection_resume(conn);

        let msg = xpc_dictionary_create(ptr::null(), ptr::null(), 0);
        if msg.is_null() {
            xpc_connection_cancel(conn);
            xpc_release(conn);
            return Err(SysProxyError::Xpc("创建 XPC 消息失败".to_string()));
        }
        xpc_dictionary_set_string(msg, PAYLOAD_KEY.as_ptr().cast(), c_payload.as_ptr());

        let (tx, rx) = mpsc::channel::<Result<DaemonResponse, SysProxyError>>();
        let tx_slot = Mutex::new(Some(tx));
        let reply_handler = RcBlock::new(move |reply: XpcObject| {
            let parsed = parse_reply(reply);
            if let Ok(mut guard) = tx_slot.lock()
                && let Some(sender) = guard.take()
            {
                let _ = sender.send(parsed);
            }
        });

        // Passing NULL for replyq lets libXPC deliver the reply on an internal concurrent queue,
        // avoiding any deadlock with the caller's thread and allowing a strict timeout.
        xpc_connection_send_message_with_reply(conn, msg, ptr::null_mut(), &reply_handler);
        xpc_release(msg);

        let result = match rx.recv_timeout(XPC_REPLY_TIMEOUT) {
            Ok(resp) => resp,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(SysProxyError::XpcTransport(
                "后台系统代理服务响应超时，请检查系统设置中的登录项与后台权限".to_string(),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(SysProxyError::XpcTransport(
                "后台系统代理服务连接已中断".to_string(),
            )),
        };

        xpc_connection_cancel(conn);
        xpc_release(conn);
        result
    }
}

unsafe fn parse_reply(reply: XpcObject) -> Result<DaemonResponse, SysProxyError> {
    if reply.is_null() {
        return Err(SysProxyError::Xpc("未收到后台服务响应".to_string()));
    }
    let kind = unsafe { xpc_get_type(reply) };
    if kind == xpc_type_error() {
        return Err(SysProxyError::Xpc(
            "后台服务未运行、尚未批准或签名校验未通过".to_string(),
        ));
    }
    if kind != xpc_type_dictionary() {
        return Err(SysProxyError::Xpc("后台服务返回了未知响应类型".to_string()));
    }
    let raw = unsafe { xpc_dictionary_get_string(reply, PAYLOAD_KEY.as_ptr().cast()) };
    if raw.is_null() {
        return Err(SysProxyError::Xpc("后台服务响应缺少 payload".to_string()));
    }
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .map_err(|e| SysProxyError::Xpc(format!("响应非 UTF-8：{e}")))?;
    let resp: DaemonResponse = serde_json::from_str(text)?;
    Ok(resp)
}

pub fn run_daemon_server() -> ! {
    let c_service = CString::new(DAEMON_LABEL).expect("valid daemon label");
    let requirement_str = format!(
        "identifier \"{APP_BUNDLE_ID}\" and anchor apple generic and certificate leaf[subject.OU] = \"{TEAM_ID}\""
    );
    let c_requirement = CString::new(requirement_str).expect("valid signing requirement");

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

            {
                let mut tracker = peer_tracker().lock().unwrap_or_else(|e| e.into_inner());
                tracker.active_peers = tracker.active_peers.saturating_add(1);
                tracker.accept_seq = tracker.accept_seq.wrapping_add(1);
            }
            let peer_closed = Arc::new(AtomicBool::new(false));
            let peer_closed_for_handler = Arc::clone(&peer_closed);
            let peer_handler = RcBlock::new(move |msg: XpcObject| {
                if msg.is_null() {
                    return;
                }
                let kind = xpc_get_type(msg);
                if kind == xpc_type_error() {
                    let mut tracker = peer_tracker().lock().unwrap_or_else(|e| e.into_inner());
                    if !peer_closed_for_handler.swap(true, Ordering::SeqCst) {
                        tracker.active_peers = tracker.active_peers.saturating_sub(1);
                    }
                    drop(tracker);
                    // Cancel disconnected/invalid peer so XPC releases peer resources cleanly.
                    xpc_connection_cancel(peer);
                    return;
                }
                if kind != xpc_type_dictionary() {
                    return;
                }
                let peer_pid = xpc_connection_get_pid(peer);
                let (response, exit_mut_gen) = handle_message(msg, peer_pid);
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
                        // Lock order: daemon_op_lock -> watchdog_state -> peer_tracker.
                        // Holding `peer_tracker` across `process::exit(0)` prevents `listener_handler`
                        // from accepting a new peer between the check and termination.
                        let _op_guard = daemon_op_lock().lock().unwrap_or_else(|e| e.into_inner());
                        let has_ownership_or_pending = has_pending_apply()
                            || watchdog_state().lock().is_ok_and(|s| s.has_any_owners());
                        let tracker = peer_tracker().lock().unwrap_or_else(|e| e.into_inner());
                        if should_exit_for_clear(
                            expected_mut_gen,
                            MUTATION_REQUEST_GENERATION.load(Ordering::SeqCst),
                            tracker.active_peers,
                            peer_closed_for_barrier.load(Ordering::SeqCst),
                            has_ownership_or_pending,
                        ) {
                            info!("proxytap-daemon exiting cleanly after clearing system proxy");
                            std::process::exit(0);
                        }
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

fn should_exit_after_request(req: &DaemonRequest, ok: bool) -> bool {
    ok && matches!(req, DaemonRequest::Clear)
}

fn should_exit_for_generation(expected_gen: u64, current_gen: u64) -> bool {
    expected_gen == current_gen
}

fn should_exit_for_clear(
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
enum CrashRecoveryOutcome {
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

fn exit_code_for_recovery(outcome: CrashRecoveryOutcome, active_peers: usize) -> Option<i32> {
    if active_peers > 0 {
        return None;
    }
    match outcome {
        CrashRecoveryOutcome::Recovered => Some(0),
        CrashRecoveryOutcome::Superseded => None,
        CrashRecoveryOutcome::Exhausted => Some(1),
    }
}

fn execute_crash_recovery_attempts<FCheck, FClear, FSleep>(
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

unsafe fn cancel_watchdog_source_locked(state: &mut HostWatchdog) {
    if let Some(addr) = state.source_addr.take() {
        let src = addr as DispatchSource;
        unsafe {
            dispatch_source_cancel(src);
            dispatch_release(src);
        }
    }
    state.watched_pid = 0;
}

fn is_pid_exited(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    unsafe {
        if kill(pid, 0) == 0 {
            return false;
        }
    }
    std::io::Error::last_os_error().raw_os_error() == Some(ESRCH_ERRNO)
}

fn disarm_host_watchdog() {
    if let Ok(mut state) = watchdog_state().lock() {
        state.clear_all_owners();
        state.applied_gen = 0;
        unsafe { cancel_watchdog_source_locked(&mut state) };
    }
}

fn arm_host_watchdog_locked(
    peer_pid: i32,
    ownership: AppliedProxyOwnership,
    committed_services: &[String],
    applied_gen: u64,
    replace_existing: bool,
) {
    let (already_exited, needs_poll_fallback) = {
        let Ok(mut state) = watchdog_state().lock() else {
            return;
        };
        state.record_applied(ownership, committed_services, replace_existing);
        state.applied_gen = applied_gen;

        if peer_pid <= 1 {
            return;
        }

        let mut source_created = state.watched_pid == peer_pid && state.source_addr.is_some();
        if !source_created {
            unsafe {
                cancel_watchdog_source_locked(&mut state);
                // Always record `watched_pid` BEFORE `dispatch_source_create`: if the host exited
                // right after `Apply`, Darwin returns NULL for `DISPATCH_PROC_EXIT`, and
                // `take_pending_crash_recovery_locked()` still needs `watched_pid == peer_pid`.
                state.watched_pid = peer_pid;
                let queue = dispatch_get_global_queue(0, 0);
                let src = dispatch_source_create(
                    ptr::addr_of!(_dispatch_source_type_proc),
                    peer_pid as usize,
                    DISPATCH_PROC_EXIT,
                    queue,
                );
                if !src.is_null() {
                    dispatch_source_set_event_handler_f(src, on_host_process_exit);
                    state.source_addr = Some(src as usize);
                    dispatch_resume(src);
                    source_created = true;
                }
            }
        }
        let exited = is_pid_exited(peer_pid);
        (exited, !exited && !source_created)
    };

    if already_exited && let Some((pid, owners, applied_gen)) = take_pending_crash_recovery_locked()
    {
        spawn_crash_recovery_thread(pid, owners, applied_gen);
    } else if needs_poll_fallback {
        spawn_pid_exit_poll_fallback(peer_pid, applied_gen);
    }
}

fn spawn_pid_exit_poll_fallback(pid: i32, applied_gen: u64) {
    let _ = std::thread::Builder::new()
        .name("proxytap-pid-watchdog".to_string())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(250));
                if APPLIED_GENERATION.load(Ordering::SeqCst) != applied_gen {
                    return;
                }
                if is_pid_exited(pid) {
                    let pending = {
                        let _op_guard = daemon_op_lock().lock().unwrap_or_else(|e| e.into_inner());
                        take_pending_crash_recovery_locked()
                    };
                    if let Some((pid, owners, gen_val)) = pending {
                        run_crash_recovery(pid, owners, gen_val);
                    }
                    return;
                }
            }
        });
}

extern "C" fn on_host_process_exit(_ctx: *mut c_void) {
    let pending = {
        let _op_guard = daemon_op_lock().lock().unwrap_or_else(|e| e.into_inner());
        take_pending_crash_recovery_locked()
    };
    if let Some((pid, owners, applied_gen)) = pending {
        run_crash_recovery(pid, owners, applied_gen);
    }
}

/// Must be called while holding `daemon_op_lock()`. Claims the pending crash recovery state once
/// and disarms the proc-exit dispatch source while retaining `pending_recovery_owners` in shared
/// state so a concurrent `Clear` or partial `Apply` during backoff never drops cleanup ownership.
fn take_pending_crash_recovery_locked() -> Option<(i32, Vec<AppliedProxyOwnership>, u64)> {
    let Ok(mut state) = watchdog_state().lock() else {
        return None;
    };
    let pid = state.watched_pid;
    if pid <= 1 || !is_pid_exited(pid) {
        return None;
    }
    let owners = state.claim_owners_for_recovery();
    let applied_gen = state.applied_gen;
    unsafe { cancel_watchdog_source_locked(&mut state) };
    (!owners.is_empty()).then_some((pid, owners, applied_gen))
}

fn spawn_crash_recovery_thread(pid: i32, owners: Vec<AppliedProxyOwnership>, applied_gen: u64) {
    let _ = std::thread::Builder::new()
        .name("proxytap-crash-recovery".to_string())
        .spawn(move || run_crash_recovery(pid, owners, applied_gen));
}

#[derive(Debug, PartialEq, Eq)]
enum MutationTransition {
    ArmWatchdog {
        ownership: AppliedProxyOwnership,
        applied_gen: u64,
        replace_existing: bool,
    },
    DisarmWatchdog,
    NoChange,
}

fn record_request_outcome(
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
            match AppliedProxyOwnership::from_request(req) {
                Some(ownership) => MutationTransition::ArmWatchdog {
                    ownership,
                    applied_gen,
                    replace_existing: outcome.fully_succeeded(),
                },
                None => MutationTransition::NoChange,
            }
        }
    }
}

fn is_recovery_generation_current(applied_gen: u64) -> bool {
    if !should_exit_for_generation(applied_gen, APPLIED_GENERATION.load(Ordering::SeqCst)) {
        return false;
    }
    watchdog_state()
        .lock()
        .is_ok_and(|state| state.watched_pid == 0 && !state.has_active_owners())
}

/// Retries clearing ProxyTap-owned system proxy settings without holding `daemon_op_lock()` across
/// backoff sleeps so a relaunched host can immediately supersede recovery. Never exits `0` unless
/// cleanup actually succeeded while `applied_gen` remained current and no XPC peers are connected.
fn run_crash_recovery(pid: i32, owners: Vec<AppliedProxyOwnership>, applied_gen: u64) {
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
        is_recovery_generation_current,
        |attempt| {
            let _op_guard = daemon_op_lock().lock().unwrap_or_else(|e| e.into_inner());
            if !is_recovery_generation_current(applied_gen) {
                return Ok(());
            }
            let (write_outcome, res) = clear_owned_proxies_from_system_with_outcome(&owners);
            match res {
                Ok(_) if write_outcome.fully_succeeded() => Ok(()),
                Ok(_) => Err("SCPreferencesApplyChanges 未完成".to_string()),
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

    // Lock order: daemon_op_lock -> watchdog_state -> peer_tracker.
    let _op_guard = daemon_op_lock().lock().unwrap_or_else(|e| e.into_inner());
    let final_outcome = if is_recovery_generation_current(applied_gen) {
        if outcome == CrashRecoveryOutcome::Recovered
            && let Ok(mut state) = watchdog_state().lock()
        {
            state.pending_recovery_owners.clear();
        }
        outcome
    } else {
        CrashRecoveryOutcome::Superseded
    };

    let tracker = peer_tracker().lock().unwrap_or_else(|e| e.into_inner());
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

unsafe fn handle_message(msg: XpcObject, peer_pid: i32) -> (DaemonResponse, Option<u64>) {
    let raw = unsafe { xpc_dictionary_get_string(msg, PAYLOAD_KEY.as_ptr().cast()) };
    if raw.is_null() {
        return (DaemonResponse::err("缺少 payload 字段"), None);
    }
    let Ok(text) = unsafe { CStr::from_ptr(raw) }.to_str() else {
        return (DaemonResponse::err("payload 不是有效的 UTF-8"), None);
    };
    let req: DaemonRequest = match serde_json::from_str(text) {
        Ok(r) => r,
        Err(err) => return (DaemonResponse::err(format!("解析请求失败：{err}")), None),
    };

    match &req {
        DaemonRequest::Version => (DaemonResponse::ok_with_version(DAEMON_VERSION), None),
        DaemonRequest::Clear => {
            let mut_gen = MUTATION_REQUEST_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
            let _op_guard = daemon_op_lock().lock().unwrap_or_else(|e| e.into_inner());
            let owners = watchdog_state()
                .lock()
                .map(|s| s.all_owners_dedup())
                .unwrap_or_default();
            let (outcome, res) = clear_owned_proxies_from_system_with_outcome(&owners);
            match record_request_outcome(&req, outcome, &APPLIED_GENERATION) {
                MutationTransition::DisarmWatchdog => disarm_host_watchdog(),
                MutationTransition::ArmWatchdog { .. } | MutationTransition::NoChange => {}
            }
            match res {
                Ok(_) if outcome.fully_succeeded() => {
                    let exit = should_exit_after_request(&req, true).then_some(mut_gen);
                    (DaemonResponse::ok(), exit)
                }
                Ok(_) => (
                    DaemonResponse::err("清除系统代理尚未应用完成，请重试"),
                    None,
                ),
                Err(err) => {
                    let entry = LoggerEntry::new().with_error(&err);
                    error!(entry = entry, "daemon failed to clear owned system proxy");
                    (DaemonResponse::err(err.to_string()), None)
                }
            }
        }
        other => {
            let _mut_gen = MUTATION_REQUEST_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
            let _op_guard = daemon_op_lock().lock().unwrap_or_else(|e| e.into_inner());
            let patch = match build_patch(other) {
                Ok(p) => p,
                Err(err) => {
                    let entry = LoggerEntry::new().with_error(&err);
                    error!(entry = entry, "daemon received invalid apply request");
                    return (DaemonResponse::err(err.to_string()), None);
                }
            };
            let (outcome, committed_services, res) = apply_patch_to_system_with_services(&patch);
            match record_request_outcome(&req, outcome, &APPLIED_GENERATION) {
                MutationTransition::ArmWatchdog {
                    ownership,
                    applied_gen,
                    replace_existing,
                } => arm_host_watchdog_locked(
                    peer_pid,
                    ownership,
                    &committed_services,
                    applied_gen,
                    replace_existing,
                ),
                MutationTransition::DisarmWatchdog => disarm_host_watchdog(),
                MutationTransition::NoChange => {}
            }
            match res {
                Ok(_) => (DaemonResponse::ok(), None),
                Err(err) => {
                    let entry = LoggerEntry::new().with_error(&err);
                    error!(entry = entry, "daemon failed to apply system proxy");
                    (DaemonResponse::err(err.to_string()), None)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DaemonMode;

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

        // 1. Initial Apply succeeds -> applied_gen = 1.
        let applied_gen = match record_request_outcome(&apply_req, full_ok, &applied_counter) {
            MutationTransition::ArmWatchdog {
                applied_gen,
                replace_existing: true,
                ..
            } => applied_gen,
            other => panic!("expected ArmWatchdog(replace_existing=true), got {other:?}"),
        };
        assert_eq!(applied_gen, 1);

        // 2. Subsequent Version check and side-effect-free failures do NOT advance `applied_counter`.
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

        // 3. Host exits -> crash recovery still sees applied_gen == 1 and executes cleanup!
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

        // 4. Only a subsequent SUCCEEDED or side-effecting Apply/Clear supersedes applied_gen.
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
        let mut owners = Vec::new();

        // Initial full apply for port 1087.
        let full_ok = ScWriteOutcome {
            updated: 2,
            failed: 0,
            committed: true,
            applied: true,
        };
        if let MutationTransition::ArmWatchdog {
            ownership,
            replace_existing,
            ..
        } = record_request_outcome(&req_a, full_ok, &applied_counter)
        {
            merge_ownership(&mut owners, ownership, replace_existing);
        } else {
            panic!("expected ArmWatchdog");
        }
        assert_eq!(owners.len(), 1);

        // Partial port switch to 1088 (1 service updated, 1 service failed): MUST arm watchdog
        // with replace_existing=false so both 1087 and 1088 remain tracked for cleanup.
        let partial_outcome = ScWriteOutcome {
            updated: 1,
            failed: 1,
            committed: true,
            applied: true,
        };
        match record_request_outcome(&req_b, partial_outcome, &applied_counter) {
            MutationTransition::ArmWatchdog {
                ownership,
                applied_gen,
                replace_existing,
            } => {
                assert_eq!(applied_gen, 2);
                assert!(!replace_existing);
                merge_ownership(&mut owners, ownership, replace_existing);
            }
            other => panic!("expected partial ArmWatchdog, got {other:?}"),
        }
        assert_eq!(owners.len(), 2);

        // Commit-ok + apply-fail Clear must NOT disarm watchdog.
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

        // Once Clear fully succeeds, watchdog disarms.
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
        // Normal Clear when only the Clear peer is connected and nothing remains owned/pending.
        assert!(should_exit_for_clear(3, 3, 1, false, false));
        // Clear peer already disconnected and no other peer connected -> safe to exit.
        assert!(should_exit_for_clear(3, 3, 0, true, false));
        // Clear peer disconnected AND a new host peer connected (`active_peers == 1`, `peer_closed == true`)
        // -> MUST NOT exit and kill the newly connected peer!
        assert!(!should_exit_for_clear(3, 3, 1, true, false));
        // Newly accepted peer waiting for its first message while Clear peer is still open -> blocks exit.
        assert!(!should_exit_for_clear(3, 3, 2, false, false));
        // Newer mutating request blocks exit.
        assert!(!should_exit_for_clear(3, 4, 1, false, false));
        // Remaining ownership or pending apply blocks exit.
        assert!(!should_exit_for_clear(3, 3, 1, false, true));
    }

    #[test]
    fn host_watchdog_retains_recovery_owners_across_handoff_and_per_service_partial_failures() {
        let mut wd = HostWatchdog::default();
        let old_pac = AppliedProxyOwnership::Pac {
            pac_url: "http://127.0.0.1:1089/proxy.pac?t=1".to_string(),
        };
        wd.record_applied(
            old_pac.clone(),
            &["wifi".to_string(), "eth".to_string()],
            true,
        );

        // Simulate 12 consecutive partial failures where `eth` updates to new PAC URLs while
        // `wifi` rejects every update: `wifi`'s original ownership MUST NEVER be evicted!
        for t in 2..=13 {
            let next_pac = AppliedProxyOwnership::Pac {
                pac_url: format!("http://127.0.0.1:1089/proxy.pac?t={t}"),
            };
            wd.record_applied(next_pac, &["eth".to_string()], false);
        }
        let owners = wd.all_owners_dedup();
        assert_eq!(
            owners.len(),
            2,
            "per-service tracking keeps exact active set"
        );
        assert!(owners.contains(&old_pac));
        assert!(owners.contains(&AppliedProxyOwnership::Pac {
            pac_url: "http://127.0.0.1:1089/proxy.pac?t=13".to_string(),
        }));

        // Host exits -> claim_owners_for_recovery retains owners in `pending_recovery_owners`
        // so a relaunched host issuing Clear during backoff STILL sees and clears both owners!
        let claimed = wd.claim_owners_for_recovery();
        assert_eq!(claimed.len(), 2);
        assert!(!wd.has_active_owners());
        assert!(wd.has_any_owners());
        assert_eq!(wd.all_owners_dedup(), claimed);

        // If a relaunched host instead issues a partial Apply, `pending_recovery_owners` are
        // preserved under the new host's active ownership rather than dropped.
        let new_global = AppliedProxyOwnership::Global {
            http_host: "127.0.0.1".to_string(),
            http_port: 2087,
        };
        wd.record_applied(new_global.clone(), &["eth".to_string()], false);
        assert!(wd.pending_recovery_owners.is_empty());
        let after_partial = wd.all_owners_dedup();
        assert!(after_partial.contains(&old_pac));
        assert!(after_partial.contains(&new_global));
        assert!(after_partial.contains(&AppliedProxyOwnership::Pac {
            pac_url: "http://127.0.0.1:1089/proxy.pac?t=13".to_string(),
        }));

        // Only a full Apply or full Clear replaces/clears everything.
        wd.record_applied(
            new_global.clone(),
            &["wifi".to_string(), "eth".to_string()],
            true,
        );
        assert_eq!(wd.all_owners_dedup(), vec![new_global]);
    }
}
