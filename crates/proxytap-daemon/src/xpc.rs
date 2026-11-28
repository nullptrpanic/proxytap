use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

use block2::{Block, RcBlock};
use proxytap_logger::{LoggerEntry, error, info, warn};

use crate::mutation::{AppliedProxyOwnership, build_patch};
use crate::sc_prefs::{apply_patch_to_system, clear_owned_proxy_from_system};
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

static REQUEST_GENERATION: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct HostWatchdog {
    watched_pid: i32,
    source_addr: Option<usize>,
    ownership: Option<AppliedProxyOwnership>,
    applied_gen: u64,
}

static HOST_WATCHDOG: OnceLock<Mutex<HostWatchdog>> = OnceLock::new();

fn watchdog_state() -> &'static Mutex<HostWatchdog> {
    HOST_WATCHDOG.get_or_init(|| Mutex::new(HostWatchdog::default()))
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
            Err(mpsc::RecvTimeoutError::Timeout) => Err(SysProxyError::Xpc(
                "后台系统代理服务响应超时，请检查系统设置中的登录项与后台权限".to_string(),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(SysProxyError::Xpc("后台系统代理服务连接已中断".to_string()))
            }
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

            let peer_handler = RcBlock::new(move |msg: XpcObject| {
                if msg.is_null() {
                    return;
                }
                let kind = xpc_get_type(msg);
                if kind == xpc_type_error() {
                    // Cancel disconnected/invalid peer so XPC releases peer resources cleanly.
                    xpc_connection_cancel(peer);
                    return;
                }
                if kind != xpc_type_dictionary() {
                    return;
                }
                let req_gen = REQUEST_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
                let peer_pid = xpc_connection_get_pid(peer);
                let (response, exit_after_reply) = handle_message(msg, peer_pid, req_gen);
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

                if exit_after_reply {
                    let exit_barrier = RcBlock::new(move || {
                        if should_exit_for_generation(
                            req_gen,
                            REQUEST_GENERATION.load(Ordering::SeqCst),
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
        state.ownership = None;
        state.applied_gen = 0;
        unsafe { cancel_watchdog_source_locked(&mut state) };
    }
}

fn arm_host_watchdog(peer_pid: i32, ownership: AppliedProxyOwnership, req_gen: u64) {
    if peer_pid <= 1 {
        return;
    }
    let already_exited = {
        let Ok(mut state) = watchdog_state().lock() else {
            return;
        };
        state.ownership = Some(ownership);
        state.applied_gen = req_gen;

        if state.watched_pid != peer_pid || state.source_addr.is_none() {
            unsafe {
                cancel_watchdog_source_locked(&mut state);
                let queue = dispatch_get_global_queue(0, 0);
                let src = dispatch_source_create(
                    ptr::addr_of!(_dispatch_source_type_proc),
                    peer_pid as usize,
                    DISPATCH_PROC_EXIT,
                    queue,
                );
                if !src.is_null() {
                    dispatch_source_set_event_handler_f(src, on_host_process_exit);
                    state.watched_pid = peer_pid;
                    state.source_addr = Some(src as usize);
                    dispatch_resume(src);
                }
            }
        }
        is_pid_exited(peer_pid)
    };

    if already_exited {
        recover_after_host_exit();
    }
}

extern "C" fn on_host_process_exit(_ctx: *mut c_void) {
    recover_after_host_exit();
}

fn recover_after_host_exit() {
    let recovered = {
        let Ok(mut state) = watchdog_state().lock() else {
            return;
        };
        let pid = state.watched_pid;
        if pid <= 1 || !is_pid_exited(pid) {
            return;
        }
        let ownership = state.ownership.take();
        let applied_gen = state.applied_gen;
        unsafe { cancel_watchdog_source_locked(&mut state) };
        ownership.map(|o| (pid, o, applied_gen))
    };

    let Some((pid, ownership, applied_gen)) = recovered else {
        return;
    };

    let entry = LoggerEntry::new().with_entry("host_pid", pid);
    warn!(
        entry = entry,
        "host ProxyTap exited unexpectedly; restoring ProxyTap-owned system proxy settings"
    );
    if let Err(err) = clear_owned_proxy_from_system(&ownership) {
        let entry = LoggerEntry::new().with_error(&err);
        error!(
            entry = entry,
            "failed to clear ProxyTap-owned system proxy after host crash"
        );
    }

    if should_exit_for_generation(applied_gen, REQUEST_GENERATION.load(Ordering::SeqCst)) {
        info!("proxytap-daemon exiting cleanly after crash recovery");
        std::process::exit(0);
    }
}

unsafe fn handle_message(msg: XpcObject, peer_pid: i32, req_gen: u64) -> (DaemonResponse, bool) {
    let raw = unsafe { xpc_dictionary_get_string(msg, PAYLOAD_KEY.as_ptr().cast()) };
    if raw.is_null() {
        return (DaemonResponse::err("缺少 payload 字段"), false);
    }
    let Ok(text) = unsafe { CStr::from_ptr(raw) }.to_str() else {
        return (DaemonResponse::err("payload 不是有效的 UTF-8"), false);
    };
    let req: DaemonRequest = match serde_json::from_str(text) {
        Ok(r) => r,
        Err(err) => return (DaemonResponse::err(format!("解析请求失败：{err}")), false),
    };

    match &req {
        DaemonRequest::Version => (DaemonResponse::ok_with_version(DAEMON_VERSION), false),
        other => match build_patch(other).and_then(|patch| apply_patch_to_system(&patch)) {
            Ok(_) => {
                if let Some(ownership) = AppliedProxyOwnership::from_request(&req) {
                    arm_host_watchdog(peer_pid, ownership, req_gen);
                } else if matches!(req, DaemonRequest::Clear) {
                    disarm_host_watchdog();
                }
                let exit = should_exit_after_request(&req, true);
                (DaemonResponse::ok(), exit)
            }
            Err(err) => {
                let entry = LoggerEntry::new().with_error(&err);
                error!(entry = entry, "daemon failed to apply system proxy");
                (DaemonResponse::err(err.to_string()), false)
            }
        },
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
}
