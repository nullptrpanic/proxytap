use std::ffi::{c_char, c_int, c_void};
use std::ptr;

use block2::Block;

pub(super) type XpcObject = *mut c_void;
pub(super) type XpcConnection = *mut c_void;
pub(super) type XpcType = *const c_void;
pub(super) type DispatchQueue = *mut c_void;
pub(super) type DispatchSource = *mut c_void;

pub(super) const XPC_CONNECTION_MACH_SERVICE_LISTENER: u64 = 1 << 0;
pub(super) const XPC_CONNECTION_MACH_SERVICE_PRIVILEGED: u64 = 1 << 1;
pub(super) const DISPATCH_PROC_EXIT: usize = 0x8000_0000;
const ESRCH_ERRNO: i32 = 3;
pub(super) const PAYLOAD_KEY: &[u8] = b"payload\0";

#[link(name = "System", kind = "dylib")]
unsafe extern "C" {
    static _xpc_type_connection: c_void;
    static _xpc_type_dictionary: c_void;
    static _xpc_type_error: c_void;
    pub(super) static _dispatch_source_type_proc: c_void;

    pub(super) fn xpc_connection_create_mach_service(
        name: *const c_char,
        targetq: DispatchQueue,
        flags: u64,
    ) -> XpcConnection;
    pub(super) fn xpc_connection_get_pid(connection: XpcConnection) -> i32;
    pub(super) fn xpc_connection_set_event_handler(
        connection: XpcConnection,
        handler: &Block<dyn Fn(XpcObject)>,
    );
    pub(super) fn xpc_connection_set_peer_code_signing_requirement(
        connection: XpcConnection,
        requirement: *const c_char,
    ) -> c_int;
    pub(super) fn xpc_connection_resume(connection: XpcConnection);
    pub(super) fn xpc_connection_cancel(connection: XpcConnection);
    pub(super) fn xpc_connection_send_message(connection: XpcConnection, message: XpcObject);
    pub(super) fn xpc_connection_send_barrier(connection: XpcConnection, barrier: &Block<dyn Fn()>);
    pub(super) fn xpc_connection_send_message_with_reply(
        connection: XpcConnection,
        message: XpcObject,
        replyq: DispatchQueue,
        handler: &Block<dyn Fn(XpcObject)>,
    );

    pub(super) fn xpc_dictionary_create(
        keys: *const *const c_char,
        values: *const XpcObject,
        count: usize,
    ) -> XpcObject;
    pub(super) fn xpc_dictionary_create_reply(original: XpcObject) -> XpcObject;
    pub(super) fn xpc_dictionary_set_string(
        xdict: XpcObject,
        key: *const c_char,
        string: *const c_char,
    );
    pub(super) fn xpc_dictionary_get_string(xdict: XpcObject, key: *const c_char) -> *const c_char;
    pub(super) fn xpc_get_type(object: XpcObject) -> XpcType;
    pub(super) fn xpc_release(object: XpcObject);

    pub(super) fn dispatch_get_global_queue(identifier: isize, flags: usize) -> DispatchQueue;
    pub(super) fn dispatch_source_create(
        source_type: *const c_void,
        handle: usize,
        mask: usize,
        queue: DispatchQueue,
    ) -> DispatchSource;
    pub(super) fn dispatch_source_set_event_handler_f(
        source: DispatchSource,
        handler: extern "C" fn(*mut c_void),
    );
    pub(super) fn dispatch_source_cancel(source: DispatchSource);
    pub(super) fn dispatch_resume(object: *mut c_void);
    pub(super) fn dispatch_release(object: *mut c_void);
    fn kill(pid: i32, sig: c_int) -> c_int;

    pub(super) fn dispatch_main() -> !;
}

pub(super) fn xpc_type_connection() -> XpcType {
    ptr::addr_of!(_xpc_type_connection)
}

pub(super) fn xpc_type_dictionary() -> XpcType {
    ptr::addr_of!(_xpc_type_dictionary)
}

pub(super) fn xpc_type_error() -> XpcType {
    ptr::addr_of!(_xpc_type_error)
}

pub(super) fn is_pid_exited(pid: i32) -> bool {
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
