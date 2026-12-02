use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use block2::RcBlock;

use super::ffi::{
    PAYLOAD_KEY, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED, XpcObject, xpc_connection_cancel,
    xpc_connection_create_mach_service, xpc_connection_resume,
    xpc_connection_send_message_with_reply, xpc_connection_set_event_handler,
    xpc_dictionary_create, xpc_dictionary_get_string, xpc_dictionary_set_string, xpc_get_type,
    xpc_release, xpc_type_dictionary, xpc_type_error,
};
use crate::{DAEMON_LABEL, DaemonErrorCode, DaemonRequest, DaemonResponse, SysProxyError};

const XPC_REPLY_TIMEOUT: Duration = Duration::from_secs(3);

pub fn send_request(req: &DaemonRequest) -> Result<DaemonResponse, SysProxyError> {
    let payload_json = serde_json::to_string(req)?;
    let c_payload = CString::new(payload_json)
        .map_err(|_| SysProxyError::xpc(DaemonErrorCode::RequestNulByte))?;
    let c_service = CString::new(DAEMON_LABEL)
        .map_err(|_| SysProxyError::xpc(DaemonErrorCode::InvalidMachService))?;

    unsafe {
        let conn = xpc_connection_create_mach_service(
            c_service.as_ptr(),
            ptr::null_mut(),
            XPC_CONNECTION_MACH_SERVICE_PRIVILEGED,
        );
        if conn.is_null() {
            return Err(SysProxyError::xpc(
                DaemonErrorCode::XpcConnectionCreateFailed,
            ));
        }

        let noop = RcBlock::new(|_event: XpcObject| {});
        xpc_connection_set_event_handler(conn, &noop);
        xpc_connection_resume(conn);

        let msg = xpc_dictionary_create(ptr::null(), ptr::null(), 0);
        if msg.is_null() {
            xpc_connection_cancel(conn);
            xpc_release(conn);
            return Err(SysProxyError::xpc(DaemonErrorCode::XpcMessageCreateFailed));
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
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err(SysProxyError::xpc_transport(DaemonErrorCode::HelperTimeout))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(SysProxyError::xpc_transport(
                DaemonErrorCode::HelperConnectionInterrupted,
            )),
        };

        xpc_connection_cancel(conn);
        xpc_release(conn);
        result
    }
}

unsafe fn parse_reply(reply: XpcObject) -> Result<DaemonResponse, SysProxyError> {
    if reply.is_null() {
        return Err(SysProxyError::xpc(DaemonErrorCode::HelperNoResponse));
    }
    let kind = unsafe { xpc_get_type(reply) };
    if kind == xpc_type_error() {
        return Err(SysProxyError::xpc(
            DaemonErrorCode::HelperNotApprovedOrInvalidSignature,
        ));
    }
    if kind != xpc_type_dictionary() {
        return Err(SysProxyError::xpc(
            DaemonErrorCode::HelperUnexpectedResponseType,
        ));
    }
    let raw = unsafe { xpc_dictionary_get_string(reply, PAYLOAD_KEY.as_ptr().cast()) };
    if raw.is_null() {
        return Err(SysProxyError::xpc(DaemonErrorCode::HelperMissingPayload));
    }
    let text = unsafe { CStr::from_ptr(raw) }.to_str().map_err(|e| {
        SysProxyError::xpc_with_detail(DaemonErrorCode::HelperResponseNotUtf8, e.to_string())
    })?;
    let resp: DaemonResponse = serde_json::from_str(text)?;
    Ok(resp)
}
