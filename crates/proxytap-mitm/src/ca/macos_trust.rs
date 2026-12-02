use std::ffi::{CStr, c_char, c_void};
use std::ptr;

const ERR_SEC_SUCCESS: i32 = 0;
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_AUTH_FAILED: i32 = -25293;
const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
const ERR_AUTHORIZATION_CANCELED: i32 = -60006;
const K_SEC_TRUST_SETTINGS_DOMAIN_USER: u32 = 0;
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: *const c_void;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
    fn CFDataGetLength(the_data: *const c_void) -> isize;
    fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
    fn CFArrayGetCount(the_array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: isize) -> *const c_void;
    fn CFDictionaryCreate(
        allocator: *const c_void,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> *const c_void;
    fn CFStringGetCString(
        the_string: *const c_void,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> bool;
    fn CFRelease(cf: *const c_void);
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: *const c_void;
    static kSecClassCertificate: *const c_void;
    static kSecMatchLimit: *const c_void;
    static kSecMatchLimitAll: *const c_void;
    static kSecReturnData: *const c_void;

    fn SecItemCopyMatching(query: *const c_void, result: *mut *const c_void) -> i32;
    fn SecCertificateCreateWithData(allocator: *const c_void, data: *const c_void)
    -> *const c_void;
    fn SecCertificateAddToKeychain(certificate: *const c_void, keychain: *const c_void) -> i32;
    fn SecPolicyCreateBasicX509() -> *const c_void;
    fn SecTrustCreateWithCertificates(
        certificates: *const c_void,
        policies: *const c_void,
        trust: *mut *const c_void,
    ) -> i32;
    fn SecTrustSetNetworkFetchAllowed(trust: *const c_void, allow_fetch: bool) -> i32;
    fn SecTrustEvaluateWithError(trust: *const c_void, error: *mut *const c_void) -> bool;
    fn SecTrustSettingsSetTrustSettings(
        cert_ref: *const c_void,
        domain: u32,
        trust_settings_dict_or_array: *const c_void,
    ) -> i32;
    fn SecCopyErrorMessageString(status: i32, reserved: *const c_void) -> *const c_void;
}

struct CfGuard(*const c_void);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

fn format_osstatus(status: i32) -> String {
    let cf_str = unsafe { SecCopyErrorMessageString(status, ptr::null()) };
    if cf_str.is_null() {
        return format!("OSStatus({status})");
    }
    let _guard = CfGuard(cf_str);
    let mut buf = [0u8; 512];
    let ok = unsafe {
        CFStringGetCString(
            cf_str,
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
        )
    };
    if ok {
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) };
        format!("{} ({status})", cstr.to_string_lossy())
    } else {
        format!("OSStatus({status})")
    }
}

/// Returns `true` iff the exact DER certificate exists in the user's macOS Keychain
/// search list (login + System keychains).
fn is_cert_in_keychain_der(target_der: &[u8]) -> bool {
    let keys: [*const c_void; 3] = unsafe { [kSecClass, kSecMatchLimit, kSecReturnData] };
    let values: [*const c_void; 3] =
        unsafe { [kSecClassCertificate, kSecMatchLimitAll, kCFBooleanTrue] };
    let query = unsafe {
        CFDictionaryCreate(
            ptr::null(),
            keys.as_ptr(),
            values.as_ptr(),
            3,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    };
    if query.is_null() {
        return false;
    }
    let _query_guard = CfGuard(query);

    let mut result: *const c_void = ptr::null();
    let status = unsafe { SecItemCopyMatching(query, &mut result) };
    if status != ERR_SEC_SUCCESS || result.is_null() {
        return false;
    }
    let _res_guard = CfGuard(result);

    let count = unsafe { CFArrayGetCount(result) };
    for idx in 0..count {
        let item = unsafe { CFArrayGetValueAtIndex(result, idx) };
        if item.is_null() {
            continue;
        }
        let len = unsafe { CFDataGetLength(item) };
        if len != target_der.len() as isize || len <= 0 {
            continue;
        }
        let ptr = unsafe { CFDataGetBytePtr(item) };
        if ptr.is_null() {
            continue;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
        if slice == target_der {
            return true;
        }
    }
    false
}

/// Returns `true` iff the certificate is BOTH present in macOS Keychain AND trusted
/// by `SecTrustEvaluateWithError` under the Basic X.509 policy (local-only, no network).
pub fn is_cert_installed_and_trusted_der(cert_der: &[u8]) -> bool {
    if !is_cert_in_keychain_der(cert_der) {
        return false;
    }

    let cf_data = unsafe { CFDataCreate(ptr::null(), cert_der.as_ptr(), cert_der.len() as isize) };
    if cf_data.is_null() {
        return false;
    }
    let _data_guard = CfGuard(cf_data);

    let cert_ref = unsafe { SecCertificateCreateWithData(ptr::null(), cf_data) };
    if cert_ref.is_null() {
        return false;
    }
    let _cert_guard = CfGuard(cert_ref);

    let policy = unsafe { SecPolicyCreateBasicX509() };
    if policy.is_null() {
        return false;
    }
    let _policy_guard = CfGuard(policy);

    let mut trust: *const c_void = ptr::null();
    let status = unsafe { SecTrustCreateWithCertificates(cert_ref, policy, &mut trust) };
    if status != ERR_SEC_SUCCESS || trust.is_null() {
        return false;
    }
    let _trust_guard = CfGuard(trust);

    let _ = unsafe { SecTrustSetNetworkFetchAllowed(trust, false) };
    let mut cf_err: *const c_void = ptr::null();
    let trusted = unsafe { SecTrustEvaluateWithError(trust, &mut cf_err) };
    if !cf_err.is_null() {
        let _err_guard = CfGuard(cf_err);
    }
    trusted
}

pub fn add_to_keychain_der(cert_der: &[u8]) -> Result<(), super::CaError> {
    let cf_data = unsafe { CFDataCreate(ptr::null(), cert_der.as_ptr(), cert_der.len() as isize) };
    if cf_data.is_null() {
        return Err(super::CaError::CfDataCreationFailed);
    }
    let _data_guard = CfGuard(cf_data);

    let cert_ref = unsafe { SecCertificateCreateWithData(ptr::null(), cf_data) };
    if cert_ref.is_null() {
        return Err(super::CaError::DerParseFailed);
    }
    let _cert_guard = CfGuard(cert_ref);

    let add_status = unsafe { SecCertificateAddToKeychain(cert_ref, ptr::null()) };
    if add_status != ERR_SEC_SUCCESS && add_status != ERR_SEC_DUPLICATE_ITEM {
        return Err(super::CaError::KeychainAddFailed(format_osstatus(
            add_status,
        )));
    }
    Ok(())
}

/// Returns `Err((ca_error, should_open_keychain_fallback))`.
pub fn install_and_trust_der(cert_der: &[u8]) -> Result<(), (super::CaError, bool)> {
    let cf_data = unsafe { CFDataCreate(ptr::null(), cert_der.as_ptr(), cert_der.len() as isize) };
    if cf_data.is_null() {
        return Err((super::CaError::CfDataCreationFailed, false));
    }
    let _data_guard = CfGuard(cf_data);

    let cert_ref = unsafe { SecCertificateCreateWithData(ptr::null(), cf_data) };
    if cert_ref.is_null() {
        return Err((super::CaError::DerParseFailed, false));
    }
    let _cert_guard = CfGuard(cert_ref);

    let add_status = unsafe { SecCertificateAddToKeychain(cert_ref, ptr::null()) };
    if add_status != ERR_SEC_SUCCESS && add_status != ERR_SEC_DUPLICATE_ITEM {
        return Err((
            super::CaError::KeychainAddFailed(format_osstatus(add_status)),
            true,
        ));
    }

    // Passing NULL for trustSettingsDictOrArray sets "Always Trust" (`kSecTrustSettingsResultTrustRoot`)
    // for all policies in the logged-in user's trust domain via native macOS SecurityAgent prompt.
    let trust_status = unsafe {
        SecTrustSettingsSetTrustSettings(cert_ref, K_SEC_TRUST_SETTINGS_DOMAIN_USER, ptr::null())
    };
    match trust_status {
        ERR_SEC_SUCCESS => Ok(()),
        ERR_SEC_USER_CANCELED | ERR_AUTHORIZATION_CANCELED => {
            Err((super::CaError::AuthCancelled, false))
        }
        ERR_SEC_AUTH_FAILED => Err((super::CaError::AuthFailed, false)),
        other => Err((
            super::CaError::ManualTrustRequired(format_osstatus(other)),
            true,
        )),
    }
}
