use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::{Duration, OffsetDateTime};

pub const CA_COMMON_NAME: &str = "ProxyTap Local Root CA";
pub const CA_ORGANIZATION: &str = "ProxyTap";
pub const CA_VALIDITY_DAYS: i64 = 3650; // 10 years
pub const LEAF_VALIDITY_HOURS: i64 = 24; // 1 day
const MAX_LEAF_CACHE_ENTRIES: usize = 512;

/// Multi-part public suffixes that must NEVER be wildcarded directly (e.g. `*.com.cn`).
const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "co.uk", "org.uk", "ac.uk",
    "gov.uk", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.hk", "org.hk", "edu.hk", "com.tw",
    "org.tw", "edu.tw", "com.au", "net.au", "org.au", "com.sg", "com.br", "co.kr", "co.in",
    "com.my", "co.nz", "co.id",
];

#[derive(Debug, Error)]
pub enum CaError {
    #[error("读写 CA 证书文件失败：{0}")]
    Io(#[from] std::io::Error),
    #[error("生成或签发证书失败：{0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("序列化证书元数据失败：{0}")]
    Json(#[from] serde_json::Error),
    #[error("安装或信任根证书失败：{0}")]
    Keychain(String),
    #[error("内部锁异常")]
    LockPoisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaTrustStatus {
    Trusted,
    NotTrusted,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaMetadata {
    pub common_name: String,
    pub not_before_date: String,
    pub not_after_date: String,
    pub sha256_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaInfo {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub metadata: CaMetadata,
    pub trust_status: CaTrustStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WildcardCertPlan {
    pub cache_key: String,
    pub common_name: String,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct LeafCertBundle {
    pub cache_key: String,
    pub common_name: String,
    pub ca_fingerprint: String,
    pub cert_der: Vec<u8>,
    pub ca_cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<IpAddr>,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CertCacheStats {
    pub cached_count: usize,
    pub hits: u64,
    pub misses: u64,
}

/// Computes the exact single-level wildcard certificate plan (RFC 6125 + PSL guard):
/// - `www.baidu.com` -> `*.baidu.com` + `baidu.com` (reused by `a.baidu.com`, `news.baidu.com`)
/// - `baidu.com` -> `*.baidu.com` + `baidu.com`
/// - `a.b.baidu.com` -> `*.b.baidu.com` + `b.baidu.com` (RFC 6125 single-label wildcard)
/// - `api.site.com.cn` -> `*.site.com.cn` + `site.com.cn` (never `*.com.cn`)
/// - `1.2.3.4` -> IP SAN `1.2.3.4` (no wildcard).
pub fn compute_wildcard_cert_plan(raw_host: &str) -> WildcardCertPlan {
    let trimmed = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return WildcardCertPlan {
            cache_key: format!("ip:{ip}"),
            common_name: ip.to_string(),
            dns_sans: Vec::new(),
            ip_sans: vec![ip],
        };
    }

    let labels: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 1 {
        let name = if trimmed.is_empty() {
            "localhost".to_string()
        } else {
            trimmed
        };
        return WildcardCertPlan {
            cache_key: format!("dns:{name}"),
            common_name: name.clone(),
            dns_sans: vec![name],
            ip_sans: Vec::new(),
        };
    }

    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let suffix_len = if MULTI_PART_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
        2
    } else {
        1
    };

    // If `host` is itself a public suffix (edge case), issue exact cert.
    if labels.len() <= suffix_len {
        return WildcardCertPlan {
            cache_key: format!("dns:{trimmed}"),
            common_name: trimmed.clone(),
            dns_sans: vec![trimmed],
            ip_sans: Vec::new(),
        };
    }

    // Apex domain (e.g. `baidu.com` or `site.com.cn`) -> wildcard covers apex + all 1st-level subdomains.
    // Subdomain (e.g. `www.baidu.com` or `a.b.baidu.com`) -> wildcard covers parent + all sibling subdomains.
    let parent = if labels.len() == suffix_len + 1 {
        trimmed
    } else {
        labels[1..].join(".")
    };
    let wildcard = format!("*.{parent}");
    WildcardCertPlan {
        cache_key: format!("wc:{wildcard}"),
        common_name: wildcard.clone(),
        dns_sans: vec![wildcard, parent],
        ip_sans: Vec::new(),
    }
}

struct CachedLeaf {
    bundle: LeafCertBundle,
}

#[derive(Default)]
struct LeafCacheState {
    entries: HashMap<String, CachedLeaf>,
    hits: u64,
    misses: u64,
}

pub struct MitmCaManager {
    dir: PathBuf,
    cache: Mutex<LeafCacheState>,
}

impl MitmCaManager {
    pub fn new(app_support_dir: PathBuf) -> Self {
        Self {
            dir: app_support_dir,
            cache: Mutex::new(LeafCacheState::default()),
        }
    }

    pub fn cert_path(&self) -> PathBuf {
        self.dir.join("mitm-ca.crt")
    }

    pub fn key_path(&self) -> PathBuf {
        self.dir.join("mitm-ca.key")
    }

    pub fn meta_path(&self) -> PathBuf {
        self.dir.join("mitm-ca.json")
    }

    /// Loads existing 10-year Root CA from disk, or generates and persists a new one if absent.
    pub fn ensure_ca(&self) -> Result<CaInfo, CaError> {
        let cert_path = self.cert_path();
        let key_path = self.key_path();
        let meta_path = self.meta_path();

        if cert_path.exists()
            && key_path.exists()
            && meta_path.exists()
            && let Ok(raw_meta) = fs::read_to_string(&meta_path)
            && let Ok(metadata) = serde_json::from_str::<CaMetadata>(&raw_meta)
        {
            let trust_status = self.check_trust_status();
            return Ok(CaInfo {
                cert_path,
                key_path,
                metadata,
                trust_status,
            });
        }

        self.regenerate_ca()
    }

    /// Generates a fresh 10-year ECDSA P-256 Root CA, replaces files atomically (`0600` key),
    /// and clears all cached leaf certificates.
    pub fn regenerate_ca(&self) -> Result<CaInfo, CaError> {
        fs::create_dir_all(&self.dir)?;
        let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));

        let now = OffsetDateTime::now_utc();
        let not_before = now - Duration::hours(1);
        let not_after = now + Duration::days(CA_VALIDITY_DAYS);

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = build_ca_params();
        params.not_before = not_before;
        params.not_after = not_after;
        let cert = params.self_signed(&ca_key)?;

        let cert_pem = cert.pem();
        let key_pem = ca_key.serialize_pem();
        let fingerprint = format_sha256_fingerprint(cert.der().as_ref());

        let metadata = CaMetadata {
            common_name: CA_COMMON_NAME.to_string(),
            not_before_date: format_ymd(not_before),
            not_after_date: format_ymd(not_after),
            sha256_fingerprint: fingerprint,
        };

        write_atomic(&self.cert_path(), cert_pem.as_bytes(), 0o644)?;
        write_atomic(&self.key_path(), key_pem.as_bytes(), 0o600)?;
        let meta_bytes = serde_json::to_vec_pretty(&metadata)?;
        write_atomic(&self.meta_path(), &meta_bytes, 0o600)?;

        self.clear_leaf_cache();
        let trust_status = self.check_trust_status();

        Ok(CaInfo {
            cert_path: self.cert_path(),
            key_path: self.key_path(),
            metadata,
            trust_status,
        })
    }

    /// Issues (or returns cached) a 1-day auto-wildcard leaf certificate for `host`.
    pub fn issue_leaf_cert(&self, host: &str) -> Result<LeafCertBundle, CaError> {
        let plan = compute_wildcard_cert_plan(host);
        let now = OffsetDateTime::now_utc();
        let now_unix = now.unix_timestamp();

        // Check in-memory cache (require at least 10 minutes remaining validity).
        {
            let mut cache = self.cache.lock().map_err(|_| CaError::LockPoisoned)?;
            if let Some(bundle) = cache
                .entries
                .get(&plan.cache_key)
                .filter(|entry| entry.bundle.expires_at_unix > now_unix + 600)
                .map(|entry| entry.bundle.clone())
            {
                cache.hits += 1;
                return Ok(bundle);
            }
            cache.misses += 1;
        }

        // Load persisted Root CA from disk; refuse to silently mint a fresh untrusted CA
        // if the user deleted the CA files while MITM was active.
        if !self.cert_path().exists() || !self.key_path().exists() {
            return Err(CaError::Keychain(
                "ProxyTap 根证书文件不存在，无法签发站点证书".to_string(),
            ));
        }
        let ca_info = self.ensure_ca()?;
        let cert_pem = fs::read_to_string(&ca_info.cert_path)?;
        let key_pem = fs::read_to_string(&ca_info.key_path)?;
        let ca_cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| CaError::Keychain(format!("invalid CA PEM: {e}")))?
            .as_ref()
            .to_vec();
        let ca_key = KeyPair::from_pem(&key_pem)?;
        let issuer = Issuer::new(build_ca_params(), ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, plan.common_name.clone());
        dn.push(DnType::OrganizationName, CA_ORGANIZATION);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.not_before = now - Duration::hours(1);
        let not_after = now + Duration::hours(LEAF_VALIDITY_HOURS);
        params.not_after = not_after;
        // ECDSA P-256 TLS server leaf certs strictly use DigitalSignature + ServerAuth EKU.
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        let mut sans = Vec::with_capacity(plan.dns_sans.len() + plan.ip_sans.len());
        for dns in &plan.dns_sans {
            sans.push(SanType::DnsName(dns.clone().try_into()?));
        }
        for ip in &plan.ip_sans {
            sans.push(SanType::IpAddress(*ip));
        }
        params.subject_alt_names = sans;

        let cert = params.signed_by(&leaf_key, &issuer)?;
        let bundle = LeafCertBundle {
            cache_key: plan.cache_key.clone(),
            common_name: plan.common_name,
            ca_fingerprint: ca_info.metadata.sha256_fingerprint,
            cert_der: cert.der().as_ref().to_vec(),
            ca_cert_der,
            key_der: leaf_key.serialize_der(),
            cert_pem: cert.pem(),
            key_pem: leaf_key.serialize_pem(),
            dns_sans: plan.dns_sans,
            ip_sans: plan.ip_sans,
            expires_at_unix: not_after.unix_timestamp(),
        };

        let mut cache = self.cache.lock().map_err(|_| CaError::LockPoisoned)?;
        if cache.entries.len() >= MAX_LEAF_CACHE_ENTRIES {
            cache
                .entries
                .retain(|_, v| v.bundle.expires_at_unix > now_unix + 600);
            if cache.entries.len() >= MAX_LEAF_CACHE_ENTRIES {
                cache.entries.clear();
            }
        }
        cache.entries.insert(
            plan.cache_key,
            CachedLeaf {
                bundle: bundle.clone(),
            },
        );

        Ok(bundle)
    }

    pub fn cache_stats(&self) -> CertCacheStats {
        self.cache
            .lock()
            .map(|c| CertCacheStats {
                cached_count: c.entries.len(),
                hits: c.hits,
                misses: c.misses,
            })
            .unwrap_or_default()
    }

    pub fn clear_leaf_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.entries.clear();
        }
    }

    pub fn export_ca_cert(&self, dest: &Path) -> Result<PathBuf, CaError> {
        let info = self.ensure_ca()?;
        let final_dest = if dest.is_dir() {
            dest.join("ProxyTap-Root-CA.crt")
        } else {
            dest.to_path_buf()
        };
        fs::copy(&info.cert_path, &final_dest)?;
        Ok(final_dest)
    }

    pub fn terminal_trust_env_command(&self) -> String {
        let p = self.cert_path().display().to_string();
        format!(
            "export SSL_CERT_FILE=\"{p}\" NODE_EXTRA_CA_CERTS=\"{p}\" REQUESTS_CA_BUNDLE=\"{p}\""
        )
    }

    /// Checks whether the current Root CA on disk is BOTH present in macOS Keychain
    /// (exact DER match in login/System keychains, immune to stale Trust Settings records)
    /// AND actively trusted by macOS `SecTrust`.
    pub fn check_trust_status(&self) -> CaTrustStatus {
        let cert_path = self.cert_path();
        if !cert_path.exists() || !self.key_path().exists() {
            return CaTrustStatus::Missing;
        }
        #[cfg(target_os = "macos")]
        {
            let Ok(pem_bytes) = fs::read(&cert_path) else {
                return CaTrustStatus::Missing;
            };
            let Ok(cert_der) = CertificateDer::from_pem_slice(&pem_bytes) else {
                return CaTrustStatus::NotTrusted;
            };
            if macos_trust::is_cert_installed_and_trusted_der(cert_der.as_ref()) {
                CaTrustStatus::Trusted
            } else {
                CaTrustStatus::NotTrusted
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            CaTrustStatus::NotTrusted
        }
    }

    /// Imports the Root CA into the user's login keychain (without modifying trust settings)
    /// and opens macOS Keychain Access so the user can inspect or manually trust/remove it.
    pub fn open_in_keychain_access(&self) -> Result<CaInfo, CaError> {
        let mut info = self.ensure_ca()?;
        #[cfg(target_os = "macos")]
        {
            let pem_bytes = fs::read(&info.cert_path)?;
            let cert_der = CertificateDer::from_pem_slice(&pem_bytes)
                .map_err(|e| CaError::Keychain(format!("无效的根证书 PEM：{e}")))?;
            let _ = macos_trust::add_to_keychain_der(cert_der.as_ref());
            let _ = Command::new("/usr/bin/open")
                .args(["-a", "Keychain Access"])
                .spawn();
            info.trust_status = self.check_trust_status();
            Ok(info)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(CaError::Keychain("仅支持 macOS 钥匙串访问".to_string()))
        }
    }

    /// Installs the Root CA into the user's macOS login keychain and sets User Trust Settings
    /// to Always Trust via native `Security.framework` (showing macOS's interactive password
    /// dialog directly from the GUI app session without `osascript`).
    pub fn install_and_trust_ca(&self) -> Result<CaInfo, CaError> {
        let mut info = self.ensure_ca()?;
        #[cfg(target_os = "macos")]
        {
            let pem_bytes = fs::read(&info.cert_path)?;
            let cert_der = CertificateDer::from_pem_slice(&pem_bytes)
                .map_err(|e| CaError::Keychain(format!("无效的根证书 PEM：{e}")))?;
            if let Err((err_msg, open_keychain_fallback)) =
                macos_trust::install_and_trust_der(cert_der.as_ref())
            {
                if open_keychain_fallback {
                    let _ = Command::new("/usr/bin/open")
                        .args(["-a", "Keychain Access"])
                        .spawn();
                }
                return Err(CaError::Keychain(err_msg));
            }
            info.trust_status = self.check_trust_status();
            Ok(info)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(CaError::Keychain("仅支持 macOS 系统钥匙串".to_string()))
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_trust {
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

        fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize)
        -> *const c_void;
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
        fn SecCertificateCreateWithData(
            allocator: *const c_void,
            data: *const c_void,
        ) -> *const c_void;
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

        let cf_data =
            unsafe { CFDataCreate(ptr::null(), cert_der.as_ptr(), cert_der.len() as isize) };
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

    pub fn add_to_keychain_der(cert_der: &[u8]) -> Result<(), String> {
        let cf_data =
            unsafe { CFDataCreate(ptr::null(), cert_der.as_ptr(), cert_der.len() as isize) };
        if cf_data.is_null() {
            return Err("无法创建 CFData 证书缓冲区".to_string());
        }
        let _data_guard = CfGuard(cf_data);

        let cert_ref = unsafe { SecCertificateCreateWithData(ptr::null(), cf_data) };
        if cert_ref.is_null() {
            return Err("无法解析 X.509 DER 根证书".to_string());
        }
        let _cert_guard = CfGuard(cert_ref);

        let add_status = unsafe { SecCertificateAddToKeychain(cert_ref, ptr::null()) };
        if add_status != ERR_SEC_SUCCESS && add_status != ERR_SEC_DUPLICATE_ITEM {
            return Err(format!(
                "写入登录钥匙串失败：{}",
                format_osstatus(add_status)
            ));
        }
        Ok(())
    }

    /// Returns `Err((message, should_open_keychain_fallback))`.
    pub fn install_and_trust_der(cert_der: &[u8]) -> Result<(), (String, bool)> {
        let cf_data =
            unsafe { CFDataCreate(ptr::null(), cert_der.as_ptr(), cert_der.len() as isize) };
        if cf_data.is_null() {
            return Err(("无法创建 CFData 证书缓冲区".to_string(), false));
        }
        let _data_guard = CfGuard(cf_data);

        let cert_ref = unsafe { SecCertificateCreateWithData(ptr::null(), cf_data) };
        if cert_ref.is_null() {
            return Err(("无法解析 X.509 DER 根证书".to_string(), false));
        }
        let _cert_guard = CfGuard(cert_ref);

        let add_status = unsafe { SecCertificateAddToKeychain(cert_ref, ptr::null()) };
        if add_status != ERR_SEC_SUCCESS && add_status != ERR_SEC_DUPLICATE_ITEM {
            return Err((
                format!("写入登录钥匙串失败：{}", format_osstatus(add_status)),
                true,
            ));
        }

        // Passing NULL for trustSettingsDictOrArray sets "Always Trust" (`kSecTrustSettingsResultTrustRoot`)
        // for all policies in the logged-in user's trust domain via native macOS SecurityAgent prompt.
        let trust_status = unsafe {
            SecTrustSettingsSetTrustSettings(
                cert_ref,
                K_SEC_TRUST_SETTINGS_DOMAIN_USER,
                ptr::null(),
            )
        };
        match trust_status {
            ERR_SEC_SUCCESS => Ok(()),
            ERR_SEC_USER_CANCELED | ERR_AUTHORIZATION_CANCELED => {
                Err(("已取消系统授权".to_string(), false))
            }
            ERR_SEC_AUTH_FAILED => Err(("系统密码验证失败，请重试".to_string(), false)),
            other => Err((
                format!(
                    "已将根证书导入登录钥匙串并打开「钥匙串访问」，请双击 ProxyTap Local Root CA 将「信任」设为「始终信任」。（{}）",
                    format_osstatus(other)
                ),
                true,
            )),
        }
    }
}

fn build_ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_COMMON_NAME);
    dn.push(DnType::OrganizationName, CA_ORGANIZATION);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method = KeyIdMethod::Sha256;
    params
}

fn format_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn format_ymd(dt: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day()
    )
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CaError> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn wildcard_cert_plan_respects_rfc6125_and_public_suffixes() {
        let p1 = compute_wildcard_cert_plan("www.baidu.com");
        assert_eq!(p1.common_name, "*.baidu.com");
        assert_eq!(p1.dns_sans, vec!["*.baidu.com", "baidu.com"]);

        let p2 = compute_wildcard_cert_plan("a.baidu.com");
        assert_eq!(p2.cache_key, p1.cache_key);

        let apex = compute_wildcard_cert_plan("baidu.com");
        assert_eq!(apex.cache_key, p1.cache_key);

        let multi = compute_wildcard_cert_plan("a.b.baidu.com");
        assert_eq!(multi.common_name, "*.b.baidu.com");
        assert_eq!(multi.dns_sans, vec!["*.b.baidu.com", "b.baidu.com"]);

        let cn = compute_wildcard_cert_plan("api.site.com.cn");
        assert_eq!(cn.common_name, "*.site.com.cn");
        assert_eq!(cn.dns_sans, vec!["*.site.com.cn", "site.com.cn"]);

        let cn_apex = compute_wildcard_cert_plan("site.com.cn");
        assert_eq!(cn_apex.cache_key, cn.cache_key);

        let ip = compute_wildcard_cert_plan("1.2.3.4");
        assert_eq!(ip.common_name, "1.2.3.4");
        assert!(ip.dns_sans.is_empty());
        assert_eq!(ip.ip_sans, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn ca_generates_10y_root_and_caches_1d_wildcard_leaf_certs() {
        let dir = tempdir().unwrap();
        let mgr = MitmCaManager::new(dir.path().to_path_buf());

        let ca = mgr.ensure_ca().expect("generate 10-year root CA");
        assert!(ca.cert_path.exists());
        assert!(ca.key_path.exists());
        assert_eq!(ca.metadata.common_name, CA_COMMON_NAME);
        assert_eq!(ca.metadata.sha256_fingerprint.split(':').count(), 32);

        let leaf1 = mgr.issue_leaf_cert("www.baidu.com").expect("issue leaf 1");
        assert_eq!(leaf1.dns_sans, vec!["*.baidu.com", "baidu.com"]);
        assert!(leaf1.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(leaf1.key_pem.contains("BEGIN PRIVATE KEY"));

        // Sibling subdomain hits cache without re-signing!
        let leaf2 = mgr.issue_leaf_cert("a.baidu.com").expect("issue leaf 2");
        assert_eq!(leaf1.cert_der, leaf2.cert_der);

        let stats = mgr.cache_stats();
        assert_eq!(stats.cached_count, 1);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.hits, 1);

        // Regenerating CA replaces fingerprint and clears leaf cache.
        let ca2 = mgr.regenerate_ca().expect("regenerate CA");
        assert_ne!(
            ca.metadata.sha256_fingerprint,
            ca2.metadata.sha256_fingerprint
        );
        assert_eq!(mgr.cache_stats().cached_count, 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn issued_wildcard_leaf_cert_passes_macos_security_ssl_verification() {
        let dir = tempdir().unwrap();
        let mgr = MitmCaManager::new(dir.path().to_path_buf());
        let ca = mgr.ensure_ca().expect("generate CA");
        let leaf = mgr.issue_leaf_cert("www.google.com").expect("issue leaf");
        let leaf_path = dir.path().join("leaf.crt");
        fs::write(&leaf_path, &leaf.cert_pem).expect("write leaf PEM");

        let out = Command::new("/usr/bin/security")
            .args([
                "verify-cert",
                "-L",
                "-p",
                "ssl",
                "-s",
                "www.google.com",
                "-r",
            ])
            .arg(&ca.cert_path)
            .arg("-c")
            .arg(&leaf_path)
            .output()
            .expect("run security verify-cert");
        assert!(
            out.status.success(),
            "macOS SecTrust rejected leaf cert:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
