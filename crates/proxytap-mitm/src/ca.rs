use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType,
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

/// Authoritative single-file atomic representation of the Root CA (mode `0600`).
/// Persisted in a single atomic rename BEFORE projecting `mitm-ca.crt`, `mitm-ca.key`, and
/// `mitm-ca.json` so a crash mid-update can never leave an unrecoverable torn cert/key pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCaBundle {
    cert_pem: String,
    key_pem: String,
    metadata: CaMetadata,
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
    ca_io_lock: Mutex<()>,
    ca_generation: AtomicU64,
    cache: Mutex<LeafCacheState>,
}

impl MitmCaManager {
    pub fn new(app_support_dir: PathBuf) -> Self {
        Self {
            dir: app_support_dir,
            ca_io_lock: Mutex::new(()),
            ca_generation: AtomicU64::new(0),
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

    pub fn bundle_path(&self) -> PathBuf {
        self.dir.join("mitm-ca-bundle.json")
    }

    /// Loads existing 10-year Root CA from disk, or generates and persists a new one ONLY when no
    /// CA files exist yet. Holds `ca_io_lock` across the entire check-and-generate path so
    /// concurrent initialization never races, self-heals projected `.crt`/`.key`/`.json` from the
    /// authoritative atomic `mitm-ca-bundle.json` after a crash, and fails closed if existing files
    /// are corrupted/mismatched without a valid authoritative bundle.
    pub fn ensure_ca(&self) -> Result<CaInfo, CaError> {
        let cert_path = self.cert_path();
        let key_path = self.key_path();
        let meta_path = self.meta_path();
        let bundle_path = self.bundle_path();

        let metadata = {
            let io_guard = self.ca_io_lock.lock().map_err(|_| CaError::LockPoisoned)?;
            let bundle_exists = bundle_path.exists();
            let cert_exists = cert_path.exists();
            let key_exists = key_path.exists();

            if !bundle_exists && !cert_exists && !key_exists {
                self.regenerate_ca_locked(&io_guard)?
            } else if let Some((bundle, _cert_der)) = load_valid_ca_bundle(&bundle_path) {
                // Authoritative atomic bundle is intact: self-heal projected files if missing or
                // torn from an interrupted write.
                self.heal_projected_files_from_bundle(&bundle)?;
                bundle.metadata
            } else if cert_exists && key_exists {
                // Legacy directory (no `mitm-ca-bundle.json` yet) or corrupt bundle file while
                // `.crt` and `.key` remain intact and key-matched: verify and upgrade cleanly.
                let cert_pem = fs::read_to_string(&cert_path).map_err(|e| {
                    CaError::Keychain(format!("读取现有根证书失败（不会自动覆盖）：{e}"))
                })?;
                let key_pem = fs::read_to_string(&key_path).map_err(|e| {
                    CaError::Keychain(format!("读取现有根证书私钥失败（不会自动覆盖）：{e}"))
                })?;
                let ca_cert_der =
                    CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| {
                        CaError::Keychain(format!(
                            "现有根证书 PEM 已损坏（不会自动覆盖，请手动重新生成）：{e}"
                        ))
                    })?;
                let ca_key = KeyPair::from_pem(&key_pem).map_err(|e| {
                    CaError::Keychain(format!(
                        "现有根证书私钥已损坏（不会自动覆盖，请手动重新生成）：{e}"
                    ))
                })?;
                if !verify_ca_cert_matches_key(ca_cert_der.as_ref(), &ca_key) {
                    return Err(CaError::Keychain(
                        "ProxyTap 根证书与私钥不匹配（不会自动覆盖，请手动重新生成根证书）"
                            .to_string(),
                    ));
                }
                let actual_fp = format_sha256_fingerprint(ca_cert_der.as_ref());
                let metadata = fs::read_to_string(&meta_path)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<CaMetadata>(&raw).ok())
                    .filter(|m| m.sha256_fingerprint == actual_fp)
                    .unwrap_or_else(|| {
                        rebuild_ca_metadata_from_der(ca_cert_der.as_ref(), actual_fp)
                    });
                let bundle = PersistedCaBundle {
                    cert_pem,
                    key_pem,
                    metadata: metadata.clone(),
                };
                if let Ok(bundle_bytes) = serde_json::to_vec(&bundle) {
                    let _ = write_atomic(&bundle_path, &bundle_bytes, 0o600);
                }
                if let Ok(meta_bytes) = serde_json::to_vec_pretty(&metadata) {
                    let _ = write_atomic(&meta_path, &meta_bytes, 0o644);
                }
                metadata
            } else {
                return Err(CaError::Keychain(
                    "ProxyTap 根证书文件不完整或已损坏（不会自动覆盖，请手动重新生成根证书）"
                        .to_string(),
                ));
            }
        };

        let trust_status = self.check_trust_status();
        Ok(CaInfo {
            cert_path,
            key_path,
            metadata,
            trust_status,
        })
    }

    fn heal_projected_files_from_bundle(&self, bundle: &PersistedCaBundle) -> Result<(), CaError> {
        let cert_path = self.cert_path();
        let key_path = self.key_path();
        let meta_path = self.meta_path();
        let meta_bytes = serde_json::to_vec_pretty(&bundle.metadata)?;

        let cert_matches = fs::read(&cert_path)
            .map(|b| b == bundle.cert_pem.as_bytes())
            .unwrap_or(false);
        if !cert_matches {
            write_atomic(&cert_path, bundle.cert_pem.as_bytes(), 0o644)?;
        }

        let key_matches = fs::read(&key_path)
            .map(|b| b == bundle.key_pem.as_bytes())
            .unwrap_or(false);
        if !key_matches {
            write_atomic(&key_path, bundle.key_pem.as_bytes(), 0o600)?;
        }

        let meta_matches = fs::read_to_string(&meta_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<CaMetadata>(&raw).ok())
            .is_some_and(|m| m == bundle.metadata);
        if !meta_matches {
            write_atomic(&meta_path, &meta_bytes, 0o644)?;
        }

        Ok(())
    }

    fn regenerate_ca_locked(
        &self,
        _io_guard: &std::sync::MutexGuard<'_, ()>,
    ) -> Result<CaMetadata, CaError> {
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
        let meta_bytes = serde_json::to_vec_pretty(&metadata)?;
        let bundle = PersistedCaBundle {
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            metadata: metadata.clone(),
        };
        let bundle_bytes = serde_json::to_vec(&bundle)?;

        fs::create_dir_all(&self.dir)?;
        let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));

        if let Err((err, disk_dirty)) = persist_ca_bundle_with(
            &self.bundle_path(),
            &self.cert_path(),
            &self.key_path(),
            &self.meta_path(),
            &bundle_bytes,
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            &meta_bytes,
            write_atomic,
        ) {
            if disk_dirty {
                // Rollback failed so on-disk CA files may have diverged: invalidate cached leaves
                // immediately so stale certificates cannot continue being served.
                self.ca_generation.fetch_add(1, Ordering::AcqRel);
                self.clear_leaf_cache();
            }
            return Err(err);
        }

        self.ca_generation.fetch_add(1, Ordering::AcqRel);
        self.clear_leaf_cache();
        Ok(metadata)
    }

    /// Generates a fresh 10-year ECDSA P-256 Root CA, replaces files atomically (`0600` bundle
    /// and key), and clears all cached leaf certificates.
    pub fn regenerate_ca(&self) -> Result<CaInfo, CaError> {
        let metadata = {
            let io_guard = self.ca_io_lock.lock().map_err(|_| CaError::LockPoisoned)?;
            self.regenerate_ca_locked(&io_guard)?
        };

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

        // Load persisted Root CA cert+key atomically under `ca_io_lock` WITHOUT calling
        // `ensure_ca()` (which would scan macOS Keychain). Prefer the single authoritative atomic
        // `mitm-ca-bundle.json` (self-healing torn projected files if needed), falling back to
        // `.crt` + `.key` for legacy directories.
        let (ca_cert_der, key_pem, ca_fingerprint, ca_gen) = {
            let _io_guard = self.ca_io_lock.lock().map_err(|_| CaError::LockPoisoned)?;
            let bundle_path = self.bundle_path();
            if let Some((bundle, cert_der)) = load_valid_ca_bundle(&bundle_path) {
                let _ = self.heal_projected_files_from_bundle(&bundle);
                let fingerprint = format_sha256_fingerprint(&cert_der);
                let generation = self.ca_generation.load(Ordering::Acquire);
                (cert_der, bundle.key_pem, fingerprint, generation)
            } else {
                let cert_path = self.cert_path();
                let key_path = self.key_path();
                if !cert_path.exists() || !key_path.exists() {
                    return Err(CaError::Keychain(
                        "ProxyTap 根证书文件不存在，无法签发站点证书".to_string(),
                    ));
                }
                let cert_pem = fs::read_to_string(&cert_path)?;
                let key_pem = fs::read_to_string(&key_path)?;
                let ca_cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
                    .map_err(|e| CaError::Keychain(format!("invalid CA PEM: {e}")))?
                    .as_ref()
                    .to_vec();
                let fingerprint = format_sha256_fingerprint(&ca_cert_der);
                let generation = self.ca_generation.load(Ordering::Acquire);
                (ca_cert_der, key_pem, fingerprint, generation)
            }
        };
        let ca_key = KeyPair::from_pem(&key_pem)?;
        if !verify_ca_cert_matches_key(&ca_cert_der, &ca_key) {
            return Err(CaError::Keychain(
                "ProxyTap 根证书与私钥不匹配，请重新生成根证书".to_string(),
            ));
        }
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
            ca_fingerprint,
            cert_der: cert.der().as_ref().to_vec(),
            ca_cert_der,
            key_der: leaf_key.serialize_der(),
            cert_pem: cert.pem(),
            key_pem: leaf_key.serialize_pem(),
            dns_sans: plan.dns_sans,
            ip_sans: plan.ip_sans,
            expires_at_unix: not_after.unix_timestamp(),
        };

        // Re-check `ca_generation` under `cache` lock (serialized against `regenerate_ca`'s
        // `ca_generation.fetch_add` + `clear_leaf_cache`) so a concurrent CA regeneration never
        // gets polluted by a leaf signed under the previous CA.
        let mut cache = self.cache.lock().map_err(|_| CaError::LockPoisoned)?;
        if self.ca_generation.load(Ordering::Acquire) == ca_gen {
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
        }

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
            "export SSL_CERT_FILE=\"{p}\" NODE_USE_SYSTEM_CA=1 NODE_EXTRA_CA_CERTS=\"{p}\" REQUESTS_CA_BUNDLE=\"{p}\""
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

struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

/// Parses one ASN.1 DER TLV element from `input`.
fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + num_bytes)?;
        let mut len = 0usize;
        for &b in len_slice {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(DerTlv {
        tag,
        raw: &input[..end],
        value: &input[header_len..end],
        rest: &input[end..],
    })
}

/// Extracts the DER-encoded `SubjectPublicKeyInfo` field from an X.509 certificate.
fn extract_x509_spki(cert_der: &[u8]) -> Option<&[u8]> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 {
        return None;
    }
    let tbs = read_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut cursor = tbs.value;
    // Optional `[0] EXPLICIT version` tag.
    if cursor.first() == Some(&0xA0) {
        cursor = read_der_tlv(cursor)?.rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        cursor = read_der_tlv(cursor)?.rest;
    }
    let spki = read_der_tlv(cursor)?;
    (spki.tag == 0x30).then_some(spki.raw)
}

fn verify_ca_cert_matches_key(cert_der: &[u8], ca_key: &KeyPair) -> bool {
    let expected_spki = ca_key.subject_public_key_info();
    extract_x509_spki(cert_der) == Some(expected_spki.as_slice())
}

fn parse_x509_time_ymd(tlv: &DerTlv<'_>) -> Option<String> {
    let text = std::str::from_utf8(tlv.value).ok()?;
    match tlv.tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 if text.len() >= 6 => {
            let yy: u16 = text.get(0..2)?.parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let mm = text.get(2..4)?;
            let dd = text.get(4..6)?;
            Some(format!("{year:04}-{mm}-{dd}"))
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if text.len() >= 8 => {
            let yyyy = text.get(0..4)?;
            let mm = text.get(4..6)?;
            let dd = text.get(6..8)?;
            Some(format!("{yyyy}-{mm}-{dd}"))
        }
        _ => None,
    }
}

fn extract_x509_validity_dates(cert_der: &[u8]) -> Option<(String, String)> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 {
        return None;
    }
    let tbs = read_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut cursor = tbs.value;
    if cursor.first() == Some(&0xA0) {
        cursor = read_der_tlv(cursor)?.rest;
    }
    // Skip serialNumber, signature, issuer.
    for _ in 0..3 {
        cursor = read_der_tlv(cursor)?.rest;
    }
    let validity = read_der_tlv(cursor)?;
    if validity.tag != 0x30 {
        return None;
    }
    let not_before = read_der_tlv(validity.value)?;
    let not_after = read_der_tlv(not_before.rest)?;
    Some((
        parse_x509_time_ymd(&not_before)?,
        parse_x509_time_ymd(&not_after)?,
    ))
}

fn rebuild_ca_metadata_from_der(cert_der: &[u8], sha256_fingerprint: String) -> CaMetadata {
    let (not_before_date, not_after_date) =
        extract_x509_validity_dates(cert_der).unwrap_or_else(|| {
            let now = OffsetDateTime::now_utc();
            (
                format_ymd(now),
                format_ymd(now + Duration::days(CA_VALIDITY_DAYS)),
            )
        });
    CaMetadata {
        common_name: CA_COMMON_NAME.to_string(),
        not_before_date,
        not_after_date,
        sha256_fingerprint,
    }
}

fn load_valid_ca_bundle(bundle_path: &Path) -> Option<(PersistedCaBundle, Vec<u8>)> {
    let raw = fs::read_to_string(bundle_path).ok()?;
    let mut bundle: PersistedCaBundle = serde_json::from_str(&raw).ok()?;
    let ca_cert_der = CertificateDer::from_pem_slice(bundle.cert_pem.as_bytes()).ok()?;
    let ca_key = KeyPair::from_pem(&bundle.key_pem).ok()?;
    if !verify_ca_cert_matches_key(ca_cert_der.as_ref(), &ca_key) {
        return None;
    }
    let actual_fp = format_sha256_fingerprint(ca_cert_der.as_ref());
    if bundle.metadata.sha256_fingerprint != actual_fp {
        bundle.metadata = rebuild_ca_metadata_from_der(ca_cert_der.as_ref(), actual_fp);
    }
    Some((bundle, ca_cert_der.as_ref().to_vec()))
}

fn read_optional_bytes(path: &Path) -> Result<Option<Vec<u8>>, CaError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CaError::Io(err)),
    }
}

fn restore_optional_bytes_with<F>(
    path: &Path,
    prev: Option<&[u8]>,
    mode: u32,
    writer: &mut F,
) -> Result<(), CaError>
where
    F: FnMut(&Path, &[u8], u32) -> Result<(), CaError>,
{
    match prev {
        Some(bytes) => writer(path, bytes, mode),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(CaError::Io(err)),
        },
    }
}

/// Persists the authoritative single-file `mitm-ca-bundle.json` (`0600`) FIRST in a single atomic
/// rename, then projects `mitm-ca.crt` (`0644`), `mitm-ca.key` (`0600`), and `mitm-ca.json`
/// (`0644`). On partial write failure, rolls back every modified file and propagates any rollback
/// failure along with `disk_dirty = true` so callers can invalidate in-memory leaf caches.
#[allow(clippy::too_many_arguments)]
fn persist_ca_bundle_with<F>(
    bundle_path: &Path,
    cert_path: &Path,
    key_path: &Path,
    meta_path: &Path,
    bundle_bytes: &[u8],
    cert_bytes: &[u8],
    key_bytes: &[u8],
    meta_bytes: &[u8],
    mut writer: F,
) -> Result<(), (CaError, bool)>
where
    F: FnMut(&Path, &[u8], u32) -> Result<(), CaError>,
{
    let prev_bundle = read_optional_bytes(bundle_path).map_err(|e| (e, false))?;
    let prev_cert = read_optional_bytes(cert_path).map_err(|e| (e, false))?;
    let prev_key = read_optional_bytes(key_path).map_err(|e| (e, false))?;

    struct WriteStep<'a> {
        path: &'a Path,
        bytes: &'a [u8],
        prev: Option<&'a [u8]>,
        mode: u32,
    }

    let steps = [
        WriteStep {
            path: bundle_path,
            bytes: bundle_bytes,
            prev: prev_bundle.as_deref(),
            mode: 0o600,
        },
        WriteStep {
            path: cert_path,
            bytes: cert_bytes,
            prev: prev_cert.as_deref(),
            mode: 0o644,
        },
        WriteStep {
            path: key_path,
            bytes: key_bytes,
            prev: prev_key.as_deref(),
            mode: 0o600,
        },
        WriteStep {
            path: meta_path,
            bytes: meta_bytes,
            prev: None,
            mode: 0o644,
        },
    ];

    for (idx, step) in steps.iter().enumerate() {
        if let Err(err) = writer(step.path, step.bytes, step.mode) {
            let mut rollback_errs = Vec::new();
            for prev_step in steps[..idx].iter().rev() {
                if let Err(rb_err) = restore_optional_bytes_with(
                    prev_step.path,
                    prev_step.prev,
                    prev_step.mode,
                    &mut writer,
                ) {
                    rollback_errs.push(format!("{}: {rb_err}", prev_step.path.display()));
                }
            }
            if !rollback_errs.is_empty() {
                return Err((
                    CaError::Keychain(format!(
                        "写入根证书失败（{err}），且回滚失败（{}）",
                        rollback_errs.join("; ")
                    )),
                    true,
                ));
            }
            return Err((err, false));
        }
    }
    Ok(())
}

static WRITE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CaError> {
    let seq = WRITE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mitm-ca");
    let tmp = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));
    let write_res = (|| -> Result<(), CaError> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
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

    #[test]
    fn issue_leaf_cert_does_not_regenerate_ca_when_metadata_json_is_corrupt_or_missing() {
        let dir = tempdir().unwrap();
        let mgr = MitmCaManager::new(dir.path().to_path_buf());
        let ca = mgr.ensure_ca().expect("generate CA");
        let orig_cert = fs::read_to_string(&ca.cert_path).unwrap();
        let orig_key = fs::read_to_string(&ca.key_path).unwrap();

        // Delete / corrupt `mitm-ca.json` while `.crt` and `.key` remain intact.
        fs::write(mgr.meta_path(), b"{broken-json").unwrap();
        let leaf = mgr
            .issue_leaf_cert("api.example.com")
            .expect("must sign leaf directly from .crt/.key without regenerating CA");
        assert_eq!(leaf.ca_fingerprint, ca.metadata.sha256_fingerprint);
        assert_eq!(fs::read_to_string(&ca.cert_path).unwrap(), orig_cert);
        assert_eq!(fs::read_to_string(&ca.key_path).unwrap(), orig_key);
    }

    #[test]
    fn concurrent_regenerate_and_issue_leaf_never_collide_or_cache_stale_leaf() {
        use std::sync::Arc;

        let dir = tempdir().unwrap();
        let mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let _ = mgr.ensure_ca().expect("init CA");

        let mut handles = Vec::new();
        for idx in 0..4 {
            let mgr = Arc::clone(&mgr);
            handles.push(std::thread::spawn(move || {
                for n in 0..8 {
                    let host = format!("sub{idx}-{n}.example.com");
                    let _ = mgr.issue_leaf_cert(&host).expect("issue leaf concurrently");
                }
            }));
        }
        let regen_mgr = Arc::clone(&mgr);
        let regen_handle = std::thread::spawn(move || {
            let mut latest = None;
            for _ in 0..4 {
                latest = Some(regen_mgr.regenerate_ca().expect("regenerate concurrently"));
            }
            latest.unwrap()
        });

        for h in handles {
            h.join().expect("issuer thread panicked");
        }
        let final_ca = regen_handle.join().expect("regen thread panicked");

        // After all threads settle, every newly requested host must match the final CA fingerprint.
        let post = mgr
            .issue_leaf_cert("post-check.example.com")
            .expect("post leaf");
        assert_eq!(post.ca_fingerprint, final_ca.metadata.sha256_fingerprint);
    }

    #[test]
    fn persist_ca_bundle_rolls_back_all_prior_files_on_partial_write_failure() {
        let dir = tempdir().unwrap();
        let mgr = MitmCaManager::new(dir.path().to_path_buf());
        let orig = mgr.ensure_ca().expect("init CA");
        let orig_bundle = fs::read(mgr.bundle_path()).unwrap();
        let orig_cert = fs::read(&orig.cert_path).unwrap();
        let orig_key = fs::read(&orig.key_path).unwrap();
        let orig_meta = fs::read(mgr.meta_path()).unwrap();

        // Failure on step 3 (`key_path`) must roll back `bundle_path` and `cert_path`.
        let err_key = persist_ca_bundle_with(
            &mgr.bundle_path(),
            &mgr.cert_path(),
            &mgr.key_path(),
            &mgr.meta_path(),
            b"NEW-BUNDLE",
            b"NEW-CERT",
            b"NEW-KEY",
            b"NEW-META",
            |path, bytes, mode| {
                if path == mgr.key_path() {
                    return Err(CaError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected key write failure",
                    )));
                }
                write_atomic(path, bytes, mode)
            },
        );
        assert!(matches!(err_key, Err((_, false))));
        assert_eq!(fs::read(mgr.bundle_path()).unwrap(), orig_bundle);
        assert_eq!(fs::read(&orig.cert_path).unwrap(), orig_cert);
        assert_eq!(fs::read(&orig.key_path).unwrap(), orig_key);
        assert_eq!(fs::read(mgr.meta_path()).unwrap(), orig_meta);

        // Failure on step 4 (`meta_path`) must roll back bundle, cert, and key.
        let err_meta = persist_ca_bundle_with(
            &mgr.bundle_path(),
            &mgr.cert_path(),
            &mgr.key_path(),
            &mgr.meta_path(),
            b"NEW-BUNDLE-2",
            b"NEW-CERT-2",
            b"NEW-KEY-2",
            b"NEW-META-2",
            |path, bytes, mode| {
                if path == mgr.meta_path() {
                    return Err(CaError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected meta write failure",
                    )));
                }
                write_atomic(path, bytes, mode)
            },
        );
        assert!(matches!(err_meta, Err((_, false))));
        assert_eq!(fs::read(mgr.bundle_path()).unwrap(), orig_bundle);
        assert_eq!(fs::read(&orig.cert_path).unwrap(), orig_cert);
        assert_eq!(fs::read(&orig.key_path).unwrap(), orig_key);
        assert_eq!(fs::read(mgr.meta_path()).unwrap(), orig_meta);

        // Rollback failure itself must be propagated with `disk_dirty = true`.
        let mut fail_cert_restore = false;
        let err_rb = persist_ca_bundle_with(
            &mgr.bundle_path(),
            &mgr.cert_path(),
            &mgr.key_path(),
            &mgr.meta_path(),
            b"NEW-BUNDLE-3",
            b"NEW-CERT-3",
            b"NEW-KEY-3",
            b"NEW-META-3",
            |path, bytes, mode| {
                if path == mgr.key_path() {
                    fail_cert_restore = true;
                    return Err(CaError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected key write failure",
                    )));
                }
                if fail_cert_restore && path == mgr.cert_path() {
                    return Err(CaError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected rollback failure",
                    )));
                }
                write_atomic(path, bytes, mode)
            },
        );
        let (rb_err, disk_dirty) = err_rb.expect_err("rollback failure must return Err");
        assert!(disk_dirty, "rollback failure must flag disk_dirty=true");
        assert!(
            rb_err.to_string().contains("回滚失败"),
            "rollback failure must be surfaced: {rb_err}"
        );
    }

    #[test]
    fn torn_projected_files_self_heal_from_authoritative_bundle_preserving_ca() {
        let dir1 = tempdir().unwrap();
        let mgr1 = MitmCaManager::new(dir1.path().to_path_buf());
        let ca1 = mgr1.ensure_ca().expect("CA 1");
        let orig_cert = fs::read_to_string(&ca1.cert_path).unwrap();

        let dir2 = tempdir().unwrap();
        let mgr2 = MitmCaManager::new(dir2.path().to_path_buf());
        let ca2 = mgr2.ensure_ca().expect("CA 2");

        // Simulate crash tear: `.crt` was replaced with CA 2's cert while `mitm-ca-bundle.json`
        // still holds intact authoritative CA 1.
        fs::copy(&ca2.cert_path, &ca1.cert_path).unwrap();
        mgr1.clear_leaf_cache();

        let healed = mgr1
            .ensure_ca()
            .expect("ensure_ca must self-heal torn .crt from mitm-ca-bundle.json");
        assert_eq!(
            healed.metadata.sha256_fingerprint, ca1.metadata.sha256_fingerprint,
            "self-healing from authoritative bundle must preserve the existing Root CA"
        );
        assert_eq!(fs::read_to_string(&ca1.cert_path).unwrap(), orig_cert);

        let leaf = mgr1
            .issue_leaf_cert("healed.example.com")
            .expect("healed CA must issue valid leaves");
        assert_eq!(leaf.ca_fingerprint, ca1.metadata.sha256_fingerprint);
    }

    #[test]
    fn mismatched_ca_without_bundle_fails_closed_instead_of_silently_regenerating() {
        let dir1 = tempdir().unwrap();
        let mgr1 = MitmCaManager::new(dir1.path().to_path_buf());
        let ca1 = mgr1.ensure_ca().expect("CA 1");

        let dir2 = tempdir().unwrap();
        let mgr2 = MitmCaManager::new(dir2.path().to_path_buf());
        let ca2 = mgr2.ensure_ca().expect("CA 2");

        // Remove authoritative bundle and replace ONLY `mitm-ca.crt` with CA 2's cert while
        // keeping CA 1's key (unrecoverable corruption/mismatch).
        fs::remove_file(mgr1.bundle_path()).unwrap();
        fs::copy(&ca2.cert_path, &ca1.cert_path).unwrap();
        let corrupted_cert_before = fs::read(&ca1.cert_path).unwrap();
        let key_before = fs::read(&ca1.key_path).unwrap();
        mgr1.clear_leaf_cache();

        // `issue_leaf_cert` must reject the mismatched pair.
        let err = mgr1
            .issue_leaf_cert("broken.example.com")
            .expect_err("mismatched CA cert and key must fail leaf issuance");
        assert!(err.to_string().contains("不匹配"), "err={err}");

        // `ensure_ca` must FAIL CLOSED instead of silently regenerating & wiping on-disk CA files.
        let ensure_err = mgr1
            .ensure_ca()
            .expect_err("ensure_ca must fail closed on corrupt/mismatched CA without bundle");
        assert!(
            ensure_err.to_string().contains("不匹配"),
            "err={ensure_err}"
        );
        assert_eq!(fs::read(&ca1.cert_path).unwrap(), corrupted_cert_before);
        assert_eq!(fs::read(&ca1.key_path).unwrap(), key_before);

        // Explicit `regenerate_ca` cleanly replaces the corrupted CA with a fresh matching bundle.
        let repaired = mgr1
            .regenerate_ca()
            .expect("explicit regenerate_ca repairs");
        assert_ne!(
            repaired.metadata.sha256_fingerprint,
            ca2.metadata.sha256_fingerprint
        );
        let leaf = mgr1
            .issue_leaf_cert("repaired.example.com")
            .expect("repaired CA must sign valid leaves");
        assert_eq!(leaf.ca_fingerprint, repaired.metadata.sha256_fingerprint);
    }

    #[test]
    fn concurrent_ensure_ca_on_empty_dir_generates_single_root_ca() {
        use std::sync::{Arc, Barrier};

        let dir = tempdir().unwrap();
        let mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let mgr = Arc::clone(&mgr);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                mgr.ensure_ca()
                    .expect("concurrent ensure_ca must succeed")
                    .metadata
                    .sha256_fingerprint
            }));
        }
        let fps: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let first = &fps[0];
        assert!(
            fps.iter().all(|fp| fp == first),
            "concurrent ensure_ca calls must converge to one identical CA (fps={fps:?})"
        );
    }

    #[test]
    fn ensure_ca_rebuilds_missing_or_corrupt_metadata_without_regenerating_root_ca() {
        let dir = tempdir().unwrap();
        let mgr = MitmCaManager::new(dir.path().to_path_buf());
        let original = mgr.ensure_ca().expect("initial CA");

        // Case 1: Delete only `mitm-ca.json` while `.crt` and `.key` remain intact & matched.
        fs::remove_file(mgr.meta_path()).unwrap();
        let recovered = mgr.ensure_ca().expect("recover missing metadata");
        assert_eq!(
            recovered.metadata.sha256_fingerprint, original.metadata.sha256_fingerprint,
            "missing mitm-ca.json must NOT regenerate an already valid Root CA"
        );
        assert_eq!(
            recovered.metadata.not_before_date,
            original.metadata.not_before_date
        );
        assert_eq!(
            recovered.metadata.not_after_date,
            original.metadata.not_after_date
        );
        assert!(mgr.meta_path().exists(), "mitm-ca.json should be rewritten");

        // Case 2: Corrupt `mitm-ca.json` with invalid JSON.
        fs::write(mgr.meta_path(), b"{broken json").unwrap();
        let recovered2 = mgr.ensure_ca().expect("recover corrupt metadata");
        assert_eq!(
            recovered2.metadata.sha256_fingerprint,
            original.metadata.sha256_fingerprint
        );
    }
}
