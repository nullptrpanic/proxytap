#[cfg(target_os = "macos")]
mod macos_trust;
mod storage;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{Duration, OffsetDateTime};

use storage::{
    PersistedCaBundle, build_ca_params, build_combined_ca_bundle_pem, format_sha256_fingerprint,
    format_ymd, load_valid_ca_bundle, persist_ca_bundle_with, rebuild_ca_metadata_from_der,
    verify_ca_cert_matches_key, write_atomic,
};

pub const CA_COMMON_NAME: &str = "ProxyTap Local Root CA";
pub const CA_ORGANIZATION: &str = "ProxyTap";
pub const CA_VALIDITY_DAYS: i64 = 3650; // 10 years
pub const LEAF_VALIDITY_HOURS: i64 = 24; // 1 day
const MAX_LEAF_CACHE_ENTRIES: usize = 512;

#[derive(Debug, Error)]
pub enum CaError {
    #[error("failed to read or write Root CA file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to generate or sign certificate: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("failed to serialize Root CA metadata: {0}")]
    Json(#[from] serde_json::Error),
    #[error("failed to read existing Root CA cert (refusing to overwrite): {0}")]
    ReadExistingCertFailed(String),
    #[error("failed to read existing Root CA private key (refusing to overwrite): {0}")]
    ReadExistingKeyFailed(String),
    #[error("existing Root CA cert PEM is corrupted (regenerate manually): {0}")]
    CorruptedCertPem(String),
    #[error("existing Root CA private key PEM is corrupted (regenerate manually): {0}")]
    CorruptedKeyPem(String),
    #[error("Root CA certificate and private key do not match")]
    KeyCertMismatch,
    #[error("Root CA files are incomplete or missing")]
    MissingCaFiles,
    #[error("invalid Root CA PEM: {0}")]
    InvalidPem(String),
    #[error("macOS Keychain is only supported on macOS")]
    UnsupportedPlatform,
    #[error("failed to create CFData certificate buffer")]
    CfDataCreationFailed,
    #[error("failed to parse X.509 DER Root CA certificate")]
    DerParseFailed,
    #[error("failed to add Root CA to login keychain: {0}")]
    KeychainAddFailed(String),
    #[error("administrator authorization was cancelled")]
    AuthCancelled,
    #[error("system password verification failed")]
    AuthFailed,
    #[error("Root CA imported to login keychain; manual Always Trust required: {0}")]
    ManualTrustRequired(String),
    #[error("failed to persist Root CA ({write_err}) and rollback failed ({rollback_err})")]
    PersistAndRollbackFailed {
        write_err: String,
        rollback_err: String,
    },
    #[error("internal Root CA lock poisoned")]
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

/// Computes an exact-host leaf certificate plan (never issuing sibling wildcards so browsers
/// cannot coalesce HTTP/2 connections for a second hostname onto a TLS session verified only
/// for the first upstream host):
/// - `www.baidu.com` -> DNS SAN `www.baidu.com`
/// - `a.github.io` -> DNS SAN `a.github.io` (isolated from `b.github.io`)
/// - `1.2.3.4` -> IP SAN `1.2.3.4`.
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

    let name = if trimmed.is_empty() {
        "localhost".to_string()
    } else {
        trimmed
    };
    WildcardCertPlan {
        cache_key: format!("dns:{name}"),
        common_name: name.clone(),
        dns_sans: vec![name],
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

    /// Combined PEM trust store containing macOS system roots (when available at
    /// `/etc/ssl/cert.pem`) plus ProxyTap's Local Root CA, suitable for OpenSSL/curl/Python
    /// (`SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`) so non-MITM HTTPS destinations stay trusted.
    pub fn ca_bundle_pem_path(&self) -> PathBuf {
        self.dir.join("mitm-ca-bundle.pem")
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
                let cert_pem = fs::read_to_string(&cert_path)
                    .map_err(|e| CaError::ReadExistingCertFailed(e.to_string()))?;
                let key_pem = fs::read_to_string(&key_path)
                    .map_err(|e| CaError::ReadExistingKeyFailed(e.to_string()))?;
                let ca_cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
                    .map_err(|e| CaError::CorruptedCertPem(e.to_string()))?;
                let ca_key = KeyPair::from_pem(&key_pem)
                    .map_err(|e| CaError::CorruptedKeyPem(e.to_string()))?;
                if !verify_ca_cert_matches_key(ca_cert_der.as_ref(), &ca_key) {
                    return Err(CaError::KeyCertMismatch);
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
                    cert_pem: cert_pem.clone(),
                    key_pem,
                    metadata: metadata.clone(),
                };
                if let Ok(bundle_bytes) = serde_json::to_vec(&bundle) {
                    let _ = write_atomic(&bundle_path, &bundle_bytes, 0o600);
                }
                if let Ok(meta_bytes) = serde_json::to_vec_pretty(&metadata) {
                    let _ = write_atomic(&meta_path, &meta_bytes, 0o644);
                }
                let _ = self.refresh_combined_ca_bundle(&cert_pem);
                metadata
            } else {
                return Err(CaError::MissingCaFiles);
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

        let _ = self.refresh_combined_ca_bundle(&bundle.cert_pem);

        Ok(())
    }

    fn refresh_combined_ca_bundle(&self, ca_cert_pem: &str) -> Result<(), CaError> {
        let system_pem = fs::read_to_string("/etc/ssl/cert.pem").ok();
        let combined = build_combined_ca_bundle_pem(system_pem.as_deref(), ca_cert_pem);
        let bundle_pem_path = self.ca_bundle_pem_path();
        let matches = fs::read(&bundle_pem_path)
            .map(|existing| existing == combined.as_bytes())
            .unwrap_or(false);
        if !matches {
            fs::create_dir_all(&self.dir)?;
            write_atomic(&bundle_pem_path, combined.as_bytes(), 0o644)?;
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

        let _ = self.refresh_combined_ca_bundle(&cert_pem);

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
                    return Err(CaError::MissingCaFiles);
                }
                let cert_pem = fs::read_to_string(&cert_path)?;
                let key_pem = fs::read_to_string(&key_path)?;
                let ca_cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
                    .map_err(|e| CaError::InvalidPem(e.to_string()))?
                    .as_ref()
                    .to_vec();
                let fingerprint = format_sha256_fingerprint(&ca_cert_der);
                let generation = self.ca_generation.load(Ordering::Acquire);
                (ca_cert_der, key_pem, fingerprint, generation)
            }
        };
        let ca_key = KeyPair::from_pem(&key_pem)?;
        if !verify_ca_cert_matches_key(&ca_cert_der, &ca_key) {
            return Err(CaError::KeyCertMismatch);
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
        if let Ok(cert_pem) = fs::read_to_string(self.cert_path()) {
            let _ = self.refresh_combined_ca_bundle(&cert_pem);
        }
        let ca_only = self.cert_path().display().to_string();
        let bundle = self.ca_bundle_pem_path().display().to_string();
        format!(
            "export SSL_CERT_FILE=\"{bundle}\" NODE_USE_SYSTEM_CA=1 NODE_EXTRA_CA_CERTS=\"{ca_only}\" REQUESTS_CA_BUNDLE=\"{bundle}\""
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
                .map_err(|e| CaError::InvalidPem(e.to_string()))?;
            let _ = macos_trust::add_to_keychain_der(cert_der.as_ref());
            let _ = Command::new("/usr/bin/open")
                .args(["-a", "Keychain Access"])
                .spawn();
            info.trust_status = self.check_trust_status();
            Ok(info)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(CaError::UnsupportedPlatform)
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
                .map_err(|e| CaError::InvalidPem(e.to_string()))?;
            if let Err((ca_err, open_keychain_fallback)) =
                macos_trust::install_and_trust_der(cert_der.as_ref())
            {
                if open_keychain_fallback {
                    let _ = Command::new("/usr/bin/open")
                        .args(["-a", "Keychain Access"])
                        .spawn();
                }
                return Err(ca_err);
            }
            info.trust_status = self.check_trust_status();
            Ok(info)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(CaError::UnsupportedPlatform)
        }
    }
}
