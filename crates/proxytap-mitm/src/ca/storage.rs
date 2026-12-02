use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyIdMethod, KeyPair,
    KeyUsagePurpose, PublicKeyData,
};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::{CA_COMMON_NAME, CA_ORGANIZATION, CaError, CaMetadata};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PersistedCaBundle {
    pub(super) cert_pem: String,
    pub(super) key_pem: String,
    pub(super) metadata: CaMetadata,
}

pub(super) fn build_combined_ca_bundle_pem(
    system_roots_pem: Option<&str>,
    ca_cert_pem: &str,
) -> String {
    let mut out = String::new();
    if let Some(sys) = system_roots_pem
        && !sys.trim().is_empty()
    {
        out.push_str(sys);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str("# ProxyTap Local Root CA\n");
    out.push_str(ca_cert_pem);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub(super) fn build_ca_params() -> CertificateParams {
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

pub(super) fn format_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub(super) fn format_ymd(dt: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day()
    )
}

/// Verifies that an X.509 certificate's `SubjectPublicKeyInfo` matches `ca_key` using
/// `x509-parser` (avoiding fragile hand-rolled ASN.1 offset walking).
pub(super) fn verify_ca_cert_matches_key(cert_der: &[u8], ca_key: &KeyPair) -> bool {
    let expected_spki = ca_key.subject_public_key_info();
    x509_parser::parse_x509_certificate(cert_der)
        .is_ok_and(|(_, cert)| cert.public_key().raw == expected_spki.as_slice())
}

fn extract_x509_validity_dates(cert_der: &[u8]) -> Option<(String, String)> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    let validity = cert.validity();
    let not_before = format_ymd(validity.not_before.to_datetime());
    let not_after = format_ymd(validity.not_after.to_datetime());
    Some((not_before, not_after))
}

pub(super) fn rebuild_ca_metadata_from_der(
    cert_der: &[u8],
    sha256_fingerprint: String,
) -> CaMetadata {
    let parsed_cn = x509_parser::parse_x509_certificate(cert_der)
        .ok()
        .and_then(|(_, cert)| {
            cert.subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| CA_COMMON_NAME.to_string());
    let (not_before_date, not_after_date) = extract_x509_validity_dates(cert_der)
        .unwrap_or_else(|| ("Unknown".to_string(), "Unknown".to_string()));
    CaMetadata {
        common_name: parsed_cn,
        not_before_date,
        not_after_date,
        sha256_fingerprint,
    }
}

pub(super) fn load_valid_ca_bundle(bundle_path: &Path) -> Option<(PersistedCaBundle, Vec<u8>)> {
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

pub(super) fn read_optional_bytes(path: &Path) -> Result<Option<Vec<u8>>, CaError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CaError::Io(err)),
    }
}

pub(super) fn restore_optional_bytes_with<F>(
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
pub(super) fn persist_ca_bundle_with<F>(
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
                    CaError::PersistAndRollbackFailed {
                        write_err: err.to_string(),
                        rollback_err: rollback_errs.join("; "),
                    },
                    true,
                ));
            }
            return Err((err, false));
        }
    }
    Ok(())
}

static WRITE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CaError> {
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
