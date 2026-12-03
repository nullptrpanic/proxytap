use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;

/// Runs a synchronous blocking closure off the Tokio async worker thread when invoked inside a
/// multi-threaded Tokio runtime, preventing synchronous OS TLS verification from starving
/// `PacServer` or concurrent proxy tasks. Safe to call on `current_thread` or non-Tokio threads.
pub(crate) fn run_blocking_if_multithread<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::sync::Arc;

    use core_foundation::date::CFDate;
    use core_foundation_sys::date::kCFAbsoluteTimeIntervalSince1970;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{
        CertificateError, DigitallySignedStruct, Error as TlsError, OtherError, SignatureScheme,
    };
    use security_framework::certificate::SecCertificate;
    use security_framework::policy::SecPolicy;
    use security_framework::secure_transport::SslProtocolSide;
    use security_framework::trust::SecTrust;
    use security_framework_sys::base::{
        errSecCertificateRevoked as ERR_SEC_CERTIFICATE_REVOKED,
        errSecCreateChainFailed as ERR_SEC_CREATE_CHAIN_FAILED,
        errSecHostNameMismatch as ERR_SEC_HOST_NAME_MISMATCH,
        errSecInvalidExtendedKeyUsage as ERR_SEC_INVALID_EXTENDED_KEY_USAGE,
    };

    use super::run_blocking_if_multithread;

    #[derive(Debug)]
    struct VerifierStringError(String);

    impl std::fmt::Display for VerifierStringError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for VerifierStringError {}

    fn invalid_cert_msg(msg: String) -> TlsError {
        TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
            VerifierStringError(msg),
        ))))
    }

    fn unix_time_to_cfdate(time: UnixTime) -> Result<CFDate, TlsError> {
        // SAFETY: Apple's constant epoch offset between 1970-01-01 and 2001-01-01.
        let unix_adjustment = unsafe { kCFAbsoluteTimeIntervalSince1970 as u64 };
        time.as_secs()
            .checked_sub(unix_adjustment)
            .ok_or(TlsError::FailedToGetCurrentTime)
            .map(|epoch| CFDate::new(epoch as f64))
    }

    /// macOS `SecTrust` upstream TLS verifier evaluated locally on every full handshake (~1–3 ms).
    ///
    /// Security & operational boundary:
    /// - Preserves real-time macOS Keychain trust, explicit Keychain "Never Trust" overrides,
    ///   Apple's local revocation database (`Valid`), and stapled OCSP validation with zero
    ///   positive-result caching lag.
    /// - Unconditionally sets `SecTrustSetNetworkFetchAllowed(false)` so `trustd` never performs
    ///   synchronous online OCSP or server-controlled AIA HTTP fetches during a handshake. This
    ///   eliminates proxy-loopback deadlocks, SSRF via untrusted AIA/OCSP/CRL URLs, and
    ///   unpreemptable network stalls inside `block_in_place`.
    #[derive(Debug)]
    pub(super) struct MacosPlatformUpstreamVerifier {
        extra_roots: Vec<SecCertificate>,
        crypto_provider: Arc<CryptoProvider>,
    }

    impl MacosPlatformUpstreamVerifier {
        pub(super) fn new(
            extra_roots_der: Vec<Vec<u8>>,
            crypto_provider: Arc<CryptoProvider>,
        ) -> Result<Self, String> {
            let extra_roots = extra_roots_der
                .into_iter()
                .map(|der| {
                    SecCertificate::from_der(&der)
                        .map_err(|e| format!("invalid extra upstream root certificate: {e}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Self {
                extra_roots,
                crypto_provider,
            })
        }

        fn map_trust_error(trust_error: core_foundation::error::CFError) -> TlsError {
            let err_code = trust_error.code();
            if let Ok(code) = i32::try_from(err_code) {
                match code {
                    ERR_SEC_HOST_NAME_MISMATCH => {
                        return TlsError::InvalidCertificate(CertificateError::NotValidForName);
                    }
                    ERR_SEC_CREATE_CHAIN_FAILED => {
                        return TlsError::InvalidCertificate(CertificateError::UnknownIssuer);
                    }
                    ERR_SEC_INVALID_EXTENDED_KEY_USAGE => {
                        return invalid_cert_msg(format!(
                            "invalid extended key usage ({err_code}): {trust_error}"
                        ));
                    }
                    ERR_SEC_CERTIFICATE_REVOKED => {
                        return TlsError::InvalidCertificate(CertificateError::Revoked);
                    }
                    _ => {}
                }
            }
            invalid_cert_msg(format!("{trust_error}: {err_code}"))
        }

        fn evaluate_sec_trust(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &str,
            ocsp_response: Option<&[u8]>,
            now: UnixTime,
        ) -> Result<(), TlsError> {
            let certificates: Vec<SecCertificate> = std::iter::once(end_entity.as_ref())
                .chain(intermediates.iter().map(|c| c.as_ref()))
                .map(|der| {
                    SecCertificate::from_der(der)
                        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))
                })
                .collect::<Result<Vec<_>, _>>()?;

            let policy = SecPolicy::create_ssl(SslProtocolSide::SERVER, Some(server_name));
            let mut trust_eval = SecTrust::create_with_certificates(&certificates, &[policy])
                .map_err(|e| TlsError::General(e.to_string()))?;

            let cf_now = unix_time_to_cfdate(now)?;
            trust_eval
                .set_trust_verify_date(&cf_now)
                .map_err(|e| invalid_cert_msg(e.to_string()))?;

            if let Some(ocsp) = ocsp_response {
                trust_eval
                    .set_trust_ocsp_response(std::iter::once(ocsp))
                    .map_err(|e| invalid_cert_msg(e.to_string()))?;
            }

            if !self.extra_roots.is_empty() {
                trust_eval
                    .set_anchor_certificates(&self.extra_roots)
                    .map_err(|e| TlsError::Other(OtherError(Arc::new(e))))?;
                trust_eval
                    .set_trust_anchor_certificates_only(false)
                    .map_err(|e| TlsError::Other(OtherError(Arc::new(e))))?;
            }

            // Strictly local evaluation only: never let `trustd` initiate synchronous network
            // fetches (online OCSP / AIA / CRL) that can deadlock against ProxyTap's own system
            // proxy, bypass handshake timeouts, or reach internal hosts via untrusted cert URIs.
            trust_eval
                .set_network_fetch_allowed(false)
                .map_err(|e| invalid_cert_msg(e.to_string()))?;

            trust_eval
                .evaluate_with_error()
                .map_err(Self::map_trust_error)
        }
    }

    impl ServerCertVerifier for MacosPlatformUpstreamVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            let server = server_name.to_str();
            let server = server.strip_suffix('.').unwrap_or(&server);
            let ocsp_data = (!ocsp_response.is_empty()).then_some(ocsp_response);

            run_blocking_if_multithread(|| {
                self.evaluate_sec_trust(end_entity, intermediates, server, ocsp_data, now)
            })?;

            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &self.crypto_provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &self.crypto_provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.crypto_provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

/// Builds the platform-native upstream TLS certificate verifier.
///
/// On macOS this evaluates `SecTrust` fresh on every full handshake off Tokio async worker threads
/// with `SecTrustSetNetworkFetchAllowed(false)`.
pub(crate) fn build_platform_upstream_verifier(
    extra_roots_der: Vec<Vec<u8>>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    #[cfg(target_os = "macos")]
    {
        let verifier = macos::MacosPlatformUpstreamVerifier::new(extra_roots_der, provider)?;
        Ok(Arc::new(verifier))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (extra_roots_der, provider);
        Err("platform TLS certificate verification is only supported on macOS".to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn blocking_verification_on_two_worker_runtime_never_starves_async_tasks() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Condvar, Mutex};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build 2-worker runtime");

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new(AtomicUsize::new(0));
        let completed = rt.block_on(async {
            let g1 = Arc::clone(&gate);
            let g2 = Arc::clone(&gate);
            let e1 = Arc::clone(&entered);
            let e2 = Arc::clone(&entered);

            let wait_gate = |e: Arc<AtomicUsize>, g: Arc<(Mutex<bool>, Condvar)>| {
                e.fetch_add(1, Ordering::SeqCst);
                let (lock, cvar) = &*g;
                let guard = lock.lock().unwrap();
                let _ =
                    cvar.wait_timeout_while(guard, Duration::from_millis(800), |&mut open| !open);
            };

            let t1 = tokio::spawn(async move {
                run_blocking_if_multithread(move || wait_gate(e1, g1));
            });
            let t2 = tokio::spawn(async move {
                run_blocking_if_multithread(move || wait_gate(e2, g2));
            });

            // Wait until BOTH tasks have entered `run_blocking_if_multithread`.
            let spin_deadline = std::time::Instant::now() + Duration::from_millis(500);
            while entered.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < spin_deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(entered.load(Ordering::SeqCst), 2);

            // A 3rd async task (analogous to PacServer handling a PAC request) MUST still get
            // scheduled promptly and open the gate well before the 800ms blocking wait expires.
            let started = std::time::Instant::now();
            let g3 = Arc::clone(&gate);
            let t3 = tokio::spawn(async move {
                let (lock, cvar) = &*g3;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
            });

            let _ = t3.await;
            let elapsed = started.elapsed();
            {
                let (lock, cvar) = &*gate;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
            }
            let _ = t1.await;
            let _ = t2.await;
            elapsed
        });

        assert!(
            completed < Duration::from_millis(400),
            "2 concurrent blocking verifications starved the Tokio runtime (t3 delayed {completed:?})"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verifier_accepts_extra_root_and_rejects_expired_and_mismatched_host() {
        use std::time::{SystemTime, UNIX_EPOCH};

        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
        };
        use rustls::crypto::ring;
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use time::{Duration as TimeDuration, OffsetDateTime};

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "ProxyTap Unit Test Root");
        ca_params.distinguished_name = ca_dn;
        let now = OffsetDateTime::now_utc();
        ca_params.not_before = now - TimeDuration::hours(1);
        ca_params.not_after = now + TimeDuration::hours(24);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params =
            CertificateParams::new(vec!["valid.example.test".to_string()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.not_before = now - TimeDuration::minutes(5);
        leaf_params.not_after = now + TimeDuration::seconds(30);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let leaf_der = CertificateDer::from(leaf_cert.der().as_ref().to_vec());
        let server_name = ServerName::try_from("valid.example.test").unwrap();

        let verifier = build_platform_upstream_verifier(
            vec![ca_cert.der().as_ref().to_vec()],
            Arc::new(ring::default_provider()),
        )
        .expect("build verifier");

        verifier
            .verify_server_cert(
                &leaf_der,
                &[],
                &server_name,
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(now_secs)),
            )
            .expect("valid chain must pass");

        // Advancing `now` past leaf `not_after` MUST fail immediately.
        assert!(
            verifier
                .verify_server_cert(
                    &leaf_der,
                    &[],
                    &server_name,
                    &[],
                    UnixTime::since_unix_epoch(Duration::from_secs(now_secs + 60)),
                )
                .is_err(),
            "expired certificate must fail immediately"
        );

        // Hostname mismatch MUST fail.
        let wrong_host = ServerName::try_from("other.example.test").unwrap();
        assert!(
            verifier
                .verify_server_cert(
                    &leaf_der,
                    &[],
                    &wrong_host,
                    &[],
                    UnixTime::since_unix_epoch(Duration::from_secs(now_secs)),
                )
                .is_err(),
            "hostname mismatch must fail"
        );

        // Self-signed / unknown issuer MUST fail cleanly without hanging on network fetch.
        let rogue_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let rogue_cert = CertificateParams::new(vec!["valid.example.test".to_string()])
            .unwrap()
            .self_signed(&rogue_key)
            .unwrap();
        let rogue_der = CertificateDer::from(rogue_cert.der().as_ref().to_vec());
        assert!(
            verifier
                .verify_server_cert(
                    &rogue_der,
                    &[],
                    &server_name,
                    &[],
                    UnixTime::since_unix_epoch(Duration::from_secs(now_secs)),
                )
                .is_err(),
            "untrusted issuer must fail"
        );
    }
}
