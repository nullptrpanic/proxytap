use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proxytap_mitm::net_match::pac_domain_should_proxy;
use proxytap_mitm::{
    HeaderRewritePlan, MitmCaManager, MitmConfig, MitmFlowContext, evaluate_header_rewrite,
    evaluate_mitm,
};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ServerConfig};

use super::connect::is_loopback_host;

pub(crate) const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CERTIFIED_KEY_CACHE: usize = 512;

/// Controls whether non-transparent (System Proxy / PAC) MITM connections dial upstream
/// via Shadowsocks or directly when PAC split-tunneling is active.
#[derive(Debug, Clone, Default)]
pub enum MitmPacRoutePolicy {
    /// Always route upstream via Shadowsocks (Global mode or explicit proxy).
    #[default]
    AlwaysProxy,
    /// In PAC mode, route matching PAC proxy domains via Shadowsocks and direct domains directly
    /// so MITM-intercepted China/LAN sites never lose split-tunneling speed.
    PacSplit {
        proxy_domains: HashSet<String>,
        direct_domains: HashSet<String>,
    },
}

impl MitmPacRoutePolicy {
    /// Returns `true` if `host` should dial upstream directly instead of via Shadowsocks.
    pub fn should_dial_direct(&self, host: &str) -> bool {
        if is_loopback_host(host) {
            return true;
        }
        let Self::PacSplit {
            proxy_domains,
            direct_domains,
        } = self
        else {
            return false;
        };

        !pac_domain_should_proxy(host, proxy_domains, direct_domains)
    }
}

struct CachedCertifiedKey {
    ca_fingerprint: String,
    common_name: String,
    expires_at_unix: i64,
    key: Arc<CertifiedKey>,
}

/// Shared runtime state for the TLS MITM data plane.
pub struct MitmRuntime {
    ca: Arc<MitmCaManager>,
    config: RwLock<MitmConfig>,
    pac_policy: RwLock<MitmPacRoutePolicy>,
    ca_trusted: AtomicBool,
    policy_epoch: AtomicU64,
    policy_tx: tokio::sync::watch::Sender<u64>,
    internal_token: String,
    upstream_verifier: Result<Arc<dyn rustls::client::danger::ServerCertVerifier>, String>,
    cert_cache: Mutex<HashMap<String, CachedCertifiedKey>>,
}

impl MitmRuntime {
    pub fn new(
        ca: Arc<MitmCaManager>,
        initial_config: MitmConfig,
        internal_token: String,
    ) -> Arc<Self> {
        let upstream_verifier = build_platform_upstream_verifier(Vec::new());
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(Self {
            ca,
            config: RwLock::new(initial_config),
            pac_policy: RwLock::new(MitmPacRoutePolicy::AlwaysProxy),
            ca_trusted: AtomicBool::new(true),
            policy_epoch: AtomicU64::new(0),
            policy_tx,
            internal_token,
            upstream_verifier,
            cert_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn with_extra_upstream_roots(
        ca: Arc<MitmCaManager>,
        initial_config: MitmConfig,
        internal_token: String,
        extra_roots_der: Vec<Vec<u8>>,
    ) -> Arc<Self> {
        let upstream_verifier = build_platform_upstream_verifier(extra_roots_der);
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(Self {
            ca,
            config: RwLock::new(initial_config),
            pac_policy: RwLock::new(MitmPacRoutePolicy::AlwaysProxy),
            ca_trusted: AtomicBool::new(true),
            policy_epoch: AtomicU64::new(0),
            policy_tx,
            internal_token,
            upstream_verifier,
            cert_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn internal_token(&self) -> &str {
        &self.internal_token
    }

    pub fn is_ca_trusted(&self) -> bool {
        self.ca_trusted.load(Ordering::Acquire)
    }

    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch.load(Ordering::Acquire)
    }

    pub fn subscribe_policy_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.policy_tx.subscribe()
    }

    fn bump_policy_epoch(&self) {
        let next = self
            .policy_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let _ = self.policy_tx.send(next);
    }

    pub fn set_ca_trusted(&self, trusted: bool) {
        self.ca_trusted.store(trusted, Ordering::Release);
        self.bump_policy_epoch();
    }

    pub fn is_enabled(&self) -> bool {
        self.is_ca_trusted() && self.config.read().map(|c| c.enabled).unwrap_or(false)
    }

    pub fn update_config(&self, config: MitmConfig) {
        if let Ok(mut guard) = self.config.write() {
            *guard = config;
        }
        self.bump_policy_epoch();
    }

    pub fn update_pac_policy(&self, policy: MitmPacRoutePolicy) {
        if let Ok(mut guard) = self.pac_policy.write() {
            *guard = policy;
        }
    }

    pub fn should_decrypt(&self, flow: &MitmFlowContext) -> bool {
        if !self.is_ca_trusted() {
            return false;
        }
        let Ok(cfg) = self.config.read() else {
            return false;
        };
        evaluate_mitm(&cfg, flow, 0).decrypt
    }

    /// Atomically checks HTTPS MITM decryption authorization and computes the Header Rewrite plan
    /// from the same `MitmConfig` snapshot so disabling MITM or switching a rule to `Bypass`
    /// immediately revokes header rewriting on already-open HTTPS connections.
    pub fn evaluate_https_rewrite(&self, flow: &MitmFlowContext) -> (bool, HeaderRewritePlan) {
        if !self.is_ca_trusted() {
            return (false, HeaderRewritePlan::default());
        }
        let Ok(cfg) = self.config.read() else {
            return (false, HeaderRewritePlan::default());
        };
        let authorized = evaluate_mitm(&cfg, flow, 0).decrypt;
        if !authorized {
            return (false, HeaderRewritePlan::default());
        }
        let plan = evaluate_header_rewrite(&cfg, flow, 0);
        (true, plan)
    }

    pub fn has_enabled_header_rewrites(&self) -> bool {
        self.config
            .read()
            .map(|c| c.has_enabled_header_rewrites())
            .unwrap_or(false)
    }

    pub fn plan_header_rewrite(&self, flow: &MitmFlowContext) -> HeaderRewritePlan {
        let Ok(cfg) = self.config.read() else {
            return HeaderRewritePlan::default();
        };
        evaluate_header_rewrite(&cfg, flow, 0)
    }

    pub(crate) fn should_pac_dial_direct(&self, host: &str) -> bool {
        self.pac_policy
            .read()
            .map(|p| p.should_dial_direct(host))
            .unwrap_or_else(|_| is_loopback_host(host))
    }

    pub(crate) fn build_upstream_client_config(
        &self,
        offered_alpns: &[Vec<u8>],
    ) -> io::Result<ClientConfig> {
        let verifier = self.upstream_verifier.as_ref().map_err(|e| {
            io::Error::other(format!("upstream TLS platform verifier unavailable: {e}"))
        })?;
        let provider = Arc::new(ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(format!("rustls client versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(verifier))
            .with_no_client_auth();
        // Forward client ALPN list (capped for safety) so h2/http1.1 match upstream cleanly.
        let alpns: Vec<Vec<u8>> = offered_alpns
            .iter()
            .filter(|p| !p.is_empty() && p.len() <= 64)
            .take(8)
            .cloned()
            .collect();
        if !alpns.is_empty() {
            cfg.alpn_protocols = alpns;
        }
        Ok(cfg)
    }

    pub(crate) fn build_downstream_server_config(
        &self,
        host: &str,
        negotiated_alpn: Option<&[u8]>,
    ) -> io::Result<(Arc<ServerConfig>, String)> {
        let bundle = self
            .ca
            .issue_leaf_cert(host)
            .map_err(|e| io::Error::other(format!("MITM leaf cert issue failed: {e}")))?;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let (certified_key, common_name) = {
            let cached = self.cert_cache.lock().ok().and_then(|c| {
                c.get(&bundle.cache_key)
                    .filter(|entry| {
                        entry.ca_fingerprint == bundle.ca_fingerprint
                            && entry.expires_at_unix > now_unix + 60
                    })
                    .map(|entry| (Arc::clone(&entry.key), entry.common_name.clone()))
            });

            if let Some(hit) = cached {
                hit
            } else {
                let provider = ring::default_provider();
                let key_der = PrivateKeyDer::try_from(bundle.key_der.clone())
                    .map_err(|e| io::Error::other(format!("invalid leaf private key: {e}")))?;
                let signing_key = provider
                    .key_provider
                    .load_private_key(key_der)
                    .map_err(|e| io::Error::other(format!("load leaf private key failed: {e}")))?;
                let cert_chain = vec![CertificateDer::from(bundle.cert_der.clone())];
                let certified = Arc::new(CertifiedKey::new(cert_chain, signing_key));
                let cn = bundle.common_name.clone();

                if let Ok(mut cache) = self.cert_cache.lock() {
                    if cache.len() >= MAX_CERTIFIED_KEY_CACHE {
                        cache.retain(|_, v| v.expires_at_unix > now_unix + 60);
                        if cache.len() >= MAX_CERTIFIED_KEY_CACHE {
                            cache.clear();
                        }
                    }
                    cache.insert(
                        bundle.cache_key.clone(),
                        CachedCertifiedKey {
                            ca_fingerprint: bundle.ca_fingerprint.clone(),
                            common_name: cn.clone(),
                            expires_at_unix: bundle.expires_at_unix,
                            key: Arc::clone(&certified),
                        },
                    );
                }
                (certified, cn)
            }
        };

        let provider = Arc::new(ring::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(format!("rustls server versions: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(certified_key)));

        if let Some(alpn) = negotiated_alpn {
            server_cfg.alpn_protocols = vec![alpn.to_vec()];
        }

        Ok((Arc::new(server_cfg), common_name))
    }
}

#[derive(Debug)]
pub(crate) struct SingleCertResolver(pub(crate) Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Builds the platform-native upstream TLS certificate verifier (macOS `SecTrust` via
/// `rustls-platform-verifier`), ensuring OS explicit root distrust, enterprise roots, and
/// live Keychain trust settings are authoritative rather than overridden by an additive
/// bundled root store. Fails closed if platform verification cannot be initialized.
pub(crate) fn build_platform_upstream_verifier(
    extra_roots_der: Vec<Vec<u8>>,
) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>, String> {
    let provider = Arc::new(ring::default_provider());
    let verifier = if extra_roots_der.is_empty() {
        rustls_platform_verifier::Verifier::new(provider)
    } else {
        let roots = extra_roots_der.into_iter().map(CertificateDer::from);
        rustls_platform_verifier::Verifier::new_with_extra_roots(roots, provider)
    }
    .map_err(|e| e.to_string())?;
    Ok(Arc::new(verifier))
}
