use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proxytap_mitm::net_match::{is_builtin_bypass_host, pac_domain_should_proxy};
use proxytap_mitm::{
    BlockedConnectMatch, HeaderRewritePlan, HttpRequestPolicy, MitmCaManager, MitmConfig,
    MitmFlowContext, compute_wildcard_cert_plan, evaluate_connect_host_block,
    evaluate_connect_pre_dial_block, evaluate_header_rewrite, evaluate_mitm,
    evaluate_request_policy, evaluate_request_policy_pre_resolve, might_match_https_after_sni,
};
use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ProducesTickets, ServerSessionMemoryCache, StoresServerSessions};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, NamedGroup, ServerConfig};

pub(crate) const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CERTIFIED_KEY_CACHE: usize = 512;
const TLS_SESSION_CACHE_CAPACITY: usize = 1024;
const MAX_UPSTREAM_SESSION_SERVERS: usize = 256;
const MAX_TLS13_TICKETS_PER_SERVER: usize = 8;
const UPSTREAM_TLS_SESSION_TTL: Duration = Duration::from_secs(300);

/// Controls how non-transparent connections (macOS System Proxy or manually configured
/// `http_proxy=http://127.0.0.1:<port>`) dial upstream, completely independent of MITM state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LocalRoutePolicy {
    /// Route all non-LAN/non-loopback traffic through the selected server (Global mode).
    #[default]
    AlwaysProxy,
    /// In PAC / Rule mode, route matching GFWList + user proxy domains through the selected server and
    /// dial non-matching / direct-override / LAN hosts directly.
    PacSplit {
        proxy_domains: HashSet<String>,
        direct_domains: HashSet<String>,
    },
}

impl LocalRoutePolicy {
    /// Returns `true` if `host` should dial upstream directly instead of via the selected server.
    pub fn should_dial_direct(&self, host: &str) -> bool {
        if is_builtin_bypass_host(host) {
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

#[derive(Default)]
struct TimedServerSession {
    kx_hint: Option<NamedGroup>,
    tls12: Option<(Tls12ClientSessionValue, Instant)>,
    tls13: VecDeque<(Tls13ClientSessionValue, Instant)>,
}

/// Bounded-capacity, bounded-TTL upstream TLS session store.
///
/// Enforces a hard client-side TTL (`UPSTREAM_TLS_SESSION_TTL`, 5 minutes) on both TLS 1.3 tickets
/// and TLS 1.2 sessions—even if upstream servers issue multi-day tickets—and supports immediate
/// `clear()` when trust/policy settings change so Keychain distrusts and config updates bound
/// session resumption cleanly.
struct BoundedTtlClientSessionStore {
    ttl: Duration,
    max_servers: usize,
    servers: Mutex<HashMap<ServerName<'static>, TimedServerSession>>,
}

impl std::fmt::Debug for BoundedTtlClientSessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedTtlClientSessionStore")
            .field("ttl", &self.ttl)
            .field("max_servers", &self.max_servers)
            .finish()
    }
}

impl BoundedTtlClientSessionStore {
    fn new(ttl: Duration, max_servers: usize) -> Self {
        Self {
            ttl,
            max_servers,
            servers: Mutex::new(HashMap::new()),
        }
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.servers.lock() {
            guard.clear();
        }
    }

    fn remove_server(&self, server_name: &ServerName<'_>) {
        if let Ok(mut guard) = self.servers.lock() {
            guard.remove(&server_name.to_owned());
        }
    }

    fn prune_if_full(
        servers: &mut HashMap<ServerName<'static>, TimedServerSession>,
        max_servers: usize,
        ttl: Duration,
        now: Instant,
    ) {
        if servers.len() < max_servers {
            return;
        }
        servers.retain(|_, entry| {
            if entry
                .tls12
                .as_ref()
                .is_some_and(|(_, ts)| now.saturating_duration_since(*ts) > ttl)
            {
                entry.tls12 = None;
            }
            entry
                .tls13
                .retain(|(_, ts)| now.saturating_duration_since(*ts) <= ttl);
            entry.tls12.is_some() || !entry.tls13.is_empty()
        });
        if servers.len() >= max_servers {
            servers.clear();
        }
    }
}

impl ClientSessionStore for BoundedTtlClientSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        if let Ok(mut guard) = self.servers.lock() {
            if !guard.contains_key(&server_name) {
                Self::prune_if_full(&mut guard, self.max_servers, self.ttl, Instant::now());
            }
            guard.entry(server_name).or_default().kx_hint = Some(group);
        }
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        let key = server_name.to_owned();
        self.servers
            .lock()
            .ok()
            .and_then(|g| g.get(&key).and_then(|e| e.kx_hint))
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        let now = Instant::now();
        if let Ok(mut guard) = self.servers.lock() {
            if !guard.contains_key(&server_name) {
                Self::prune_if_full(&mut guard, self.max_servers, self.ttl, now);
            }
            guard.entry(server_name).or_default().tls12 = Some((value, now));
        }
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        let key = server_name.to_owned();
        let now = Instant::now();
        let mut guard = self.servers.lock().ok()?;
        let entry = guard.get_mut(&key)?;
        let (_, ts) = entry.tls12.as_ref()?;
        if now.saturating_duration_since(*ts) > self.ttl {
            entry.tls12 = None;
            return None;
        }
        entry.tls12.as_ref().map(|(v, _)| v.clone())
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        if let Ok(mut guard) = self.servers.lock()
            && let Some(entry) = guard.get_mut(server_name)
        {
            entry.tls12 = None;
        }
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        let now = Instant::now();
        if let Ok(mut guard) = self.servers.lock() {
            if !guard.contains_key(&server_name) {
                Self::prune_if_full(&mut guard, self.max_servers, self.ttl, now);
            }
            let entry = guard.entry(server_name).or_default();
            if entry.tls13.len() >= MAX_TLS13_TICKETS_PER_SERVER {
                entry.tls13.pop_front();
            }
            entry.tls13.push_back((value, now));
        }
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let now = Instant::now();
        let mut guard = self.servers.lock().ok()?;
        let entry = guard.get_mut(server_name)?;
        while let Some((ticket, ts)) = entry.tls13.pop_front() {
            if now.saturating_duration_since(ts) <= self.ttl {
                return Some(ticket);
            }
        }
        None
    }
}

struct CachedCertifiedKey {
    ca_generation: u64,
    ca_fingerprint: String,
    common_name: String,
    expires_at_unix: i64,
    key: Arc<CertifiedKey>,
}

struct DownstreamSessionState {
    ca_generation: u64,
    ca_fingerprint: String,
    session_storage: Arc<dyn StoresServerSessions>,
    ticketer: Option<Arc<dyn ProducesTickets>>,
}

impl DownstreamSessionState {
    fn fresh(ca_generation: u64, ca_fingerprint: String) -> Self {
        Self {
            ca_generation,
            ca_fingerprint,
            session_storage: ServerSessionMemoryCache::new(TLS_SESSION_CACHE_CAPACITY),
            ticketer: ring::Ticketer::new().ok(),
        }
    }
}

pub(crate) struct ResolvedDownstreamKey {
    pub(crate) key: Arc<CertifiedKey>,
    pub(crate) common_name: String,
    pub(crate) ca_generation: u64,
    pub(crate) ca_fingerprint: String,
}

/// Shared runtime state for the TLS MITM data plane.
pub struct MitmRuntime {
    ca: Arc<MitmCaManager>,
    config: RwLock<MitmConfig>,
    route_policy: RwLock<LocalRoutePolicy>,
    ca_trusted: AtomicBool,
    policy_epoch: AtomicU64,
    policy_tx: tokio::sync::watch::Sender<u64>,
    internal_token: String,
    crypto_provider: Arc<CryptoProvider>,
    upstream_session_store: Arc<BoundedTtlClientSessionStore>,
    /// Shared template `ClientConfig` so every upstream handshake reuses the exact same
    /// `Arc<ServerCertVerifier>`, `Arc<ResolvesClientCert>`, and `Arc<ClientSessionStore>`
    /// (required by rustls `compatible_config` pointer equality for TLS session resumption).
    upstream_base_client_config: Result<ClientConfig, String>,
    downstream_sessions: Mutex<Option<DownstreamSessionState>>,
    cert_cache: Mutex<HashMap<String, CachedCertifiedKey>>,
}

impl MitmRuntime {
    pub fn new(
        ca: Arc<MitmCaManager>,
        initial_config: MitmConfig,
        internal_token: String,
    ) -> Arc<Self> {
        Self::with_extra_upstream_roots(ca, initial_config, internal_token, Vec::new())
    }

    pub fn with_extra_upstream_roots(
        ca: Arc<MitmCaManager>,
        initial_config: MitmConfig,
        internal_token: String,
        extra_roots_der: Vec<Vec<u8>>,
    ) -> Arc<Self> {
        let crypto_provider = Arc::new(ring::default_provider());
        let upstream_session_store = Arc::new(BoundedTtlClientSessionStore::new(
            UPSTREAM_TLS_SESSION_TTL,
            MAX_UPSTREAM_SESSION_SERVERS,
        ));
        let store_trait: Arc<dyn ClientSessionStore> = Arc::clone(&upstream_session_store) as _;
        let upstream_base_client_config = super::upstream_tls::build_platform_upstream_verifier(
            extra_roots_der,
            Arc::clone(&crypto_provider),
        )
        .and_then(|verifier| {
            let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&crypto_provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("rustls client versions: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            cfg.resumption = Resumption::store(store_trait);
            Ok(cfg)
        });
        let (policy_tx, _) = tokio::sync::watch::channel(0u64);
        Arc::new(Self {
            ca,
            config: RwLock::new(initial_config),
            route_policy: RwLock::new(LocalRoutePolicy::AlwaysProxy),
            ca_trusted: AtomicBool::new(true),
            policy_epoch: AtomicU64::new(0),
            policy_tx,
            internal_token,
            crypto_provider,
            upstream_session_store,
            upstream_base_client_config,
            downstream_sessions: Mutex::new(None),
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

    pub fn clear_upstream_sessions(&self) {
        self.upstream_session_store.clear();
    }

    /// Evicts any cached TLS 1.3 tickets, TLS 1.2 session, and `kx_hint` for a single upstream
    /// host after a handshake failure so subsequent retries always run a clean full handshake.
    pub(crate) fn clear_upstream_session_for(&self, server_name: &ServerName<'_>) {
        self.upstream_session_store.remove_server(server_name);
    }

    pub fn set_ca_trusted(&self, trusted: bool) {
        if self.ca_trusted.swap(trusted, Ordering::AcqRel) == trusted {
            return;
        }
        self.upstream_session_store.clear();
        self.bump_policy_epoch();
    }

    pub fn is_enabled(&self) -> bool {
        self.is_ca_trusted() && self.config.read().map(|c| c.enabled).unwrap_or(false)
    }

    pub fn update_config(&self, config: MitmConfig) {
        if let Ok(mut guard) = self.config.write() {
            if *guard == config {
                return;
            }
            *guard = config;
        }
        self.upstream_session_store.clear();
        self.bump_policy_epoch();
    }

    pub fn update_route_policy(&self, policy: LocalRoutePolicy) {
        if let Ok(mut guard) = self.route_policy.write() {
            if *guard == policy {
                return;
            }
            *guard = policy;
        }
        self.upstream_session_store.clear();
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

    /// Atomically checks HTTPS MITM decryption authorization, captures the linearizable
    /// `policy_epoch` BEFORE reading `ca_trusted`/`config`, and computes the full URL request
    /// policy (Block, Header rewrites, JSON Body rewrites) from that exact snapshot.
    ///
    /// Reading `policy_epoch` first guarantees that any concurrent revocation bumps the epoch
    /// strictly past the returned value, preventing `LiveAuthGate` from caching stale `true`.
    pub fn evaluate_https_request_policy(
        &self,
        flow: &MitmFlowContext,
        path_and_query: &str,
    ) -> (bool, u64, HttpRequestPolicy) {
        let epoch = self.policy_epoch();
        if !self.is_ca_trusted() {
            return (false, epoch, HttpRequestPolicy::default());
        }
        let Ok(cfg) = self.config.read() else {
            return (false, epoch, HttpRequestPolicy::default());
        };
        let authorized = evaluate_mitm(&cfg, flow, 0).decrypt;
        if !authorized {
            return (false, epoch, HttpRequestPolicy::default());
        }
        let plan = evaluate_request_policy(&cfg, flow, "https", path_and_query, 0);
        (true, epoch, plan)
    }

    pub fn evaluate_https_rewrite(&self, flow: &MitmFlowContext) -> (bool, HeaderRewritePlan) {
        let (ok, _epoch, plan) = self.evaluate_https_request_policy(flow, "/");
        (ok, plan)
    }

    pub fn evaluate_connect_host_block(
        &self,
        flow: &MitmFlowContext,
    ) -> Option<BlockedConnectMatch> {
        if !self.is_ca_trusted() {
            return None;
        }
        let Ok(cfg) = self.config.read() else {
            return None;
        };
        evaluate_connect_host_block(&cfg, flow, 0)
    }

    pub fn evaluate_connect_pre_dial_block(
        &self,
        flow: &MitmFlowContext,
        port: u16,
    ) -> Option<BlockedConnectMatch> {
        let Ok(cfg) = self.config.read() else {
            return None;
        };
        if port != 80 && !self.is_ca_trusted() {
            return None;
        }
        evaluate_connect_pre_dial_block(&cfg, flow, port, 0)
    }

    pub fn might_match_https_after_sni(&self, flow: &MitmFlowContext) -> bool {
        if !self.is_ca_trusted() {
            return false;
        }
        let Ok(cfg) = self.config.read() else {
            return false;
        };
        might_match_https_after_sni(&cfg, flow, 0)
    }

    pub fn has_enabled_http_actions(&self) -> bool {
        self.config
            .read()
            .map(|c| c.has_enabled_http_actions())
            .unwrap_or(false)
    }

    pub fn has_enabled_app_filters(&self) -> bool {
        self.config
            .read()
            .map(|c| c.has_enabled_app_filters())
            .unwrap_or(false)
    }

    pub fn has_enabled_header_rewrites(&self) -> bool {
        self.has_enabled_http_actions()
    }

    pub fn plan_http_request_policy(
        &self,
        flow: &MitmFlowContext,
        scheme: &str,
        path_and_query: &str,
    ) -> HttpRequestPolicy {
        let Ok(cfg) = self.config.read() else {
            return HttpRequestPolicy::default();
        };
        evaluate_request_policy(&cfg, flow, scheme, path_and_query, 0)
    }

    pub fn plan_http_request_policy_pre_resolve(
        &self,
        flow: &MitmFlowContext,
        scheme: &str,
        path_and_query: &str,
    ) -> (HttpRequestPolicy, bool) {
        let Ok(cfg) = self.config.read() else {
            return (HttpRequestPolicy::default(), false);
        };
        evaluate_request_policy_pre_resolve(&cfg, flow, scheme, path_and_query, 0)
    }

    pub fn plan_header_rewrite(&self, flow: &MitmFlowContext) -> HeaderRewritePlan {
        let Ok(cfg) = self.config.read() else {
            return HeaderRewritePlan::default();
        };
        evaluate_header_rewrite(&cfg, flow, 0)
    }

    pub(crate) fn should_route_direct(&self, host: &str) -> bool {
        self.route_policy
            .read()
            .map(|p| p.should_dial_direct(host))
            .unwrap_or_else(|_| is_builtin_bypass_host(host))
    }

    pub(crate) fn build_upstream_client_config(
        &self,
        offered_alpns: &[Vec<u8>],
    ) -> io::Result<ClientConfig> {
        let mut cfg = self
            .upstream_base_client_config
            .as_ref()
            .map_err(|e| {
                io::Error::other(format!("upstream TLS platform verifier unavailable: {e}"))
            })?
            .clone();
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

    /// Lock-only fast path lookup for an already-cached downstream `CertifiedKey`.
    pub(crate) fn get_cached_downstream_key(&self, host: &str) -> Option<ResolvedDownstreamKey> {
        let plan = compute_wildcard_cert_plan(host);
        let ca_gen = self.ca.ca_generation();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.cert_cache.lock().ok().and_then(|c| {
            c.get(&plan.cache_key)
                .filter(|entry| {
                    entry.ca_generation == ca_gen && entry.expires_at_unix > now_unix + 60
                })
                .map(|entry| ResolvedDownstreamKey {
                    key: Arc::clone(&entry.key),
                    common_name: entry.common_name.clone(),
                    ca_generation: entry.ca_generation,
                    ca_fingerprint: entry.ca_fingerprint.clone(),
                })
        })
    }

    /// Resolves (or issues & caches) the downstream leaf `CertifiedKey` for `host`.
    pub(crate) fn resolve_downstream_key(&self, host: &str) -> io::Result<ResolvedDownstreamKey> {
        if let Some(hit) = self.get_cached_downstream_key(host) {
            return Ok(hit);
        }

        let bundle = self
            .ca
            .issue_leaf_cert(host)
            .map_err(|e| io::Error::other(format!("MITM leaf cert issue failed: {e}")))?;
        let ca_gen = bundle.ca_generation;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let key_der = PrivateKeyDer::try_from(bundle.key_der.clone())
            .map_err(|e| io::Error::other(format!("invalid leaf private key: {e}")))?;
        let signing_key = self
            .crypto_provider
            .key_provider
            .load_private_key(key_der)
            .map_err(|e| io::Error::other(format!("load leaf private key failed: {e}")))?;
        let cert_chain = vec![CertificateDer::from(bundle.cert_der.clone())];
        let certified = Arc::new(CertifiedKey::new(cert_chain, signing_key));
        let cn = bundle.common_name.clone();
        let ca_fp = bundle.ca_fingerprint.clone();

        if self.ca.ca_generation() == ca_gen
            && let Ok(mut cache) = self.cert_cache.lock()
        {
            if cache.len() >= MAX_CERTIFIED_KEY_CACHE {
                cache.retain(|_, v| v.ca_generation == ca_gen && v.expires_at_unix > now_unix + 60);
                if cache.len() >= MAX_CERTIFIED_KEY_CACHE {
                    cache.clear();
                }
            }
            cache.insert(
                bundle.cache_key,
                CachedCertifiedKey {
                    ca_generation: ca_gen,
                    ca_fingerprint: ca_fp.clone(),
                    common_name: cn.clone(),
                    expires_at_unix: bundle.expires_at_unix,
                    key: Arc::clone(&certified),
                },
            );
        }

        Ok(ResolvedDownstreamKey {
            key: certified,
            common_name: cn,
            ca_generation: ca_gen,
            ca_fingerprint: ca_fp,
        })
    }

    pub(crate) fn build_downstream_server_config_with_key(
        &self,
        resolved: ResolvedDownstreamKey,
        negotiated_alpn: Option<&[u8]>,
        has_sni: bool,
    ) -> io::Result<(Arc<ServerConfig>, String)> {
        let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&self.crypto_provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| io::Error::other(format!("rustls server versions: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertResolver(resolved.key)));

        // Share downstream TLS session resumption state ONLY when the client actually sent an
        // SNI DNS hostname (rustls `can_resume` checks `&resumedata.sni == sni`, so two non-SNI
        // connections have `None == None` and MUST NOT share resumption state even for DNS targets
        // or literal IPs). Also enforce strictly monotonic `ca_generation` rotation so a stale
        // in-flight handshake can never overwrite newer Root CA session state.
        let shared_sessions =
            if has_sni && resolved.common_name.parse::<std::net::IpAddr>().is_err() {
                let mut guard = self
                    .downstream_sessions
                    .lock()
                    .map_err(|_| io::Error::other("downstream TLS session lock poisoned"))?;
                match guard.as_mut() {
                    Some(existing)
                        if existing.ca_generation == resolved.ca_generation
                            && existing.ca_fingerprint == resolved.ca_fingerprint =>
                    {
                        Some((
                            Arc::clone(&existing.session_storage),
                            existing.ticketer.as_ref().map(Arc::clone),
                        ))
                    }
                    Some(existing) if resolved.ca_generation < existing.ca_generation => {
                        // Older CA generation arriving after rotation: isolate without touching current state.
                        None
                    }
                    _ => {
                        *guard = Some(DownstreamSessionState::fresh(
                            resolved.ca_generation,
                            resolved.ca_fingerprint,
                        ));
                        let state = guard.as_ref().expect("just initialized");
                        Some((
                            Arc::clone(&state.session_storage),
                            state.ticketer.as_ref().map(Arc::clone),
                        ))
                    }
                }
            } else {
                None
            };

        if let Some((session_storage, ticketer)) = shared_sessions {
            server_cfg.session_storage = session_storage;
            if let Some(t) = ticketer {
                server_cfg.ticketer = t;
            }
        } else {
            // Isolated connection: do not emit TLS 1.3 tickets that cannot be resumed safely.
            server_cfg.send_tls13_tickets = 0;
        }
        if let Some(alpn) = negotiated_alpn {
            server_cfg.alpn_protocols = vec![alpn.to_vec()];
        }

        Ok((Arc::new(server_cfg), resolved.common_name))
    }

    #[cfg(test)]
    pub(crate) fn build_downstream_server_config(
        &self,
        host: &str,
        negotiated_alpn: Option<&[u8]>,
        has_sni: bool,
    ) -> io::Result<(Arc<ServerConfig>, String)> {
        let resolved = self.resolve_downstream_key(host)?;
        self.build_downstream_server_config_with_key(resolved, negotiated_alpn, has_sni)
    }
}

#[derive(Debug)]
pub(crate) struct SingleCertResolver(pub(crate) Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::ServerName;
    use rustls::{HandshakeKind, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[test]
    fn unchanged_trust_keeps_sessions_and_policy_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let rt = MitmRuntime::new(
            Arc::new(MitmCaManager::new(dir.path().into())),
            Default::default(),
            "test".into(),
        );
        let name = ServerName::try_from("session.example.org").unwrap();
        rt.upstream_session_store
            .set_kx_hint(name.clone(), NamedGroup::X25519);
        let epoch = rt.policy_epoch();
        rt.set_ca_trusted(true);
        assert_eq!(rt.policy_epoch(), epoch);
        assert_eq!(
            rt.upstream_session_store.kx_hint(&name),
            Some(NamedGroup::X25519)
        );
        rt.set_ca_trusted(false);
        assert!(rt.policy_epoch() > epoch);
        assert!(rt.upstream_session_store.kx_hint(&name).is_none());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn mitm_runtime_resumes_upstream_and_downstream_tls_sessions_across_connections() {
        let dir = tempfile::tempdir().unwrap();
        let ca_mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = ca_mgr.ensure_ca().expect("ensure CA");

        // 1. Build a local upstream origin server with its own root CA.
        let origin_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_ca_params = CertificateParams::default();
        origin_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Origin Test Root");
        origin_ca_params.distinguished_name = ca_dn;
        let origin_ca_cert = origin_ca_params.self_signed(&origin_ca_key).unwrap();
        let origin_issuer = Issuer::new(origin_ca_params, origin_ca_key);

        let origin_leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_leaf_params =
            CertificateParams::new(vec!["resume.example.test".to_string()]).unwrap();
        origin_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let origin_leaf_cert = origin_leaf_params
            .signed_by(&origin_leaf_key, &origin_issuer)
            .unwrap();

        let origin_srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(
                        origin_leaf_cert.der().as_ref().to_vec(),
                    )],
                    PrivateKeyDer::try_from(origin_leaf_key.serialize_der()).unwrap(),
                )
                .unwrap(),
        );

        let mitm = MitmRuntime::with_extra_upstream_roots(
            Arc::clone(&ca_mgr),
            MitmConfig::default(),
            "tok".to_string(),
            vec![origin_ca_cert.der().as_ref().to_vec()],
        );

        // Two consecutive upstream connections using separate `build_upstream_client_config` calls.
        let mut upstream_kinds = Vec::new();
        for _ in 0..2 {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let acceptor = TlsAcceptor::from(Arc::clone(&origin_srv_cfg));
            let srv = tokio::spawn(async move {
                let mut s = acceptor.accept(server_io).await.expect("origin accept");
                s.write_all(b"hi").await.unwrap();
                s.flush().await.unwrap();
                let _ = s.shutdown().await;
            });

            let client_cfg = mitm
                .build_upstream_client_config(&[b"http/1.1".to_vec()])
                .expect("build upstream cfg");
            let connector = TlsConnector::from(Arc::new(client_cfg));
            let mut c = connector
                .connect(
                    ServerName::try_from("resume.example.test").unwrap(),
                    client_io,
                )
                .await
                .expect("upstream connect");
            let mut buf = [0u8; 8];
            let _ = c.read(&mut buf).await.unwrap();
            upstream_kinds.push(c.get_ref().1.handshake_kind());
            srv.await.unwrap();
        }
        assert_eq!(
            upstream_kinds[1],
            Some(HandshakeKind::Resumed),
            "second upstream TLS connection should resume session (got {upstream_kinds:?})"
        );

        // 2. Two consecutive downstream connections from a browser-like client to separate
        // `build_downstream_server_config` calls.
        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };
        let mut browser_roots = RootCertStore::empty();
        browser_roots.add(mitm_ca_der).unwrap();
        let browser_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(browser_roots)
                .with_no_client_auth(),
        );

        let mut downstream_kinds = Vec::new();
        for _ in 0..2 {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let (srv_cfg, _) = mitm
                .build_downstream_server_config("resume.example.test", None, true)
                .expect("build downstream cfg");
            let acceptor = TlsAcceptor::from(srv_cfg);
            let srv = tokio::spawn(async move {
                let mut s = acceptor.accept(server_io).await.expect("downstream accept");
                s.write_all(b"ok").await.unwrap();
                s.flush().await.unwrap();
                let _ = s.shutdown().await;
            });

            let connector = TlsConnector::from(Arc::clone(&browser_cfg));
            let mut c = connector
                .connect(
                    ServerName::try_from("resume.example.test").unwrap(),
                    client_io,
                )
                .await
                .expect("downstream connect");
            let mut buf = [0u8; 8];
            let _ = c.read(&mut buf).await.unwrap();
            downstream_kinds.push(c.get_ref().1.handshake_kind());
            srv.await.unwrap();
        }
        assert_eq!(
            downstream_kinds[1],
            Some(HandshakeKind::Resumed),
            "second downstream TLS connection should resume session (got {downstream_kinds:?})"
        );

        // Clearing upstream sessions (e.g. on trust/config change) must force a full handshake.
        mitm.clear_upstream_sessions();
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let acceptor = TlsAcceptor::from(Arc::clone(&origin_srv_cfg));
        let srv = tokio::spawn(async move {
            let mut s = acceptor.accept(server_io).await.expect("origin accept");
            s.write_all(b"hi").await.unwrap();
            s.flush().await.unwrap();
            let _ = s.shutdown().await;
        });
        let client_cfg = mitm
            .build_upstream_client_config(&[b"http/1.1".to_vec()])
            .expect("build upstream cfg");
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let mut c = connector
            .connect(
                ServerName::try_from("resume.example.test").unwrap(),
                client_io,
            )
            .await
            .expect("upstream connect after clear");
        let mut buf = [0u8; 8];
        let _ = c.read(&mut buf).await.unwrap();
        assert_eq!(
            c.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Full),
            "cleared upstream session store must force full handshake"
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn downstream_non_sni_distinct_dns_targets_never_share_or_resume_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let ca_mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca_info = ca_mgr.ensure_ca().expect("ensure CA");
        let mitm = MitmRuntime::new(
            Arc::clone(&ca_mgr),
            MitmConfig::default(),
            "tok".to_string(),
        );

        let mitm_ca_der = {
            use rustls_pki_types::pem::PemObject;
            let pem = std::fs::read(&ca_info.cert_path).unwrap();
            CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
        };
        let mut browser_roots = RootCertStore::empty();
        browser_roots.add(mitm_ca_der).unwrap();
        let mut client_cfg =
            ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(browser_roots)
                .with_no_client_auth();
        // Simulate a client that omits the TLS SNI extension on CONNECT DNS targets.
        client_cfg.enable_sni = false;
        let client_cfg = Arc::new(client_cfg);

        // Two non-SNI connections to DNS targets MUST stay isolated (no tickets, no resumption).
        for host in ["a.no-sni.test", "a.no-sni.test", "b.no-sni.test"] {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let (srv_cfg, _) = mitm
                .build_downstream_server_config(host, None, false)
                .expect("build non-SNI downstream cfg");
            assert_eq!(srv_cfg.send_tls13_tickets, 0);
            let acceptor = TlsAcceptor::from(srv_cfg);
            let srv = tokio::spawn(async move {
                let mut s = acceptor.accept(server_io).await.expect("accept non-SNI");
                s.write_all(b"ok").await.unwrap();
                s.flush().await.unwrap();
                let _ = s.shutdown().await;
            });

            let connector = TlsConnector::from(Arc::clone(&client_cfg));
            let mut c = connector
                .connect(ServerName::try_from(host).unwrap(), client_io)
                .await
                .expect("connect non-SNI");
            let mut buf = [0u8; 8];
            let _ = c.read(&mut buf).await.unwrap();
            assert_eq!(
                c.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full),
                "non-SNI DNS connection to {host} must never resume shared session state"
            );
            srv.await.unwrap();
        }
        assert!(
            mitm.downstream_sessions.lock().unwrap().is_none(),
            "non-SNI connections must not initialize or share downstream_sessions"
        );
    }

    #[test]
    fn stale_ca_generation_never_rolls_back_downstream_sessions_or_pollutes_cert_cache() {
        let dir = tempfile::tempdir().unwrap();
        let ca_mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
        let ca1 = ca_mgr.ensure_ca().expect("ensure CA 1");
        let mitm = MitmRuntime::new(
            Arc::clone(&ca_mgr),
            MitmConfig::default(),
            "tok".to_string(),
        );

        let old_key = mitm
            .resolve_downstream_key("rotate.example.test")
            .expect("resolve under CA 1");
        assert_eq!(old_key.ca_fingerprint, ca1.metadata.sha256_fingerprint);

        // Rotate CA and establish active downstream session state under CA 2.
        let ca2 = ca_mgr.regenerate_ca().expect("regenerate CA 2");
        assert_ne!(
            ca1.metadata.sha256_fingerprint,
            ca2.metadata.sha256_fingerprint
        );

        let new_key = mitm
            .resolve_downstream_key("rotate.example.test")
            .expect("resolve under CA 2");
        assert_eq!(new_key.ca_fingerprint, ca2.metadata.sha256_fingerprint);
        assert!(new_key.ca_generation > old_key.ca_generation);

        let (cfg_new, _) = mitm
            .build_downstream_server_config_with_key(new_key, None, true)
            .expect("build cfg for CA 2");
        assert!(cfg_new.send_tls13_tickets > 0);
        let gen_after_ca2 = mitm
            .downstream_sessions
            .lock()
            .unwrap()
            .as_ref()
            .expect("initialized for CA 2")
            .ca_generation;

        // A late in-flight handshake holding `old_key` MUST be isolated and MUST NOT overwrite
        // `downstream_sessions` back to CA 1.
        let (cfg_stale, _) = mitm
            .build_downstream_server_config_with_key(old_key, None, true)
            .expect("build cfg for stale CA 1 key");
        assert_eq!(
            cfg_stale.send_tls13_tickets, 0,
            "stale CA key must not share or emit tickets"
        );
        let state_after_stale = mitm.downstream_sessions.lock().unwrap();
        let state = state_after_stale.as_ref().expect("CA 2 session preserved");
        assert_eq!(state.ca_generation, gen_after_ca2);
        assert_eq!(state.ca_fingerprint, ca2.metadata.sha256_fingerprint);
    }

    #[tokio::test]
    async fn bounded_ttl_upstream_session_store_expires_tickets_after_ttl() {
        let origin_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut origin_ca_params = CertificateParams::default();
        origin_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let origin_ca_cert = origin_ca_params.self_signed(&origin_ca_key).unwrap();
        let origin_issuer = Issuer::new(origin_ca_params, origin_ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["ttl.example.test".to_string()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &origin_issuer).unwrap();

        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf_cert.der().as_ref().to_vec())],
                    PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
                )
                .unwrap(),
        );

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(origin_ca_cert.der().as_ref().to_vec()))
            .unwrap();
        let store = Arc::new(BoundedTtlClientSessionStore::new(
            Duration::from_millis(60),
            16,
        ));
        let mut client_cfg =
            ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_cfg.resumption =
            Resumption::store(Arc::clone(&store) as Arc<dyn ClientSessionStore>);
        let client_cfg = Arc::new(client_cfg);

        let do_handshake = |srv_cfg: Arc<ServerConfig>, client_cfg: Arc<ClientConfig>| async move {
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let acceptor = TlsAcceptor::from(srv_cfg);
            let srv = tokio::spawn(async move {
                let mut s = acceptor.accept(server_io).await.unwrap();
                s.write_all(b"x").await.unwrap();
                s.flush().await.unwrap();
                let _ = s.shutdown().await;
            });
            let connector = TlsConnector::from(client_cfg);
            let mut c = connector
                .connect(ServerName::try_from("ttl.example.test").unwrap(), client_io)
                .await
                .unwrap();
            let mut buf = [0u8; 4];
            let _ = c.read(&mut buf).await.unwrap();
            srv.await.unwrap();
            c.get_ref().1.handshake_kind()
        };

        assert_eq!(
            do_handshake(Arc::clone(&srv_cfg), Arc::clone(&client_cfg)).await,
            Some(HandshakeKind::Full)
        );
        // Immediate 2nd connection within TTL MUST resume.
        assert_eq!(
            do_handshake(Arc::clone(&srv_cfg), Arc::clone(&client_cfg)).await,
            Some(HandshakeKind::Resumed)
        );
        // After TTL expires, stored tickets MUST be discarded and force a full handshake.
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert_eq!(
            do_handshake(Arc::clone(&srv_cfg), Arc::clone(&client_cfg)).await,
            Some(HandshakeKind::Full)
        );
    }

    #[test]
    fn global_route_policy_bypasses_loopback_and_private_lan_hosts() {
        let policy = LocalRoutePolicy::AlwaysProxy;
        for direct in [
            "localhost",
            "api.localhost",
            "nas.local",
            "127.0.0.1",
            "127.0.0.2",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.1.1",
            "::1",
            "[::1]",
            "fe80::1",
            "[fe80::1%en0]",
            "fc00::1",
            "fd12:3456::1",
        ] {
            assert!(
                policy.should_dial_direct(direct),
                "expected Global mode to bypass built-in local/LAN host: {direct}"
            );
        }
        for proxied in [
            "example.com",
            "ipinfo.io",
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700::1",
        ] {
            assert!(
                !policy.should_dial_direct(proxied),
                "expected Global mode to proxy public host: {proxied}"
            );
        }
    }
}
