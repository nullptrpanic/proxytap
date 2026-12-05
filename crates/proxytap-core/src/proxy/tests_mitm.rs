use super::connect::*;
use super::dial::*;
use super::runtime::*;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use proxytap_mitm::{MitmCaManager, MitmConfig};
use proxytap_traffic::TrafficReporter;
use proxytap_traffic::protocol::parse_tls_client_hello;
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use http_body_util::Full;
use hyper::Response;
use hyper::body::Bytes;
use proxytap_mitm::{MitmRule, MitmRuleAction};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, SanType};
use rustls::RootCertStore;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[test]
fn parse_connect_authenticates_internal_transparent_headers() {
    let raw = b"CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\nX-ProxyTap-Token: secret123\r\nX-ProxyTap-App: curl|/usr/bin/curl\r\nX-ProxyTap-Route: direct\r\n\r\n";
    let ok = parse_connect_request(raw, "secret123").expect("valid connect");
    assert_eq!(ok.host, "www.google.com");
    assert_eq!(ok.port, 443);
    assert!(ok.from_transparent);
    assert!(ok.transparent_direct);
    assert_eq!(ok.app_identities, vec!["curl", "/usr/bin/curl"]);

    // Spoofed headers with wrong token must be ignored.
    let spoofed = parse_connect_request(raw, "other").expect("valid connect");
    assert!(!spoofed.from_transparent);
    assert!(!spoofed.transparent_direct);
    assert!(spoofed.app_identities.is_empty());
}

#[test]
fn select_connect_dial_mode_honors_pac_split_regardless_of_mitm_state() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));

    // Verify with BOTH MITM disabled (manual/system proxy without decryption) and MITM enabled.
    for mitm_enabled in [false, true] {
        let mitm_cfg = MitmConfig {
            enabled: mitm_enabled,
            rules: vec![MitmRule {
                id: "only-lark".to_string(),
                name: "Only Lark".to_string(),
                enabled: true,
                apps: vec!["Lark".to_string()],
                hosts: Vec::new(),
                action: MitmRuleAction::Decrypt,
                header_rewrites: Vec::new(),
                url_rules: vec![proxytap_mitm::UrlRewriteRule::default()],
            }],
            rules_initialized: true,
        };
        let rt = MitmRuntime::new(Arc::clone(&ca), mitm_cfg, "tok".to_string());
        rt.update_route_policy(LocalRoutePolicy::PacSplit {
            proxy_domains: ["google.com".to_string()].into_iter().collect(),
            direct_domains: ["dl.google.com".to_string()].into_iter().collect(),
        });

        let baidu = parse_connect_request(
            b"CONNECT www.baidu.com:443 HTTP/1.1\r\nHost: www.baidu.com:443\r\n\r\n",
            "tok",
        )
        .unwrap();
        assert!(
            matches!(
                super::tls_mitm::select_connect_dial_mode(&baidu, Some(&rt)),
                UpstreamDialMode::Direct
            ),
            "unmatched domestic host must dial Direct when mitm_enabled={mitm_enabled}"
        );

        let google = parse_connect_request(
            b"CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\n",
            "tok",
        )
        .unwrap();
        assert!(
            matches!(
                super::tls_mitm::select_connect_dial_mode(&google, Some(&rt)),
                UpstreamDialMode::Shadowsocks
            ),
            "GFWList proxy domain must dial Shadowsocks when mitm_enabled={mitm_enabled}"
        );

        let dl_google = parse_connect_request(
            b"CONNECT dl.google.com:443 HTTP/1.1\r\nHost: dl.google.com:443\r\n\r\n",
            "tok",
        )
        .unwrap();
        assert!(
            matches!(
                super::tls_mitm::select_connect_dial_mode(&dl_google, Some(&rt)),
                UpstreamDialMode::Direct
            ),
            "direct override domain must dial Direct when mitm_enabled={mitm_enabled}"
        );

        // Switching policy to AlwaysProxy (Global mode) routes non-loopback domains via Shadowsocks.
        rt.update_route_policy(LocalRoutePolicy::AlwaysProxy);
        assert!(matches!(
            super::tls_mitm::select_connect_dial_mode(&baidu, Some(&rt)),
            UpstreamDialMode::Shadowsocks
        ));
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn system_proxy_connect_enforces_mitm_app_filter_via_libproc() {
    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
    let mitm_ca_der = {
        use rustls_pki_types::pem::PemObject;
        let pem = std::fs::read(&ca_info.cert_path).unwrap();
        CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
    };

    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let provider = Arc::new(ring::default_provider());
    let origin_tls_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(origin_cert_der.clone())],
            PrivateKeyDer::try_from(origin_key_der).unwrap(),
        )
        .unwrap();
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let mut tls = origin_acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 32];
            let n = tls.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"\x01PING");
            tls.write_all(b"PONG").await.unwrap();
            let _ = tls.shutdown().await;
        }
    });

    let make_cfg = |app_pattern: &str| MitmConfig {
        enabled: true,
        rules_initialized: true,
        rules: vec![MitmRule {
            id: "app-only".to_string(),
            name: "App Only".to_string(),
            enabled: true,
            apps: vec![app_pattern.to_string()],
            hosts: Vec::new(),
            action: MitmRuleAction::Decrypt,
            header_rewrites: Vec::new(),
            url_rules: vec![proxytap_mitm::UrlRewriteRule::default()],
        }],
    };
    let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
        mitm_ca,
        make_cfg("DefinitelyNotThisProcess"),
        "test-token".to_string(),
        vec![origin_cert_der.clone()],
    );

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(Arc::clone(&mitm_runtime)),
    )
    .await
    .expect("start proxy");

    // 1. Non-matching app: System Proxy MUST pass raw TLS through (client sees origin cert, NOT MITM CA).
    {
        let mut conn = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = conn.read(&mut resp).await.unwrap();
        assert!(
            std::str::from_utf8(&resp[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(origin_cert_der.clone()))
            .unwrap();
        let tls_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let mut tls = connector
            .connect(ServerName::try_from("127.0.0.1").unwrap(), conn)
            .await
            .expect("non-matching app must receive real origin cert via TLS passthrough");
        tls.write_all(b"\x01PING").await.unwrap();
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"PONG");
    }

    // 2. Matching current test binary: System Proxy MUST MITM-decrypt (client trusts ONLY MITM Root CA).
    let own_exe = std::env::current_exe().unwrap();
    let own_name = own_exe.file_name().unwrap().to_string_lossy().to_string();
    mitm_runtime.update_config(make_cfg(&own_name));
    {
        let mut conn = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = conn.read(&mut resp).await.unwrap();
        assert!(
            std::str::from_utf8(&resp[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        let mut roots = RootCertStore::empty();
        roots.add(mitm_ca_der).unwrap();
        let tls_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let mut tls = connector
            .connect(ServerName::try_from("127.0.0.1").unwrap(), conn)
            .await
            .expect("matching app must be MITM-decrypted with ProxyTap Root CA");
        tls.write_all(b"\x01PING").await.unwrap();
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"PONG");
    }

    origin_task.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn live_tls_mitm_decrypts_and_re_signs_with_local_root_ca_and_preserves_alpn() {
    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
    let mitm_ca_der = {
        use rustls_pki_types::pem::PemObject;
        let pem = std::fs::read(&ca_info.cert_path).unwrap();
        CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
    };

    // Start a local origin HTTPS server on 127.0.0.1 with its own separate origin certificate.
    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let provider = Arc::new(ring::default_provider());
    let mut origin_tls_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(origin_cert_der.clone())],
            PrivateKeyDer::try_from(origin_key_der).unwrap(),
        )
        .unwrap();
    origin_tls_cfg.alpn_protocols = vec![b"custom-proto".to_vec(), b"http/1.1".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (tcp, _) = origin_listener.accept().await.unwrap();
        let mut tls = origin_acceptor.accept(tcp).await.unwrap();
        let mut req_buf = [0u8; 64];
        let n = tls.read(&mut req_buf).await.unwrap();
        assert_eq!(&req_buf[..n], b"PING-MITM");
        tls.write_all(b"PONG-MITM").await.unwrap();
        tls.shutdown().await.unwrap();
    });

    // Start our local HTTP proxy with MITM enabled for 127.0.0.1 (trusting origin_cert_der on upstream).
    let mitm_cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "all".to_string(),
            name: "All".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: Vec::new(),
        }],
        ..MitmConfig::default()
    };
    let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
        mitm_ca,
        mitm_cfg,
        "test-token".to_string(),
        vec![origin_cert_der.to_vec()],
    );

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1, // unused because 127.0.0.1 dials direct!
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(mitm_runtime),
    )
    .await
    .expect("start proxy with MITM");

    // Connect as a TLS client via HTTP CONNECT to our proxy, trusting ONLY our ProxyTap MITM Root CA.
    let mut proxy_conn = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    proxy_conn.write_all(connect_req.as_bytes()).await.unwrap();
    let mut resp = [0u8; 64];
    let n = proxy_conn.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    let mut client_roots = RootCertStore::empty();
    client_roots.add(mitm_ca_der).unwrap();
    let mut client_tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_no_client_auth();
    client_tls_cfg.alpn_protocols = vec![b"custom-proto".to_vec(), b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls_cfg));
    let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let mut client_tls = connector.connect(server_name, proxy_conn).await.unwrap();

    // Verify negotiated non-HTTP ALPN was preserved end-to-end AND raw bytes flow through
    // under a leaf cert signed by ProxyTap Root CA.
    assert_eq!(
        client_tls.get_ref().1.alpn_protocol(),
        Some(&b"custom-proto"[..])
    );
    assert!(
        client_tls
            .get_ref()
            .1
            .peer_certificates()
            .is_some_and(|c| !c.is_empty())
    );

    client_tls.write_all(b"PING-MITM").await.unwrap();
    client_tls.flush().await.unwrap();
    let mut reply = Vec::new();
    client_tls.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"PONG-MITM");

    origin_task.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn live_tls_mitm_alpn_http1_keeps_rewrites_after_delayed_first_byte() {
    use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
    let mitm_ca_der = {
        use rustls_pki_types::pem::PemObject;
        let pem = std::fs::read(&ca_info.cert_path).unwrap();
        CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
    };

    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let provider = Arc::new(ring::default_provider());
    let mut origin_tls_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(origin_cert_der.clone())],
            PrivateKeyDer::try_from(origin_key_der).unwrap(),
        )
        .unwrap();
    origin_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (tcp, _) = origin_listener.accept().await.unwrap();
        let tls = origin_acceptor.accept(tcp).await.unwrap();
        let svc =
            hyper::service::service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                let got = req
                    .headers()
                    .get("x-delayed-alpn")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("missing")
                    .to_string();
                Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(
                    hyper::body::Bytes::from(got),
                )))
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
            .await;
    });

    let mitm_cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "rw".to_string(),
            name: "Delayed ALPN Rewrite".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: vec![HeaderRewriteAction {
                id: "h1".to_string(),
                enabled: true,
                target: HeaderRewriteTarget::Request,
                op: HeaderRewriteOp::Set,
                name: "X-Delayed-Alpn".to_string(),
                value: "applied".to_string(),
            }],
        }],
        ..MitmConfig::default()
    };
    let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
        mitm_ca,
        mitm_cfg,
        "test-token".to_string(),
        vec![origin_cert_der],
    );

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(mitm_runtime),
    )
    .await
    .expect("start proxy with MITM");

    let mut proxy_conn = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    proxy_conn.write_all(connect_req.as_bytes()).await.unwrap();
    let mut resp = [0u8; 64];
    let n = proxy_conn.read(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    let mut client_roots = RootCertStore::empty();
    client_roots.add(mitm_ca_der).unwrap();
    let mut client_tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_no_client_auth();
    client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls_cfg));
    let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let mut client_tls = connector.connect(server_name, proxy_conn).await.unwrap();
    assert_eq!(
        client_tls.get_ref().1.alpn_protocol(),
        Some(&b"http/1.1"[..])
    );

    // Sleep longer than the 400ms non-ALPN peek timeout to simulate a pre-warmed idle socket!
    tokio::time::sleep(Duration::from_millis(550)).await;
    client_tls
        .write_all(b"GET /delayed HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    client_tls.flush().await.unwrap();
    let mut raw_resp = Vec::new();
    client_tls.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_str.ends_with("\r\n\r\napplied"),
        "ALPN-negotiated http/1.1 must retain header rewrites even after idle delay: {resp_str:?}"
    );

    origin_task.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn live_traffic_telemetry_records_mitm_https_sse_passthrough_and_plaintext_http() {
    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
    let mitm_ca_der = {
        use rustls_pki_types::pem::PemObject;
        let pem = std::fs::read(&ca_info.cert_path).unwrap();
        CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
    };

    // Origin HTTPS server serving 3 connections:
    // 1) GET /hello (JSON, MITM ON)
    // 2) POST /v1/chat/completions (chunked SSE, MITM ON)
    // 3) GET /secret (HTTPS pass-through, MITM OFF)
    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let provider = Arc::new(ring::default_provider());
    let mut origin_tls_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(origin_cert_der.clone())],
            PrivateKeyDer::try_from(origin_key_der).unwrap(),
        )
        .unwrap();
    origin_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https_listener.local_addr().unwrap();
    let https_task = tokio::spawn(async move {
        for idx in 0..3 {
            let (tcp, _) = https_listener.accept().await.unwrap();
            let mut tls = origin_acceptor.accept(tcp).await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = tls.read(&mut req_buf).await.unwrap();
            match idx {
                0 => {
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: application/json\r\n",
                        "Content-Length: 17\r\n",
                        "Connection: close\r\n\r\n",
                        "{\"ok\":true,\"n\":1}"
                    );
                    tls.write_all(resp.as_bytes()).await.unwrap();
                }
                1 => {
                    let head = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: text/event-stream\r\n",
                        "Transfer-Encoding: chunked\r\n",
                        "Connection: close\r\n\r\n"
                    );
                    tls.write_all(head.as_bytes()).await.unwrap();
                    tls.flush().await.unwrap();
                    let chunk1 = "data: {\"delta\":\"hi\"}\n\n";
                    let c1 = format!("{:x}\r\n{}\r\n", chunk1.len(), chunk1);
                    tls.write_all(c1.as_bytes()).await.unwrap();
                    tls.flush().await.unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    let chunk2 = "data: [DONE]\n\n";
                    let c2 = format!("{:x}\r\n{}\r\n0\r\n\r\n", chunk2.len(), chunk2);
                    tls.write_all(c2.as_bytes()).await.unwrap();
                }
                _ => {
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: text/plain\r\n",
                        "Content-Length: 6\r\n",
                        "Connection: close\r\n\r\n",
                        "secret"
                    );
                    tls.write_all(resp.as_bytes()).await.unwrap();
                }
            }
            tls.shutdown().await.unwrap();
        }
    });

    // Plaintext HTTP origin server for Flow 4 (MITM OFF).
    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let plain_task = tokio::spawn(async move {
        let (mut tcp, _) = plain_listener.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = tcp.read(&mut req_buf).await.unwrap();
        let resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/plain\r\n",
            "Content-Length: 8\r\n",
            "Connection: close\r\n\r\n",
            "plain-ok"
        );
        tcp.write_all(resp.as_bytes()).await.unwrap();
        tcp.shutdown().await.unwrap();
    });

    let mitm_cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "all".to_string(),
            name: "All".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: Vec::new(),
        }],
        ..MitmConfig::default()
    };
    let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
        mitm_ca,
        mitm_cfg.clone(),
        "test-token".to_string(),
        vec![origin_cert_der.clone()],
    );

    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let reporter = hub.reporter();

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(mitm_runtime.clone()),
        reporter,
    )
    .await
    .expect("start proxy with MITM and traffic");

    // Helper to run CONNECT + TLS exchange with a given root CA.
    let run_connect = |root_der: CertificateDer<'static>,
                       req_bytes: &'static [u8],
                       proxy_addr: std::net::SocketAddr,
                       target_port: u16,
                       provider: Arc<rustls::crypto::CryptoProvider>| async move {
        let mut conn = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let connect = format!(
            "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
        );
        conn.write_all(connect.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = conn.read(&mut resp).await.unwrap();
        assert!(
            std::str::from_utf8(&resp[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );
        let mut roots = RootCertStore::empty();
        roots.add(root_der).unwrap();
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let mut tls = connector.connect(server_name, conn).await.unwrap();
        tls.write_all(req_bytes).await.unwrap();
        tls.flush().await.unwrap();
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await.unwrap();
        out
    };

    // Flow 1: MITM ON HTTPS GET /hello
    let out1 = run_connect(
        mitm_ca_der.clone(),
        b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        proxy.local_addr(),
        https_addr.port(),
        Arc::clone(&provider),
    )
    .await;
    assert!(String::from_utf8_lossy(&out1).contains("{\"ok\":true,\"n\":1}"));

    // Flow 2: MITM ON HTTPS SSE POST /v1/chat/completions
    let out2 = run_connect(
            mitm_ca_der,
            b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            proxy.local_addr(),
            https_addr.port(),
            Arc::clone(&provider),
        )
        .await;
    let out2_str = String::from_utf8_lossy(&out2);
    assert!(out2_str.contains("data: {\"delta\":\"hi\"}"));
    assert!(out2_str.contains("data: [DONE]"));

    // Toggle MITM OFF live without restarting proxy.
    let mut disabled_cfg = mitm_cfg;
    disabled_cfg.enabled = false;
    mitm_runtime.update_config(disabled_cfg);

    // Flow 3: MITM OFF HTTPS pass-through (client trusts origin cert directly).
    let out3 = run_connect(
        CertificateDer::from(origin_cert_der),
        b"GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        proxy.local_addr(),
        https_addr.port(),
        Arc::clone(&provider),
    )
    .await;
    assert!(String::from_utf8_lossy(&out3).contains("secret"));

    // Flow 4: MITM OFF plaintext HTTP
    {
        let mut conn = tokio::net::TcpStream::connect(proxy.local_addr())
            .await
            .unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/plain HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            plain_addr.port(),
            plain_addr.port()
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        conn.read_to_end(&mut out).await.unwrap();
        assert!(String::from_utf8_lossy(&out).contains("plain-ok"));
    }

    https_task.await.unwrap();
    plain_task.await.unwrap();

    // Give the background TrafficHub collector thread a moment to drain all final events.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let snap = loop {
        let s = hub.snapshot();
        let total_conns: usize = s.tcp_groups.iter().map(|g| g.connections.len()).sum();
        if total_conns >= 4
            && s.http_exchanges.len() >= 3
            && s.tcp_groups
                .iter()
                .all(|g| g.connections.iter().all(|c| !c.active))
        {
            break s;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for TrafficHub snapshot; got total_conns={total_conns}, http_exchanges={}",
            s.http_exchanges.len()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };

    // 1) TCP groups: 3 connections to https_addr, 1 connection to plain_addr.
    let https_group = snap
        .tcp_groups
        .iter()
        .find(|g| g.dest_port == https_addr.port())
        .expect("https tcp group present");
    assert_eq!(https_group.connections.len(), 3);
    for conn in &https_group.connections {
        assert!(conn.sent_bytes > 0 && conn.recv_bytes > 0);
        assert!(
            conn.tls.is_some(),
            "both MITM and pass-through TLS connections should capture passive ClientHello"
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            conn.process.as_ref().and_then(|p| p.pid),
            Some(std::process::id()),
            "macOS libproc should attribute loopback client socket to this test process"
        );
    }

    let plain_group = snap
        .tcp_groups
        .iter()
        .find(|g| g.dest_port == plain_addr.port())
        .expect("plain tcp group present");
    assert_eq!(plain_group.connections.len(), 1);

    // 2) HTTP exchanges: EXACTLY 3 (MITM /hello, MITM /v1/chat/completions SSE, plaintext /plain).
    // Pass-through HTTPS `/secret` must NOT appear in HTTP!
    assert_eq!(snap.http_exchanges.len(), 3);
    assert!(
        !snap.http_exchanges.iter().any(|e| e.path == "/secret"),
        "pass-through HTTPS must stay TCP-only"
    );

    let hello_sum = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/hello")
        .expect("MITM /hello recorded");
    assert_eq!(hello_sum.scheme, "https");
    assert_eq!(hello_sum.status, Some(200));
    let hello = hub.http_exchange(hello_sum.id).expect("hello detail");
    assert_eq!(hello.response_body, br#"{"ok":true,"n":1}"#);

    let sse_sum = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/v1/chat/completions")
        .expect("MITM SSE recorded");
    assert_eq!(sse_sum.kind, proxytap_traffic::HttpKind::Sse);
    let sse = hub.http_exchange(sse_sum.id).expect("sse detail");
    assert_eq!(sse.sse_events.len(), 2);
    assert_eq!(sse.sse_events[0].data, r#"{"delta":"hi"}"#);
    assert_eq!(sse.sse_events[1].data, "[DONE]");

    let plain_sum = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/plain")
        .expect("plaintext HTTP recorded even with MITM OFF");
    assert_eq!(plain_sum.scheme, "http");
    assert_eq!(plain_sum.status, Some(200));
    let plain = hub.http_exchange(plain_sum.id).expect("plain detail");
    assert_eq!(plain.response_body, b"plain-ok");

    proxy.shutdown().await;
}

#[tokio::test]
async fn keepalive_plain_http_routes_each_request_independently_and_handles_binary_body() {
    // Two distinct local HTTP services A and B.
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let task_a = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener_a.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|req: Request<Incoming>| async move {
                            let path = req.uri().path().to_string();
                            let body_bytes = req.collect().await.unwrap().to_bytes();
                            let mut out = format!("service-A:{path}:").into_bytes();
                            out.extend_from_slice(&body_bytes);
                            Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(out))))
                        }),
                    )
                    .await;
            });
        }
    });

    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let task_b = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener_b.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|req: Request<Incoming>| async move {
                            let body = format!("service-B:{}", req.uri().path());
                            Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(body))))
                        }),
                    )
                    .await;
            });
        }
    });

    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        None,
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    // Open ONE keep-alive TCP connection to the proxy and issue:
    // 1) POST to Service A with raw non-UTF-8 binary body (0xFF) merged into the first write!
    // 2) GET to Service B (different port!) on the exact same proxy socket!
    let mut conn = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .unwrap();
    let mut req1 = format!(
            "POST http://127.0.0.1:{}/upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n",
            addr_a.port(),
            addr_a.port()
        )
        .into_bytes();
    req1.extend_from_slice(&[0xff, 0x00]);
    conn.write_all(&req1).await.unwrap();
    conn.flush().await.unwrap();

    let mut buf1 = vec![0u8; 512];
    let n1 = conn.read(&mut buf1).await.unwrap();
    let r1 = &buf1[..n1];
    assert!(
        r1.starts_with(b"HTTP/1.1 200"),
        "expected 200 for binary upload, got {:?}",
        String::from_utf8_lossy(r1)
    );
    assert!(
        r1.windows(b"service-A:/upload:\xff\x00".len())
            .any(|w| w == b"service-A:/upload:\xff\x00"),
        "binary body should reach Service A intact"
    );

    let req2 = format!(
        "GET http://127.0.0.1:{}/other HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr_b.port(),
        addr_b.port()
    );
    conn.write_all(req2.as_bytes()).await.unwrap();
    conn.flush().await.unwrap();

    let mut buf2 = Vec::new();
    conn.read_to_end(&mut buf2).await.unwrap();
    let r2 = String::from_utf8_lossy(&buf2);
    assert!(
        r2.starts_with("HTTP/1.1 200") && r2.contains("service-B:/other"),
        "second keep-alive request must route to Service B, got: {r2}"
    );

    proxy.shutdown().await;
    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn mitm_connect_does_not_block_server_speaks_first_protocols() {
    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let _ = mitm_ca.ensure_ca().expect("ensure MITM CA");

    // Start a local SMTP-style server that immediately sends a 220 banner before reading anything.
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    let smtp_task = tokio::spawn(async move {
        let (mut sock, _) = smtp_listener.accept().await.unwrap();
        sock.write_all(b"220 smtp.local ESMTP ready\r\n")
            .await
            .unwrap();
        sock.flush().await.unwrap();
        let mut cmd = [0u8; 64];
        let n = sock.read(&mut cmd).await.unwrap();
        assert_eq!(&cmd[..n], b"QUIT\r\n");
        sock.write_all(b"221 Bye\r\n").await.unwrap();
        sock.shutdown().await.unwrap();
    });

    // MITM is ENABLED with catch-all `*` rule!
    let mitm_cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "all".to_string(),
            name: "All".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: Vec::new(),
        }],
        ..MitmConfig::default()
    };
    let mitm_runtime = MitmRuntime::new(mitm_ca, mitm_cfg, "test-token".to_string());
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(mitm_runtime),
        hub.reporter(),
    )
    .await
    .expect("start proxy with MITM");

    let mut client = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .unwrap();
    let connect = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        smtp_addr.port(),
        smtp_addr.port()
    );
    client.write_all(connect.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    let mut chunk = [0u8; 64];
    let hdr_end = loop {
        let n = client.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
    };
    assert!(
        std::str::from_utf8(&raw[..hdr_end])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    // Client waits for server-first 220 banner (must arrive quickly, never deadlock!).
    let mut banner = raw.split_off(hdr_end);
    while !banner.ends_with(b"\r\n") {
        let mut b = [0u8; 64];
        let bn = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut b))
            .await
            .expect("server-first banner must not time out under MITM")
            .unwrap();
        assert!(bn > 0);
        banner.extend_from_slice(&b[..bn]);
    }
    assert_eq!(banner, b"220 smtp.local ESMTP ready\r\n");

    client.write_all(b"QUIT\r\n").await.unwrap();
    let mut bye = Vec::new();
    client.read_to_end(&mut bye).await.unwrap();
    assert_eq!(bye, b"221 Bye\r\n");

    smtp_task.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn live_header_rewrite_works_for_plain_http_and_connect_http_with_mitm_off_and_respects_pause()
 {
    use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};
    use proxytap_traffic::TrafficRewriteOp;

    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));

    // Origin HTTP/1.1 echo server that inspects received headers and returns response headers.
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (sock, _) = origin_listener.accept().await.unwrap();
            let svc = service_fn(|req: Request<Incoming>| async move {
                let mut lines = Vec::new();
                for (k, v) in req.headers() {
                    lines.push(format!("{}:{}", k.as_str(), v.to_str().unwrap_or("")));
                }
                lines.sort();
                let body = lines.join("\n");
                let resp = Response::builder()
                    .status(200)
                    .header("x-origin-keep", "yes")
                    .header("access-control-allow-origin", "https://old.example")
                    .header("set-cookie", "orig=1; Path=/")
                    .header("content-security-policy", "default-src 'self'")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap();
                Ok::<_, hyper::Error>(resp)
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(sock), svc)
                .await;
        }
    });

    // MITM is OFF, yet header_rewrites MUST still rewrite plaintext HTTP!
    let mitm_cfg = MitmConfig {
        enabled: false,
        rules: vec![MitmRule {
            id: "rw-rule".to_string(),
            name: "Debug Rewrite".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: vec![
                HeaderRewriteAction {
                    id: "a1".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Set,
                    name: "X-Debug-Env".to_string(),
                    value: "Staging-Canary".to_string(),
                },
                HeaderRewriteAction {
                    id: "a2".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Append,
                    name: "X-Forwarded-For".to_string(),
                    value: "10.0.0.88".to_string(),
                },
                HeaderRewriteAction {
                    id: "a3".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Remove,
                    name: "X-Client-Fingerprint".to_string(),
                    value: String::new(),
                },
                HeaderRewriteAction {
                    id: "a4".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Response,
                    op: HeaderRewriteOp::Set,
                    name: "Access-Control-Allow-Origin".to_string(),
                    value: "*".to_string(),
                },
                HeaderRewriteAction {
                    id: "a5".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Response,
                    op: HeaderRewriteOp::Append,
                    name: "Set-Cookie".to_string(),
                    value: "canary=1; Path=/".to_string(),
                },
                HeaderRewriteAction {
                    id: "a6".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Response,
                    op: HeaderRewriteOp::Remove,
                    name: "Content-Security-Policy".to_string(),
                    value: String::new(),
                },
            ],
        }],
        ..MitmConfig::default()
    };
    let mitm_runtime = MitmRuntime::new(mitm_ca, mitm_cfg, "test-token".to_string());
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(mitm_runtime),
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    // 1. Plain HTTP System Proxy request with MITM OFF and recording ON.
    let mut s1 = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .unwrap();
    let req1 = format!(
        "GET http://127.0.0.1:{}/one HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Debug-Env: prod\r\nX-Forwarded-For: 192.168.1.5\r\nX-Client-Fingerprint: fp-secret\r\nConnection: close\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    s1.write_all(req1.as_bytes()).await.unwrap();
    let mut resp1 = Vec::new();
    s1.read_to_end(&mut resp1).await.unwrap();
    let resp1_str = String::from_utf8_lossy(&resp1);
    assert!(
        resp1_str.contains("x-debug-env:Staging-Canary"),
        "{resp1_str}"
    );
    assert!(
        resp1_str.contains("x-forwarded-for:192.168.1.5"),
        "{resp1_str}"
    );
    assert!(
        resp1_str.contains("x-forwarded-for:10.0.0.88"),
        "{resp1_str}"
    );
    assert!(!resp1_str.contains("x-client-fingerprint"), "{resp1_str}");
    let lower_resp1 = resp1_str.to_ascii_lowercase();
    assert!(
        lower_resp1.contains("access-control-allow-origin: *"),
        "{resp1_str}"
    );
    assert!(
        lower_resp1.contains("set-cookie: orig=1; path=/"),
        "{resp1_str}"
    );
    assert!(
        lower_resp1.contains("set-cookie: canary=1; path=/"),
        "{resp1_str}"
    );
    assert!(
        !lower_resp1.contains("content-security-policy"),
        "{resp1_str}"
    );

    // 2. Transparent CONNECT port-80 style plain HTTP request with MITM OFF.
    let mut s2 = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .unwrap();
    let conn_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-ProxyTap-Token: test-token\r\nX-ProxyTap-Route: direct\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    s2.write_all(conn_req.as_bytes()).await.unwrap();
    let mut conn_hdr = [0u8; 64];
    let cn = s2.read(&mut conn_hdr).await.unwrap();
    assert!(
        std::str::from_utf8(&conn_hdr[..cn])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );
    let inner_req = format!(
        "GET /two HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Client-Fingerprint: dropme\r\nConnection: close\r\n\r\n",
        origin_addr.port()
    );
    s2.write_all(inner_req.as_bytes()).await.unwrap();
    let mut resp2 = Vec::new();
    s2.read_to_end(&mut resp2).await.unwrap();
    let resp2_str = String::from_utf8_lossy(&resp2);
    assert!(
        resp2_str.contains("x-debug-env:Staging-Canary"),
        "{resp2_str}"
    );
    assert!(!resp2_str.contains("x-client-fingerprint"), "{resp2_str}");

    // 3. Pause recording: rewriting MUST still work!
    hub.set_recording(false);
    let mut s3 = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .unwrap();
    s3.write_all(req1.as_bytes()).await.unwrap();
    let mut resp3 = Vec::new();
    s3.read_to_end(&mut resp3).await.unwrap();
    let resp3_str = String::from_utf8_lossy(&resp3);
    assert!(
        resp3_str.contains("x-debug-env:Staging-Canary"),
        "{resp3_str}"
    );
    assert!(!resp3_str.contains("x-client-fingerprint"), "{resp3_str}");

    // Verify TrafficHub recorded exact post-rewrite headers and old_value diffs for request 1 & 2.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let snap = hub.snapshot();
    assert!(
        snap.http_exchanges.len() >= 2,
        "expected >=2 exchanges: {:?}",
        snap.http_exchanges
    );
    let ex1_summary = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/one")
        .expect("exchange /one recorded");
    assert_eq!(ex1_summary.rewrite_count, 6);
    let ex1 = hub.http_exchange(ex1_summary.id).unwrap();
    let rw = ex1.rewrite.as_ref().expect("rewrite summary");
    assert_eq!(rw.matched_rule_name.as_deref(), Some("Debug Rewrite"));
    assert_eq!(rw.request_changes.len(), 3);
    assert_eq!(rw.request_changes[0].op, TrafficRewriteOp::Set);
    assert_eq!(rw.request_changes[0].old_value.as_deref(), Some("prod"));
    assert_eq!(rw.request_changes[2].op, TrafficRewriteOp::Remove);
    assert_eq!(
        rw.request_changes[2].old_value.as_deref(),
        Some("fp-secret")
    );
    assert_eq!(rw.response_changes.len(), 3);
    assert_eq!(
        rw.response_changes[0].old_value.as_deref(),
        Some("https://old.example")
    );
    assert_eq!(
        rw.response_changes[2].old_value.as_deref(),
        Some("default-src 'self'")
    );

    origin_task.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn live_mitm_https_http2_rewrites_headers_and_mitm_off_passes_https_untouched() {
    use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
    let mitm_ca_der = {
        use rustls_pki_types::pem::PemObject;
        let pem = std::fs::read(&ca_info.cert_path).unwrap();
        CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
    };

    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let mut origin_srv_cfg =
        ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(origin_cert_der.clone())],
                PrivateKeyDer::try_from(origin_key_der).unwrap(),
            )
            .unwrap();
    origin_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_srv_cfg));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let tls = origin_acceptor.accept(tcp).await.unwrap();
            let svc = service_fn(|req: Request<Incoming>| async move {
                let env_val = req
                    .headers()
                    .get("x-h2-env")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("missing")
                    .to_string();
                let resp = Response::builder()
                    .status(200)
                    .header("x-server-remove", "secret")
                    .body(Full::new(Bytes::from(env_val)))
                    .unwrap();
                Ok::<_, hyper::Error>(resp)
            });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        }
    });

    let rule = MitmRule {
        id: "h2-rw".to_string(),
        name: "H2 Rewrite".to_string(),
        enabled: true,
        apps: Vec::new(),
        hosts: vec!["*".to_string()],
        action: MitmRuleAction::Decrypt,
        url_rules: Vec::new(),
        header_rewrites: vec![
            HeaderRewriteAction {
                id: "r1".to_string(),
                enabled: true,
                target: HeaderRewriteTarget::Request,
                op: HeaderRewriteOp::Set,
                name: "X-H2-Env".to_string(),
                value: "Rewritten-H2".to_string(),
            },
            HeaderRewriteAction {
                id: "r2".to_string(),
                enabled: true,
                target: HeaderRewriteTarget::Response,
                op: HeaderRewriteOp::Set,
                name: "X-H2-Resp".to_string(),
                value: "Injected".to_string(),
            },
            HeaderRewriteAction {
                id: "r3".to_string(),
                enabled: true,
                target: HeaderRewriteTarget::Response,
                op: HeaderRewriteOp::Remove,
                name: "X-Server-Remove".to_string(),
                value: String::new(),
            },
        ],
    };

    let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
        mitm_ca,
        MitmConfig {
            enabled: true,
            rules: vec![rule.clone()],
            ..MitmConfig::default()
        },
        "test-token".to_string(),
        vec![origin_cert_der.clone()],
    );
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(Arc::clone(&mitm_runtime)),
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    // Helper to execute an HTTP/2 request via CONNECT trusting a given root cert.
    let run_h2_over_connect = |proxy_addr: SocketAddr, target_port: u16, root_der: Vec<u8>| async move {
        let mut tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tcp.read(&mut buf).await.unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(root_der)).unwrap();
        let mut client_cfg =
            ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let tls = TlsConnector::from(Arc::new(client_cfg))
            .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp)
            .await
            .unwrap();

        let (mut sender, conn) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .handshake(TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let h2_req = Request::builder()
            .method("GET")
            .uri(format!("https://127.0.0.1:{target_port}/h2"))
            .header("x-h2-env", "orig")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(h2_req).await.unwrap();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (headers, String::from_utf8_lossy(&body).into_owned())
    };

    // 1. With MITM ON -> decrypted with ProxyTap CA, HTTP/2 headers rewritten!
    let (hdr1, body1) =
        run_h2_over_connect(proxy.local_addr(), origin_addr.port(), mitm_ca_der.to_vec()).await;
    assert_eq!(body1, "Rewritten-H2");
    assert_eq!(hdr1.get("x-h2-resp").unwrap(), "Injected");
    assert!(!hdr1.contains_key("x-server-remove"));

    // 2. Turn MITM OFF -> HTTPS passes through untouched (origin cert, untouched headers)!
    mitm_runtime.update_config(MitmConfig {
        enabled: false,
        rules: vec![rule],
        ..MitmConfig::default()
    });
    let (hdr2, body2) =
        run_h2_over_connect(proxy.local_addr(), origin_addr.port(), origin_cert_der).await;
    assert_eq!(body2, "orig");
    assert!(!hdr2.contains_key("x-h2-resp"));
    assert_eq!(hdr2.get("x-server-remove").unwrap(), "secret");

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let snap = hub.snapshot();
    let h2_ex = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/h2")
        .expect("HTTP/2 exchange recorded");
    assert_eq!(h2_ex.protocol, "HTTP/2");
    assert_eq!(h2_ex.rewrite_count, 3);

    origin_task.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn live_persistent_http2_connection_hot_applies_newly_added_header_rewrites() {
    use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
    let mitm_ca_der = {
        use rustls_pki_types::pem::PemObject;
        let pem = std::fs::read(&ca_info.cert_path).unwrap();
        CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
    };

    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let mut origin_srv_cfg =
        ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(origin_cert_der.clone())],
                PrivateKeyDer::try_from(origin_key_der).unwrap(),
            )
            .unwrap();
    origin_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_srv_cfg));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (tcp, _) = origin_listener.accept().await.unwrap();
        let tls = origin_acceptor.accept(tcp).await.unwrap();
        let svc = service_fn(|req: Request<Incoming>| async move {
            let os_type = req
                .headers()
                .get("x-lgw-os-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("absent");
            let lsc_ver = req
                .headers()
                .get("x-lsc-version")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("absent");
            let body = format!("os={os_type};lsc={lsc_ver}");
            Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(body))))
        });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), svc)
            .await;
    });

    // Start with MITM ON and ZERO header rewrites (just like Lark connecting before rules are added).
    let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
        mitm_ca,
        MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "lark".to_string(),
                name: "Lark".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
                url_rules: Vec::new(),
                header_rewrites: Vec::new(),
            }],
            ..MitmConfig::default()
        },
        "test-token".to_string(),
        vec![origin_cert_der.to_vec()],
    );
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(Arc::clone(&mitm_runtime)),
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    // Open ONE persistent HTTP/2 connection.
    let mut tcp = tokio::net::TcpStream::connect(proxy.local_addr())
        .await
        .unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).await.unwrap();
    assert!(
        std::str::from_utf8(&buf[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    let mut roots = RootCertStore::empty();
    roots.add(mitm_ca_der).unwrap();
    let mut client_cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp)
        .await
        .unwrap();

    let (mut sender, conn) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .handshake(TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Stream #1 BEFORE adding header rewrites: x-lgw-os-type absent, x-lsc-version preserved.
    let r1 = Request::builder()
        .method("POST")
        .uri(format!("https://127.0.0.1:{}/before", origin_addr.port()))
        .header("x-lsc-version", "1.2.3")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp1 = sender.send_request(r1).await.unwrap();
    let body1 = String::from_utf8_lossy(&resp1.into_body().collect().await.unwrap().to_bytes())
        .into_owned();
    assert_eq!(body1, "os=absent;lsc=1.2.3");

    // Hot-update MITM config mid-connection WITHOUT closing the persistent HTTP/2 socket!
    mitm_runtime.update_config(MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "lark".to_string(),
            name: "Lark".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: vec![
                HeaderRewriteAction {
                    id: "del-lsc".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Remove,
                    name: "x-lsc-version".to_string(),
                    value: String::new(),
                },
                HeaderRewriteAction {
                    id: "set-os".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Set,
                    name: "x-lgw-os-type".to_string(),
                    value: "0".to_string(),
                },
            ],
        }],
        ..MitmConfig::default()
    });

    // Stream #2 on the EXACT SAME HTTP/2 connection MUST immediately apply the new rewrites!
    let r2 = Request::builder()
        .method("POST")
        .uri(format!("https://127.0.0.1:{}/after", origin_addr.port()))
        .header("x-lsc-version", "1.2.3")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp2 = sender.send_request(r2).await.unwrap();
    let body2 = String::from_utf8_lossy(&resp2.into_body().collect().await.unwrap().to_bytes())
        .into_owned();
    assert_eq!(body2, "os=0;lsc=absent");

    drop(sender);
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let snap = hub.snapshot();
    let after_ex = snap
        .http_exchanges
        .iter()
        .find(|e| e.path == "/after")
        .expect("/after exchange recorded");
    assert_eq!(after_ex.rewrite_count, 2);

    origin_task.await.unwrap();
    proxy.shutdown().await;
}

#[test]
fn parse_connect_authenticates_upstream_proxy_and_remote_ip_headers() {
    let raw = b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nX-ProxyTap-Token: tok123\r\nX-ProxyTap-App: Safari\r\nX-ProxyTap-Route: upstream\r\nX-ProxyTap-Upstream: 10.0.0.5:8080\r\nX-ProxyTap-Upstream-Auth: Basic dXNlcjpwYXNz\r\nX-ProxyTap-Remote-IP: 93.184.216.34\r\n\r\n";
    let ok = parse_connect_request(raw, "tok123").expect("valid upstream connect");
    assert!(ok.from_transparent);
    assert!(!ok.transparent_direct);
    assert_eq!(ok.remote_ip.as_deref(), Some("93.184.216.34"));
    assert_eq!(
        ok.upstream_proxy,
        Some(UpstreamHttpProxy {
            host: "10.0.0.5".to_string(),
            port: 8080,
            basic_auth: Some("Basic dXNlcjpwYXNz".to_string()),
        })
    );

    // Wrong token must ignore all internal headers.
    let spoofed = parse_connect_request(raw, "wrong").expect("connect still parses");
    assert!(!spoofed.from_transparent);
    assert!(spoofed.upstream_proxy.is_none());
    assert!(spoofed.remote_ip.is_none());

    // Authenticated route=upstream with missing/invalid X-ProxyTap-Upstream fails closed.
    let bad = b"CONNECT api.example.com:443 HTTP/1.1\r\nX-ProxyTap-Token: tok123\r\nX-ProxyTap-Route: upstream\r\n\r\n";
    assert!(parse_connect_request(bad, "tok123").is_none());
}

#[test]
fn interleave_ipv4_ipv6_balances_and_deduplicates_candidates() {
    let addrs: Vec<SocketAddr> = vec![
        "1.1.1.1:443".parse().unwrap(),
        "1.1.1.2:443".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
        "[2606:4700::1]:443".parse().unwrap(),
        "[2606:4700::2]:443".parse().unwrap(),
    ];
    let interleaved = interleave_ipv4_ipv6(addrs);
    assert_eq!(
        interleaved,
        vec![
            "1.1.1.1:443".parse::<SocketAddr>().unwrap(),
            "[2606:4700::1]:443".parse::<SocketAddr>().unwrap(),
            "1.1.1.2:443".parse::<SocketAddr>().unwrap(),
            "[2606:4700::2]:443".parse::<SocketAddr>().unwrap(),
        ]
    );
}

#[tokio::test]
async fn transparent_third_party_upstream_chaining_applies_local_rewrite_first_and_blocks_self_loop()
 {
    use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

    // 1. Origin HTTP/1.1 server that echoes received headers.
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (mut tcp, _) = origin_listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = tcp.read(&mut buf).await.unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            req_text.len(),
            req_text
        );
        tcp.write_all(resp.as_bytes()).await.unwrap();
    });

    // 2. Mock third-party HTTP CONNECT proxy requiring Basic auth.
    let upstream_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_proxy_addr = upstream_proxy_listener.local_addr().unwrap();
    let upstream_proxy_task = tokio::spawn(async move {
        let (mut client, _) = upstream_proxy_listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = client.read(&mut buf).await.unwrap();
        let connect_req = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(
            connect_req.starts_with(&format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1",
                origin_addr.port()
            )),
            "unexpected upstream CONNECT: {connect_req}"
        );
        assert!(
            connect_req.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"),
            "missing upstream auth: {connect_req}"
        );
        let mut target = TcpStream::connect(origin_addr).await.unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
    });

    // 3. Local ProxyTap MITM proxy with a Header Rewrite rule matching remote_ip `10.99.0.0/16`.
    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let mitm_runtime = MitmRuntime::new(
        mitm_ca,
        MitmConfig {
            enabled: false,
            rules: vec![MitmRule {
                id: "r-ip".to_string(),
                name: "Corp CIDR".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["10.99.0.0/16".to_string()],
                action: MitmRuleAction::Decrypt,
                url_rules: Vec::new(),
                header_rewrites: vec![HeaderRewriteAction {
                    id: "add-tag".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Set,
                    name: "X-ProxyTap-Chained".to_string(),
                    value: "applied-first".to_string(),
                }],
            }],
            ..MitmConfig::default()
        },
        "chain-secret".to_string(),
    );
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1, // Deliberately unreachable SS endpoint — must route via third-party proxy!
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(mitm_runtime),
    )
    .await
    .expect("start proxy");

    // Self-loop guard: upstream pointing back to local_http_port must return 403.
    let mut loop_tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let loop_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nX-ProxyTap-Token: chain-secret\r\nX-ProxyTap-Route: upstream\r\nX-ProxyTap-Upstream: 127.0.0.1:{}\r\n\r\n",
        origin_addr.port(),
        proxy.local_addr().port()
    );
    loop_tcp.write_all(loop_req.as_bytes()).await.unwrap();
    let mut loop_resp = [0u8; 128];
    let ln = loop_tcp.read(&mut loop_resp).await.unwrap();
    assert!(
        std::str::from_utf8(&loop_resp[..ln])
            .unwrap()
            .starts_with("HTTP/1.1 403"),
        "self-loop upstream must return 403"
    );

    // Real transparent third-party chain: local rewrite applies first (matching X-ProxyTap-Remote-IP),
    // then tunnels to mock third-party proxy, which connects to origin.
    let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-ProxyTap-Token: chain-secret\r\nX-ProxyTap-Route: upstream\r\nX-ProxyTap-Upstream: 127.0.0.1:{}\r\nX-ProxyTap-Upstream-Auth: Basic dXNlcjpwYXNz\r\nX-ProxyTap-Remote-IP: 10.99.1.42\r\n\r\n",
        origin_addr.port(),
        origin_addr.port(),
        upstream_proxy_addr.port()
    );
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    let mut hdr_buf = [0u8; 128];
    let hn = tcp.read(&mut hdr_buf).await.unwrap();
    assert!(
        std::str::from_utf8(&hdr_buf[..hn])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    tcp.write_all(b"GET /hello HTTP/1.1\r\nHost: internal.corp\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut echoed = Vec::new();
    tcp.read_to_end(&mut echoed).await.unwrap();
    let echoed_str = String::from_utf8_lossy(&echoed);
    assert!(
        echoed_str
            .to_ascii_lowercase()
            .contains("x-proxytap-chained: applied-first"),
        "third-party chained tunnel must apply local rewrite first: {echoed_str}"
    );

    origin_task.await.unwrap();
    upstream_proxy_task.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn ip_connect_rechecks_client_hello_sni_and_bypasses_mitm_when_sni_rule_is_bypass() {
    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let _ = mitm_ca.ensure_ca().expect("ensure MITM CA");

    // Origin HTTPS server with its own self-signed cert for `bypass.example.com`.
    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::DnsName(
        "bypass.example.com".to_string().try_into().unwrap(),
    )];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let provider = Arc::new(ring::default_provider());
    let origin_tls_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(origin_cert_der.clone())],
            PrivateKeyDer::try_from(origin_key_der).unwrap(),
        )
        .unwrap();
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        let (tcp, _) = origin_listener.accept().await.unwrap();
        let mut tls = origin_acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"BYPASS-OK");
        tls.write_all(b"RAW-ORIGIN").await.unwrap();
        let _ = tls.shutdown().await;
    });

    // Rule 1: Bypass `bypass.example.com`; Rule 2: Decrypt `*`.
    // Client sends `CONNECT 127.0.0.1:<port>` (IP authority -> matches `*` pre-peek),
    // then sends TLS ClientHello with SNI `bypass.example.com` -> MUST bypass MITM!
    let mitm_runtime = MitmRuntime::with_extra_upstream_roots(
        mitm_ca,
        MitmConfig {
            enabled: true,
            rules: vec![
                MitmRule {
                    id: "bypass-sni".to_string(),
                    name: "Bypass SNI".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    hosts: vec!["bypass.example.com".to_string()],
                    action: MitmRuleAction::Bypass,
                    url_rules: Vec::new(),
                    header_rewrites: Vec::new(),
                },
                MitmRule {
                    id: "decrypt-all".to_string(),
                    name: "All".to_string(),
                    enabled: true,
                    apps: Vec::new(),
                    hosts: vec!["*".to_string()],
                    action: MitmRuleAction::Decrypt,
                    url_rules: Vec::new(),
                    header_rewrites: Vec::new(),
                },
            ],
            ..MitmConfig::default()
        },
        "tok".to_string(),
        vec![origin_cert_der.clone()],
    );
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(mitm_runtime),
    )
    .await
    .expect("start proxy");

    let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut hdr = [0u8; 64];
    let n = tcp.read(&mut hdr).await.unwrap();
    assert!(
        std::str::from_utf8(&hdr[..n])
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );

    // Client trusts ONLY the origin cert (NOT the MITM CA!). If MITM fails to bypass on SNI,
    // the TLS handshake will fail certificate verification.
    let mut origin_only_roots = RootCertStore::empty();
    origin_only_roots
        .add(CertificateDer::from(origin_cert_der))
        .unwrap();
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(origin_only_roots)
        .with_no_client_auth();
    let mut tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(
            ServerName::try_from("bypass.example.com".to_string()).unwrap(),
            tcp,
        )
        .await
        .expect("SNI bypass must pass through origin cert untouched");
    tls.write_all(b"BYPASS-OK").await.unwrap();
    let mut reply = [0u8; 32];
    let rn = tls.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..rn], b"RAW-ORIGIN");

    origin_task.await.unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn websocket_upgrade_tracks_frames_while_open_and_closes_silent_upstream_on_shutdown() {
    use proxytap_traffic::{TrafficConfig, TrafficHub};

    let tmp = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
    let mitm_runtime = MitmRuntime::new(mitm_ca, MitmConfig::default(), "tok".to_string());

    for record_enabled in [true, false] {
        let hub = TrafficHub::new(TrafficConfig::default());
        hub.set_recording(record_enabled);

        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = ws_listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let mut total = 0usize;
            while total < req.len() {
                let n = sock.read(&mut req[total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
                if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let resp = concat!(
                "HTTP/1.1 101 Switching Protocols\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
                "\r\n",
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            // Send an unmasked server WebSocket Text frame carrying "hi":
            // FIN=1 opcode=1 (0x81), len=2 (0x02), "hi".
            sock.write_all(&[0x81, 0x02, b'h', b'i']).await.unwrap();
            let _ = sock.flush().await;
            // Stay silent and wait for proxy shutdown to close the upstream socket.
            let mut drain = [0u8; 64];
            loop {
                match sock.read(&mut drain).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = eof_tx.send(());
        });

        let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
            "127.0.0.1",
            0,
            &crate::shadowsocks::EndpointConfig {
                host: "127.0.0.1".to_string(),
                port: 1,
                cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
                password: "test-password".to_string(),
            },
            CancellationToken::new(),
            Some(Arc::clone(&mitm_runtime)),
            hub.reporter(),
        )
        .await
        .expect("start proxy");

        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            ws_addr.port(),
            ws_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        // Read 101 response + the 4-byte WebSocket text frame "hi".
        let mut got = Vec::new();
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let n = client.read(&mut buf).await.unwrap();
                assert!(n > 0, "client unexpectedly hit EOF before WS frame");
                got.extend_from_slice(&buf[..n]);
                if let Some(hdr_end) = got.windows(4).position(|w| w == b"\r\n\r\n")
                    && got.len() >= hdr_end + 4 + 4
                {
                    break;
                }
            }
        })
        .await
        .expect("client must receive 101 + WS frame");

        let hdr_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(
            std::str::from_utf8(&got[..hdr_end])
                .unwrap()
                .starts_with("HTTP/1.1 101")
        );
        assert_eq!(&got[hdr_end + 4..hdr_end + 8], &[0x81, 0x02, b'h', b'i']);

        if record_enabled {
            // F02: While WS is still open, connection and exchange MUST remain active and
            // capture the inbound "hi" frame.
            let mut found_frame = false;
            for _ in 0..30 {
                let snap = hub.snapshot();
                if snap.active_tcp_connections == 1
                    && let Some(ex_sum) = snap.http_exchanges.first()
                    && ex_sum.active
                    && let Some(ex) = hub.http_exchange(ex_sum.id)
                    && ex
                        .ws_frames
                        .iter()
                        .any(|f| f.payload_text.as_deref() == Some("hi"))
                {
                    found_frame = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                found_frame,
                "active WebSocket must stay open and record post-101 frames (snap={:?})",
                hub.snapshot()
            );
        }

        // F01: Shutting down the proxy MUST abort the upgraded WS bridge immediately and close
        // the silent upstream socket (both with recording ON and recording OFF).
        proxy.shutdown().await;
        tokio::time::timeout(Duration::from_millis(500), eof_rx)
            .await
            .expect("silent WebSocket upstream must receive EOF promptly on proxy shutdown")
            .expect("eof channel");
        let _ = upstream_task.await;
        drop(client);
    }
}

#[tokio::test]
async fn direct_http_mid_body_pause_prevents_stitched_body_and_marks_incomplete() {
    use proxytap_traffic::{TrafficConfig, TrafficHub};

    let tmp = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
    let mitm_runtime = MitmRuntime::new(mitm_ca, MitmConfig::default(), "tok".to_string());
    let hub = TrafficHub::new(TrafficConfig::default());
    hub.set_recording(true);

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let (send_bb_tx, send_bb_rx) = tokio::sync::oneshot::channel::<()>();
    let (bb_sent_tx, bb_sent_rx) = tokio::sync::oneshot::channel::<()>();
    let (send_cc_tx, send_cc_rx) = tokio::sync::oneshot::channel::<()>();

    let origin_task = tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let mut req = [0u8; 1024];
        let _ = sock.read(&mut req).await.unwrap();
        sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\naa\r\n",
            )
            .await
            .unwrap();
        let _ = sock.flush().await;
        let _ = send_bb_rx.await;
        sock.write_all(b"2\r\nbb\r\n").await.unwrap();
        let _ = sock.flush().await;
        let _ = bb_sent_tx.send(());
        let _ = send_cc_rx.await;
        sock.write_all(b"2\r\ncc\r\n0\r\n\r\n").await.unwrap();
        let _ = sock.flush().await;
        let _ = sock.shutdown().await;
    });

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(mitm_runtime),
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let req = format!(
        "GET http://127.0.0.1:{}/stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();

    // Wait until the client receives chunk "aa" and TrafficHub has recorded it.
    let mut wire = Vec::new();
    let mut buf = [0u8; 256];
    tokio::time::timeout(Duration::from_secs(3), async {
        while !wire.windows(2).any(|w| w == b"aa") {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0);
            wire.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("receive aa");

    // Pause recording, emit "bb", read it on client, then resume recording and emit "cc".
    hub.set_recording(false);
    let _ = send_bb_tx.send(());
    let _ = bb_sent_rx.await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !wire.windows(2).any(|w| w == b"bb") {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0);
            wire.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("receive bb");

    hub.set_recording(true);
    let _ = send_cc_tx.send(());
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut wire))
        .await
        .expect("receive cc + EOF")
        .unwrap();

    // Client wire stream must have received all three chunks untouched.
    let wire_str = String::from_utf8_lossy(&wire);
    assert!(wire_str.contains("aa") && wire_str.contains("bb") && wire_str.contains("cc"));

    // TrafficHub MUST NOT stitch "aacc"; it must retain only "aa" and mark incomplete/truncated.
    let mut finished_ex = None;
    for _ in 0..40 {
        let snap = hub.snapshot();
        if let Some(sum) = snap.http_exchanges.first()
            && !sum.active
        {
            finished_ex = hub.http_exchange(sum.id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ex = finished_ex.expect("recorded exchange must finish");
    assert_eq!(
        ex.response_body, b"aa",
        "mid-body pause must not stitch 'cc' after skipped 'bb'"
    );
    assert!(
        ex.incomplete,
        "mid-body pause must mark exchange incomplete"
    );
    assert!(
        ex.response_body_truncated,
        "mid-body pause must mark response_body_truncated"
    );

    let _ = origin_task.await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn plain_http_absolute_form_normalizes_conflicting_host_header() {
    let tmp = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(tmp.path().to_path_buf()));
    let mitm_runtime = MitmRuntime::new(mitm_ca, MitmConfig::default(), "tok".to_string());

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let (seen_host_tx, seen_host_rx) = tokio::sync::oneshot::channel::<String>();

    let origin_task = tokio::spawn(async move {
        let (mut sock, _) = origin_listener.accept().await.unwrap();
        let mut req = vec![0u8; 2048];
        let n = sock.read(&mut req).await.unwrap();
        let req_text = String::from_utf8_lossy(&req[..n]).to_string();
        let host_line = req_text
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("host:"))
            .unwrap_or("")
            .to_string();
        let _ = seen_host_tx.send(host_line);
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(mitm_runtime),
    )
    .await
    .expect("start proxy");

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let req = format!(
        "GET http://127.0.0.1:{}/norm HTTP/1.1\r\nHost: wrong.example\r\nConnection: close\r\n\r\n",
        origin_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
        .await
        .expect("response")
        .unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("200 OK"));

    let seen_host = seen_host_rx.await.unwrap();
    assert_eq!(
        seen_host.to_ascii_lowercase(),
        format!("host: 127.0.0.1:{}", origin_addr.port()),
        "absolute-form URI authority must override conflicting Host header"
    );

    let _ = origin_task.await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn connect_blocks_oversized_non_utf8_and_unspecified_self_loops() {
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        None,
    )
    .await
    .expect("start proxy");
    let port = proxy.local_addr().port();

    // 1. Oversized (>8 KiB) CONNECT to self must return 431, NEVER fall back to conn_handler.
    {
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let padding = "x".repeat(9000);
        let req = format!(
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: {padding}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        resp.truncate(n);
        assert!(
            String::from_utf8_lossy(&resp).contains("431"),
            "oversized CONNECT must return 431, got: {}",
            String::from_utf8_lossy(&resp)
        );
    }

    // 2. Non-UTF-8 unrelated header on CONNECT to self must still parse and return 403.
    {
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let mut req = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nX-Raw: ").into_bytes();
        req.extend_from_slice(&[0xff, 0xfe]);
        req.extend_from_slice(b"\r\n\r\n");
        client.write_all(&req).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&resp).contains("403"),
            "non-UTF-8 CONNECT to self must return 403, got: {}",
            String::from_utf8_lossy(&resp)
        );
    }

    // 3. 0.0.0.0 / [::] / [::ffff:127.0.0.1] self-loop targets must return 403.
    for authority in [
        format!("0.0.0.0:{port}"),
        format!("[::]:{port}"),
        format!("[::ffff:127.0.0.1]:{port}"),
    ] {
        let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&resp).contains("403"),
            "CONNECT {authority} must return 403, got: {}",
            String::from_utf8_lossy(&resp)
        );
    }

    let local_addr = proxy.local_addr();
    assert!(is_self_proxy_socket(
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port),
        local_addr
    ));
    assert!(is_self_proxy_socket(
        SocketAddr::new(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()), port),
        local_addr
    ));

    // Wildcard listener (`0.0.0.0:port`) must also block dialing back to local LAN interface IPs.
    let lan_ip: IpAddr = "192.168.1.42".parse().unwrap();
    let wildcard_listen = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port);
    assert!(is_self_proxy_socket_with_ifaces(
        SocketAddr::new(lan_ip, port),
        wildcard_listen,
        &[lan_ip]
    ));
    assert!(!is_self_proxy_socket_with_ifaces(
        SocketAddr::new(lan_ip, port + 1),
        wildcard_listen,
        &[lan_ip]
    ));
    // Specific LAN listener must block dialing itself on the same port.
    assert!(is_self_proxy_socket(
        SocketAddr::new(lan_ip, port),
        SocketAddr::new(lan_ip, port)
    ));

    proxy.shutdown().await;
}

#[tokio::test]
async fn read_tls_client_hello_reassembles_multi_record_sni_losslessly() {
    // Build a valid TLS ClientHello with SNI "bypass.example.com" and split across 3 records.
    let sni = b"bypass.example.com";
    let mut exts = Vec::new();
    let entry_len = 1 + 2 + sni.len();
    let list_len = entry_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(list_len as u16).to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni);

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0x42; 32]);
    ch.push(0);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&0x1301u16.to_be_bytes());
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01);
    let len = ch.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&ch);

    let mut wire = Vec::new();
    for chunk in [&hs[..3], &hs[3..38], &hs[38..]] {
        wire.extend_from_slice(&[0x16, 0x03, 0x01]);
        wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        wire.extend_from_slice(chunk);
    }
    // Trailing bytes after ClientHello must NOT be consumed.
    let mut stream_data = wire.clone();
    stream_data.extend_from_slice(b"NEXT");

    let mut cursor = std::io::Cursor::new(stream_data);
    let captured = read_tls_client_hello_record(&mut cursor).await.unwrap();
    assert_eq!(captured, wire, "must preserve exact raw records for replay");
    assert_eq!(cursor.position() as usize, wire.len());
    let parsed = parse_tls_client_hello(&captured).expect("multi-record ClientHello SNI");
    assert_eq!(parsed.sni.as_deref(), Some("bypass.example.com"));
}

#[tokio::test]
async fn keepalive_cross_target_plain_http_records_exact_per_upstream_endpoints() {
    let origin_v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_v4 = origin_v4.local_addr().unwrap().port();
    let origin_v6 = TcpListener::bind("[::1]:0").await.unwrap();
    let port_v6 = origin_v6.local_addr().unwrap().port();

    let t_v4 = tokio::spawn(async move {
        let (mut sock, _) = origin_v4.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    });
    let t_v6 = tokio::spawn(async move {
        let (mut sock, _) = origin_v6.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        let _ = sock
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    });

    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        None,
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    // Send TWO requests to TWO different (IP, port) origins over ONE HTTP/1.1 keep-alive socket.
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let req1 = format!(
        "GET http://127.0.0.1:{port_v4}/one HTTP/1.1\r\nHost: 127.0.0.1:{port_v4}\r\nConnection: keep-alive\r\n\r\n"
    );
    client.write_all(req1.as_bytes()).await.unwrap();
    let mut r1 = vec![0u8; 512];
    let n1 = tokio::time::timeout(Duration::from_secs(3), client.read(&mut r1))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&r1[..n1]).contains("204 No Content"));

    let req2 = format!(
        "GET http://[::1]:{port_v6}/two HTTP/1.1\r\nHost: [::1]:{port_v6}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(req2.as_bytes()).await.unwrap();
    let mut r2 = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut r2))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&r2).contains("204 No Content"));

    let _ = tokio::join!(t_v4, t_v6);

    let mut ok = false;
    for _ in 0..40 {
        let snap = hub.snapshot();
        if snap.tcp_groups.len() == 2 && snap.http_exchanges.len() == 2 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let snap = hub.snapshot();
    assert!(
        ok,
        "expected 2 distinct TCP groups & 2 HTTP exchanges, got {snap:?}"
    );
    let endpoints: Vec<(String, u16)> = snap
        .tcp_groups
        .iter()
        .map(|g| (g.group_addr.clone(), g.dest_port))
        .collect();
    assert!(
        endpoints.contains(&("127.0.0.1".to_string(), port_v4)),
        "missing real IPv4 endpoint in {endpoints:?}"
    );
    assert!(
        endpoints.contains(&("::1".to_string(), port_v6)),
        "missing real IPv6 endpoint in {endpoints:?}"
    );
    assert!(
        !endpoints.contains(&("::1".to_string(), port_v4)),
        "must never synthesize phantom (::1, port_v4) endpoint: {endpoints:?}"
    );

    proxy.shutdown().await;
}

#[tokio::test]
async fn plain_http_absolute_form_strips_userinfo_from_upstream_host_header() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();

    let captured_req = Arc::new(Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_req);
    let origin_task = tokio::spawn(async move {
        let (mut sock, _) = origin.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = sock.read(&mut buf).await.unwrap();
        *captured_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    });

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        None,
        TrafficReporter::noop(),
    )
    .await
    .expect("start proxy");

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let raw_req = format!(
        "GET http://secret_user:secret_pass@127.0.0.1:{origin_port}/check HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(raw_req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    let _ = origin_task.await;
    assert!(String::from_utf8_lossy(&resp).contains("200 OK"));

    let upstream_req = captured_req.lock().unwrap().clone();
    assert!(
        !upstream_req.contains("secret_user") && !upstream_req.contains("secret_pass"),
        "userinfo must NEVER leak into upstream Host header: {upstream_req}"
    );
    assert!(
        upstream_req
            .to_ascii_lowercase()
            .contains(&format!("host: 127.0.0.1:{origin_port}\r\n")),
        "upstream Host must be clean host:port: {upstream_req}"
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn mitm_https_websocket_upgrade_relays_frames_and_records_websocket_kind() {
    use tokio_rustls::TlsAcceptor;

    // 1. Set up upstream TLS WebSocket server speaking HTTP/1.1 + 101 Switching Protocols.
    let origin_ca = rcgen::generate_simple_self_signed(vec!["ws.test.local".to_string()])
        .expect("generate origin cert");
    let origin_cert_der = origin_ca.cert.der().as_ref().to_vec();
    let origin_key_der = origin_ca.signing_key.serialize_der();

    let provider = Arc::new(ring::default_provider());
    let signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::try_from(origin_key_der).unwrap())
        .unwrap();
    let certified = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(origin_cert_der.clone())],
        signing_key,
    ));
    let mut origin_tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(certified)));
    origin_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        let (tcp, _) = origin.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 1024];
        while find_header_end(&req_buf).is_none() {
            let n = tls.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let req_text = String::from_utf8_lossy(&req_buf);
        assert!(
            req_text.to_ascii_lowercase().contains("upgrade: websocket"),
            "upstream must receive Upgrade: websocket: {req_text}"
        );
        tls.write_all(
            concat!(
                "HTTP/1.1 101 Switching Protocols\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
                "\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        // Send unmasked server WebSocket Text frame "ok" (0x81, 0x02, 'o', 'k').
        tls.write_all(&[0x81, 0x02, b'o', b'k']).await.unwrap();
        tls.flush().await.unwrap();
        // Wait for client's masked Text frame "yo" (8 bytes: 0x81 0x82 + 4-byte mask + 2 payload).
        let mut c_frame = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut c_frame))
            .await
            .expect("upstream must receive client WS frame")
            .unwrap();
        assert_eq!(n, 8);
        let _ = tls.shutdown().await;
    });

    // 2. Start local ProxyTap MITM proxy trusting `origin_cert_der` upstream.
    let ca_dir = tempfile::tempdir().unwrap();
    let ca_mgr = Arc::new(MitmCaManager::new(ca_dir.path().to_path_buf()));
    let ca_info = ca_mgr.ensure_ca().unwrap();
    let mitm_cfg = MitmConfig {
        enabled: true,
        ..MitmConfig::default()
    };
    let mitm_rt = MitmRuntime::with_extra_upstream_roots(
        Arc::clone(&ca_mgr),
        mitm_cfg,
        "tok".to_string(),
        vec![origin_cert_der.to_vec()],
    );

    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(mitm_rt),
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    // 3. Connect client via CONNECT 127.0.0.1:origin_port, TLS SNI = ws.test.local, ALPN http/1.1.
    let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    );
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    let mut connect_resp = [0u8; 256];
    let cn = tcp.read(&mut connect_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&connect_resp[..cn]).contains("200"));

    let mut client_roots = RootCertStore::empty();
    let ca_pem = std::fs::read(&ca_info.cert_path).unwrap();
    let ca_der = rustls_pki_types::pem::PemObject::from_pem_slice(&ca_pem).unwrap();
    client_roots.add(ca_der).unwrap();
    let mut client_tls_cfg =
        ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(client_roots)
            .with_no_client_auth();
    client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls_cfg));
    let mut tls_client = connector
        .connect(
            ServerName::try_from("ws.test.local".to_string()).unwrap(),
            tcp,
        )
        .await
        .expect("client TLS handshake with MITM cert");

    tls_client
        .write_all(
            concat!(
                "GET /ws HTTP/1.1\r\n",
                "Host: ws.test.local\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                "Sec-WebSocket-Version: 13\r\n",
                "\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    tls_client.flush().await.unwrap();

    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 512];
    let mut got_ws_payload = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let n = tokio::time::timeout(Duration::from_secs(2), tls_client.read(&mut tmp))
            .await
            .expect("client must receive 101 + WS frame")
            .unwrap();
        if n == 0 {
            break;
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&resp_buf)
            && resp_buf[end..].starts_with(&[0x81, 0x02, b'o', b'k'])
        {
            got_ws_payload = true;
            break;
        }
    }
    assert!(
        got_ws_payload,
        "client must receive 101 + server WS frame through HTTPS MITM (buf={:?})",
        String::from_utf8_lossy(&resp_buf)
    );

    // Send masked client Text frame "yo" (mask=[1,2,3,4], 'y'^1=0x78, 'o'^2=0x6d).
    tls_client
        .write_all(&[0x81, 0x82, 1, 2, 3, 4, b'y' ^ 1, b'o' ^ 2])
        .await
        .unwrap();
    tls_client.flush().await.unwrap();
    let _ = origin_task.await;
    let _ = tls_client.shutdown().await;

    let mut saw_ws = false;
    for _ in 0..40 {
        let snap = hub.snapshot();
        if let Some(ex) = snap
            .http_exchanges
            .iter()
            .find(|e| e.kind == proxytap_traffic::HttpKind::WebSocket)
            && let Some(detail) = hub.http_exchange(ex.id)
            && detail.ws_frames.len() >= 2
        {
            saw_ws = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        saw_ws,
        "HTTPS MITM WebSocket must appear in HTTP view with HttpKind::WebSocket and frames (snap={:?})",
        hub.snapshot().http_exchanges
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn mitm_downstream_tls_cert_rejection_is_recorded_in_tcp_and_http_views() {
    use rustls::crypto::ring;
    use rustls::server::ServerConfig;
    use tokio_rustls::TlsAcceptor;

    // 1. Origin TLS server for `reject.test.local`.
    let origin_cert = rcgen::generate_simple_self_signed(vec![
        "reject.test.local".to_string(),
        "127.0.0.1".to_string(),
    ])
    .unwrap();
    let origin_cert_der = origin_cert.cert.der().clone();
    let origin_key_der =
        rustls_pki_types::PrivateKeyDer::try_from(origin_cert.signing_key.serialize_der()).unwrap();
    let mut origin_tls_cfg =
        ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![origin_cert_der.clone()], origin_key_der)
            .unwrap();
    origin_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls_cfg));
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        let (sock, _) = origin_listener.accept().await.unwrap();
        let _ = origin_acceptor.accept(sock).await;
    });

    // 2. Local ProxyTap MITM proxy trusting `origin_cert_der` upstream.
    let ca_dir = tempfile::tempdir().unwrap();
    let ca_mgr = Arc::new(MitmCaManager::new(ca_dir.path().to_path_buf()));
    let _ca_info = ca_mgr.ensure_ca().unwrap();
    let mitm_cfg = MitmConfig {
        enabled: true,
        ..MitmConfig::default()
    };
    let mitm_rt = MitmRuntime::with_extra_upstream_roots(
        Arc::clone(&ca_mgr),
        mitm_cfg,
        "tok".to_string(),
        vec![origin_cert_der.to_vec()],
    );

    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(mitm_rt),
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    // 3. Client connects WITHOUT trusting ProxyTap's Root CA (empty root store -> rejects cert).
    let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
    );
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    let mut connect_resp = [0u8; 256];
    let cn = tcp.read(&mut connect_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&connect_resp[..cn]).starts_with("HTTP/1.1 200"));

    let empty_roots = rustls::RootCertStore::empty();
    let mut client_tls_cfg =
        ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(empty_roots)
            .with_no_client_auth();
    client_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls_cfg));
    let handshake_err = connector
        .connect(
            ServerName::try_from("reject.test.local".to_string()).unwrap(),
            tcp,
        )
        .await
        .expect_err("untrusted MITM CA must fail client TLS handshake");
    let _ = handshake_err;
    let _ = origin_task.await;

    // 4. Verify BOTH TCP view (group error_count + conn.error) AND HTTP view (failed `TLS`
    // exchange with `has_error() == true` and non-empty `error`) record the rejection!
    let mut recorded_both = false;
    for _ in 0..50 {
        let snap = hub.snapshot();
        let tcp_has_err = snap.tcp_groups.iter().any(|g| {
            g.error_count >= 1
                && g.connections.iter().any(|c| {
                    c.error
                        .as_deref()
                        .is_some_and(|e| e.contains("downstream TLS handshake failed"))
                })
        });
        let http_has_err = snap.http_exchanges.iter().any(|e| {
            e.method == "TLS"
                && e.host == "reject.test.local"
                && e.has_error()
                && e.error
                    .as_deref()
                    .is_some_and(|m| m.contains("downstream TLS handshake failed"))
        });
        if tcp_has_err && http_has_err {
            recorded_both = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let final_snap = hub.snapshot();
    assert!(
        recorded_both,
        "downstream TLS cert rejection must be visible in BOTH TCP and HTTP views (tcp={:?}, http={:?})",
        final_snap.tcp_groups, final_snap.http_exchanges
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn non_connect_https_absolute_uri_is_rejected_without_dialing_upstream() {
    use std::sync::atomic::AtomicUsize;

    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_port = probe_listener.local_addr().unwrap().port();
    let dial_count = Arc::new(AtomicUsize::new(0));
    let dial_srv = Arc::clone(&dial_count);
    let probe_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = probe_listener.accept().await {
            dial_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await;
        }
    });

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        None,
        TrafficReporter::noop(),
    )
    .await
    .expect("start proxy");

    // 1. Absolute-form `https://` over plain HTTP proxy MUST be rejected before any dial!
    let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let req = format!(
        "GET https://127.0.0.1:{probe_port}/secret HTTP/1.1\r\nHost: 127.0.0.1:{probe_port}\r\nAuthorization: Bearer topsecret\r\nConnection: close\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tcp.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 501"),
        "expected 501 Not Implemented for non-CONNECT https://, got: {resp_str}"
    );
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "non-CONNECT https:// must NEVER open a TCP connection to upstream"
    );

    // 2. Normal `http://` absolute-form still works cleanly.
    let mut tcp2 = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let req2 = format!(
        "GET http://127.0.0.1:{probe_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{probe_port}\r\nConnection: close\r\n\r\n"
    );
    tcp2.write_all(req2.as_bytes()).await.unwrap();
    let mut resp2 = Vec::new();
    tcp2.read_to_end(&mut resp2).await.unwrap();
    assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200"));
    assert_eq!(dial_count.load(Ordering::SeqCst), 1);

    let _ = probe_task.await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn platform_upstream_verifier_rejects_untrusted_self_signed_and_accepts_extra_root() {
    let dir = tempfile::tempdir().unwrap();
    let ca_mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = ca_mgr.ensure_ca().expect("ensure MITM CA");
    let mitm_ca_der = {
        use rustls_pki_types::pem::PemObject;
        let pem = std::fs::read(&ca_info.cert_path).unwrap();
        CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
    };

    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let origin_srv_cfg = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(origin_cert_der.clone())],
            PrivateKeyDer::try_from(origin_key_der).unwrap(),
        )
        .unwrap();
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_srv_cfg));
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((tcp, _)) = origin_listener.accept().await {
                let acc = origin_acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        let svc = service_fn(|_req: Request<Incoming>| async move {
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from("verified-upstream"),
                            )))
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    }
                });
            }
        }
    });

    let mitm_cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "r1".to_string(),
            name: "All".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["*".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: Vec::new(),
        }],
        ..MitmConfig::default()
    };

    // 1. Default platform verifier (`MitmRuntime::new`) MUST reject untrusted self-signed origin.
    let default_rt = MitmRuntime::new(Arc::clone(&ca_mgr), mitm_cfg.clone(), "tok".to_string());
    let proxy_default = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(default_rt),
        TrafficReporter::noop(),
    )
    .await
    .expect("start proxy default");

    let mut tcp1 = TcpStream::connect(proxy_default.local_addr())
        .await
        .unwrap();
    tcp1.write_all(
        format!(
            "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf1 = [0u8; 64];
    let n1 = tcp1.read(&mut buf1).await.unwrap();
    assert!(String::from_utf8_lossy(&buf1[..n1]).starts_with("HTTP/1.1 200"));

    let mut client_roots = RootCertStore::empty();
    client_roots.add(mitm_ca_der.clone()).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    assert!(
        connector
            .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp1)
            .await
            .is_err(),
        "platform verifier must reject untrusted self-signed upstream certificate"
    );
    proxy_default.shutdown().await;

    // 2. With explicit extra root anchor, platform verifier accepts the same upstream cert.
    let extra_rt = MitmRuntime::with_extra_upstream_roots(
        ca_mgr,
        mitm_cfg,
        "tok".to_string(),
        vec![origin_cert_der],
    );
    let proxy_extra = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(extra_rt),
        TrafficReporter::noop(),
    )
    .await
    .expect("start proxy extra");

    let mut tcp2 = TcpStream::connect(proxy_extra.local_addr()).await.unwrap();
    tcp2.write_all(
        format!(
            "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf2 = [0u8; 64];
    let n2 = tcp2.read(&mut buf2).await.unwrap();
    assert!(String::from_utf8_lossy(&buf2[..n2]).starts_with("HTTP/1.1 200"));
    let mut tls2 = connector
        .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp2)
        .await
        .expect("explicit extra root must verify upstream");
    tls2.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out2 = Vec::new();
    tls2.read_to_end(&mut out2).await.unwrap();
    assert!(String::from_utf8_lossy(&out2).contains("verified-upstream"));

    proxy_extra.shutdown().await;
    let _ = origin_task.await;
}

#[tokio::test]
async fn transparent_direct_dials_original_remote_ip_while_preserving_logical_host() {
    use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

    let dir = tempfile::tempdir().unwrap();
    let ca_mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = ca_mgr.ensure_ca().expect("ensure MITM CA");
    let mitm_ca_der = {
        use rustls_pki_types::pem::PemObject;
        let pem = std::fs::read(&ca_info.cert_path).unwrap();
        CertificateDer::from_pem_slice(&pem).unwrap().into_owned()
    };

    // Origin server on 127.0.0.1 whose cert is valid ONLY for the unresolvable logical
    // hostname `split-dns.proxytap.invalid`. If ProxyTap tried to re-resolve that hostname
    // via DNS instead of dialing `X-ProxyTap-Remote-IP: 127.0.0.1`, connecting would fail!
    let origin_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut origin_params = CertificateParams::default();
    origin_params.subject_alt_names = vec![SanType::DnsName(
        "split-dns.proxytap.invalid".try_into().unwrap(),
    )];
    let origin_cert = origin_params.self_signed(&origin_key).unwrap();
    let origin_cert_der = origin_cert.der().as_ref().to_vec();
    let origin_key_der = origin_key.serialize_der();

    let origin_srv_cfg = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(origin_cert_der.clone())],
            PrivateKeyDer::try_from(origin_key_der).unwrap(),
        )
        .unwrap();
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_srv_cfg));
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    let origin_task = tokio::spawn(async move {
        let (tcp, _) = origin_listener.accept().await.unwrap();
        let tls = origin_acceptor.accept(tcp).await.unwrap();
        let svc = service_fn(|req: Request<Incoming>| async move {
            let host = req
                .headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let injected = req
                .headers()
                .get("x-direct-test")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = format!("host={host};injected={injected}");
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(body))))
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(tls), svc)
            .await;
    });

    let mitm_cfg = MitmConfig {
        enabled: true,
        rules: vec![MitmRule {
            id: "split-dns".to_string(),
            name: "SplitDNS".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec!["split-dns.proxytap.invalid".to_string()],
            action: MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: vec![HeaderRewriteAction {
                id: "h1".to_string(),
                enabled: true,
                target: HeaderRewriteTarget::Request,
                op: HeaderRewriteOp::Set,
                name: "x-direct-test".to_string(),
                value: "pinned-ip".to_string(),
            }],
        }],
        ..MitmConfig::default()
    };
    let mitm_rt = MitmRuntime::with_extra_upstream_roots(
        ca_mgr,
        mitm_cfg,
        "secret-tp-token".to_string(),
        vec![origin_cert_der],
    );
    let hub = proxytap_traffic::TrafficHub::new(proxytap_traffic::TrafficConfig::default());
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(mitm_rt),
        hub.reporter(),
    )
    .await
    .expect("start proxy");

    let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let connect = format!(
        "CONNECT split-dns.proxytap.invalid:{origin_port} HTTP/1.1\r\n\
             Host: split-dns.proxytap.invalid:{origin_port}\r\n\
             X-ProxyTap-Token: secret-tp-token\r\n\
             X-ProxyTap-Route: direct\r\n\
             X-ProxyTap-Remote-IP: 127.0.0.1\r\n\r\n"
    );
    tcp.write_all(connect.as_bytes()).await.unwrap();
    let mut resp_buf = [0u8; 128];
    let n = tcp.read(&mut resp_buf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&resp_buf[..n]).starts_with("HTTP/1.1 200"),
        "authenticated transparent direct CONNECT must succeed by dialing remote_ip: {}",
        String::from_utf8_lossy(&resp_buf[..n])
    );

    let mut client_roots = RootCertStore::empty();
    client_roots.add(mitm_ca_der).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(client_roots)
        .with_no_client_auth();
    let mut tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(
            ServerName::try_from("split-dns.proxytap.invalid".to_string()).unwrap(),
            tcp,
        )
        .await
        .expect("TLS handshake with exact logical SNI");
    tls.write_all(
        b"GET /direct-ip HTTP/1.1\r\nHost: split-dns.proxytap.invalid\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut body = Vec::new();
    tls.read_to_end(&mut body).await.unwrap();
    let body_str = String::from_utf8_lossy(&body);
    assert!(
        body_str.contains("host=split-dns.proxytap.invalid;injected=pinned-ip"),
        "got: {body_str}"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    let snap = hub.snapshot();
    assert!(
        snap.tcp_groups.iter().any(|g| {
            g.connections.iter().any(|c| {
                c.dest_host == "split-dns.proxytap.invalid"
                    && c.dest_ip.as_deref() == Some("127.0.0.1")
            })
        }),
        "telemetry must record logical host + original remote IP: {:?}",
        snap.tcp_groups
    );

    let _ = origin_task.await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn ip_connect_with_domain_only_https_block_peeks_sni_and_drops_without_upstream_tls() {
    use proxytap_mitm::{UrlRewriteRule, UrlRuleAction, UrlScheme};

    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let _ = mitm_ca.ensure_ca().expect("ensure MITM CA");

    // Origin listener counts whether any upstream TLS bytes arrive from proxy (MUST be 0!).
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let upstream_received_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let up_bytes = Arc::clone(&upstream_received_bytes);
    let origin_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = origin_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = tcp.read(&mut buf).await {
                up_bytes.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });

    // ONLY a single domain-based HTTPS Block rule (NO catch-all `*` Decrypt card!).
    let mitm_runtime = MitmRuntime::new(
        mitm_ca,
        MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "blk-only".to_string(),
                name: "Block Ads Domain Only".to_string(),
                enabled: true,
                action: MitmRuleAction::Decrypt,
                url_rules: vec![UrlRewriteRule {
                    id: "u1".to_string(),
                    enabled: true,
                    scheme: UrlScheme::Https,
                    host: "ads.blocked.example".to_string(),
                    path: "*".to_string(),
                    action: UrlRuleAction::Block,
                    stop_after_match: false,
                    header_rewrites: Vec::new(),
                    json_rewrites: Vec::new(),
                }],
                ..Default::default()
            }],
            rules_initialized: true,
        },
        "tok".to_string(),
    );

    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
        Some(mitm_runtime),
    )
    .await
    .expect("start proxy");

    // Client connects by literal IP `127.0.0.1`, then sends TLS ClientHello with SNI `ads.blocked.example`.
    let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut connect_resp = [0u8; 64];
    let n = tcp.read(&mut connect_resp).await.unwrap();
    assert!(
        String::from_utf8_lossy(&connect_resp[..n]).starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established before SNI peek"
    );

    let provider = Arc::new(ring::default_provider());
    let roots = rustls::RootCertStore::empty();
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let sni: rustls::pki_types::ServerName<'static> =
        "ads.blocked.example".to_string().try_into().unwrap();
    let tls_res = connector.connect(sni, tcp).await;
    assert!(
        tls_res.is_err(),
        "IP CONNECT with blocked domain SNI must drop before TLS completes"
    );

    let _ = tokio::time::timeout(Duration::from_secs(2), origin_task).await;
    assert_eq!(
        upstream_received_bytes.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "blocked SNI must never forward ClientHello bytes to upstream"
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn whole_host_block_inspects_real_h1_h2_and_plain_http_locally_with_zero_upstream_dials() {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use proxytap_mitm::{UrlRewriteRule, UrlRuleAction, UrlScheme};
    use proxytap_traffic::{TrafficConfig, TrafficHub};
    use rustls_pki_types::pem::PemObject;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let mitm_ca = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let ca_info = mitm_ca.ensure_ca().expect("ensure MITM CA");
    let ca_pem = std::fs::read(&ca_info.cert_path).unwrap();
    let ca_der = CertificateDer::from_pem_slice(&ca_pem)
        .unwrap()
        .into_owned();

    // Probe listener acts as the configured upstream Shadowsocks endpoint: any accidental
    // upstream dial immediately increments `upstream_dials` (MUST remain 0 throughout!).
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_port = probe_listener.local_addr().unwrap().port();
    let upstream_dials = Arc::new(AtomicUsize::new(0));
    let dials_bg = Arc::clone(&upstream_dials);
    let probe_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = probe_listener.accept().await {
            dials_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mitm_runtime = MitmRuntime::new(
        mitm_ca,
        MitmConfig {
            enabled: true,
            rules: vec![MitmRule {
                id: "blk-sec".to_string(),
                name: "Block Security".to_string(),
                enabled: true,
                action: MitmRuleAction::Decrypt,
                url_rules: vec![
                    UrlRewriteRule {
                        id: "u-https".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Any,
                        host: "blocked-sec.test".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Block,
                        stop_after_match: false,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    },
                    UrlRewriteRule {
                        id: "u-http".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Http,
                        host: "blocked-plain.test".to_string(),
                        path: "*".to_string(),
                        action: UrlRuleAction::Block,
                        stop_after_match: false,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    },
                ],
                ..Default::default()
            }],
            rules_initialized: true,
        },
        "tok".to_string(),
    );

    let hub = TrafficHub::new(TrafficConfig::default());
    let reporter = hub.reporter();
    let proxy = crate::shadowsocks::ShadowsocksHttpServer::start_with_mitm_and_traffic(
        "127.0.0.1",
        0,
        &crate::shadowsocks::EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: probe_port,
            cipher: crate::shadowsocks::ShadowsocksCipher::Aes128Gcm,
            password: "test-password".to_string(),
        },
        CancellationToken::new(),
        Some(mitm_runtime),
        reporter,
    )
    .await
    .expect("start proxy");

    let build_trusted_tls = |alpns: Vec<Vec<u8>>| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der.clone()).unwrap();
        let mut cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        cfg.alpn_protocols = alpns;
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    };

    // 1. Whole-host `*` HTTPS Block over HTTP/1.1: logs real POST + path + headers, 0 response bytes.
    {
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        tcp.write_all(
            b"CONNECT blocked-sec.test:443 HTTP/1.1\r\nHost: blocked-sec.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = [0u8; 64];
        let n = tcp.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));

        let sni: rustls::pki_types::ServerName<'static> =
            "blocked-sec.test".to_string().try_into().unwrap();
        let mut tls = build_trusted_tls(vec![b"http/1.1".to_vec()])
            .connect(sni, tcp)
            .await
            .expect("local downstream TLS handshake should succeed for trusted CA");
        tls.write_all(
            b"POST /api/report?k=1 HTTP/1.1\r\nHost: blocked-sec.test\r\nX-Lark-Client: v9\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out).await;
        assert!(
            out.is_empty(),
            "blocked H1 request must abort with 0 HTTP response bytes, got: {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    // 2. Whole-host `*` HTTPS Block over HTTP/2: logs multiplexed requests and resets both streams.
    {
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        tcp.write_all(
            b"CONNECT blocked-sec.test:443 HTTP/1.1\r\nHost: blocked-sec.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = [0u8; 64];
        let n = tcp.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));

        let sni: rustls::pki_types::ServerName<'static> =
            "blocked-sec.test".to_string().try_into().unwrap();
        let tls = build_trusted_tls(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .connect(sni, tcp)
            .await
            .expect("local downstream H2 TLS handshake should succeed");
        let (mut sender, h2_conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .unwrap();
        let h2_task = tokio::spawn(h2_conn);

        let r1 = hyper::Request::builder()
            .method("POST")
            .uri("https://blocked-sec.test/v2/alpha")
            .header("x-trace", "h2-a")
            .body(Full::new(Bytes::from("{}")))
            .unwrap();
        let r2 = hyper::Request::builder()
            .method("GET")
            .uri("https://blocked-sec.test/v2/beta?q=2")
            .header("x-trace", "h2-b")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (res1, res2) = tokio::join!(sender.send_request(r1), sender.send_request(r2));
        assert!(res1.is_err(), "blocked H2 stream 1 must reset");
        assert!(res2.is_err(), "blocked H2 stream 2 must reset");
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_secs(2), h2_task).await;
    }

    // 3. Pinned / untrusted client aborts TLS handshake -> graceful `CONNECT /` fallback.
    {
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        tcp.write_all(
            b"CONNECT blocked-sec.test:443 HTTP/1.1\r\nHost: blocked-sec.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = [0u8; 64];
        let _ = tcp.read(&mut resp).await.unwrap();

        let empty_cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
        let sni: rustls::pki_types::ServerName<'static> =
            "blocked-sec.test".to_string().try_into().unwrap();
        let res = tokio_rustls::TlsConnector::from(Arc::new(empty_cfg))
            .connect(sni, tcp)
            .await;
        assert!(res.is_err(), "untrusted CA client must fail TLS handshake");
    }

    // 3b. Idle speculative preconnect (trusted TLS handshake then clean close with 0 HTTP requests)
    // must NOT emit a synthetic `CONNECT /` noise row in the HTTP view.
    {
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        tcp.write_all(
            b"CONNECT blocked-sec.test:443 HTTP/1.1\r\nHost: blocked-sec.test:443\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = [0u8; 64];
        let n = tcp.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));

        let sni: rustls::pki_types::ServerName<'static> =
            "blocked-sec.test".to_string().try_into().unwrap();
        let mut tls = build_trusted_tls(vec![b"http/1.1".to_vec()])
            .connect(sni, tcp)
            .await
            .expect("idle preconnect TLS handshake should succeed");
        let _ = tls.shutdown().await;
    }

    // 4. Plaintext HTTP port-80 CONNECT Block -> logs real `GET /track?p=1` locally, 0 response bytes.
    {
        let mut tcp = TcpStream::connect(proxy.local_addr()).await.unwrap();
        tcp.write_all(
            b"CONNECT blocked-plain.test:80 HTTP/1.1\r\nHost: blocked-plain.test:80\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = [0u8; 64];
        let n = tcp.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));
        tcp.write_all(
            b"GET /track?p=1 HTTP/1.1\r\nHost: blocked-plain.test\r\nX-Tag: plain\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        let _ = tcp.read_to_end(&mut out).await;
        assert!(out.is_empty(), "blocked plain HTTP must drop with 0 bytes");
    }

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        upstream_dials.load(Ordering::SeqCst),
        0,
        "whole-host Block local inspection must NEVER dial upstream"
    );

    let snap = hub.snapshot();
    let blocked: Vec<_> = snap.http_exchanges.iter().filter(|e| e.blocked).collect();
    assert!(
        blocked.iter().any(|e| e.method == "POST"
            && e.path == "/api/report?k=1"
            && e.host == "blocked-sec.test"),
        "expected H1 POST /api/report?k=1 in blocked exchanges: {blocked:?}"
    );
    assert!(
        blocked
            .iter()
            .any(|e| e.method == "POST" && e.path == "/v2/alpha" && e.protocol == "HTTP/2"),
        "expected H2 POST /v2/alpha in blocked exchanges: {blocked:?}"
    );
    assert!(
        blocked
            .iter()
            .any(|e| e.method == "GET" && e.path == "/v2/beta?q=2" && e.protocol == "HTTP/2"),
        "expected H2 GET /v2/beta?q=2 in blocked exchanges: {blocked:?}"
    );
    let connect_fallbacks: Vec<_> = blocked
        .iter()
        .filter(|e| e.method == "CONNECT" && e.path == "/" && e.host == "blocked-sec.test")
        .collect();
    assert_eq!(
        connect_fallbacks.len(),
        1,
        "only the pinned TLS failure should fall back to CONNECT / (idle preconnect must not): {blocked:?}"
    );
    assert!(
        blocked
            .iter()
            .any(|e| e.method == "GET" && e.path == "/track?p=1" && e.host == "blocked-plain.test"),
        "expected plain HTTP GET /track?p=1 in blocked exchanges: {blocked:?}"
    );

    let h1_id = blocked
        .iter()
        .find(|e| e.path == "/api/report?k=1")
        .unwrap()
        .id;
    let h1_detail = hub.http_exchange(h1_id).unwrap();
    assert!(
        h1_detail
            .request_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-lark-client") && v == "v9"),
        "expected real request headers on blocked exchange: {:?}",
        h1_detail.request_headers
    );
    assert_eq!(
        h1_detail
            .rewrite
            .as_ref()
            .and_then(|r| r.matched_rule_name.as_deref()),
        Some("Block Security")
    );

    probe_task.abort();
    proxy.shutdown().await;
}
