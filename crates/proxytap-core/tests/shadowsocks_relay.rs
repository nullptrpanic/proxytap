use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use shadowsocks::ServerConfig as SsServerConfig;
use shadowsocks::config::{Mode, ServerAddr};
use shadowsocks::crypto::CipherKind;
use shadowsocks_service::server::ServerBuilder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use proxytap_core::{EndpointConfig, ShadowsocksCipher, ShadowsocksHttpServer};

async fn spawn_origin_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let body = format!("origin:{}", req.uri().path());
                            Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(body))))
                        }),
                    )
                    .await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_local_ss_server(
    kind: CipherKind,
    password: &str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let mut ss_cfg = SsServerConfig::new(ServerAddr::SocketAddr(addr), password, kind).unwrap();
    ss_cfg.set_mode(Mode::TcpOnly);
    let server = ServerBuilder::new(ss_cfg)
        .build()
        .await
        .expect("build local ss server");
    let handle = tokio::spawn(async move {
        let _ = server.run().await;
    });
    (addr, handle)
}

async fn verify_relay(cipher: ShadowsocksCipher, kind: CipherKind, password: &str) {
    let (origin_addr, origin_task) = spawn_origin_server().await;
    let (ss_addr, ss_task) = spawn_local_ss_server(kind, password).await;

    let endpoint = EndpointConfig {
        host: ss_addr.ip().to_string(),
        port: ss_addr.port(),
        cipher,
        password: password.to_string(),
    };
    let proxy = ShadowsocksHttpServer::start("127.0.0.1", 0, &endpoint)
        .await
        .expect("start http relay");
    let proxy_addr = proxy.local_addr();

    // 1. Plain HTTP GET through local HTTP proxy
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{proxy_addr}")).unwrap())
        .build()
        .unwrap();
    let body = client
        .get(format!("http://{origin_addr}/hello"))
        .send()
        .await
        .expect("plain http through proxy")
        .text()
        .await
        .unwrap();
    assert_eq!(body, "origin:/hello");

    // 2. Raw HTTP CONNECT tunnel through local HTTP proxy
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!("CONNECT {origin_addr} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    stream.write_all(connect_req.as_bytes()).await.unwrap();

    let mut hdr_buf = [0u8; 256];
    let n = stream.read(&mut hdr_buf).await.unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(
        hdr_str.starts_with("HTTP/1.1 200") || hdr_str.starts_with("HTTP/1.0 200"),
        "expected 200 Connection Established, got: {hdr_str}"
    );

    let inner_req =
        format!("GET /tunnel HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(inner_req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.ends_with("origin:/tunnel"),
        "unexpected tunneled response: {resp_str}"
    );

    // 3. Shutdown releases the listening socket cleanly
    proxy.shutdown().await;
    let rebound = TcpListener::bind(proxy_addr).await;
    assert!(rebound.is_ok(), "port should be free after shutdown");

    ss_task.abort();
    origin_task.abort();
}

#[tokio::test]
async fn relays_plain_http_and_connect_through_aead_and_2022_servers() {
    verify_relay(
        ShadowsocksCipher::Aes256Gcm,
        CipherKind::AES_256_GCM,
        "test-password-123",
    )
    .await;

    let key2022 = STANDARD.encode([0x42u8; 32]);
    verify_relay(
        ShadowsocksCipher::Aes256Gcm2022,
        CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        &key2022,
    )
    .await;
}

#[tokio::test]
async fn start_fails_when_port_is_already_bound() {
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = occupied.local_addr().unwrap().port();
    let endpoint = EndpointConfig {
        host: "127.0.0.1".to_string(),
        port: 8388,
        cipher: ShadowsocksCipher::Aes256Gcm,
        password: "secret".to_string(),
    };

    let err = ShadowsocksHttpServer::start("127.0.0.1", port, &endpoint).await;
    assert!(err.is_err(), "start must fail on occupied port");
    drop(occupied);
}

#[tokio::test]
async fn shutdown_terminates_active_connect_tunnels_while_listener_only_preserves_them() {
    use tokio::time::{Duration, timeout};
    use tokio_util::sync::CancellationToken;

    // Echo TCP origin server so we can verify live bidirectional CONNECT traffic.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let (ss_addr, ss_task) = spawn_local_ss_server(CipherKind::AES_256_GCM, "tunnel-secret").await;
    let endpoint = EndpointConfig {
        host: ss_addr.ip().to_string(),
        port: ss_addr.port(),
        cipher: ShadowsocksCipher::Aes256Gcm,
        password: "tunnel-secret".to_string(),
    };

    let session_cancel = CancellationToken::new();
    let proxy = ShadowsocksHttpServer::start_with_conn_cancel(
        "127.0.0.1",
        0,
        &endpoint,
        session_cancel.clone(),
    )
    .await
    .expect("start http relay");
    let proxy_addr = proxy.local_addr();

    // Establish an active CONNECT tunnel and verify echo works.
    let mut tunnel = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
    tunnel.write_all(connect_req.as_bytes()).await.unwrap();
    let mut hdr = [0u8; 128];
    let n = tunnel.read(&mut hdr).await.unwrap();
    assert!(String::from_utf8_lossy(&hdr[..n]).contains("200"));

    tunnel.write_all(b"ping1").await.unwrap();
    let mut reply = [0u8; 16];
    let rn = tunnel.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..rn], b"ping1");

    // 1. Listener-only shutdown (node hot-swap) frees port while preserving existing tunnel.
    proxy.shutdown_listener_only().await;
    let proxy2 = ShadowsocksHttpServer::start_with_conn_cancel(
        "127.0.0.1",
        proxy_addr.port(),
        &endpoint,
        session_cancel.clone(),
    )
    .await
    .expect("rebind same port after listener-only shutdown");

    tunnel.write_all(b"ping2").await.unwrap();
    let rn2 = tunnel.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..rn2], b"ping2");

    // 2. Full shutdown immediately aborts ALL active CONNECT tunnels (including pre-switch ones).
    proxy2.shutdown().await;
    let after = timeout(Duration::from_secs(2), async {
        let _ = tunnel.write_all(b"ping3").await;
        let mut buf = [0u8; 16];
        tunnel.read(&mut buf).await
    })
    .await
    .expect("tunnel must terminate promptly on shutdown");
    match after {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!(
            "tunnel must not keep forwarding after shutdown, got {:?}",
            &reply[..n]
        ),
    }

    ss_task.abort();
    echo_task.abort();
}
