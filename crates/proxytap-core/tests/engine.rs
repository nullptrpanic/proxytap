use std::net::TcpListener;

use proxytap_core::{
    EndpointConfig, EngineStartSpec, LocalProxyEngine, ProxyEngine, ShadowsocksCipher,
};

#[test]
fn start_rolls_back_http_server_when_pac_port_is_occupied() {
    let pac_blocker = TcpListener::bind("127.0.0.1:0").unwrap();
    let pac_port = pac_blocker.local_addr().unwrap().port();

    let free_http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = free_http.local_addr().unwrap().port();
    drop(free_http);

    let engine = LocalProxyEngine::new().unwrap();
    let spec = EngineStartSpec {
        http_listen_addr: "127.0.0.1".to_string(),
        http_port,
        pac_port,
        endpoint: EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 8388,
            cipher: ShadowsocksCipher::Aes256Gcm,
            password: "secret".to_string(),
        },
        pac_script: "function FindProxyForURL(){return 'DIRECT';}".to_string(),
    };

    let err = engine.start(&spec);
    assert!(err.is_err(), "start must fail when PAC port is occupied");
    assert!(!engine.status().running);

    // HTTP port MUST be released (rolled back), not leaked!
    let rebound = TcpListener::bind(("127.0.0.1", http_port));
    assert!(
        rebound.is_ok(),
        "HTTP proxy port should be released on partial-start rollback"
    );

    drop(pac_blocker);
    engine.shutdown();
}

#[test]
fn start_update_pac_and_stop_lifecycle_works() {
    let engine = LocalProxyEngine::new().unwrap();
    let spec = EngineStartSpec {
        http_listen_addr: "127.0.0.1".to_string(),
        http_port: 0,
        pac_port: 0,
        endpoint: EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 8388,
            cipher: ShadowsocksCipher::Aes256Gcm,
            password: "secret".to_string(),
        },
        pac_script: "v1-pac".to_string(),
    };

    let status = engine.start(&spec).expect("engine should start");
    assert!(status.running);
    let pac_addr = status.pac_addr.expect("pac_addr");
    assert!(status.http_addr.is_some());

    engine.update_pac_script("v2-pac".to_string());
    let body = fetch_pac_sync(pac_addr);
    assert_eq!(body, "v2-pac");

    engine.stop();
    assert!(!engine.status().running);
    engine.shutdown();
}

#[test]
fn switch_endpoint_replaces_http_server_without_restarting_pac_server() {
    let engine = LocalProxyEngine::new().unwrap();
    let spec = EngineStartSpec {
        http_listen_addr: "127.0.0.1".to_string(),
        http_port: 0,
        pac_port: 0,
        endpoint: EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 8388,
            cipher: ShadowsocksCipher::Aes256Gcm,
            password: "secret".to_string(),
        },
        pac_script: "hot-swap-pac".to_string(),
    };

    let initial = engine.start(&spec).expect("engine should start");
    let initial_pac_addr = initial.pac_addr.expect("pac_addr");
    let initial_http_port = initial.http_addr.expect("http_addr").port();

    let next_endpoint = EndpointConfig {
        host: "127.0.0.1".to_string(),
        port: 9443,
        cipher: ShadowsocksCipher::Chacha20IetfPoly1305,
        password: "secret2".to_string(),
    };
    let swapped = engine
        .switch_endpoint("127.0.0.1", initial_http_port, &next_endpoint)
        .expect("switch_endpoint must succeed");
    assert!(swapped.running);
    assert_eq!(swapped.pac_addr, Some(initial_pac_addr));
    assert_eq!(swapped.http_addr.unwrap().port(), initial_http_port);
    assert_eq!(fetch_pac_sync(initial_pac_addr), "hot-swap-pac");

    engine.shutdown();
}

#[test]
fn concurrent_start_and_stop_are_serialized_without_leaking_ports() {
    use std::sync::Arc;
    use std::thread;

    let free_http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = free_http.local_addr().unwrap().port();
    drop(free_http);

    let free_pac = TcpListener::bind("127.0.0.1:0").unwrap();
    let pac_port = free_pac.local_addr().unwrap().port();
    drop(free_pac);

    let engine = Arc::new(LocalProxyEngine::new().unwrap());
    let spec = EngineStartSpec {
        http_listen_addr: "127.0.0.1".to_string(),
        http_port,
        pac_port,
        endpoint: EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 8388,
            cipher: ShadowsocksCipher::Aes256Gcm,
            password: "secret".to_string(),
        },
        pac_script: "function FindProxyForURL(){return 'DIRECT';}".to_string(),
    };

    let mut handles = Vec::new();
    for _ in 0..4 {
        let eng = Arc::clone(&engine);
        let sp = spec.clone();
        handles.push(thread::spawn(move || {
            eng.start(&sp).expect("serialized start must succeed");
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert!(engine.status().running);
    engine.shutdown();
    assert!(!engine.status().running);

    assert!(
        TcpListener::bind(("127.0.0.1", http_port)).is_ok(),
        "HTTP port must be cleanly released after concurrent starts and shutdown"
    );
    assert!(
        TcpListener::bind(("127.0.0.1", pac_port)).is_ok(),
        "PAC port must be cleanly released after concurrent starts and shutdown"
    );
}

fn fetch_pac_sync(addr: std::net::SocketAddr) -> String {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    write!(
        stream,
        "GET /proxy.pac HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    raw.split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default()
}
