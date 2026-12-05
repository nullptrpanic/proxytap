use std::net::TcpListener;

use proxytap_core::{
    EndpointConfig, EngineStartSpec, LocalProxyEngine, ProxyEngine, ShadowsocksCipher,
};

#[test]
fn start_fails_cleanly_when_http_port_is_occupied() {
    let blocker = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = blocker.local_addr().unwrap().port();

    let engine = LocalProxyEngine::new().unwrap();
    let spec = EngineStartSpec {
        http_listen_addr: "127.0.0.1".to_string(),
        http_port,
        endpoint: EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 8388,
            cipher: ShadowsocksCipher::Aes256Gcm,
            password: "secret".to_string(),
        },
    };

    let err = engine.start(&spec);
    assert!(err.is_err(), "start must fail when HTTP port is occupied");
    assert!(!engine.status().running);

    drop(blocker);
    engine.shutdown();
}

#[test]
fn start_and_stop_lifecycle_works() {
    let engine = LocalProxyEngine::new().unwrap();
    let spec = EngineStartSpec {
        http_listen_addr: "127.0.0.1".to_string(),
        http_port: 0,
        endpoint: EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 8388,
            cipher: ShadowsocksCipher::Aes256Gcm,
            password: "secret".to_string(),
        },
    };

    let status = engine.start(&spec).expect("engine should start");
    assert!(status.running);
    assert!(status.http_addr.is_some());

    engine.stop();
    assert!(!engine.status().running);
    engine.shutdown();
}

#[test]
fn switch_endpoint_replaces_http_server_on_same_port() {
    let engine = LocalProxyEngine::new().unwrap();
    let spec = EngineStartSpec {
        http_listen_addr: "127.0.0.1".to_string(),
        http_port: 0,
        endpoint: EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 8388,
            cipher: ShadowsocksCipher::Aes256Gcm,
            password: "secret".to_string(),
        },
    };

    let initial = engine.start(&spec).expect("engine should start");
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
    assert_eq!(swapped.http_addr.unwrap().port(), initial_http_port);

    engine.shutdown();
}

#[test]
fn concurrent_start_and_stop_are_serialized_without_leaking_ports() {
    use std::sync::Arc;
    use std::thread;

    let free_http = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = free_http.local_addr().unwrap().port();
    drop(free_http);

    let engine = Arc::new(LocalProxyEngine::new().unwrap());
    let spec = EngineStartSpec {
        http_listen_addr: "127.0.0.1".to_string(),
        http_port,
        endpoint: EndpointConfig {
            host: "127.0.0.1".to_string(),
            port: 8388,
            cipher: ShadowsocksCipher::Aes256Gcm,
            password: "secret".to_string(),
        },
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
}
