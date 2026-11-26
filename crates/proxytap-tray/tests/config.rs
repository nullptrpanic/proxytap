use std::fs;
use std::os::unix::fs::PermissionsExt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use tempfile::tempdir;

use proxytap_tray::config::{
    CipherMethod, Config, ConfigStore, ProxyMode, ServerConfig, parse_ss_url,
};

#[test]
fn save_and_load_roundtrip_sets_0600_permissions() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());

    let srv = ServerConfig {
        id: "srv-1".to_string(),
        remark: "东京 01".to_string(),
        host: "jp1.example.com".to_string(),
        port: 8388,
        method: CipherMethod::Aes256Gcm2022,
        password: "secret".to_string(),
    };
    let cfg = Config {
        enabled: true,
        mode: ProxyMode::Global,
        log_max_size_mb: 25,
        log_dir: Some("/tmp/pt-logs".to_string()),
        selected_server: Some(srv.id.clone()),
        servers: vec![srv],
        ..Default::default()
    };

    store.save(&cfg).unwrap();

    let mode = fs::metadata(store.config_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let loaded = store.load().unwrap();
    assert_eq!(loaded, cfg);
}

#[test]
fn corrupt_config_is_backed_up_and_returns_defaults() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());
    fs::write(store.config_path(), "{not valid json").unwrap();

    let loaded = store.load().unwrap();
    assert_eq!(loaded, Config::default());

    let backups: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("config.json.bak-")
        })
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(
        fs::read_to_string(backups[0].path()).unwrap(),
        "{not valid json"
    );
}

#[test]
fn parse_ss_url_supports_sip002_legacy_2022_ipv6_and_utf8_remarks() {
    // 1. SIP002 URL-safe unpadded base64 + percent-encoded UTF-8 remark
    let userinfo = URL_SAFE_NO_PAD.encode("aes-256-gcm:p@ss:word");
    let url1 = format!("ss://{userinfo}@jp1.example.com:8388#%E4%B8%9C%E4%BA%AC%2001");
    let s1 = parse_ss_url(&url1).unwrap();
    assert_eq!(s1.method, CipherMethod::Aes256Gcm);
    assert_eq!(s1.password, "p@ss:word");
    assert_eq!(s1.host, "jp1.example.com");
    assert_eq!(s1.port, 8388);
    assert_eq!(s1.remark, "东京 01");
    assert!(!s1.id.is_empty());

    // 2. AEAD-2022 plaintext userinfo
    let url2 = "ss://2022-blake3-aes-256-gcm:YWJjZGVm@sg2.example.com:443#SG";
    let s2 = parse_ss_url(url2).unwrap();
    assert_eq!(s2.method, CipherMethod::Aes256Gcm2022);
    assert_eq!(s2.password, "YWJjZGVm");
    assert_eq!(s2.host, "sg2.example.com");
    assert_eq!(s2.port, 443);
    assert_eq!(s2.remark, "SG");

    // 3. Legacy full base64
    let legacy = STANDARD.encode("chacha20-ietf-poly1305:my-pass@1.2.3.4:9000");
    let s3 = parse_ss_url(&format!("ss://{legacy}#legacy")).unwrap();
    assert_eq!(s3.method, CipherMethod::Chacha20IetfPoly1305);
    assert_eq!(s3.password, "my-pass");
    assert_eq!(s3.host, "1.2.3.4");
    assert_eq!(s3.port, 9000);
    assert_eq!(s3.remark, "legacy");

    // 4. IPv6 bracketed host & default remark
    let u4 = STANDARD.encode("aes-128-gcm:pass");
    let s4 = parse_ss_url(&format!("ss://{u4}@[::1]:8388")).unwrap();
    assert_eq!(s4.host, "::1");
    assert_eq!(s4.port, 8388);
    assert_eq!(s4.remark, "[::1]:8388");
}

#[test]
fn parse_ss_url_rejects_plugins_unsupported_ciphers_and_malformed_inputs() {
    let ui = STANDARD.encode("aes-256-gcm:pass");
    let plugin_err = parse_ss_url(&format!(
        "ss://{ui}@jp1.example.com:8388/?plugin=v2ray-plugin%3Btls"
    ))
    .unwrap_err();
    assert!(
        plugin_err.to_string().contains("不支持插件"),
        "unexpected error: {plugin_err}"
    );

    let bad_cipher = STANDARD.encode("rc4-md5:pass");
    assert!(parse_ss_url(&format!("ss://{bad_cipher}@1.2.3.4:8388")).is_err());
    assert!(parse_ss_url("http://example.com").is_err());
    assert!(parse_ss_url(&format!("ss://{ui}@1.2.3.4:0")).is_err());
    assert!(parse_ss_url(&format!("ss://{ui}@1.2.3.4:99999")).is_err());
    let empty_pw = STANDARD.encode("aes-256-gcm:");
    assert!(parse_ss_url(&format!("ss://{empty_pw}@1.2.3.4:8388")).is_err());
    assert!(parse_ss_url(&format!("ss://{ui}@:8388")).is_err());
}

#[test]
fn shell_export_command_rewrites_wildcard_listen_addr() {
    let mut cfg = Config::default();
    cfg.http.listen_addr = "0.0.0.0".to_string();
    cfg.http.port = 1087;
    assert_eq!(
        cfg.shell_export_command(),
        "export http_proxy=http://127.0.0.1:1087 https_proxy=http://127.0.0.1:1087 all_proxy=http://127.0.0.1:1087"
    );
}
