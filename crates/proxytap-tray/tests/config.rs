use std::fs;
use std::os::unix::fs::PermissionsExt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use tempfile::tempdir;

use proxytap_tray::config::{
    CipherMethod, Config, ConfigStore, ProxyMode, ServerConfig, UpstreamProtocol, parse_ss_url,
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
        protocol: UpstreamProtocol::Shadowsocks {
            method: CipherMethod::Aes256Gcm2022,
            password: "secret".to_string(),
        },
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
    assert_eq!(
        s1.protocol,
        UpstreamProtocol::Shadowsocks {
            method: CipherMethod::Aes256Gcm,
            password: "p@ss:word".into()
        }
    );
    assert_eq!(s1.host, "jp1.example.com");
    assert_eq!(s1.port, 8388);
    assert_eq!(s1.remark, "东京 01");
    assert!(!s1.id.is_empty());

    // 2. AEAD-2022 plaintext userinfo
    let url2 = "ss://2022-blake3-aes-256-gcm:YWJjZGVm@sg2.example.com:443#SG";
    let s2 = parse_ss_url(url2).unwrap();
    assert_eq!(
        s2.protocol,
        UpstreamProtocol::Shadowsocks {
            method: CipherMethod::Aes256Gcm2022,
            password: "YWJjZGVm".into()
        }
    );
    assert_eq!(s2.host, "sg2.example.com");
    assert_eq!(s2.port, 443);
    assert_eq!(s2.remark, "SG");

    // 3. Legacy full base64
    let legacy = STANDARD.encode("chacha20-ietf-poly1305:my-pass@1.2.3.4:9000");
    let s3 = parse_ss_url(&format!("ss://{legacy}#legacy")).unwrap();
    assert_eq!(
        s3.protocol,
        UpstreamProtocol::Shadowsocks {
            method: CipherMethod::Chacha20IetfPoly1305,
            password: "my-pass".into()
        }
    );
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
        matches!(plugin_err, proxytap_tray::SsUrlError::PluginUnsupported),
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

#[test]
fn read_user_rules_surfaces_io_errors_and_corrupt_gfwlist_falls_back_to_bundled() {
    use proxytap_core::pac::{BUNDLED_GFWLIST_B64, decode_gfwlist};

    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());

    // Missing user-rule.txt returns Ok("")
    assert_eq!(store.read_user_rules().unwrap(), "");

    // Non-UTF-8 or directory (EISDIR) error must be returned as Err rather than silently empty.
    fs::write(store.user_rules_path(), [0xff, 0xfe, 0xfd]).unwrap();
    assert!(
        store.read_user_rules().is_err(),
        "invalid UTF-8 in user-rule.txt must return Err"
    );
    fs::remove_file(store.user_rules_path()).unwrap();
    fs::create_dir(store.user_rules_path()).unwrap();
    assert!(
        store.read_user_rules().is_err(),
        "EISDIR on user-rule.txt must return Err"
    );

    // Corrupt Base64 in gfwlist.txt must fall back to bundled GFWList instead of decoding to empty.
    fs::write(store.gfwlist_path(), "!!!corrupt-not-base64!!!").unwrap();
    let b64 = store.read_gfwlist_b64();
    assert_eq!(b64, BUNDLED_GFWLIST_B64);
    assert!(decode_gfwlist(&b64).unwrap().contains("[AutoProxy"));
}

#[test]
fn corrupt_config_backups_are_unique_within_same_second_and_fail_closed_on_rename_error() {
    let dir = tempdir().unwrap();
    let store = ConfigStore::new(dir.path().to_path_buf());

    // Two corrupt loads back-to-back within the same millisecond/second must preserve BOTH backups.
    fs::write(store.config_path(), "{corrupt-1").unwrap();
    assert_eq!(store.load().unwrap(), Config::default());
    fs::write(store.config_path(), "{corrupt-2").unwrap();
    assert_eq!(store.load().unwrap(), Config::default());

    let mut contents: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("config.json.bak-")
        })
        .map(|e| fs::read_to_string(e.path()).unwrap())
        .collect();
    contents.sort();
    assert_eq!(contents, vec!["{corrupt-1", "{corrupt-2"]);

    // Read-only parent directory prevents fs::rename -> load() MUST fail closed (Err),
    // never silently returning defaults that could later overwrite the corrupt file.
    fs::write(store.config_path(), "{corrupt-readonly").unwrap();
    let orig_mode = fs::metadata(dir.path()).unwrap().permissions().mode();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let res = store.load();
    // Restore permissions before asserting so tempdir cleanup always succeeds.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(orig_mode)).unwrap();
    assert!(
        res.is_err(),
        "load() must fail closed when backing up corrupt config.json fails"
    );
    assert_eq!(
        fs::read_to_string(store.config_path()).unwrap(),
        "{corrupt-readonly"
    );
}

#[test]
fn mixed_http_and_legacy_ss_nodes_round_trip_without_fake_ciphers() {
    let original = serde_json::json!({
        "selected_server":"open",
        "servers":[
            {"id":"legacy","remark":"","host":"ss.example","port":8388,"method":"aes-256-gcm","password":"secret"},
            {"id":"open","remark":"","host":"proxy.example","port":8080,"protocol":"http"},
            {"id":"auth","remark":"corp","host":"::1","port":3128,"protocol":"http","username":"alice","password":"a:b"}
        ]
    });
    let cfg: Config = serde_json::from_value(original.clone()).unwrap();
    assert_eq!(
        cfg.selected().unwrap().display_label(),
        "proxy.example:8080"
    );
    let saved = serde_json::to_value(&cfg).unwrap();
    assert_eq!(saved["servers"][0]["method"], "aes-256-gcm");
    for idx in [1, 2] {
        assert_eq!(saved["servers"][idx], original["servers"][idx]);
    }
    assert_eq!(serde_json::from_value::<Config>(saved).unwrap(), cfg);
    let mut invalid = original["servers"][0].clone();
    // Preserve support for old records with extra fields from earlier clients.
    invalid["timeout"] = 60.into();
    assert_eq!(
        serde_json::from_value::<ServerConfig>(invalid.clone()).unwrap(),
        cfg.servers[0]
    );
    invalid["protocol"] = "unknown".into();
    assert!(serde_json::from_value::<ServerConfig>(invalid).is_err());
}
