use std::collections::BTreeMap;

use proxytap_daemon::mutation::{ProxyValue, apply_patch_to_map, build_patch};
use proxytap_daemon::{
    DaemonMode, DaemonRequest, DaemonResponse, GLOBAL_EXCEPTIONS, SysProxyClient,
};

#[test]
fn protocol_json_roundtrip_matches_spec() {
    let cases = vec![
        DaemonRequest::Apply {
            mode: DaemonMode::Pac,
            pac_url: Some("http://127.0.0.1:1089/proxy.pac?t=42".to_string()),
            http_host: "127.0.0.1".to_string(),
            http_port: 1087,
        },
        DaemonRequest::Apply {
            mode: DaemonMode::Global,
            pac_url: None,
            http_host: "0.0.0.0".to_string(),
            http_port: 1087,
        },
        DaemonRequest::Clear,
        DaemonRequest::Version,
    ];

    for req in cases {
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"op\":"));
        let decoded: DaemonRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, req);
    }

    let resp = DaemonResponse::ok_with_version("0.1.0");
    let json = serde_json::to_string(&resp).unwrap();
    let decoded: DaemonResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, resp);
}

#[test]
fn proxy_mutation_preserves_unrelated_keys_and_normalizes_wildcard_host() {
    let mut dict = BTreeMap::new();
    dict.insert("SOCKSEnable".to_string(), ProxyValue::Int(1));
    dict.insert(
        "SOCKSProxy".to_string(),
        ProxyValue::String("127.0.0.1".to_string()),
    );
    dict.insert("SOCKSPort".to_string(), ProxyValue::Int(1080));
    dict.insert(
        "FTPProxy".to_string(),
        ProxyValue::String("ftp.corp".to_string()),
    );

    // 1. Apply Global with 0.0.0.0 -> normalized to 127.0.0.1
    let global_patch = build_patch(&DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "0.0.0.0".to_string(),
        http_port: 1087,
    })
    .unwrap();
    apply_patch_to_map(&mut dict, &global_patch);

    assert_eq!(dict.get("HTTPEnable"), Some(&ProxyValue::Int(1)));
    assert_eq!(
        dict.get("HTTPProxy"),
        Some(&ProxyValue::String("127.0.0.1".to_string()))
    );
    assert_eq!(dict.get("HTTPPort"), Some(&ProxyValue::Int(1087)));
    assert_eq!(dict.get("HTTPSEnable"), Some(&ProxyValue::Int(1)));
    assert_eq!(
        dict.get("HTTPSProxy"),
        Some(&ProxyValue::String("127.0.0.1".to_string()))
    );
    assert_eq!(dict.get("HTTPSPort"), Some(&ProxyValue::Int(1087)));
    assert_eq!(dict.get("ProxyAutoConfigEnable"), Some(&ProxyValue::Int(0)));
    assert!(!dict.contains_key("ProxyAutoConfigURLString"));
    assert_eq!(
        dict.get("ExceptionsList"),
        Some(&ProxyValue::StringArray(
            GLOBAL_EXCEPTIONS.iter().map(|s| (*s).to_string()).collect()
        ))
    );
    // Unrelated keys intact
    assert_eq!(dict.get("SOCKSEnable"), Some(&ProxyValue::Int(1)));
    assert_eq!(
        dict.get("SOCKSProxy"),
        Some(&ProxyValue::String("127.0.0.1".to_string()))
    );
    assert_eq!(dict.get("SOCKSPort"), Some(&ProxyValue::Int(1080)));
    assert_eq!(
        dict.get("FTPProxy"),
        Some(&ProxyValue::String("ftp.corp".to_string()))
    );

    // 2. Apply PAC
    let pac_patch = build_patch(&DaemonRequest::Apply {
        mode: DaemonMode::Pac,
        pac_url: Some("http://127.0.0.1:1089/proxy.pac?t=42".to_string()),
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    })
    .unwrap();
    apply_patch_to_map(&mut dict, &pac_patch);

    assert_eq!(dict.get("ProxyAutoConfigEnable"), Some(&ProxyValue::Int(1)));
    assert_eq!(
        dict.get("ProxyAutoConfigURLString"),
        Some(&ProxyValue::String(
            "http://127.0.0.1:1089/proxy.pac?t=42".to_string()
        ))
    );
    assert_eq!(dict.get("HTTPEnable"), Some(&ProxyValue::Int(0)));
    assert_eq!(dict.get("HTTPSEnable"), Some(&ProxyValue::Int(0)));
    assert_eq!(dict.get("SOCKSEnable"), Some(&ProxyValue::Int(1)));
    assert_eq!(
        dict.get("FTPProxy"),
        Some(&ProxyValue::String("ftp.corp".to_string()))
    );

    // 3. Clear -> only managed HTTP/HTTPS/PAC keys turned off, SOCKS & FTP preserved
    let clear_patch = build_patch(&DaemonRequest::Clear).unwrap();
    apply_patch_to_map(&mut dict, &clear_patch);

    assert_eq!(dict.get("HTTPEnable"), Some(&ProxyValue::Int(0)));
    assert_eq!(dict.get("HTTPSEnable"), Some(&ProxyValue::Int(0)));
    assert_eq!(dict.get("ProxyAutoConfigEnable"), Some(&ProxyValue::Int(0)));
    assert!(!dict.contains_key("ProxyAutoConfigURLString"));
    assert!(!dict.contains_key("HTTPProxy"));
    assert!(!dict.contains_key("HTTPSProxy"));
    assert_eq!(dict.get("SOCKSEnable"), Some(&ProxyValue::Int(1)));
    assert_eq!(
        dict.get("SOCKSProxy"),
        Some(&ProxyValue::String("127.0.0.1".to_string()))
    );
    assert_eq!(dict.get("SOCKSPort"), Some(&ProxyValue::Int(1080)));
    assert_eq!(
        dict.get("FTPProxy"),
        Some(&ProxyValue::String("ftp.corp".to_string()))
    );
}

#[test]
fn daemon_status_query_does_not_panic_in_unsigned_test_process() {
    let client = SysProxyClient::new();
    let _ = client.daemon_status();
}

#[test]
fn crash_recovery_ownership_matches_only_proxytap_written_settings() {
    use proxytap_daemon::mutation::{AppliedProxyOwnership, map_matches_ownership};

    let pac_req = DaemonRequest::Apply {
        mode: DaemonMode::Pac,
        pac_url: Some("http://127.0.0.1:1089/proxy.pac?t=99".to_string()),
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    };
    let pac_owner = AppliedProxyOwnership::from_request(&pac_req).unwrap();
    let mut dict = BTreeMap::new();
    apply_patch_to_map(&mut dict, &build_patch(&pac_req).unwrap());
    assert!(map_matches_ownership(&dict, &pac_owner));

    // If user switched to another PAC tool before crash, ownership no longer matches.
    dict.insert(
        "ProxyAutoConfigURLString".to_string(),
        ProxyValue::String("http://127.0.0.1:7890/other.pac".to_string()),
    );
    assert!(!map_matches_ownership(&dict, &pac_owner));

    // Global ownership check
    let global_req = DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "0.0.0.0".to_string(),
        http_port: 1087,
    };
    let global_owner = AppliedProxyOwnership::from_request(&global_req).unwrap();
    let mut gdict = BTreeMap::new();
    apply_patch_to_map(&mut gdict, &build_patch(&global_req).unwrap());
    assert!(map_matches_ownership(&gdict, &global_owner));

    gdict.insert("HTTPPort".to_string(), ProxyValue::Int(7890));
    gdict.insert("HTTPSPort".to_string(), ProxyValue::Int(7890));
    assert!(!map_matches_ownership(&gdict, &global_owner));
}
