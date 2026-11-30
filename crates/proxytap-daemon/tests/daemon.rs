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

#[test]
fn owned_clear_patch_clears_http_https_and_pac_independently() {
    use proxytap_daemon::mutation::{AppliedProxyOwnership, build_owned_clear_patch};

    // Service has ProxyTap HTTP proxy (1087), but another tool replaced HTTPS (7890) and set PAC.
    let mut dict = BTreeMap::new();
    dict.insert("HTTPEnable".to_string(), ProxyValue::Int(1));
    dict.insert(
        "HTTPProxy".to_string(),
        ProxyValue::String("127.0.0.1".to_string()),
    );
    dict.insert("HTTPPort".to_string(), ProxyValue::Int(1087));
    dict.insert("HTTPSEnable".to_string(), ProxyValue::Int(1));
    dict.insert(
        "HTTPSProxy".to_string(),
        ProxyValue::String("127.0.0.1".to_string()),
    );
    dict.insert("HTTPSPort".to_string(), ProxyValue::Int(7890));
    dict.insert("ProxyAutoConfigEnable".to_string(), ProxyValue::Int(1));
    dict.insert(
        "ProxyAutoConfigURLString".to_string(),
        ProxyValue::String("http://127.0.0.1:7890/other.pac".to_string()),
    );

    let owner = AppliedProxyOwnership::Global {
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    };
    let patch = build_owned_clear_patch(&dict, &owner).expect("HTTP still owned by ProxyTap");
    apply_patch_to_map(&mut dict, &patch);

    // HTTP was cleared, while another tool's HTTPS and PAC remain completely untouched!
    assert_eq!(dict.get("HTTPEnable"), Some(&ProxyValue::Int(0)));
    assert!(!dict.contains_key("HTTPProxy"));
    assert_eq!(dict.get("HTTPSEnable"), Some(&ProxyValue::Int(1)));
    assert_eq!(dict.get("HTTPSPort"), Some(&ProxyValue::Int(7890)));
    assert_eq!(dict.get("ProxyAutoConfigEnable"), Some(&ProxyValue::Int(1)));
    assert_eq!(
        dict.get("ProxyAutoConfigURLString"),
        Some(&ProxyValue::String(
            "http://127.0.0.1:7890/other.pac".to_string()
        ))
    );
}

#[test]
fn exceptions_backup_merges_and_restores_user_exceptions_list() {
    use proxytap_daemon::mutation::ExceptionsBackup;

    let mut backup = ExceptionsBackup::default();
    let mut dict = BTreeMap::new();
    dict.insert(
        "ExceptionsList".to_string(),
        ProxyValue::StringArray(vec![
            "*.corp.internal".to_string(),
            "10.0.0.0/8".to_string(),
        ]),
    );

    let global_patch = build_patch(&DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    })
    .unwrap();
    let adapted_global = backup.adapt_patch_for_service("wifi-1", &dict, &global_patch);
    apply_patch_to_map(&mut dict, &adapted_global);

    // User's original `*.corp.internal` is preserved alongside ProxyTap's loopback/LAN entries.
    let ProxyValue::StringArray(merged) = dict.get("ExceptionsList").unwrap() else {
        panic!("expected StringArray");
    };
    assert!(merged.contains(&"*.corp.internal".to_string()));
    assert!(merged.contains(&"127.0.0.1".to_string()));
    assert_eq!(
        merged.iter().filter(|s| s.as_str() == "10.0.0.0/8").count(),
        1
    );

    // Applying Global a second time (e.g. port change) must NOT overwrite the saved original backup.
    let adapted_global2 = backup.adapt_patch_for_service("wifi-1", &dict, &global_patch);
    apply_patch_to_map(&mut dict, &adapted_global2);

    // Clearing restores the exact pre-ProxyTap `ExceptionsList`.
    let clear = build_patch(&DaemonRequest::Clear).unwrap();
    let adapted_clear = backup.adapt_patch_for_service("wifi-1", &dict, &clear);
    apply_patch_to_map(&mut dict, &adapted_clear);
    assert_eq!(
        dict.get("ExceptionsList"),
        Some(&ProxyValue::StringArray(vec![
            "*.corp.internal".to_string(),
            "10.0.0.0/8".to_string(),
        ]))
    );
}

#[test]
fn exceptions_backup_preserves_user_edits_made_while_global_is_active() {
    use proxytap_daemon::mutation::ExceptionsBackup;

    let mut backup = ExceptionsBackup::default();
    let mut dict = BTreeMap::new();
    dict.insert(
        "ExceptionsList".to_string(),
        ProxyValue::StringArray(vec!["*.before.example".to_string()]),
    );

    let global_patch = build_patch(&DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    })
    .unwrap();
    let (adapted_global, commit_global) =
        backup.prepare_patch_for_service("wifi-1", &dict, &global_patch);
    apply_patch_to_map(&mut dict, &adapted_global);
    backup.commit(&commit_global.into_iter().collect::<Vec<_>>());

    // While Global proxy is active, the user adds a new rule and removes an old one.
    if let Some(ProxyValue::StringArray(list)) = dict.get_mut("ExceptionsList") {
        list.retain(|e| e != "*.before.example");
        list.push("*.new-user-rule.example".to_string());
    }

    // Cleanup removes ONLY ProxyTap's added entries, keeping the user's new rule and NOT
    // resurrecting the rule the user intentionally deleted!
    let clear = build_patch(&DaemonRequest::Clear).unwrap();
    let (adapted_clear, commit_clear) = backup.prepare_patch_for_service("wifi-1", &dict, &clear);
    apply_patch_to_map(&mut dict, &adapted_clear);
    backup.commit(&commit_clear.into_iter().collect::<Vec<_>>());

    assert_eq!(
        dict.get("ExceptionsList"),
        Some(&ProxyValue::StringArray(vec![
            "*.new-user-rule.example".to_string()
        ]))
    );
}

#[test]
fn exceptions_backup_survives_failed_commit_and_restores_on_retry() {
    use proxytap_daemon::mutation::ExceptionsBackup;

    let mut backup = ExceptionsBackup::default();
    let mut dict = BTreeMap::new();
    dict.insert(
        "ExceptionsList".to_string(),
        ProxyValue::StringArray(vec!["*.before.example".to_string()]),
    );

    let global_patch = build_patch(&DaemonRequest::Apply {
        mode: DaemonMode::Global,
        pac_url: None,
        http_host: "127.0.0.1".to_string(),
        http_port: 1087,
    })
    .unwrap();
    let (adapted_global, commit_global) =
        backup.prepare_patch_for_service("wifi-1", &dict, &global_patch);
    apply_patch_to_map(&mut dict, &adapted_global);
    backup.commit(&commit_global.into_iter().collect::<Vec<_>>());

    // Attempt 1: prepare Clear patch, then simulate `SCPreferencesCommitChanges` failing
    // (neither `dict` updated nor `backup.commit` called).
    let clear = build_patch(&DaemonRequest::Clear).unwrap();
    let (_failed_patch, _uncommitted) = backup.prepare_patch_for_service("wifi-1", &dict, &clear);

    // Attempt 2: retry must STILL have the backup intact and restore the original list cleanly!
    let (retry_patch, retry_commit) = backup.prepare_patch_for_service("wifi-1", &dict, &clear);
    apply_patch_to_map(&mut dict, &retry_patch);
    backup.commit(&retry_commit.into_iter().collect::<Vec<_>>());

    assert_eq!(
        dict.get("ExceptionsList"),
        Some(&ProxyValue::StringArray(vec![
            "*.before.example".to_string()
        ]))
    );

    // Also verify case where `ExceptionsList` originally did NOT exist: after cleanup with no
    // user additions, the key is removed; if user added one, the key is kept with the user entry.
    let mut no_list_dict = BTreeMap::new();
    let (g_patch, g_commit) =
        backup.prepare_patch_for_service("eth-1", &no_list_dict, &global_patch);
    apply_patch_to_map(&mut no_list_dict, &g_patch);
    backup.commit(&g_commit.into_iter().collect::<Vec<_>>());
    let (c_patch, c_commit) = backup.prepare_patch_for_service("eth-1", &no_list_dict, &clear);
    apply_patch_to_map(&mut no_list_dict, &c_patch);
    backup.commit(&c_commit.into_iter().collect::<Vec<_>>());
    assert!(!no_list_dict.contains_key("ExceptionsList"));
}
