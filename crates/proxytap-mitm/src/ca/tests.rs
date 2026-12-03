use super::storage::{persist_ca_bundle_with, write_atomic};
use super::*;
use tempfile::tempdir;

#[test]
fn leaf_cert_plan_issues_exact_host_and_isolates_sibling_domains() {
    let p1 = compute_wildcard_cert_plan("www.baidu.com");
    assert_eq!(p1.common_name, "www.baidu.com");
    assert_eq!(p1.dns_sans, vec!["www.baidu.com"]);
    assert_eq!(p1.cache_key, "dns:www.baidu.com");

    let p2 = compute_wildcard_cert_plan("a.baidu.com");
    assert_ne!(p2.cache_key, p1.cache_key);
    assert_eq!(p2.dns_sans, vec!["a.baidu.com"]);

    let gh1 = compute_wildcard_cert_plan("alice.github.io");
    let gh2 = compute_wildcard_cert_plan("bob.github.io");
    assert_ne!(gh1.cache_key, gh2.cache_key);
    assert_eq!(gh1.dns_sans, vec!["alice.github.io"]);
    assert_eq!(gh2.dns_sans, vec!["bob.github.io"]);

    let normalized = compute_wildcard_cert_plan("WWW.BAIDU.COM.");
    assert_eq!(normalized.cache_key, p1.cache_key);

    let ip = compute_wildcard_cert_plan("1.2.3.4");
    assert_eq!(ip.common_name, "1.2.3.4");
    assert!(ip.dns_sans.is_empty());
    assert_eq!(ip.ip_sans, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
}

#[test]
fn ca_generates_10y_root_and_caches_1d_exact_host_leaf_certs() {
    let dir = tempdir().unwrap();
    let mgr = MitmCaManager::new(dir.path().to_path_buf());

    let ca = mgr.ensure_ca().expect("generate 10-year root CA");
    assert!(ca.cert_path.exists());
    assert!(ca.key_path.exists());
    assert_eq!(ca.metadata.common_name, CA_COMMON_NAME);
    assert_eq!(ca.metadata.sha256_fingerprint.split(':').count(), 32);

    let leaf1 = mgr.issue_leaf_cert("www.baidu.com").expect("issue leaf 1");
    assert_eq!(leaf1.dns_sans, vec!["www.baidu.com"]);
    assert!(leaf1.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(leaf1.key_pem.contains("BEGIN PRIVATE KEY"));

    // Same host hits cache without re-signing; distinct sibling gets its own exact cert.
    let leaf1_cached = mgr.issue_leaf_cert("WWW.BAIDU.COM").expect("cached leaf");
    assert_eq!(leaf1.cert_der, leaf1_cached.cert_der);

    let leaf2 = mgr.issue_leaf_cert("a.baidu.com").expect("issue leaf 2");
    assert_eq!(leaf2.dns_sans, vec!["a.baidu.com"]);
    assert_ne!(leaf1.cert_der, leaf2.cert_der);

    let stats = mgr.cache_stats();
    assert_eq!(stats.cached_count, 2);
    assert_eq!(stats.misses, 2);
    assert_eq!(stats.hits, 1);

    // Regenerating CA replaces fingerprint and clears leaf cache.
    let ca2 = mgr.regenerate_ca().expect("regenerate CA");
    assert_ne!(
        ca.metadata.sha256_fingerprint,
        ca2.metadata.sha256_fingerprint
    );
    assert_eq!(mgr.cache_stats().cached_count, 0);
}

#[cfg(target_os = "macos")]
#[test]
fn issued_wildcard_leaf_cert_passes_macos_security_ssl_verification() {
    let dir = tempdir().unwrap();
    let mgr = MitmCaManager::new(dir.path().to_path_buf());
    let ca = mgr.ensure_ca().expect("generate CA");
    let leaf = mgr.issue_leaf_cert("www.google.com").expect("issue leaf");
    let leaf_path = dir.path().join("leaf.crt");
    fs::write(&leaf_path, &leaf.cert_pem).expect("write leaf PEM");

    let out = Command::new("/usr/bin/security")
        .args([
            "verify-cert",
            "-L",
            "-p",
            "ssl",
            "-s",
            "www.google.com",
            "-r",
        ])
        .arg(&ca.cert_path)
        .arg("-c")
        .arg(&leaf_path)
        .output()
        .expect("run security verify-cert");
    assert!(
        out.status.success(),
        "macOS SecTrust rejected leaf cert:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn issue_leaf_cert_does_not_regenerate_ca_when_metadata_json_is_corrupt_or_missing() {
    let dir = tempdir().unwrap();
    let mgr = MitmCaManager::new(dir.path().to_path_buf());
    let ca = mgr.ensure_ca().expect("generate CA");
    let orig_cert = fs::read_to_string(&ca.cert_path).unwrap();
    let orig_key = fs::read_to_string(&ca.key_path).unwrap();

    // Delete / corrupt `mitm-ca.json` while `.crt` and `.key` remain intact.
    fs::write(mgr.meta_path(), b"{broken-json").unwrap();
    let leaf = mgr
        .issue_leaf_cert("api.example.com")
        .expect("must sign leaf directly from .crt/.key without regenerating CA");
    assert_eq!(leaf.ca_fingerprint, ca.metadata.sha256_fingerprint);
    assert_eq!(fs::read_to_string(&ca.cert_path).unwrap(), orig_cert);
    assert_eq!(fs::read_to_string(&ca.key_path).unwrap(), orig_key);
}

#[test]
fn concurrent_regenerate_and_issue_leaf_never_collide_or_cache_stale_leaf() {
    use std::sync::Arc;

    let dir = tempdir().unwrap();
    let mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let _ = mgr.ensure_ca().expect("init CA");

    let mut handles = Vec::new();
    for idx in 0..4 {
        let mgr = Arc::clone(&mgr);
        handles.push(std::thread::spawn(move || {
            for n in 0..8 {
                let host = format!("sub{idx}-{n}.example.com");
                let _ = mgr.issue_leaf_cert(&host).expect("issue leaf concurrently");
            }
        }));
    }
    let regen_mgr = Arc::clone(&mgr);
    let regen_handle = std::thread::spawn(move || {
        let mut latest = None;
        for _ in 0..4 {
            latest = Some(regen_mgr.regenerate_ca().expect("regenerate concurrently"));
        }
        latest.unwrap()
    });

    for h in handles {
        h.join().expect("issuer thread panicked");
    }
    let final_ca = regen_handle.join().expect("regen thread panicked");

    // After all threads settle, every newly requested host must match the final CA fingerprint.
    let post = mgr
        .issue_leaf_cert("post-check.example.com")
        .expect("post leaf");
    assert_eq!(post.ca_fingerprint, final_ca.metadata.sha256_fingerprint);
}

#[test]
fn persist_ca_bundle_rolls_back_all_prior_files_on_partial_write_failure() {
    let dir = tempdir().unwrap();
    let mgr = MitmCaManager::new(dir.path().to_path_buf());
    let orig = mgr.ensure_ca().expect("init CA");
    let orig_bundle = fs::read(mgr.bundle_path()).unwrap();
    let orig_cert = fs::read(&orig.cert_path).unwrap();
    let orig_key = fs::read(&orig.key_path).unwrap();
    let orig_meta = fs::read(mgr.meta_path()).unwrap();

    // Failure on step 3 (`key_path`) must roll back `bundle_path` and `cert_path`.
    let err_key = persist_ca_bundle_with(
        &mgr.bundle_path(),
        &mgr.cert_path(),
        &mgr.key_path(),
        &mgr.meta_path(),
        b"NEW-BUNDLE",
        b"NEW-CERT",
        b"NEW-KEY",
        b"NEW-META",
        |path, bytes, mode| {
            if path == mgr.key_path() {
                return Err(CaError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected key write failure",
                )));
            }
            write_atomic(path, bytes, mode)
        },
    );
    assert!(matches!(err_key, Err((_, false))));
    assert_eq!(fs::read(mgr.bundle_path()).unwrap(), orig_bundle);
    assert_eq!(fs::read(&orig.cert_path).unwrap(), orig_cert);
    assert_eq!(fs::read(&orig.key_path).unwrap(), orig_key);
    assert_eq!(fs::read(mgr.meta_path()).unwrap(), orig_meta);

    // Failure on step 4 (`meta_path`) must roll back bundle, cert, and key.
    let err_meta = persist_ca_bundle_with(
        &mgr.bundle_path(),
        &mgr.cert_path(),
        &mgr.key_path(),
        &mgr.meta_path(),
        b"NEW-BUNDLE-2",
        b"NEW-CERT-2",
        b"NEW-KEY-2",
        b"NEW-META-2",
        |path, bytes, mode| {
            if path == mgr.meta_path() {
                return Err(CaError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected meta write failure",
                )));
            }
            write_atomic(path, bytes, mode)
        },
    );
    assert!(matches!(err_meta, Err((_, false))));
    assert_eq!(fs::read(mgr.bundle_path()).unwrap(), orig_bundle);
    assert_eq!(fs::read(&orig.cert_path).unwrap(), orig_cert);
    assert_eq!(fs::read(&orig.key_path).unwrap(), orig_key);
    assert_eq!(fs::read(mgr.meta_path()).unwrap(), orig_meta);

    // Rollback failure itself must be propagated with `disk_dirty = true`.
    let mut fail_cert_restore = false;
    let err_rb = persist_ca_bundle_with(
        &mgr.bundle_path(),
        &mgr.cert_path(),
        &mgr.key_path(),
        &mgr.meta_path(),
        b"NEW-BUNDLE-3",
        b"NEW-CERT-3",
        b"NEW-KEY-3",
        b"NEW-META-3",
        |path, bytes, mode| {
            if path == mgr.key_path() {
                fail_cert_restore = true;
                return Err(CaError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected key write failure",
                )));
            }
            if fail_cert_restore && path == mgr.cert_path() {
                return Err(CaError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected rollback failure",
                )));
            }
            write_atomic(path, bytes, mode)
        },
    );
    let (rb_err, disk_dirty) = err_rb.expect_err("rollback failure must return Err");
    assert!(disk_dirty, "rollback failure must flag disk_dirty=true");
    assert!(
        matches!(rb_err, CaError::PersistAndRollbackFailed { .. }),
        "rollback failure must be surfaced as PersistAndRollbackFailed: {rb_err}"
    );
}

#[test]
fn torn_projected_files_self_heal_from_authoritative_bundle_preserving_ca() {
    let dir1 = tempdir().unwrap();
    let mgr1 = MitmCaManager::new(dir1.path().to_path_buf());
    let ca1 = mgr1.ensure_ca().expect("CA 1");
    let orig_cert = fs::read_to_string(&ca1.cert_path).unwrap();

    let dir2 = tempdir().unwrap();
    let mgr2 = MitmCaManager::new(dir2.path().to_path_buf());
    let ca2 = mgr2.ensure_ca().expect("CA 2");

    // Simulate crash tear: `.crt` was replaced with CA 2's cert while `mitm-ca-bundle.json`
    // still holds intact authoritative CA 1.
    fs::copy(&ca2.cert_path, &ca1.cert_path).unwrap();
    mgr1.clear_leaf_cache();

    let healed = mgr1
        .ensure_ca()
        .expect("ensure_ca must self-heal torn .crt from mitm-ca-bundle.json");
    assert_eq!(
        healed.metadata.sha256_fingerprint, ca1.metadata.sha256_fingerprint,
        "self-healing from authoritative bundle must preserve the existing Root CA"
    );
    assert_eq!(fs::read_to_string(&ca1.cert_path).unwrap(), orig_cert);

    let leaf = mgr1
        .issue_leaf_cert("healed.example.com")
        .expect("healed CA must issue valid leaves");
    assert_eq!(leaf.ca_fingerprint, ca1.metadata.sha256_fingerprint);
}

#[test]
fn mismatched_ca_without_bundle_fails_closed_instead_of_silently_regenerating() {
    let dir1 = tempdir().unwrap();
    let mgr1 = MitmCaManager::new(dir1.path().to_path_buf());
    let ca1 = mgr1.ensure_ca().expect("CA 1");

    let dir2 = tempdir().unwrap();
    let mgr2 = MitmCaManager::new(dir2.path().to_path_buf());
    let ca2 = mgr2.ensure_ca().expect("CA 2");

    // Remove authoritative bundle and replace ONLY `mitm-ca.crt` with CA 2's cert while
    // keeping CA 1's key (unrecoverable corruption/mismatch).
    fs::remove_file(mgr1.bundle_path()).unwrap();
    fs::copy(&ca2.cert_path, &ca1.cert_path).unwrap();
    let corrupted_cert_before = fs::read(&ca1.cert_path).unwrap();
    let key_before = fs::read(&ca1.key_path).unwrap();
    mgr1.clear_leaf_cache();

    // `issue_leaf_cert` must reject the mismatched pair.
    let err = mgr1
        .issue_leaf_cert("broken.example.com")
        .expect_err("mismatched CA cert and key must fail leaf issuance");
    assert!(matches!(err, CaError::KeyCertMismatch), "err={err}");

    // `ensure_ca` must FAIL CLOSED instead of silently regenerating & wiping on-disk CA files.
    let ensure_err = mgr1
        .ensure_ca()
        .expect_err("ensure_ca must fail closed on corrupt/mismatched CA without bundle");
    assert!(
        matches!(ensure_err, CaError::KeyCertMismatch),
        "err={ensure_err}"
    );
    assert_eq!(fs::read(&ca1.cert_path).unwrap(), corrupted_cert_before);
    assert_eq!(fs::read(&ca1.key_path).unwrap(), key_before);

    // Explicit `regenerate_ca` cleanly replaces the corrupted CA with a fresh matching bundle.
    let repaired = mgr1
        .regenerate_ca()
        .expect("explicit regenerate_ca repairs");
    assert_ne!(
        repaired.metadata.sha256_fingerprint,
        ca2.metadata.sha256_fingerprint
    );
    let leaf = mgr1
        .issue_leaf_cert("repaired.example.com")
        .expect("repaired CA must sign valid leaves");
    assert_eq!(leaf.ca_fingerprint, repaired.metadata.sha256_fingerprint);
}

#[test]
fn concurrent_ensure_ca_on_empty_dir_generates_single_root_ca() {
    use std::sync::{Arc, Barrier};

    let dir = tempdir().unwrap();
    let mgr = Arc::new(MitmCaManager::new(dir.path().to_path_buf()));
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let mgr = Arc::clone(&mgr);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            mgr.ensure_ca()
                .expect("concurrent ensure_ca must succeed")
                .metadata
                .sha256_fingerprint
        }));
    }
    let fps: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let first = &fps[0];
    assert!(
        fps.iter().all(|fp| fp == first),
        "concurrent ensure_ca calls must converge to one identical CA (fps={fps:?})"
    );
}

#[test]
fn ensure_ca_rebuilds_missing_or_corrupt_metadata_without_regenerating_root_ca() {
    let dir = tempdir().unwrap();
    let mgr = MitmCaManager::new(dir.path().to_path_buf());
    let original = mgr.ensure_ca().expect("initial CA");

    // Case 1: Delete only `mitm-ca.json` while `.crt` and `.key` remain intact & matched.
    fs::remove_file(mgr.meta_path()).unwrap();
    let recovered = mgr.ensure_ca().expect("recover missing metadata");
    assert_eq!(
        recovered.metadata.sha256_fingerprint, original.metadata.sha256_fingerprint,
        "missing mitm-ca.json must NOT regenerate an already valid Root CA"
    );
    assert_eq!(
        recovered.metadata.not_before_date,
        original.metadata.not_before_date
    );
    assert_eq!(
        recovered.metadata.not_after_date,
        original.metadata.not_after_date
    );
    assert!(mgr.meta_path().exists(), "mitm-ca.json should be rewritten");

    // Case 2: Corrupt `mitm-ca.json` with invalid JSON.
    fs::write(mgr.meta_path(), b"{broken json").unwrap();
    let recovered2 = mgr.ensure_ca().expect("recover corrupt metadata");
    assert_eq!(
        recovered2.metadata.sha256_fingerprint,
        original.metadata.sha256_fingerprint
    );
}

#[test]
fn terminal_trust_env_uses_combined_ca_bundle_for_ssl_and_requests() {
    let dir = tempdir().unwrap();
    let mgr = MitmCaManager::new(dir.path().to_path_buf());
    let ca = mgr.ensure_ca().expect("init CA");
    let ca_pem = fs::read_to_string(&ca.cert_path).unwrap();

    let cmd = mgr.terminal_trust_env_command();
    let bundle_path = mgr.ca_bundle_pem_path();
    assert!(bundle_path.exists(), "combined bundle PEM must be created");
    let bundle_text = fs::read_to_string(&bundle_path).unwrap();
    assert!(
        bundle_text.contains(ca_pem.trim()),
        "combined bundle must contain ProxyTap Root CA"
    );
    if Path::new("/etc/ssl/cert.pem").exists() {
        assert!(
            bundle_text.matches("-----BEGIN CERTIFICATE-----").count() > 1,
            "combined bundle must preserve macOS system roots alongside ProxyTap CA"
        );
    }

    let bundle_str = bundle_path.display().to_string();
    let cert_str = ca.cert_path.display().to_string();
    assert!(
        cmd.contains(&format!("SSL_CERT_FILE=\"{bundle_str}\"")),
        "SSL_CERT_FILE should point to combined bundle: {cmd}"
    );
    assert!(
        cmd.contains(&format!("REQUESTS_CA_BUNDLE=\"{bundle_str}\"")),
        "REQUESTS_CA_BUNDLE should point to combined bundle: {cmd}"
    );
    assert!(
        cmd.contains(&format!("NODE_EXTRA_CA_CERTS=\"{cert_str}\"")),
        "NODE_EXTRA_CA_CERTS should stay pointed at ProxyTap CA cert: {cmd}"
    );

    // Regenerating CA updates the combined bundle with the new CA cert.
    let ca2 = mgr.regenerate_ca().expect("regen CA");
    let ca2_pem = fs::read_to_string(&ca2.cert_path).unwrap();
    let bundle_text2 = fs::read_to_string(&bundle_path).unwrap();
    assert!(bundle_text2.contains(ca2_pem.trim()));
    assert!(!bundle_text2.contains(ca_pem.trim()));
}

#[test]
fn issue_leaf_cert_reuses_in_memory_root_ca_across_distinct_hosts_until_invalidated() {
    let dir = tempdir().unwrap();
    let mgr = MitmCaManager::new(dir.path().to_path_buf());
    let ca = mgr.ensure_ca().expect("init CA");

    let l1 = mgr.issue_leaf_cert("a.example.com").expect("leaf 1");
    assert_eq!(l1.ca_fingerprint, ca.metadata.sha256_fingerprint);
    let loads_after_first = mgr.root_ca_disk_loads();
    assert_eq!(loads_after_first, 1);

    for host in [
        "b.example.com",
        "c.example.com",
        "d.example.com",
        "e.example.com",
    ] {
        let leaf = mgr.issue_leaf_cert(host).expect("subsequent leaf");
        assert_eq!(leaf.ca_fingerprint, ca.metadata.sha256_fingerprint);
    }
    assert_eq!(
        mgr.root_ca_disk_loads(),
        1,
        "distinct subdomain misses must reuse cached in-memory Root CA without rereading disk"
    );

    // Explicitly clearing cache must invalidate cached Root CA so next issuance reloads from disk.
    mgr.clear_leaf_cache();
    let _ = mgr
        .issue_leaf_cert("f.example.com")
        .expect("leaf after clear");
    assert_eq!(mgr.root_ca_disk_loads(), 2);

    // Regenerating CA must also invalidate cached Root CA and sign under the new CA.
    let ca2 = mgr.regenerate_ca().expect("regenerate CA");
    let l_new = mgr
        .issue_leaf_cert("g.example.com")
        .expect("leaf after regen");
    assert_eq!(l_new.ca_fingerprint, ca2.metadata.sha256_fingerprint);
    assert!(l_new.ca_generation > l1.ca_generation);
    assert_eq!(mgr.root_ca_disk_loads(), 3);

    // Concurrent `regenerate_ca` + `issue_leaf_cert` must never associate an old-CA leaf with the
    // new `ca_generation`.
    let mgr_arc = std::sync::Arc::new(mgr);
    let m1 = std::sync::Arc::clone(&mgr_arc);
    let writer = std::thread::spawn(move || {
        for _ in 0..4 {
            let _ = m1.regenerate_ca();
        }
    });
    for i in 0..20 {
        let host = format!("race-{i}.example.com");
        if let Ok(bundle) = mgr_arc.issue_leaf_cert(&host) {
            // Every returned bundle carries a valid generation <= current generation.
            assert!(bundle.ca_generation <= mgr_arc.ca_generation());
        }
    }
    writer.join().unwrap();
    let final_ca = mgr_arc.ensure_ca().expect("final ensure");
    let final_gen = mgr_arc.ca_generation();
    let after_race = mgr_arc
        .issue_leaf_cert("race-0.example.com")
        .expect("post-race leaf");
    assert_eq!(after_race.ca_generation, final_gen);
    assert_eq!(
        after_race.ca_fingerprint,
        final_ca.metadata.sha256_fingerprint
    );
}
