use std::net::SocketAddr;
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use proxytap_core::pac::{
    BUNDLED_GFWLIST_B64, PacRuleAction, PacRuleSource, PacServer, compile_rules,
    compile_rules_detailed, decode_gfwlist, fetch_gfwlist, generate_pac, generate_pac_with_mitm,
};
use proxytap_mitm::{MitmConfig, MitmRule, MitmRuleAction};

#[test]
fn bundled_gfwlist_decodes_and_compiles_thousands_of_domains() {
    let text = decode_gfwlist(BUNDLED_GFWLIST_B64).expect("bundled gfwlist must decode");
    assert!(text.contains("[AutoProxy"));
    let rules = compile_rules(&text, "");
    assert!(
        rules.proxy_domains.len() > 1000,
        "expected >1000 proxy domains, got {}",
        rules.proxy_domains.len()
    );
    assert!(rules.proxy_domains.contains("google.com"));
    assert!(
        rules.proxy_domains.contains("google"),
        "official ||google brand-TLD rule must compile so antigravity.google routes via proxy"
    );
    assert!(rules.proxy_domains.contains("openai.com"));
    assert!(rules.proxy_domains.contains("chatgpt.com"));
    assert!(!rules.proxy_domains.contains("feishu.cn"));
}

#[test]
fn compile_rules_applies_precedence_and_skips_regex_and_keywords() {
    let gfwlist = "\
[AutoProxy 0.2.9]
! comment line
||blocked.com
@@||allowed.cn
|https://port-site.org:8443/a/b?q=1
/^https?:\\/\\/regex\\.example/
plainkeyword
";
    let user_rules = "\
! user overrides
@@||sub.blocked.com
||allowed.cn
.dot-domain.net
";

    let compiled = compile_rules(gfwlist, user_rules);
    assert!(compiled.proxy_domains.contains("blocked.com"));
    assert!(compiled.direct_domains.contains("sub.blocked.com"));
    assert!(compiled.proxy_domains.contains("allowed.cn"));
    assert!(
        !compiled.direct_domains.contains("allowed.cn"),
        "user proxy rule must override GFWList @@ exception"
    );
    assert!(compiled.proxy_domains.contains("port-site.org"));
    assert!(compiled.proxy_domains.contains("dot-domain.net"));
    assert_eq!(compiled.skipped_count, 2);

    let detailed = compile_rules_detailed(gfwlist, user_rules);
    assert_eq!(detailed.compiled, compiled);
    assert_eq!(detailed.user_count, 3);
    assert_eq!(detailed.gfwlist_count, 2);
    // User rules appear first in merged overview
    assert!(
        detailed.entries[..3]
            .iter()
            .all(|e| e.source == PacRuleSource::User)
    );
    let allowed = detailed
        .entries
        .iter()
        .find(|e| e.domain == "allowed.cn")
        .unwrap();
    assert_eq!(allowed.action, PacRuleAction::Proxy);
    assert_eq!(allowed.source, PacRuleSource::User);
    assert_eq!(allowed.expression(), "||allowed.cn");

    let sub_blocked = detailed
        .entries
        .iter()
        .find(|e| e.domain == "sub.blocked.com")
        .unwrap();
    assert_eq!(sub_blocked.action, PacRuleAction::Direct);
    assert_eq!(sub_blocked.source, PacRuleSource::User);
    assert_eq!(sub_blocked.expression(), "@@||sub.blocked.com");
}

#[test]
fn generate_pac_rewrites_wildcard_host_and_evaluates_correctly_in_jxa() {
    let gfwlist = "||blocked.com\n@@||allowed.cn\n";
    let user = "@@||sub.blocked.com\n||allowed.cn\n";
    let compiled = compile_rules(gfwlist, user);
    let pac = generate_pac(&compiled, "0.0.0.0", 1087);

    assert!(pac.contains("PROXY 127.0.0.1:1087; DIRECT"));
    assert!(!pac.contains("0.0.0.0"));

    // Actually execute FindProxyForURL using macOS JavaScript for Automation (osascript).
    let script = format!(
        "{pac}\n\
         const out = [\n\
           FindProxyForURL('https://api.blocked.com/v1', 'api.blocked.com'),\n\
           FindProxyForURL('https://sub.blocked.com/', 'sub.blocked.com'),\n\
           FindProxyForURL('https://deep.sub.blocked.com/', 'deep.sub.blocked.com'),\n\
           FindProxyForURL('https://allowed.cn/', 'allowed.cn'),\n\
           FindProxyForURL('https://example.local/', 'example.local'),\n\
           FindProxyForURL('http://127.0.0.1:8080/', '127.0.0.1')\n\
         ];\n\
         JSON.stringify(out);\n"
    );

    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .output()
        .expect("osascript must run on macOS");
    assert!(
        output.status.success(),
        "osascript failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let results: Vec<String> = serde_json::from_str(&stdout).expect("valid JSON output");
    assert_eq!(
        results,
        vec![
            "PROXY 127.0.0.1:1087; DIRECT",
            "DIRECT",
            "DIRECT",
            "PROXY 127.0.0.1:1087; DIRECT",
            "DIRECT",
            "DIRECT",
        ]
    );
}

#[tokio::test]
async fn pac_server_serves_content_type_and_hot_swaps_script() {
    let server = PacServer::start(0, "pac-v1".to_string())
        .await
        .expect("start pac server");
    let addr = server.local_addr();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let resp = client
        .get(format!("http://{addr}/proxy.pac?t=12345"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/x-ns-proxy-autoconfig")
    );
    assert_eq!(resp.text().await.unwrap(), "pac-v1");

    server.update_pac("pac-v2".to_string());
    let resp2 = client
        .get(format!("http://{addr}/proxy.pac"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.text().await.unwrap(), "pac-v2");

    let resp404 = client
        .get(format!("http://{addr}/other"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp404.status(), 404);

    server.shutdown().await;
}

#[tokio::test]
async fn pac_server_closes_connection_immediately_even_when_client_requests_keep_alive() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::{Duration, timeout};

    let server = PacServer::start(0, "pac-close-test".to_string())
        .await
        .expect("start pac server");
    let addr = server.local_addr();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();

    // Server must close the socket right after sending the PAC script instead of holding FDs open.
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .expect("PAC server must close socket promptly")
        .expect("read response to EOF");

    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("200 OK"), "unexpected response: {text}");
    assert!(
        text.to_ascii_lowercase().contains("connection: close"),
        "missing Connection: close header: {text}"
    );
    assert!(text.ends_with("pac-close-test"));

    server.shutdown().await;
}

#[tokio::test]
async fn fetch_gfwlist_downloads_and_rejects_invalid_base64() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let valid_b64 = STANDARD.encode("[AutoProxy 0.2.9]\n||example.org\n");
    let valid_clone = valid_b64.clone();

    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let valid_body = valid_clone.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let body = if req.uri().path() == "/ok" {
                                valid_body.clone()
                            } else {
                                "!!!not-valid-base64!!!".to_string()
                            };
                            async move {
                                Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(body))))
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    let ok = fetch_gfwlist(&format!("http://{addr}/ok"), None)
        .await
        .expect("valid base64 should succeed");
    assert_eq!(ok.trim(), valid_b64);

    let err = fetch_gfwlist(&format!("http://{addr}/bad"), None).await;
    assert!(err.is_err());

    task.abort();
}

#[test]
fn generated_pac_js_matches_shared_cross_language_fixture() {
    #[derive(serde::Deserialize)]
    struct Case {
        host: String,
        expect_proxy: bool,
    }
    #[derive(serde::Deserialize)]
    struct Fixture {
        proxy_domains: Vec<String>,
        direct_domains: Vec<String>,
        cases: Vec<Case>,
    }

    let raw = include_str!("../../../tests/fixtures/pac_routing_cases.json");
    let fixture: Fixture = serde_json::from_str(raw).expect("valid fixture json");
    let compiled = proxytap_core::pac::CompiledRules {
        proxy_domains: fixture.proxy_domains.into_iter().collect(),
        direct_domains: fixture.direct_domains.into_iter().collect(),
        skipped_count: 0,
    };
    let pac = generate_pac(&compiled, "127.0.0.1", 1087);
    let hosts_json = serde_json::to_string(
        &fixture
            .cases
            .iter()
            .map(|c| c.host.as_str())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let script = format!(
        "{pac}\n\
         const hosts = {hosts_json};\n\
         JSON.stringify(hosts.map(h => FindProxyForURL('https://' + h + '/', h) !== 'DIRECT'));\n"
    );

    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .output()
        .expect("osascript must run on macOS");
    assert!(
        output.status.success(),
        "osascript failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let results: Vec<bool> =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    for (case, actual) in fixture.cases.iter().zip(results) {
        assert_eq!(
            actual, case.expect_proxy,
            "JS PAC mismatch for host {}",
            case.host
        );
    }
}

#[test]
fn generate_pac_with_mitm_routes_mitm_hosts_through_local_proxy_in_jxa() {
    let compiled = compile_rules("||google.com\n", "");
    let mitm = MitmConfig {
        enabled: true,
        rules: vec![
            MitmRule {
                id: "skip".to_string(),
                name: "Skip".to_string(),
                enabled: true,
                apps: vec!["*".to_string()],
                hosts: vec!["skip.baidu.com".to_string()],
                action: MitmRuleAction::Bypass,
                url_rules: Vec::new(),
                header_rewrites: Vec::new(),
            },
            MitmRule {
                id: "dec".to_string(),
                name: "Decrypt Baidu, Range & Local Dev".to_string(),
                enabled: true,
                apps: vec!["*".to_string()],
                hosts: vec![
                    "*.baidu.com".to_string(),
                    "1.1.1.1-2.2.2.2".to_string(),
                    "127.0.0.1".to_string(),
                ],
                action: MitmRuleAction::Decrypt,
                url_rules: Vec::new(),
                header_rewrites: Vec::new(),
            },
        ],
        ..MitmConfig::default()
    };
    let pac = generate_pac_with_mitm(&compiled, Some(&mitm), "127.0.0.1", 1087);
    let script = format!(
        "{pac}\n\
         JSON.stringify([\n\
           FindProxyForURL('https://www.baidu.com/', 'www.baidu.com'),\n\
           FindProxyForURL('https://skip.baidu.com/', 'skip.baidu.com'),\n\
           FindProxyForURL('https://1.2.3.4/', '1.2.3.4'),\n\
           FindProxyForURL('https://127.0.0.1:8443/', '127.0.0.1'),\n\
           FindProxyForURL('http://127.0.0.1:1089/proxy.pac', '127.0.0.1'),\n\
           FindProxyForURL('http://127.0.0.1:1087/', '127.0.0.1'),\n\
           FindProxyForURL('https://example.cn/', 'example.cn'),\n\
           FindProxyForURL('https://www.google.com/', 'www.google.com')\n\
         ]);\n"
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .output()
        .expect("osascript runs on macOS");
    assert!(
        output.status.success(),
        "osascript failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let res: Vec<String> =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        res,
        vec![
            "PROXY 127.0.0.1:1087; DIRECT",
            "DIRECT",
            "PROXY 127.0.0.1:1087; DIRECT",
            "PROXY 127.0.0.1:1087; DIRECT",
            "DIRECT",
            "DIRECT",
            "DIRECT",
            "PROXY 127.0.0.1:1087; DIRECT",
        ]
    );
}

#[test]
fn generate_pac_routes_plain_http_rewrites_when_mitm_is_off_in_jxa() {
    use proxytap_mitm::{HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget};

    let compiled = compile_rules("||google.com\n", "");
    let mitm = MitmConfig {
        enabled: false, // MITM OFF!
        rules: vec![
            MitmRule {
                id: "skip".to_string(),
                name: "Skip Apple".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*.apple.com".to_string()],
                action: MitmRuleAction::Bypass,
                url_rules: Vec::new(),
                header_rewrites: Vec::new(),
            },
            MitmRule {
                id: "all".to_string(),
                name: "All HTTP rewrite".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["*".to_string()],
                action: MitmRuleAction::Decrypt,
                url_rules: Vec::new(),
                header_rewrites: vec![HeaderRewriteAction {
                    id: "rw1".to_string(),
                    enabled: true,
                    target: HeaderRewriteTarget::Request,
                    op: HeaderRewriteOp::Set,
                    name: "X-Debug".to_string(),
                    value: "1".to_string(),
                }],
            },
        ],
        ..MitmConfig::default()
    };
    let pac = generate_pac_with_mitm(&compiled, Some(&mitm), "127.0.0.1", 1087);
    let script = format!(
        "{pac}\n\
         JSON.stringify([\n\
           FindProxyForURL('http://www.baidu.com/test', 'www.baidu.com'),\n\
           FindProxyForURL('ws://127.0.0.1:8080/ws', '127.0.0.1'),\n\
           FindProxyForURL('https://www.baidu.com/test', 'www.baidu.com'),\n\
           FindProxyForURL('http://captive.apple.com/hotspot', 'captive.apple.com'),\n\
           FindProxyForURL('http://127.0.0.1:1089/proxy.pac', '127.0.0.1'),\n\
           FindProxyForURL('https://www.google.com/', 'www.google.com')\n\
         ]);\n"
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .output()
        .expect("osascript runs on macOS");
    assert!(
        output.status.success(),
        "osascript failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let res: Vec<String> =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        res,
        vec![
            "PROXY 127.0.0.1:1087; DIRECT", // plain HTTP -> intercepted even when MITM is OFF
            "PROXY 127.0.0.1:1087; DIRECT", // plain WS -> intercepted
            "DIRECT",                       // HTTPS domestic -> untouched when MITM is OFF
            "DIRECT",                       // Apple skip stops catch-all `*`
            "DIRECT",                       // Self PAC URL stays direct
            "PROXY 127.0.0.1:1087; DIRECT", // HTTPS proxy domain still uses proxy
        ]
    );
}

#[test]
fn generate_pac_with_mitm_supports_ipv6_exact_cidr_and_range_in_jxa() {
    let compiled = compile_rules("", "");
    let mitm = MitmConfig {
        enabled: true,
        rules: vec![
            MitmRule {
                id: "v6-bypass".to_string(),
                name: "Skip specific v6".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["2001:db8::99".to_string()],
                action: MitmRuleAction::Bypass,
                url_rules: Vec::new(),
                header_rewrites: Vec::new(),
            },
            MitmRule {
                id: "v6-cidr".to_string(),
                name: "Decrypt v6 CIDR".to_string(),
                enabled: true,
                apps: Vec::new(),
                hosts: vec!["2001:db8::/32".to_string(), "fd00::10-fd00::20".to_string()],
                action: MitmRuleAction::Decrypt,
                url_rules: Vec::new(),
                header_rewrites: Vec::new(),
            },
        ],
        ..MitmConfig::default()
    };
    let pac = generate_pac_with_mitm(&compiled, Some(&mitm), "127.0.0.1", 1087);
    let script = format!(
        "{pac}\n\
         JSON.stringify([\n\
           FindProxyForURL('https://[2001:db8::1]/a', '[2001:db8::1]'),\n\
           FindProxyForURL('https://[2001:0db8:0000:0000::99]/b', '2001:0db8:0000:0000::99'),\n\
           FindProxyForURL('https://[fd00::15]/c', '[fd00::15%en0]'),\n\
           FindProxyForURL('https://[fd00::25]/d', 'fd00::25')\n\
         ]);\n"
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .output()
        .expect("osascript runs on macOS");
    assert!(
        output.status.success(),
        "osascript failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let res: Vec<String> =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        res,
        vec![
            "PROXY 127.0.0.1:1087; DIRECT", // matches 2001:db8::/32
            "DIRECT",                       // matches exact bypass 2001:db8::99 (expanded form!)
            "PROXY 127.0.0.1:1087; DIRECT", // matches fd00::10-fd00::20 with brackets+zone stripped
            "DIRECT",                       // outside range
        ]
    );
}

#[tokio::test]
async fn fetch_gfwlist_rejects_oversized_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let oversized_len = 4 * 1024 * 1024 + 1024;
    let task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let _ = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |_req: Request<hyper::body::Incoming>| async move {
                        let body = vec![b'A'; oversized_len];
                        Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(body))))
                    }),
                )
                .await;
        }
    });

    let err = fetch_gfwlist(&format!("http://{addr}/huge"), None)
        .await
        .expect_err("oversized gfwlist must be rejected");
    assert!(
        matches!(err, proxytap_core::pac::PacError::ResponseTooLarge { .. }),
        "unexpected err: {err}"
    );
    task.abort();
}

#[test]
fn generate_pac_handles_ipv6_loopback_and_domains_starting_with_127_or_169_254() {
    let compiled = compile_rules("||127.com\n||169.254.example.org\n||google.com\n", "");
    let pac_v6 = generate_pac(&compiled, "::1", 1087);
    assert!(
        pac_v6.contains("PROXY localhost:1087; DIRECT"),
        "IPv6 loopback listen_addr must emit CFNetwork-compatible localhost directive: {pac_v6}"
    );
    assert!(
        !pac_v6.contains("PROXY ::1:1087"),
        "PAC must not emit unbracketed IPv6 literal"
    );

    let pac_ula = generate_pac(&compiled, "fd00::1", 1087);
    assert!(
        pac_ula.contains("PROXY [fd00::1]:1087; DIRECT"),
        "non-loopback IPv6 listen_addr must be bracketed: {pac_ula}"
    );

    let script = format!(
        "{pac_v6}\n\
         JSON.stringify([\n\
           FindProxyForURL('https://127.com/', '127.com'),\n\
           FindProxyForURL('https://169.254.example.org/', '169.254.example.org'),\n\
           FindProxyForURL('http://127.0.0.1:8080/', '127.0.0.1'),\n\
           FindProxyForURL('http://169.254.169.254/latest/meta-data/', '169.254.169.254'),\n\
           FindProxyForURL('http://[::1]:1087/', '[::1]'),\n\
           FindProxyForURL('https://google.com/', 'google.com')\n\
         ]);\n"
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .output()
        .expect("osascript runs on macOS");
    assert!(
        output.status.success(),
        "osascript failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let res: Vec<String> =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        res,
        vec![
            "PROXY localhost:1087; DIRECT", // 127.com is a domain, NOT an IPv4 loopback!
            "PROXY localhost:1087; DIRECT", // 169.254.example.org is a domain, NOT link-local IPv4!
            "DIRECT",                       // actual 127.0.0.1 stays DIRECT
            "DIRECT",                       // actual 169.254.169.254 stays DIRECT
            "DIRECT",                       // self loopback endpoint stays DIRECT
            "PROXY localhost:1087; DIRECT", // google.com uses localhost:1087
        ]
    );
}

#[test]
fn generate_pac_with_mitm_matches_rust_on_ipv4_mapped_ipv6_trailing_dots_and_multi_dash() {
    let compiled = compile_rules("", "");
    let mitm = proxytap_mitm::MitmConfig {
        enabled: true,
        rules: vec![proxytap_mitm::MitmRule {
            id: "parity".to_string(),
            name: "Parity edge cases".to_string(),
            enabled: true,
            apps: Vec::new(),
            hosts: vec![
                "1.2.3.0/24".to_string(),
                "10.20.0.1-10.20.0.5".to_string(),
                "8.8.4.4".to_string(),
                "*.example.com.".to_string(),
                "my-multi-dash-host.org".to_string(),
                "1.2.3.0/24/8".to_string(),
                "9.9.9.1-9.9.9.2-extra".to_string(),
                ".".to_string(),
            ],
            action: proxytap_mitm::MitmRuleAction::Decrypt,
            url_rules: Vec::new(),
            header_rewrites: Vec::new(),
        }],
        rules_initialized: true,
    };
    let pac = generate_pac_with_mitm(&compiled, Some(&mitm), "127.0.0.1", 1087);

    let hosts = [
        "[::ffff:1.2.3.99]",
        "::ffff:10.20.0.3",
        "::ffff:8.8.4.4",
        "::ffff:1.2.4.1",
        "api.example.com.",
        "api.example.com",
        "my-multi-dash-host.org",
        "9.9.9.1",
        "9.9.9.1-9.9.9.2-extra",
        "unmatched.example",
    ];
    let js_calls: Vec<String> = hosts
        .iter()
        .map(|h| format!("FindProxyForURL('https://{h}/', '{h}')"))
        .collect();
    let script = format!("{pac}\nJSON.stringify([{}]);\n", js_calls.join(", "));
    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .output()
        .expect("osascript runs on macOS");
    assert!(
        output.status.success(),
        "osascript failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let results: Vec<String> =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();

    for (host, actual) in hosts.iter().zip(results.iter()) {
        let rust_decrypt = proxytap_mitm::evaluate_mitm_for_pac_host(&mitm, host);
        let expected = if rust_decrypt {
            "PROXY 127.0.0.1:1087; DIRECT"
        } else {
            "DIRECT"
        };
        assert_eq!(
            actual, expected,
            "PAC JS / Rust mismatch for host '{host}' (rust_decrypt={rust_decrypt})"
        );
    }
}

#[test]
fn generate_pac_with_url_rules_supports_bypass_https_with_active_http_rewrite_in_jxa() {
    use proxytap_mitm::{
        HeaderRewriteAction, HeaderRewriteOp, HeaderRewriteTarget, MitmConfig, MitmRule,
        MitmRuleAction, UrlRewriteRule, UrlRuleAction, UrlScheme,
    };

    let compiled = compile_rules("", "");
    let mitm = MitmConfig {
        enabled: true,
        rules: vec![
            MitmRule {
                id: "bypass-with-http".to_string(),
                name: "Apple Bypass + HTTP".to_string(),
                enabled: true,
                action: MitmRuleAction::Bypass,
                url_rules: vec![UrlRewriteRule {
                    id: "u1".to_string(),
                    enabled: true,
                    scheme: UrlScheme::Any,
                    host: "*.apple.com".to_string(),
                    path: "/config*".to_string(),
                    action: UrlRuleAction::Rewrite,
                    stop_after_match: false,
                    header_rewrites: vec![HeaderRewriteAction {
                        id: "h1".to_string(),
                        enabled: true,
                        target: HeaderRewriteTarget::Request,
                        op: HeaderRewriteOp::Set,
                        name: "X-Test".to_string(),
                        value: "1".to_string(),
                    }],
                    json_rewrites: Vec::new(),
                }],
                ..Default::default()
            },
            MitmRule {
                id: "http-only-block".to_string(),
                name: "HTTP Only Block".to_string(),
                enabled: true,
                action: MitmRuleAction::Decrypt,
                url_rules: vec![
                    UrlRewriteRule {
                        id: "u-ret".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Http,
                        host: "safe.example.org".to_string(),
                        path: "/*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: true,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    },
                    UrlRewriteRule {
                        id: "u-fall".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Http,
                        host: "fallthrough.example.org".to_string(),
                        path: "/*".to_string(),
                        action: UrlRuleAction::Rewrite,
                        stop_after_match: false,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    },
                    UrlRewriteRule {
                        id: "u2".to_string(),
                        enabled: true,
                        scheme: UrlScheme::Http,
                        host: "*.example.org".to_string(),
                        path: "/*".to_string(),
                        action: UrlRuleAction::Block,
                        stop_after_match: false,
                        header_rewrites: Vec::new(),
                        json_rewrites: Vec::new(),
                    },
                ],
                ..Default::default()
            },
        ],
        rules_initialized: true,
    };
    let pac = generate_pac_with_mitm(&compiled, Some(&mitm), "127.0.0.1", 1087);
    let script = format!(
        "{pac}\nJSON.stringify([\
            FindProxyForURL('https://swscan.apple.com/config', 'swscan.apple.com'),\
            FindProxyForURL('http://swscan.apple.com/config', 'swscan.apple.com'),\
            FindProxyForURL('http://swscan.apple.com/download/huge.pkg', 'swscan.apple.com'),\
            FindProxyForURL('http://swscan.apple.com/Config', 'swscan.apple.com'),\
            FindProxyForURL('https://ads.example.org/', 'ads.example.org'),\
            FindProxyForURL('http://ads.example.org/banner', 'ads.example.org'),\
            FindProxyForURL('http://safe.example.org/home', 'safe.example.org'),\
            FindProxyForURL('http://fallthrough.example.org/home', 'fallthrough.example.org')\
        ]);\n"
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-l", "JavaScript", "-e", &script])
        .output()
        .expect("osascript runs on macOS");
    assert!(
        output.status.success(),
        "osascript failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let results: Vec<String> =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        results,
        vec![
            "DIRECT",                       // Bypass card skips https://swscan.apple.com
            "PROXY 127.0.0.1:1087; DIRECT", // Active http:// /config* path routed through proxy
            "DIRECT",                       // Unmatched /download path on same host stays DIRECT!
            "DIRECT",                       // Case-sensitive /Config does NOT match /config*
            "DIRECT",                       // http-only Block rule does NOT force HTTPS MITM
            "PROXY 127.0.0.1:1087; DIRECT", // http://ads.example.org routed to proxy for Block
            "DIRECT",                       // RETURN rule shields safe.example.org from lower Block
            "PROXY 127.0.0.1:1087; DIRECT", // Non-RETURN Rewrite falls through to lower Block
        ]
    );
}
