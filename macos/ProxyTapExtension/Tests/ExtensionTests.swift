import Foundation
import Network
import NetworkExtension

func assertEqual<T: Equatable>(_ a: T, _ b: T, _ msg: String, file: StaticString = #file, line: UInt = #line) {
    if a != b {
        fputs("FAIL (\(file):\(line)): \(msg) — expected \(b), got \(a)\n", stderr)
        exit(1)
    }
}

func assertTrue(_ cond: Bool, _ msg: String, file: StaticString = #file, line: UInt = #line) {
    if !cond {
        fputs("FAIL (\(file):\(line)): \(msg)\n", stderr)
        exit(1)
    }
}

/// Builds a minimal valid TLS 1.2/1.3 ClientHello record containing an SNI extension.
func buildClientHello(sni: String) -> Data {
    let hostBytes = Array(sni.utf8)
    var sniExtPayload: [UInt8] = []
    let listLen = 1 + 2 + hostBytes.count
    sniExtPayload.append(UInt8((listLen >> 8) & 0xFF))
    sniExtPayload.append(UInt8(listLen & 0xFF))
    sniExtPayload.append(0x00) // host_name
    sniExtPayload.append(UInt8((hostBytes.count >> 8) & 0xFF))
    sniExtPayload.append(UInt8(hostBytes.count & 0xFF))
    sniExtPayload.append(contentsOf: hostBytes)

    var extensions: [UInt8] = []
    // Dummy extension 0x0017 (extended_master_secret) first to test extension skipping
    extensions.append(contentsOf: [0x00, 0x17, 0x00, 0x00])
    // SNI extension 0x0000
    extensions.append(contentsOf: [0x00, 0x00])
    extensions.append(UInt8((sniExtPayload.count >> 8) & 0xFF))
    extensions.append(UInt8(sniExtPayload.count & 0xFF))
    extensions.append(contentsOf: sniExtPayload)

    var body: [UInt8] = []
    body.append(contentsOf: [0x03, 0x03]) // TLS 1.2 legacy version
    body.append(contentsOf: [UInt8](repeating: 0xAA, count: 32)) // Random
    body.append(0x00) // SessionID len = 0
    body.append(contentsOf: [0x00, 0x02, 0x13, 0x01]) // 1 cipher suite
    body.append(contentsOf: [0x01, 0x00]) // 1 compression method
    body.append(UInt8((extensions.count >> 8) & 0xFF))
    body.append(UInt8(extensions.count & 0xFF))
    body.append(contentsOf: extensions)

    var handshake: [UInt8] = [
        0x01,
        UInt8((body.count >> 16) & 0xFF),
        UInt8((body.count >> 8) & 0xFF),
        UInt8(body.count & 0xFF)
    ]
    handshake.append(contentsOf: body)

    var record: [UInt8] = [
        0x16, 0x03, 0x01,
        UInt8((handshake.count >> 8) & 0xFF),
        UInt8(handshake.count & 0xFF)
    ]
    record.append(contentsOf: handshake)
    return Data(record)
}

func runSnifferTests() {
    // 1. Complete TLS ClientHello
    let hello = buildClientHello(sni: "Api.GitHub.COM.")
    assertEqual(ProtocolSniffer.sniffHostname(from: hello), .hostname("api.github.com"), "TLS SNI extraction")

    // 2. Fragmented TLS ClientHello triggers needMoreData
    let partial = hello.prefix(24)
    assertEqual(ProtocolSniffer.sniffHostname(from: Data(partial)), .needMoreData, "Partial TLS ClientHello")

    // 2b. Multi-record TLS ClientHello (e.g. fragmented across 3 Handshake records + >8 KiB padded record)
    let helloBytes = Array(hello)
    let handshakePayload = Array(helloBytes.dropFirst(5))
    func wrapTlsRecord(_ chunk: [UInt8]) -> [UInt8] {
        return [0x16, 0x03, 0x01, UInt8((chunk.count >> 8) & 0xFF), UInt8(chunk.count & 0xFF)] + chunk
    }
    let rec1 = wrapTlsRecord(Array(handshakePayload[0..<18]))
    let rec2 = wrapTlsRecord(Array(handshakePayload[18..<45]))
    let rec3 = wrapTlsRecord(Array(handshakePayload[45...]))
    assertEqual(
        ProtocolSniffer.sniffHostname(from: Data(rec1)),
        .needMoreData,
        "First TLS fragment alone requests more data"
    )
    assertEqual(
        ProtocolSniffer.sniffHostname(from: Data(rec1 + rec2)),
        .needMoreData,
        "First two TLS fragments still request more data"
    )
    assertEqual(
        ProtocolSniffer.sniffHostname(from: Data(rec1 + rec2 + rec3)),
        .hostname("api.github.com"),
        "Reassembled multi-record TLS ClientHello extracts SNI"
    )

    // 2c. Large padded TLS ClientHello (>8192 bytes, split across 2 TLS records with SNI near the end)
    var largeExts: [UInt8] = []
    let padLen = 9000
    largeExts.append(contentsOf: [0x00, 0x15, UInt8((padLen >> 8) & 0xFF), UInt8(padLen & 0xFF)])
    largeExts.append(contentsOf: [UInt8](repeating: 0x00, count: padLen))
    let pqHost = Array("pq.example.org".utf8)
    let pqListLen = 1 + 2 + pqHost.count
    let pqExtLen = 2 + pqListLen
    largeExts.append(contentsOf: [
        0x00, 0x00,
        UInt8((pqExtLen >> 8) & 0xFF), UInt8(pqExtLen & 0xFF),
        UInt8((pqListLen >> 8) & 0xFF), UInt8(pqListLen & 0xFF),
        0x00,
        UInt8((pqHost.count >> 8) & 0xFF), UInt8(pqHost.count & 0xFF),
    ])
    largeExts.append(contentsOf: pqHost)
    var largeBody: [UInt8] = [0x03, 0x03]
    largeBody.append(contentsOf: [UInt8](repeating: 0xBB, count: 32))
    largeBody.append(0x00)
    largeBody.append(contentsOf: [0x00, 0x02, 0x13, 0x01])
    largeBody.append(contentsOf: [0x01, 0x00])
    largeBody.append(UInt8((largeExts.count >> 8) & 0xFF))
    largeExts.count <= 0xFFFF ? largeBody.append(UInt8(largeExts.count & 0xFF)) : ()
    largeBody.append(contentsOf: largeExts)
    let largeHandshake: [UInt8] = [
        0x01,
        UInt8((largeBody.count >> 16) & 0xFF),
        UInt8((largeBody.count >> 8) & 0xFF),
        UInt8(largeBody.count & 0xFF),
    ] + largeBody
    let splitAt = 5000
    let largeRecs = wrapTlsRecord(Array(largeHandshake[0..<splitAt])) + wrapTlsRecord(Array(largeHandshake[splitAt...]))
    assertEqual(
        ProtocolSniffer.sniffHostname(from: Data(largeRecs)),
        .hostname("pq.example.org"),
        "Multi-record >8KiB ClientHello extracts SNI past old 8KiB cap"
    )

    // 3. TLS SNI containing an IPv4 literal is rejected
    let ipHello = buildClientHello(sni: "1.1.1.1")
    assertEqual(ProtocolSniffer.sniffHostname(from: ipHello), .notDetected, "IPv4 SNI rejected")

    // 4. HTTP/1.1 Host header (case-insensitive + port stripping)
    let httpReq = Data("GET /index.html HTTP/1.1\r\nhOsT: Example.Org:8080\r\nUser-Agent: curl\r\n\r\n".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: httpReq), .hostname("example.org"), "HTTP Host extraction")

    // 5. Incomplete HTTP headers request more data (including truncated Host: value without \n!)
    let partialHttp = Data("GET / HTTP/1.1\r\nUser-Agent: curl\r\n".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: partialHttp), .needMoreData, "Partial HTTP headers")
    let truncatedHostLine = Data("GET / HTTP/1.1\r\nHost: api.exam".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: truncatedHostLine), .needMoreData, "Truncated Host header waits for LF")
    let completedHostLine = Data("GET / HTTP/1.1\r\nHost: api.example.com\r\n".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: completedHostLine), .hostname("api.example.com"), "Completed Host line extracted")

    // 6. WebDAV methods recognized while Redis inline GET is rejected
    let webdavReq = Data("PROPFIND /dav/ HTTP/1.1\r\nHost: dav.example.com\r\n\r\n".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: webdavReq), .hostname("dav.example.com"), "WebDAV PROPFIND Host extracted")
    assertTrue(ProtocolSniffer.looksLikePlainHttp(webdavReq), "WebDAV PROPFIND is plain HTTP")
    let redisGet = Data("GET mykey\r\n".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: redisGet), .notDetected, "Redis inline GET rejected")
    assertTrue(!ProtocolSniffer.looksLikePlainHttp(redisGet), "Redis inline GET is not plain HTTP")

    // 7. SSH / binary protocol not detected
    let sshBanner = Data("SSH-2.0-OpenSSH_9.7\r\n".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: sshBanner), .notDetected, "SSH banner not detected")
}

func runRuleEngineTests() {
    let engine = RuleEngine()
    let snap = RuntimeSnapshot(
        cmd: "update_config",
        proxyActive: true,
        mode: .pac,
        localHttpHost: "127.0.0.1",
        localHttpPort: 2087,
        defaultProxyId: nil,
        proxies: [
            ProxyServerConfig(
                id: "corp",
                name: "Corp",
                host: "10.9.0.1",
                port: 8080,
                username: "alice",
                password: "pw"
            )
        ],
        hostPid: 9999,
        ssServerHost: "1.2.3.4",
        ssServerPort: 8388,
        rules: [
            RuleConfig(
                id: "r1",
                name: "All Proxy",
                enabled: true,
                apps: ["com.apple.Terminal"],
                hosts: ["100.64.0.0/10"],
                ports: ["8000-9000"],
                action: .proxy,
                proxyId: "corp"
            ),
            RuleConfig(
                id: "r2",
                name: "Dangling Proxy Fallback",
                enabled: true,
                apps: ["*"],
                hosts: ["dangling.test"],
                ports: ["443"],
                action: .proxy,
                proxyId: "does-not-exist"
            )
        ],
        pacProxyDomains: ["google.com", "google", "openai.com", "chatgpt.com"],
        pacDirectDomains: ["dl.google.com"]
    )
    engine.update(snapshot: snap)

    // Built-in self PID bypass beats rules
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 9999, appIdentities: ["com.apple.Terminal"], hostname: "google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .direct,
        "Self PID bypass"
    )
    // Built-in self component bypass requires cryptographic Team-ID + exact ID verification!
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, signingIdentifier: "com.nullptrpanic.proxytap", verifiedSelfComponent: true, appIdentities: ["com.nullptrpanic.proxytap"], hostname: "google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .direct,
        "Verified self component bypass"
    )
    // Unverified signingIdentifier (e.g. different Team ID or ad-hoc signed binary claiming same ID or prefix) MUST NOT bypass!
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, signingIdentifier: "com.nullptrpanic.proxytap", verifiedSelfComponent: false, appIdentities: ["com.nullptrpanic.proxytap"], hostname: "google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "Unverified Team-ID signingIdentifier must NOT bypass anti-loop self-check"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, signingIdentifier: "com.nullptrpanic.proxytap.evil", verifiedSelfComponent: false, appIdentities: ["com.nullptrpanic.proxytap.evil"], hostname: "google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "Prefix-spoofed signingIdentifier must NOT bypass anti-loop self-check"
    )
    // Untrusted/spoofed executable name `proxytap-app` or spoofed appIdentities MUST NOT bypass!
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, signingIdentifier: "com.evil.spoof", verifiedSelfComponent: false, appIdentities: ["proxytap-app", "com.nullptrpanic.proxytap"], hostname: "google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "Spoofed appIdentities must NOT bypass anti-loop self-check"
    )
    // Built-in loopback & LAN bypass
    for ip in ["127.0.0.1", "::1", "192.168.1.1", "10.0.0.5"] {
        assertEqual(
            engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: nil, remoteIP: ip, remotePort: 80)),
            .direct,
            "Built-in bypass for \(ip)"
        )
    }

    // Custom proxy match
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["com.apple.Terminal"], hostname: nil, remoteIP: "100.64.5.1", remotePort: 8443)),
        .proxy(ResolvedProxy(host: "10.9.0.1", port: 8080, username: "alice", password: "pw", isLocalBuiltin: false)),
        "Custom corp proxy rule"
    )

    // Dangling proxy ID falls back to dynamic local HTTP host & port (2087)
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "dangling.test", remoteIP: "93.184.216.34", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "Dangling proxy_id falls back to dynamic local HTTP proxy"
    )

    // Default fallback follows unified PAC routing in PAC mode: GFWList/user-rule domains go via
    // proxy, while non-PAC domestic domains and direct overrides stay direct.
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "www.google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "PAC proxy domain uses default proxy"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["ChatGPT"], hostname: "chat.openai.com", remoteIP: "104.18.1.1", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "PAC openai.com routes via proxy"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["Google Chrome"], hostname: "antigravity.google", remoteIP: "142.250.1.1", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "PAC brand TLD google routes antigravity.google via proxy"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "dl.google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .direct,
        "PAC direct override beats parent proxy domain"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["Lark"], hostname: "msg16-frontier-hl.feishu.cn", remoteIP: "114.80.10.138", remotePort: 443)),
        .direct,
        "Unmatched domestic domain in PAC mode stays direct"
    )

    // Pre-peek fast path settles direct IP range rules without peeking
    let rangeSnap = RuntimeSnapshot(
        cmd: "update_config",
        proxyActive: true,
        mode: .pac,
        localHttpHost: "127.0.0.1",
        localHttpPort: 2087,
        defaultAction: .direct,
        defaultProxyId: nil,
        proxies: [],
        hostPid: 9999,
        ssServerHost: nil,
        ssServerPort: 0,
        rules: [
            RuleConfig(
                id: "r-range-direct",
                name: "Direct IP Range",
                enabled: true,
                apps: ["*"],
                hosts: ["1.1.1.1-2.2.2.2"],
                ports: [],
                action: .direct,
                proxyId: nil
            )
        ]
    )
    engine.update(snapshot: rangeSnap)
    assertEqual(
        engine.evaluatePrePeek(FlowInput(pid: 123, appIdentities: ["curl"], hostname: nil, remoteIP: "1.2.3.4", remotePort: 443)),
        .direct,
        "Pre-peek settles direct IP range without peeking"
    )
    assertEqual(
        engine.evaluatePrePeek(FlowInput(pid: 123, appIdentities: ["curl"], hostname: nil, remoteIP: "8.8.8.8", remotePort: 443)),
        .direct,
        "Pre-peek settles Direct default action immediately when no domain custom rules exist"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "unmatched.cn", remoteIP: "8.8.8.8", remotePort: 443)),
        .direct,
        "Default action Direct lets unmatched flows bypass proxy"
    )

    // Dynamic local HTTP port update applies cleanly to default proxy
    let globalPortSnap = RuntimeSnapshot(
        cmd: "update_config",
        proxyActive: true,
        mode: .global,
        localHttpHost: "127.0.0.1",
        localHttpPort: 3087,
        defaultProxyId: nil,
        proxies: [],
        hostPid: 9999,
        ssServerHost: "1.2.3.4",
        ssServerPort: 8388,
        rules: []
    )
    engine.update(snapshot: globalPortSnap)
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "anything.org", remoteIP: "93.184.216.34", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 3087, username: nil, password: nil, isLocalBuiltin: true)),
        "Default fallback tracks updated dynamic local proxy port"
    )

    // Validate Apple-legal NETransparentProxyNetworkSettings construction
    let settings = NetworkSettingsBuilder.buildSettings(for: snap)
    assertEqual(settings.includedNetworkRules?.count ?? 0, 1, "Single wildcard TCP include rule")
    if let inc = settings.includedNetworkRules?.first {
        assertEqual(inc.matchProtocol, .TCP, "Include rule is TCP-only")
        assertEqual(inc.matchDirection, .outbound, "Include rule is outbound")
        if #available(macOS 15.0, *) {
            assertTrue(inc.matchRemoteHostOrNetworkEndpoint == nil, "Include rule uses nil remote endpoint")
        }
    }
    assertTrue((settings.excludedNetworkRules?.count ?? 0) >= 9, "Excluded rules include loopback, LAN, and literal SS server")

    // Non-byte-aligned IPv6 CIDR prefixes must never trap/overflow (regression for /33, /65, /127)
    assertTrue(IPAddressUtil.cidrContains("2001:db8::/33", ipString: "2001:db8:7fff::1"), "IPv6 /33 match")
    assertTrue(!IPAddressUtil.cidrContains("2001:db8::/33", ipString: "2001:db8:8000::1"), "IPv6 /33 non-match")
    assertTrue(IPAddressUtil.cidrContains("2001:db8::/65", ipString: "2001:db8::7fff:0:0:1"), "IPv6 /65 match")
    assertTrue(!IPAddressUtil.cidrContains("2001:db8::/65", ipString: "2001:db8::8000:0:0:1"), "IPv6 /65 non-match")
    assertTrue(IPAddressUtil.cidrContains("2001:db8::/127", ipString: "2001:db8::1"), "IPv6 /127 match")
    assertTrue(!IPAddressUtil.cidrContains("2001:db8::/127", ipString: "2001:db8::2"), "IPv6 /127 non-match")

    // Flat MITM rules: Apple pinning skip vs catch-all decrypt, including Direct flows needing peek
    let mitmSnap = RuntimeSnapshot(
        cmd: "update_config",
        proxyActive: true,
        mode: .pac,
        localHttpHost: "127.0.0.1",
        localHttpPort: 1087,
        defaultAction: .direct,
        defaultProxyId: nil,
        proxies: [],
        hostPid: 9999,
        ssServerHost: nil,
        ssServerPort: 0,
        rules: [],
        mitm: MitmSnapshotConfig(
            enabled: true,
            rules: [
                MitmRuleConfig(
                    id: "apple",
                    name: "Apple Pinning",
                    enabled: true,
                    apps: [],
                    hosts: ["*.apple.com", "*.icloud.com"],
                    action: .bypass
                ),
                MitmRuleConfig(
                    id: "all",
                    name: "All",
                    enabled: true,
                    apps: [],
                    hosts: ["*"],
                    action: .decrypt
                ),
            ]
        ),
        mitmInternalToken: "tok123"
    )
    engine.update(snapshot: mitmSnap)
    assertEqual(engine.mitmInternalToken(), "tok123", "MITM internal token exposed")
    assertTrue(!engine.shouldMitmDecrypt(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "id.apple.com", remoteIP: nil, remotePort: 443)), "Apple host skipped by MITM")
    assertTrue(engine.shouldMitmDecrypt(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "www.google.com", remoteIP: nil, remotePort: 443)), "Google decrypted by catch-all MITM")
    assertTrue(!engine.shouldMitmDecrypt(FlowInput(pid: 9999, appIdentities: ["ProxyTap"], hostname: "www.google.com", remoteIP: nil, remotePort: 443)), "Self PID bypassed silently by MITM")
    assertEqual(
        engine.evaluatePrePeek(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "www.baidu.com", remoteIP: "110.242.68.66", remotePort: 443)),
        .needsPeek,
        "Direct flow matching MITM triggers peek so TLS can route through local MITM proxy"
    )
    assertEqual(
        engine.evaluatePrePeek(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "id.apple.com", remoteIP: "17.1.1.1", remotePort: 443)),
        .direct,
        "Direct flow bypassed by MITM settles immediately without peeking"
    )
}

struct SharedTransparentFixture: Decodable {
    struct Case: Decodable {
        let name: String
        let mode: ProxyMode
        let app: String
        let verifiedSelf: Bool?
        let hostname: String?
        let remoteIP: String?
        let expect: String
        enum CodingKeys: String, CodingKey {
            case name, mode, app, hostname, expect
            case verifiedSelf = "verified_self"
            case remoteIP = "remote_ip"
        }
    }
    let pacProxyDomains: [String]?
    let pacDirectDomains: [String]?
    let proxies: [ProxyServerConfig]
    let rules: [RuleConfig]
    let cases: [Case]

    enum CodingKeys: String, CodingKey {
        case proxies, rules, cases
        case pacProxyDomains = "pac_proxy_domains"
        case pacDirectDomains = "pac_direct_domains"
    }
}

func runSharedTransparentRuleParityTests() {
    let fixturePath = "tests/fixtures/transparent_rule_cases.json"
    guard let data = FileManager.default.contents(atPath: fixturePath),
          let fixture = try? JSONDecoder().decode(SharedTransparentFixture.self, from: data) else {
        fputs("FAIL: unable to load \(fixturePath)\n", stderr)
        exit(1)
    }

    let engine = RuleEngine()
    for c in fixture.cases {
        engine.update(snapshot: RuntimeSnapshot(
            cmd: "update_config",
            proxyActive: true,
            mode: c.mode,
            localHttpHost: "127.0.0.1",
            localHttpPort: 1087,
            defaultProxyId: nil,
            proxies: fixture.proxies,
            hostPid: 4242,
            ssServerHost: "9.9.9.9",
            ssServerPort: 8388,
            rules: fixture.rules,
            pacProxyDomains: fixture.pacProxyDomains ?? [],
            pacDirectDomains: fixture.pacDirectDomains ?? []
        ))
        let decision = engine.evaluateFull(FlowInput(
            pid: 123,
            signingIdentifier: c.app,
            verifiedSelfComponent: c.verifiedSelf ?? false,
            appIdentities: [c.app],
            hostname: c.hostname,
            remoteIP: c.remoteIP,
            remotePort: 443
        ))
        let actual: String
        switch decision {
        case .direct:
            actual = "direct"
        case .block:
            actual = "block"
        case .proxy(let ep) where ep.isLocalBuiltin:
            actual = "local_proxy"
        case .proxy(let ep) where ep.host == "10.88.0.10" && ep.port == 8080:
            actual = "corp_proxy"
        case .proxy:
            actual = "other_proxy"
        }
        assertEqual(actual, c.expect, "Shared transparent rule parity mismatch for '\(c.name)'")
    }
}

func runRelayPolicyTests() {
    // Web ports allow Chrome speculative preconnects without premature SNI peek timeout.
    for port: UInt16 in [80, 443, 8080, 8443] {
        assertEqual(RelaySession.peekTimeoutMs(forPort: port), 3000, "Web port \(port) peek timeout")
    }
    // Non-web server-speaks-first ports keep 300ms timeout.
    for port: UInt16 in [22, 25, 143, 3306, 5432] {
        assertEqual(RelaySession.peekTimeoutMs(forPort: port), 300, "Server-speaks-first port \(port) peek timeout")
    }

    // Queue pool stays bounded and cycles across fixed queues.
    let first = RelayQueuePool.nextQueue()
    var distinctLabels = Set<String>([first.label])
    for _ in 1..<RelayQueuePool.queueCount {
        distinctLabels.insert(RelayQueuePool.nextQueue().label)
    }
    assertEqual(distinctLabels.count, RelayQueuePool.queueCount, "RelayQueuePool distributes across all queues")
    let wrapped = RelayQueuePool.nextQueue()
    assertEqual(wrapped.label, first.label, "RelayQueuePool wraps around cleanly")

    // TCP parameters enable noDelay and keepalive.
    let params = RelaySession.makeTcpParameters()
    if let tcp = params.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
        assertTrue(tcp.noDelay, "TCP noDelay enabled")
        assertTrue(tcp.enableKeepalive, "TCP keepalive enabled")
        assertEqual(tcp.keepaliveIdle, 30, "TCP keepalive idle")
    } else {
        assertTrue(false, "Expected NWProtocolTCP.Options transport protocol")
    }
}

func runHttpRewriteExtensionTests() {
    assertTrue(ProtocolSniffer.looksLikePlainHttp(Data("GET / HTTP/1.1\r\n".utf8)), "GET is plain HTTP")
    assertTrue(ProtocolSniffer.looksLikePlainHttp(Data("POST /api HTTP/1.1\r\n".utf8)), "POST is plain HTTP")
    assertTrue(!ProtocolSniffer.looksLikePlainHttp(Data("CONNECT foo:443 HTTP/1.1\r\n".utf8)), "CONNECT is not origin plain HTTP")
    assertTrue(!ProtocolSniffer.looksLikePlainHttp(Data([0x16, 0x03, 0x01, 0x00, 0x05])), "TLS ClientHello is not plain HTTP")

    // JSON decode of `header_rewrites` on MitmRuleConfig with MITM disabled!
    let json = """
    {
      "cmd": "update_config",
      "proxy_active": true,
      "mode": "pac",
      "local_http_host": "127.0.0.1",
      "local_http_port": 1087,
      "default_action": "direct",
      "host_pid": 9999,
      "rules": [],
      "mitm": {
        "enabled": false,
        "rules": [
          {
            "id": "skip-apple",
            "name": "Skip Apple",
            "enabled": true,
            "apps": [],
            "hosts": ["*.apple.com"],
            "action": "bypass",
            "header_rewrites": []
          },
          {
            "id": "rw-lark",
            "name": "Lark Rewrite",
            "enabled": true,
            "apps": [],
            "hosts": ["*.larkoffice.com"],
            "action": "decrypt",
            "header_rewrites": [
              { "id": "a1", "enabled": true, "target": "request", "op": "set", "name": "X-Debug", "value": "1" }
            ]
          }
        ]
      },
      "mitm_internal_token": "tok123"
    }
    """
    let snap = try! JSONDecoder().decode(RuntimeSnapshot.self, from: Data(json.utf8))
    let engine = RuleEngine()
    engine.update(snapshot: snap)

    // MITM is OFF, so shouldMitmDecrypt is false, while shouldHttpRewrite is true for *.larkoffice.com!
    let larkFlow = FlowInput(pid: 1234, appIdentities: ["curl"], hostname: "open.larkoffice.com", remoteIP: "1.2.3.4", remotePort: 80)
    assertTrue(!engine.shouldMitmDecrypt(larkFlow), "MITM off must not decrypt")
    assertTrue(engine.shouldHttpRewrite(larkFlow), "MITM off must still rewrite matching plain HTTP")
    assertEqual(engine.evaluatePrePeek(larkFlow), .needsPeek, "Direct flow matching HTTP rewrite peeks first bytes")

    // Apple skip rule stops rewriting and stays fast-path direct.
    let appleFlow = FlowInput(pid: 1234, appIdentities: ["curl"], hostname: "captive.apple.com", remoteIP: "17.1.1.1", remotePort: 80)
    assertTrue(!engine.shouldHttpRewrite(appleFlow), "Apple skip rule does not rewrite")
    assertEqual(engine.evaluatePrePeek(appleFlow), .direct, "Unmatched direct flow stays fast-path direct")

    // Unmatched domain stays fast-path direct.
    let otherFlow = FlowInput(pid: 1234, appIdentities: ["curl"], hostname: "example.org", remoteIP: "93.184.216.34", remotePort: 80)
    assertTrue(!engine.shouldHttpRewrite(otherFlow), "Other domain does not rewrite")
    assertEqual(engine.evaluatePrePeek(otherFlow), .direct, "Other domain stays fast-path direct")

    // Invalid / forbidden header rewrites MUST NOT trigger interception (parity with proxytap-mitm::rewrite).
    let invalidRewriteCases: [HeaderRewriteActionConfig] = [
        HeaderRewriteActionConfig(enabled: true, op: .set, name: "Content-Length", value: "999"),
        HeaderRewriteActionConfig(enabled: true, op: .set, name: "Transfer-Encoding", value: "chunked"),
        HeaderRewriteActionConfig(enabled: true, op: .set, name: ":authority", value: "evil.com"),
        HeaderRewriteActionConfig(enabled: true, op: .set, name: "Bad Header", value: "1"),
        HeaderRewriteActionConfig(enabled: true, op: .set, name: "X-Inject", value: "foo\r\nBar: baz"),
        HeaderRewriteActionConfig(enabled: true, op: .remove, name: "Host", value: ""),
        HeaderRewriteActionConfig(enabled: true, op: .append, name: "Host", value: "a.example.com"),
        HeaderRewriteActionConfig(enabled: true, op: .set, name: "Host", value: "bad/host"),
    ]
    for badAction in invalidRewriteCases {
        assertTrue(!badAction.isActiveCandidate, "Invalid/forbidden header rewrite '\(badAction.name)' must not be active")
    }
    assertTrue(
        HeaderRewriteActionConfig(enabled: true, op: .set, name: "Host", value: "api.example.com:8443").isActiveCandidate,
        "Valid Host authority rewrite is active"
    )
    assertTrue(
        HeaderRewriteActionConfig(enabled: true, op: .remove, name: "X-Track", value: "\r\n").isActiveCandidate,
        "Remove action ignores value validation just like Rust"
    )
    let forbiddenOnlySnap = RuntimeSnapshot(
        cmd: "update_config",
        proxyActive: true,
        mode: .pac,
        localHttpHost: "127.0.0.1",
        localHttpPort: 1087,
        defaultAction: .direct,
        defaultProxyId: nil,
        proxies: [],
        hostPid: 9999,
        ssServerHost: nil,
        ssServerPort: 0,
        rules: [],
        mitm: MitmSnapshotConfig(
            enabled: false,
            rules: [
                MitmRuleConfig(
                    id: "bad-rw",
                    name: "Bad Rewrite Only",
                    enabled: true,
                    apps: [],
                    hosts: ["*.forbidden.test"],
                    action: .decrypt,
                    headerRewrites: invalidRewriteCases
                )
            ]
        )
    )
    let badEngine = RuleEngine()
    badEngine.update(snapshot: forbiddenOnlySnap)
    let forbiddenFlow = FlowInput(pid: 1234, appIdentities: ["curl"], hostname: "a.forbidden.test", remoteIP: "1.2.3.4", remotePort: 80)
    assertTrue(!badEngine.shouldHttpRewrite(forbiddenFlow), "Forbidden-only rewrites must not trigger HTTP rewrite")
    assertEqual(badEngine.evaluatePrePeek(forbiddenFlow), .direct, "Forbidden-only rewrites stay fast-path direct")

    // Third-party custom HTTP proxy chaining: must hairpin through localProxy FIRST with
    // X-ProxyTap-Route: upstream, X-ProxyTap-Upstream, X-ProxyTap-Upstream-Auth, and X-ProxyTap-Remote-IP.
    let localProxy = ResolvedProxy(host: "127.0.0.1", port: 1087, username: nil, password: nil, isLocalBuiltin: true)
    let thirdParty = ResolvedProxy(host: "10.9.0.1", port: 8080, username: "alice", password: "pw", isLocalBuiltin: false)
    let chainedPlan = RelaySession.resolveConnectPlan(
        target: thirdParty,
        localProxy: localProxy,
        internalToken: "tok123",
        internalRoute: "proxy"
    )
    assertEqual(chainedPlan.dialProxy, localProxy, "Third-party target dials local MITM proxy first")
    assertEqual(chainedPlan.upstreamProxy, thirdParty, "Third-party target carried as upstream")
    assertEqual(chainedPlan.internalRoute, "upstream", "Chained route is upstream")

    let chainedReq = RelaySession.buildHttpConnectRequest(
        plan: chainedPlan,
        connectHost: "bytedance.larkoffice.com",
        remotePort: 443,
        remoteIP: "180.184.1.2",
        appIdentities: ["Google Chrome", "/Applications/Google Chrome.app"]
    ) ?? ""
    assertTrue(chainedReq.contains("CONNECT bytedance.larkoffice.com:443 HTTP/1.1\r\n"), "Chained CONNECT target")
    assertTrue(chainedReq.contains("X-ProxyTap-Token: tok123\r\n"), "Chained internal token")
    assertTrue(chainedReq.contains("X-ProxyTap-Route: upstream\r\n"), "Chained route header")
    assertTrue(chainedReq.contains("X-ProxyTap-Upstream: 10.9.0.1:8080\r\n"), "Chained upstream host:port")
    assertTrue(chainedReq.contains("X-ProxyTap-Upstream-Auth: Basic YWxpY2U6cHc=\r\n"), "Chained upstream Basic auth")
    assertTrue(chainedReq.contains("X-ProxyTap-Remote-IP: 180.184.1.2\r\n"), "Chained remote IP header")
    assertTrue(!chainedReq.contains("Proxy-Authorization:"), "Local hop must not leak upstream Proxy-Authorization")

    // Oversized ancestor path in appIdentities must not truncate subsequent short ancestor tokens.
    let longAncestorPath = "/Applications/" + String(repeating: "VeryLongNestedHelper/", count: 24) + "Helper"
    let budgetReq = RelaySession.buildHttpConnectRequest(
        plan: chainedPlan,
        connectHost: "example.com",
        remotePort: 443,
        remoteIP: "93.184.216.34",
        appIdentities: ["/usr/bin/curl", "curl", "com.apple.curl", longAncestorPath, "Cursor", "com.todesktop.cursor"]
    ) ?? ""
    assertTrue(
        budgetReq.contains("X-ProxyTap-App: /usr/bin/curl|curl|com.apple.curl|Cursor|com.todesktop.cursor\r\n"),
        "Oversized ancestor path must be skipped without dropping trailing short tokens"
    )

    // M10: Reject CRLF / whitespace / control-character injection in connectHost and upstream.host.
    assertTrue(
        RelaySession.buildHttpConnectRequest(
            plan: chainedPlan,
            connectHost: "evil.com\r\nX-ProxyTap-Route: direct",
            remotePort: 443,
            remoteIP: "180.184.1.2",
            appIdentities: []
        ) == nil,
        "CONNECT must reject CRLF injection in connectHost"
    )
    let evilUpstream = ResolvedProxy(host: "10.9.0.1\r\nX-Injected: 1", port: 8080, username: nil, password: nil, isLocalBuiltin: false)
    let evilPlan = ProxyConnectPlan(dialProxy: localProxy, upstreamProxy: evilUpstream, internalRoute: "upstream", internalToken: "tok123")
    assertTrue(
        RelaySession.buildHttpConnectRequest(
            plan: evilPlan,
            connectHost: "example.com",
            remotePort: 443,
            remoteIP: "93.184.216.34",
            appIdentities: []
        ) == nil,
        "CONNECT must reject CRLF injection in upstream.host"
    )

    // Fallback when localProxy is unavailable: dial third-party directly with Proxy-Authorization and NO internal headers.
    let direct3pPlan = RelaySession.resolveConnectPlan(
        target: thirdParty,
        localProxy: nil,
        internalToken: "tok123",
        internalRoute: "proxy"
    )
    assertEqual(direct3pPlan.dialProxy, thirdParty, "Fallback dials third-party directly when localProxy unavailable")
    let direct3pReq = RelaySession.buildHttpConnectRequest(
        plan: direct3pPlan,
        connectHost: "bytedance.larkoffice.com",
        remotePort: 443,
        remoteIP: "180.184.1.2",
        appIdentities: ["curl"]
    ) ?? ""
    assertTrue(direct3pReq.contains("Proxy-Authorization: Basic YWxpY2U6cHc=\r\n"), "Direct third-party keeps Proxy-Authorization")
    assertTrue(!direct3pReq.contains("X-ProxyTap-Token:"), "Never leak internal token to third-party proxy")
}

func runSettingsCoordinatorAndAuditTokenTests() {
    func makeSnap(ssHost: String) -> RuntimeSnapshot {
        RuntimeSnapshot(
            cmd: "update_config",
            proxyActive: true,
            mode: .global,
            localHttpHost: "127.0.0.1",
            localHttpPort: 1087,
            defaultAction: .proxy,
            defaultProxyId: nil,
            proxies: [],
            hostPid: 100,
            ssServerHost: ssHost,
            ssServerPort: 8388,
            rules: [],
            mitm: MitmSnapshotConfig(enabled: false, rules: []),
            mitmInternalToken: nil
        )
    }

    let snapA = makeSnap(ssHost: "1.1.1.1")
    let snapB = makeSnap(ssHost: "2.2.2.2")
    let snapC = makeSnap(ssHost: "3.3.3.3")

    // Case 1 (A07 variant 1): A -> B (in-flight) -> A (queued) -> B succeeds -> must re-apply A.
    do {
        let engine = RuleEngine()
        var osAppliedHost: String? = nil
        var pending: [(String, (Error?) -> Void)] = []
        let coord = TunnelSettingsCoordinator(ruleEngine: engine) { snap, done in
            let host = snap.ssServerHost ?? ""
            pending.append((host, { err in
                if err == nil { osAppliedHost = host }
                done(err)
            }))
        }

        var results: [String] = []
        coord.start(with: snapA) { err in results.append("startA:\(err == nil)") }
        assertEqual(pending.count, 1, "startA dispatches settings")
        pending.removeFirst().1(nil)
        assertEqual(osAppliedHost, "1.1.1.1", "OS applied A")

        coord.update(to: snapB) { err in results.append("B:\(err == nil)") }
        assertEqual(pending.count, 1, "update B dispatches settings")
        // Before B completes, user reverts back to A: MUST NOT short-circuit!
        coord.update(to: snapA) { err in results.append("A2:\(err == nil)") }
        assertEqual(pending.count, 1, "serialized: only B in flight while A2 queued")

        // B completes late with success -> coordinator must immediately dispatch A to converge OS!
        pending.removeFirst().1(nil)
        assertEqual(pending.count, 1, "coordinator must re-apply A after late B completion")
        assertEqual(pending[0].0, "1.1.1.1", "re-apply target is A")
        pending.removeFirst().1(nil)

        assertEqual(osAppliedHost, "1.1.1.1", "final OS state converged to A")
        assertEqual(engine.currentSnapshot().ssServerHost, "1.1.1.1", "final rules converged to A")
        assertEqual(coord.currentAppliedSnapshot.ssServerHost, "1.1.1.1", "applied snapshot is A")
        assertEqual(results, ["startA:true", "B:true", "A2:true"], "completions match")
    }

    // Case 2 (A07 variant 2): A -> B (in-flight) -> C (queued) -> B fails -> C fails -> roll back to A, NEVER B!
    do {
        let engine = RuleEngine()
        var osAppliedHost: String? = nil
        var pending: [(String, (Error?) -> Void)] = []
        let coord = TunnelSettingsCoordinator(ruleEngine: engine) { snap, done in
            let host = snap.ssServerHost ?? ""
            pending.append((host, { err in
                if err == nil { osAppliedHost = host }
                done(err)
            }))
        }
        let failErr = NSError(domain: "test", code: 1, userInfo: nil)

        coord.start(with: snapA) { _ in }
        pending.removeFirst().1(nil)
        assertEqual(osAppliedHost, "1.1.1.1", "OS starts at A")

        var bErr: Error? = nil
        var cErr: Error? = nil
        coord.update(to: snapB) { err in bErr = err }
        coord.update(to: snapC) { err in cErr = err }
        assertEqual(pending.count, 1, "only B in flight")

        // B fails -> coordinator tries C next.
        pending.removeFirst().1(failErr)
        assertTrue(bErr != nil, "B failed")
        assertEqual(pending.count, 1, "C dispatched after B failed")
        assertEqual(pending[0].0, "3.3.3.3", "next attempt is C")

        // C also fails -> rules MUST roll back to last successfully applied A (not unapplied B!).
        pending.removeFirst().1(failErr)
        assertTrue(cErr != nil, "C failed")
        assertEqual(osAppliedHost, "1.1.1.1", "OS remains A")
        assertEqual(engine.currentSnapshot().ssServerHost, "1.1.1.1", "rules rolled back to applied A, not B")
    }

    // Case 3: stop() cancels in-flight waiters and ignores late callbacks.
    do {
        let engine = RuleEngine()
        var pending: [(Error?) -> Void] = []
        let coord = TunnelSettingsCoordinator(ruleEngine: engine) { _, done in
            pending.append(done)
        }
        coord.start(with: snapA) { _ in }
        pending.removeFirst()(nil)
        var bStoppedErr: Error? = nil
        coord.update(to: snapB) { err in bStoppedErr = err }
        coord.stop()
        assertTrue(bStoppedErr != nil, "stop fails in-flight waiter")
        // Late callback after stop must not mutate appliedSnapshot.
        pending.removeFirst()(nil)
        assertEqual(coord.currentAppliedSnapshot.ssServerHost, "1.1.1.1", "late callback ignored after stop")
    }

    // Case 3b: stop() -> start() on a reused provider instance ignores late callbacks from prior epoch.
    do {
        let engine = RuleEngine()
        var pending: [(Error?) -> Void] = []
        let coord = TunnelSettingsCoordinator(ruleEngine: engine) { _, done in
            pending.append(done)
        }
        coord.start(with: snapA) { _ in }
        let staleSessionCallback = pending.removeFirst()
        coord.stop()
        var restartErr: Error? = NSError(domain: "sentinel", code: 1)
        coord.start(with: snapB) { err in restartErr = err }
        let currentSessionCallback = pending.removeFirst()
        // Stale callback from epoch 1 arrives while epoch 2 is active and MUST be ignored.
        staleSessionCallback(nil)
        assertEqual(coord.currentAppliedFingerprint, nil, "stale epoch callback must not mark epoch 2 applied")
        assertTrue(restartErr != nil, "stale epoch callback must not complete epoch 2 waiter")
        // Now epoch 2 completes cleanly.
        currentSessionCallback(nil)
        assertTrue(restartErr == nil, "current epoch callback completes cleanly")
        assertEqual(coord.currentAppliedSnapshot.ssServerHost, "2.2.2.2", "epoch 2 applied B")
    }

    // Case 4: Unaligned audit_token_t Data slice PID extraction.
    do {
        var raw = Data([0xFF]) // 1-byte prefix forces non-4-byte alignment on slice
        let words: [Int32] = [0, 0, 0, 0, 0, 4242, 0, 7]
        words.withUnsafeBytes { raw.append(contentsOf: $0) }
        let unalignedSlice = raw.dropFirst()
        let resolver = ProcessIdentityResolver()
        assertEqual(resolver.extractPid(from: unalignedSlice), 4242, "unaligned audit_token slice extracts PID safely")
    }

    // Case 5: Ordered leaf-first process identity chain and pidversion-keyed cache isolation.
    do {
        func makeAuditToken(pid: Int32, pidVersion: Int32) -> Data {
            var data = Data()
            let words: [Int32] = [0, 0, 0, 0, 0, pid, 0, pidVersion]
            words.withUnsafeBytes { data.append(contentsOf: $0) }
            return data
        }

        let paths: [pid_t: String] = [
            500: "/usr/bin/curl",
            400: "/bin/zsh",
            300: "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper",
            200: "/Applications/Cursor.app/Contents/MacOS/Cursor"
        ]
        let parents: [pid_t: pid_t] = [
            500: 400,
            400: 300,
            300: 200,
            200: 1
        ]
        let bundles: [String: String] = [
            "/Applications/Cursor.app": "com.todesktop.230313mzl4w4u92"
        ]

        let resolver = ProcessIdentityResolver(
            pidPathProvider: { paths[$0] },
            parentPidProvider: { parents[$0] },
            bundleIdProvider: { bundles[$0] }
        )
        let (pid, ids) = resolver.resolveIdentities(
            signingIdentifier: "com.apple.curl",
            auditTokenData: makeAuditToken(pid: 500, pidVersion: 1)
        )
        assertEqual(pid, 500, "resolved PID matches audit token")
        assertEqual(ids.first, "/usr/bin/curl", "leaf executable path must always be index 0")
        assertTrue(ids.contains("Cursor"), "ancestor app name must be preserved for app filtering")
        assertTrue(ids.contains("com.todesktop.230313mzl4w4u92"), "ancestor bundle ID must be preserved")
        let idxCursor = ids.firstIndex(of: "Cursor") ?? Int.max
        let idxCursorHelperPath = ids.firstIndex(of: paths[300]!) ?? Int.max
        assertTrue(idxCursor < idxCursorHelperPath, "compact ancestor tokens must precede long ancestor paths")

        // PID reuse safety: same PID with a new pidversion must NOT reuse the old cache entry.
        var dynamicPath = "/usr/bin/curl"
        let reuseResolver = ProcessIdentityResolver(
            pidPathProvider: { $0 == 600 ? dynamicPath : nil },
            parentPidProvider: { _ in 1 },
            bundleIdProvider: { _ in nil }
        )
        let tokenV1 = makeAuditToken(pid: 600, pidVersion: 11)
        let tokenV2 = makeAuditToken(pid: 600, pidVersion: 12)
        let (_, idsV1) = reuseResolver.resolveIdentities(signingIdentifier: "com.apple.curl", auditTokenData: tokenV1)
        assertEqual(idsV1.first, "/usr/bin/curl", "initial pidversion caches curl")

        dynamicPath = "/opt/homebrew/bin/python3"
        let (_, idsV1Cached) = reuseResolver.resolveIdentities(signingIdentifier: "com.apple.curl", auditTokenData: tokenV1)
        assertEqual(idsV1Cached.first, "/usr/bin/curl", "same pidversion hits cache")

        let (_, idsV2) = reuseResolver.resolveIdentities(signingIdentifier: "org.python.python", auditTokenData: tokenV2)
        assertEqual(idsV2.first, "/opt/homebrew/bin/python3", "new pidversion must bypass stale cache for reused PID")
    }
}

func runUrlRulesMitmParityTests() {
    // 1. Default Rust v2 `url_rules` JSON snapshot (no `hosts` / `header_rewrites` keys emitted):
    //    Card 1: Apple Bypass (`*.apple.com`, `*.icloud.com`), with one active HTTP JSON rewrite on `swscan.apple.com`
    //    Card 2: Targeted Decrypt (`api.example.com`, `scheme: "https"`, JSON rewrite)
    //    Card 3: Plain HTTP Block (`ads.example.org`, `scheme: "http"`, `action: "block"`)
    //    Card 4: Catch-all Decrypt (`*`) is NOT present — verifies targeted Decrypt NEVER turns into `*`!
    let v2Json = """
    {
      "cmd": "update_config",
      "proxy_active": true,
      "mode": "pac",
      "local_http_host": "127.0.0.1",
      "local_http_port": 1087,
      "default_action": "direct",
      "host_pid": 9999,
      "rules": [],
      "mitm": {
        "enabled": true,
        "rules": [
          {
            "id": "mitm-apple-pinning",
            "name": "Apple",
            "enabled": true,
            "apps": [],
            "action": "bypass",
            "url_rules": [
              {
                "id": "a1",
                "enabled": true,
                "scheme": "http",
                "host": "swscan.apple.com",
                "path": "/config*",
                "action": "rewrite",
                "header_rewrites": [],
                "json_rewrites": [
                  { "id": "j1", "enabled": true, "target": "response", "op": "edit", "path": "test.flag", "value": "true" }
                ]
              },
              {
                "id": "a2",
                "enabled": true,
                "scheme": "http",
                "host": "*.apple.com",
                "path": "*",
                "action": "rewrite",
                "header_rewrites": [],
                "json_rewrites": []
              }
            ]
          },
          {
            "id": "targeted-api",
            "name": "Targeted API",
            "enabled": true,
            "apps": [],
            "action": "decrypt",
            "url_rules": [
              {
                "id": "u-api",
                "enabled": true,
                "scheme": "https",
                "host": "api.example.com",
                "path": "/v1/*",
                "action": "rewrite",
                "header_rewrites": [],
                "json_rewrites": [
                  { "id": "j2", "enabled": true, "target": "response", "op": "edit", "path": "location.[0]", "value": "shanghai" }
                ]
              }
            ]
          },
          {
            "id": "http-block",
            "name": "HTTP Block",
            "enabled": true,
            "apps": [],
            "action": "decrypt",
            "url_rules": [
              {
                "id": "u-blk",
                "enabled": true,
                "scheme": "http",
                "host": "ads.example.org",
                "path": "/*",
                "action": "block",
                "header_rewrites": [],
                "json_rewrites": []
              }
            ]
          }
        ]
      },
      "mitm_internal_token": "tok-v2"
    }
    """
    let snap = try! JSONDecoder().decode(RuntimeSnapshot.self, from: Data(v2Json.utf8))
    let engine = RuleEngine()
    engine.update(snapshot: snap)

    // Apple HTTPS is bypassed (must NOT swallow non-Apple targeted Decrypt!).
    let appleHttps = FlowInput(pid: 123, appIdentities: ["curl"], hostname: "id.apple.com", remoteIP: "17.1.1.1", remotePort: 443)
    assertTrue(!engine.shouldMitmDecrypt(appleHttps), "Apple HTTPS bypassed by url_rules")
    assertTrue(!engine.shouldHttpRewrite(appleHttps), "Apple non-rewritten HTTP stays untouched")

    // Bypass card still allows active HTTP JSON rewrite on swscan.apple.com!
    let swscanHttp = FlowInput(pid: 123, appIdentities: ["curl"], hostname: "swscan.apple.com", remoteIP: "17.1.1.2", remotePort: 80)
    assertTrue(!engine.shouldMitmDecrypt(swscanHttp), "Bypass card never decrypts swscan.apple.com HTTPS")
    assertTrue(engine.shouldHttpRewrite(swscanHttp), "Bypass card activates plain HTTP JSON rewrite on swscan.apple.com")
    assertEqual(engine.evaluatePrePeek(swscanHttp), .needsPeek, "Active HTTP JSON rewrite peaks direct flow")

    // Targeted Decrypt card decrypts ONLY api.example.com HTTPS, NOT unrelated domains!
    let apiHttps = FlowInput(pid: 123, appIdentities: ["curl"], hostname: "api.example.com", remoteIP: "93.184.216.34", remotePort: 443)
    let otherHttps = FlowInput(pid: 123, appIdentities: ["curl"], hostname: "pinned.bank.com", remoteIP: "93.184.216.35", remotePort: 443)
    assertTrue(engine.shouldMitmDecrypt(apiHttps), "Targeted Decrypt card decrypts api.example.com")
    assertTrue(!engine.shouldHttpRewrite(apiHttps), "HTTPS-only rule does not trigger plain HTTP rewrite")
    assertTrue(!engine.shouldMitmDecrypt(otherHttps), "Targeted Decrypt card MUST NOT widen to unrelated hosts")
    assertEqual(engine.evaluatePrePeek(otherHttps), .direct, "Unrelated Direct host stays fast-path direct")

    // HTTP-only Block rule triggers HTTP interception, NOT HTTPS MITM!
    let adsFlow = FlowInput(pid: 123, appIdentities: ["curl"], hostname: "ads.example.org", remoteIP: "93.184.216.36", remotePort: 80)
    assertTrue(!engine.shouldMitmDecrypt(adsFlow), "HTTP-only Block rule must not decrypt HTTPS")
    assertTrue(engine.shouldHttpRewrite(adsFlow), "HTTP-only Block rule triggers HTTP interception")
    assertEqual(engine.evaluatePrePeek(adsFlow), .needsPeek, "HTTP Block flow peeks to hairpin for drop")

    // Invalid JSON path rules must NOT trigger interception.
    assertTrue(!JsonBodyRewriteActionConfig(enabled: true, path: "bad..path").isActiveCandidate, "Invalid JSON path rejected")
    assertTrue(!JsonBodyRewriteActionConfig(enabled: true, path: "").isActiveCandidate, "Empty JSON path rejected")
    assertTrue(JsonBodyRewriteActionConfig(enabled: true, path: "[2].\"test\"").isActiveCandidate, "Valid quoted JSON path accepted")

    // Cumulative Rewrite vs RETURN (`stop_after_match`):
    // - Empty Rewrite with `stop_after_match: false` MUST fall through to lower active HTTP rules.
    // - Empty Rewrite with `stop_after_match: true` (RETURN) MUST shield host from lower active HTTP rules.
    let chainJson = """
    {
      "cmd": "update_config",
      "proxy_active": true,
      "mode": "pac",
      "default_action": "direct",
      "local_http_host": "127.0.0.1",
      "local_http_port": 1087,
      "host_pid": 9999,
      "rules": [],
      "mitm": {
        "enabled": false,
        "rules": [
          {
            "id": "chain",
            "name": "Chain",
            "enabled": true,
            "apps": [],
            "action": "decrypt",
            "url_rules": [
              {
                "id": "u-return",
                "enabled": true,
                "scheme": "http",
                "host": "safe.example.com",
                "path": "*",
                "action": "rewrite",
                "stop_after_match": true,
                "header_rewrites": [],
                "json_rewrites": []
              },
              {
                "id": "u-noop-continue",
                "enabled": true,
                "scheme": "http",
                "host": "fallthrough.example.com",
                "path": "*",
                "action": "rewrite",
                "stop_after_match": false,
                "header_rewrites": [],
                "json_rewrites": []
              },
              {
                "id": "u-lower-block",
                "enabled": true,
                "scheme": "http",
                "host": "*.example.com",
                "path": "*",
                "action": "block",
                "stop_after_match": false,
                "header_rewrites": [],
                "json_rewrites": []
              }
            ]
          }
        ]
      },
      "mitm_internal_token": "tok-chain"
    }
    """
    let chainSnap = try! JSONDecoder().decode(RuntimeSnapshot.self, from: Data(chainJson.utf8))
    let chainEngine = RuleEngine()
    chainEngine.update(snapshot: chainSnap)
    let safeFlow = FlowInput(pid: 123, appIdentities: ["curl"], hostname: "safe.example.com", remoteIP: "93.184.216.34", remotePort: 80)
    let fallthroughFlow = FlowInput(pid: 123, appIdentities: ["curl"], hostname: "fallthrough.example.com", remoteIP: "93.184.216.35", remotePort: 80)
    assertTrue(!chainEngine.shouldHttpRewrite(safeFlow), "RETURN rule shields safe.example.com from lower HTTP Block")
    assertTrue(chainEngine.shouldHttpRewrite(fallthroughFlow), "Non-RETURN empty Rewrite falls through to lower HTTP Block")
}

func runUdpPolicyTests() {
    // 1. Port & range parsing parity (single port, range 0-123, reject malformed/reversed/empty).
    assertTrue(!RuleEngine.matchesUdpAllowPorts([], port: 53), "empty allowPorts allows nothing")
    assertTrue(RuleEngine.matchesUdpAllowPorts(["53", "123", "1000-1005"], port: 53), "exact 53 allowed")
    assertTrue(RuleEngine.matchesUdpAllowPorts(["53", "123", "1000-1005"], port: 123), "exact 123 allowed")
    assertTrue(RuleEngine.matchesUdpAllowPorts(["0-123"], port: 0), "range lower bound 0 allowed")
    assertTrue(RuleEngine.matchesUdpAllowPorts(["0-123"], port: 53), "range midpoint 53 allowed")
    assertTrue(RuleEngine.matchesUdpAllowPorts(["0-123"], port: 123), "range upper bound 123 allowed")
    assertTrue(!RuleEngine.matchesUdpAllowPorts(["0-123"], port: 443), "443 outside 0-123")
    assertTrue(!RuleEngine.matchesUdpAllowPorts(["200-100", "*", "abc", "70000"], port: 150), "invalid tokens ignored safely")

    // 2. JSON decoding + App & IP/CIDR matching (domains ignored for UDP).
    let json = """
    {
      "cmd": "update_config",
      "proxy_active": true,
      "mode": "pac",
      "local_http_host": "127.0.0.1",
      "local_http_port": 1087,
      "default_action": "direct",
      "default_udp": { "block": false, "allow_ports": [] },
      "host_pid": 4242,
      "rules": [
        {
          "id": "r-domain-only",
          "name": "Domain Only",
          "enabled": true,
          "apps": ["Lark.app"],
          "hosts": ["*.feishu.cn"],
          "ports": [],
          "action": "proxy",
          "udp": { "block": true, "allow_ports": ["53"] }
        },
        {
          "id": "r-lark-ip",
          "name": "Lark Specific IP",
          "enabled": true,
          "apps": ["Lark.app"],
          "hosts": ["203.0.113.10", "198.51.100.0/24", "*.ignored.example"],
          "ports": [],
          "action": "proxy",
          "udp": { "block": true, "allow_ports": ["53", "0-123"] }
        }
      ]
    }
    """
    let snap = try! JSONDecoder().decode(RuntimeSnapshot.self, from: Data(json.utf8))
    assertTrue(snap.hasActiveUdpBlocking, "snapshot detects active rule UDP blocking")
    let engine = RuleEngine()
    engine.update(snapshot: snap)

    assertTrue(
        engine.udpFlowMayBeBlocked(pid: 99, verifiedSelfComponent: false, appIdentities: ["Lark.app"]),
        "Lark UDP flow requires policy inspection"
    )
    assertTrue(
        !engine.udpFlowMayBeBlocked(pid: 100, verifiedSelfComponent: false, appIdentities: ["Safari.app"]),
        "unrelated app bypasses UDP inspection before open"
    )
    assertTrue(
        !engine.udpFlowMayBeBlocked(pid: 4242, verifiedSelfComponent: false, appIdentities: ["Lark.app"]),
        "host PID always bypasses UDP inspection"
    )
    // Domain-only rule does NOT match random IP for Lark; IP/CIDR rule DOES match!
    assertEqual(
        engine.evaluateUdpDatagram(pid: 99, verifiedSelfComponent: false, appIdentities: ["Lark.app"], remoteIP: "1.1.1.1", remotePort: 443),
        .allow,
        "domain-only rule does not match raw UDP IP"
    )
    assertEqual(
        engine.evaluateUdpDatagram(pid: 99, verifiedSelfComponent: false, appIdentities: ["Lark.app"], remoteIP: "203.0.113.10", remotePort: 443),
        .block,
        "Lark + exact IP blocked on UDP 443"
    )
    assertEqual(
        engine.evaluateUdpDatagram(pid: 99, verifiedSelfComponent: false, appIdentities: ["Lark.app"], remoteIP: "198.51.100.88", remotePort: 53),
        .allow,
        "Lark + CIDR allowed on exception port 53"
    )
    assertEqual(
        engine.evaluateUdpDatagram(pid: 99, verifiedSelfComponent: false, appIdentities: ["Lark.app"], remoteIP: "198.51.100.88", remotePort: 123),
        .allow,
        "Lark + CIDR allowed on exception range 0-123"
    )
    assertEqual(
        engine.evaluateUdpDatagram(pid: 100, verifiedSelfComponent: false, appIdentities: ["Safari.app"], remoteIP: "203.0.113.10", remotePort: 443),
        .allow,
        "different app to same IP unaffected"
    )
    // LAN always allowed
    assertEqual(
        engine.evaluateUdpDatagram(pid: 99, verifiedSelfComponent: false, appIdentities: ["Lark.app"], remoteIP: "192.168.1.1", remotePort: 443),
        .allow,
        "LAN IP always allowed"
    )

    // 3. NetworkSettingsBuilder includes .UDP and updates exclusionFingerprint dynamically.
    let noUdpSnap = RuntimeSnapshot(
        cmd: "update_config",
        proxyActive: true,
        mode: .pac,
        localHttpHost: "127.0.0.1",
        localHttpPort: 1087,
        defaultAction: .direct,
        defaultProxyId: nil,
        defaultUdp: .allowAll,
        proxies: [],
        hostPid: 4242,
        ssServerHost: nil,
        ssServerPort: 0,
        rules: []
    )
    let withUdpSnap = RuntimeSnapshot(
        cmd: "update_config",
        proxyActive: true,
        mode: .pac,
        localHttpHost: "127.0.0.1",
        localHttpPort: 1087,
        defaultAction: .direct,
        defaultProxyId: nil,
        defaultUdp: UdpPolicyConfig(block: true, allowPorts: ["53"]),
        proxies: [],
        hostPid: 4242,
        ssServerHost: nil,
        ssServerPort: 0,
        rules: []
    )
    assertTrue(
        NetworkSettingsBuilder.exclusionFingerprint(for: noUdpSnap) != NetworkSettingsBuilder.exclusionFingerprint(for: withUdpSnap),
        "toggling UDP blocking must change exclusionFingerprint so TunnelSettingsCoordinator re-applies settings"
    )
    let settingsNoUdp = NetworkSettingsBuilder.buildSettings(for: noUdpSnap)
    let settingsWithUdp = NetworkSettingsBuilder.buildSettings(for: withUdpSnap)
    assertEqual(settingsNoUdp.includedNetworkRules?.count, 1, "TCP-only when UDP blocking is inactive")
    assertEqual(settingsWithUdp.includedNetworkRules?.count, 2, "TCP + UDP when UDP blocking is active")
    let expectedTcpExcludes = NetworkSettingsBuilder.builtinExcludedCIDRs.count
    let expectedWithUdpExcludes =
        NetworkSettingsBuilder.builtinExcludedCIDRs.count * 2
        + NetworkSettingsBuilder.udpOnlyExcludedCIDRs.count
    assertEqual(settingsNoUdp.excludedNetworkRules?.count, expectedTcpExcludes, "TCP-only excludes builtin CIDRs")
    assertEqual(
        settingsWithUdp.excludedNetworkRules?.count,
        expectedWithUdpExcludes,
        "TCP + UDP excludes builtin CIDRs plus UDP multicast/broadcast CIDRs"
    )
}

@main
struct ExtensionTestRunner {
    static func main() {
        runSnifferTests()
        runRuleEngineTests()
        runSharedTransparentRuleParityTests()
        runRelayPolicyTests()
        runHttpRewriteExtensionTests()
        runUrlRulesMitmParityTests()
        runUdpPolicyTests()
        runSettingsCoordinatorAndAuditTokenTests()
        print("ALL SWIFT EXTENSION TESTS PASSED")
    }
}
