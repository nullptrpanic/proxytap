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

    // 3. TLS SNI containing an IPv4 literal is rejected
    let ipHello = buildClientHello(sni: "1.1.1.1")
    assertEqual(ProtocolSniffer.sniffHostname(from: ipHello), .notDetected, "IPv4 SNI rejected")

    // 4. HTTP/1.1 Host header (case-insensitive + port stripping)
    let httpReq = Data("GET /index.html HTTP/1.1\r\nhOsT: Example.Org:8080\r\nUser-Agent: curl\r\n\r\n".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: httpReq), .hostname("example.org"), "HTTP Host extraction")

    // 5. Incomplete HTTP headers request more data
    let partialHttp = Data("GET / HTTP/1.1\r\nUser-Agent: curl\r\n".utf8)
    assertEqual(ProtocolSniffer.sniffHostname(from: partialHttp), .needMoreData, "Partial HTTP headers")

    // 6. SSH / binary protocol not detected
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
        pacProxyDomains: ["google.com"],
        pacDirectDomains: ["cn.google.com"]
    )
    engine.update(snapshot: snap)

    // Built-in self PID bypass beats rules
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 9999, appIdentities: ["com.apple.Terminal"], hostname: "google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .direct,
        "Self PID bypass"
    )
    // Built-in self signing ID bypass
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["com.nullptrpanic.proxytap"], hostname: "google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .direct,
        "Self signing ID bypass"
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

    // Default fallback is completely decoupled from system proxy mode (PAC/Global/Manual)
    // and always routes unmatched traffic to the configured default proxy (local port 2087).
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "www.google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "Unmatched domain uses default proxy"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "baidu.com", remoteIP: "110.242.68.66", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "Unmatched domain in PAC mode still uses default proxy (decoupled)"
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
        ],
        pacProxyDomains: nil,
        pacDirectDomains: nil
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
    let manualSnap = RuntimeSnapshot(
        cmd: "update_config",
        proxyActive: true,
        mode: .manual,
        localHttpHost: "127.0.0.1",
        localHttpPort: 3087,
        defaultProxyId: nil,
        proxies: [],
        hostPid: 9999,
        ssServerHost: "1.2.3.4",
        ssServerPort: 8388,
        rules: [],
        pacProxyDomains: nil,
        pacDirectDomains: nil
    )
    engine.update(snapshot: manualSnap)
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
        mitmInternalToken: "tok123",
        pacProxyDomains: nil,
        pacDirectDomains: nil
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

struct SharedPacFixture: Decodable {
    struct Case: Decodable {
        let host: String
        let expectProxy: Bool
        enum CodingKeys: String, CodingKey {
            case host
            case expectProxy = "expect_proxy"
        }
    }
    let proxyDomains: [String]
    let directDomains: [String]
    let cases: [Case]
    enum CodingKeys: String, CodingKey {
        case proxyDomains = "proxy_domains"
        case directDomains = "direct_domains"
        case cases
    }
}

func runSharedPacParityTests() {
    let fixturePath = "tests/fixtures/pac_routing_cases.json"
    guard let data = FileManager.default.contents(atPath: fixturePath),
          let fixture = try? JSONDecoder().decode(SharedPacFixture.self, from: data) else {
        fputs("FAIL: unable to load \(fixturePath)\n", stderr)
        exit(1)
    }

    let engine = RuleEngine()
    let proxySet = Set(fixture.proxyDomains.map { IPAddressUtil.normalize($0) })
    let directSet = Set(fixture.directDomains.map { IPAddressUtil.normalize($0) })

    for c in fixture.cases {
        let isProxy = engine.pacShouldProxy(host: c.host, proxySet: proxySet, directSet: directSet)
        assertEqual(isProxy, c.expectProxy, "Shared PAC parity mismatch for host \(c.host)")
    }
}

struct SharedTransparentFixture: Decodable {
    struct Case: Decodable {
        let name: String
        let mode: ProxyMode
        let app: String
        let hostname: String?
        let remoteIP: String?
        let expect: String
        enum CodingKeys: String, CodingKey {
            case name, mode, app, hostname, expect
            case remoteIP = "remote_ip"
        }
    }
    let proxies: [ProxyServerConfig]
    let rules: [RuleConfig]
    let cases: [Case]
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
            pacProxyDomains: ["google.com"],
            pacDirectDomains: ["cn.google.com"]
        ))
        let decision = engine.evaluateFull(FlowInput(
            pid: 123,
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

@main
struct ExtensionTestRunner {
    static func main() {
        runSnifferTests()
        runRuleEngineTests()
        runSharedPacParityTests()
        runSharedTransparentRuleParityTests()
        runRelayPolicyTests()
        print("ALL SWIFT EXTENSION TESTS PASSED")
    }
}
