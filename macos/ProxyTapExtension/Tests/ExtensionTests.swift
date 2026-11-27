import Foundation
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

    // PAC fallback: google.com -> proxy, cn.google.com -> direct, baidu.com -> direct
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "www.google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .proxy(ResolvedProxy(host: "127.0.0.1", port: 2087, username: nil, password: nil, isLocalBuiltin: true)),
        "PAC proxy domain"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "cn.google.com", remoteIP: "142.250.1.1", remotePort: 443)),
        .direct,
        "PAC direct exception beats proxy domain"
    )
    assertEqual(
        engine.evaluateFull(FlowInput(pid: 123, appIdentities: ["curl"], hostname: "baidu.com", remoteIP: "110.242.68.66", remotePort: 443)),
        .direct,
        "PAC unmatched domain goes direct"
    )

    // Incremental update omitting PAC domains keeps cached PAC domains AND updates Manual mode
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
        "Manual mode falls through to dynamic local proxy"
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
}

@main
struct ExtensionTestRunner {
    static func main() {
        runSnifferTests()
        runRuleEngineTests()
        print("ALL SWIFT EXTENSION TESTS PASSED")
    }
}
