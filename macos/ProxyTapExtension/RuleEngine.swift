import Darwin
import Foundation
import Network
import NetworkExtension
import Security

enum ProxyMode: String, Codable, Equatable {
    case pac
    case global
    case manual
}

enum RuleAction: String, Codable, Equatable {
    case proxy
    case direct
    case block
}

struct ProxyServerConfig: Codable, Equatable {
    let id: String
    let name: String
    let host: String
    let port: UInt16
    let username: String?
    let password: String?
}

struct RuleConfig: Codable, Equatable {
    let id: String
    let name: String
    let enabled: Bool
    let apps: [String]
    let hosts: [String]
    let ports: [String]
    let action: RuleAction
    let proxyId: String?

    enum CodingKeys: String, CodingKey {
        case id, name, enabled, apps, hosts, ports, action
        case proxyId = "proxy_id"
    }
}

enum MitmScope: String, Codable, Equatable {
    case whitelist
    case allExcept = "all_except"
}

enum MitmRuleAction: String, Codable, Equatable {
    case decrypt
    case bypass
}

struct HeaderRewriteActionConfig: Codable, Equatable {
    let enabled: Bool
    let name: String

    init(enabled: Bool = true, name: String) {
        self.enabled = enabled
        self.name = name
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
    }

    var isActiveCandidate: Bool {
        enabled && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

struct MitmRuleConfig: Codable, Equatable {
    let id: String
    let name: String
    let enabled: Bool
    let apps: [String]
    let hosts: [String]
    let action: MitmRuleAction
    let headerRewrites: [HeaderRewriteActionConfig]

    enum CodingKeys: String, CodingKey {
        case id, name, enabled, apps, hosts, action
        case headerRewrites = "header_rewrites"
    }

    init(
        id: String,
        name: String,
        enabled: Bool,
        apps: [String],
        hosts: [String],
        action: MitmRuleAction,
        headerRewrites: [HeaderRewriteActionConfig] = []
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.apps = apps
        self.hosts = hosts
        self.action = action
        self.headerRewrites = headerRewrites
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        apps = try c.decodeIfPresent([String].self, forKey: .apps) ?? []
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        action = try c.decodeIfPresent(MitmRuleAction.self, forKey: .action) ?? .decrypt
        headerRewrites = try c.decodeIfPresent([HeaderRewriteActionConfig].self, forKey: .headerRewrites) ?? []
    }

    var hasEnabledHeaderRewrites: Bool {
        headerRewrites.contains(where: \.isActiveCandidate)
    }
}

struct MitmSnapshotConfig: Codable, Equatable {
    let enabled: Bool
    let scope: MitmScope
    let rules: [MitmRuleConfig]

    static let disabled = MitmSnapshotConfig(enabled: false, scope: .whitelist, rules: [])

    var hasEnabledHeaderRewrites: Bool {
        rules.contains(where: { $0.enabled && $0.hasEnabledHeaderRewrites })
    }

    init(enabled: Bool, scope: MitmScope = .whitelist, rules: [MitmRuleConfig]) {
        self.enabled = enabled
        self.scope = scope
        self.rules = rules
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        scope = try c.decodeIfPresent(MitmScope.self, forKey: .scope) ?? .whitelist
        rules = try c.decodeIfPresent([MitmRuleConfig].self, forKey: .rules) ?? []
    }
}

struct RuntimeSnapshot: Codable, Equatable {
    let cmd: String
    let proxyActive: Bool
    let mode: ProxyMode
    let localHttpHost: String
    let localHttpPort: UInt16
    let defaultAction: RuleAction
    let defaultProxyId: String?
    let proxies: [ProxyServerConfig]
    let hostPid: UInt32
    let ssServerHost: String?
    let ssServerPort: UInt16
    let rules: [RuleConfig]
    let mitm: MitmSnapshotConfig
    let mitmInternalToken: String?
    let pacProxyDomains: [String]?
    let pacDirectDomains: [String]?

    enum CodingKeys: String, CodingKey {
        case cmd, mode, proxies, rules, mitm
        case proxyActive = "proxy_active"
        case localHttpHost = "local_http_host"
        case localHttpPort = "local_http_port"
        case defaultAction = "default_action"
        case defaultProxyId = "default_proxy_id"
        case hostPid = "host_pid"
        case ssServerHost = "ss_server_host"
        case ssServerPort = "ss_server_port"
        case mitmInternalToken = "mitm_internal_token"
        case pacProxyDomains = "pac_proxy_domains"
        case pacDirectDomains = "pac_direct_domains"
    }

    init(
        cmd: String,
        proxyActive: Bool,
        mode: ProxyMode,
        localHttpHost: String,
        localHttpPort: UInt16,
        defaultAction: RuleAction = .proxy,
        defaultProxyId: String?,
        proxies: [ProxyServerConfig],
        hostPid: UInt32,
        ssServerHost: String?,
        ssServerPort: UInt16,
        rules: [RuleConfig],
        mitm: MitmSnapshotConfig = .disabled,
        mitmInternalToken: String? = nil,
        pacProxyDomains: [String]?,
        pacDirectDomains: [String]?
    ) {
        self.cmd = cmd
        self.proxyActive = proxyActive
        self.mode = mode
        self.localHttpHost = localHttpHost
        self.localHttpPort = localHttpPort
        self.defaultAction = defaultAction
        self.defaultProxyId = defaultProxyId
        self.proxies = proxies
        self.hostPid = hostPid
        self.ssServerHost = ssServerHost
        self.ssServerPort = ssServerPort
        self.rules = rules
        self.mitm = mitm
        self.mitmInternalToken = mitmInternalToken
        self.pacProxyDomains = pacProxyDomains
        self.pacDirectDomains = pacDirectDomains
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        cmd = try c.decode(String.self, forKey: .cmd)
        proxyActive = try c.decode(Bool.self, forKey: .proxyActive)
        mode = try c.decode(ProxyMode.self, forKey: .mode)
        localHttpHost = try c.decode(String.self, forKey: .localHttpHost)
        localHttpPort = try c.decode(UInt16.self, forKey: .localHttpPort)
        defaultAction = try c.decodeIfPresent(RuleAction.self, forKey: .defaultAction) ?? .proxy
        defaultProxyId = try c.decodeIfPresent(String.self, forKey: .defaultProxyId)
        proxies = try c.decodeIfPresent([ProxyServerConfig].self, forKey: .proxies) ?? []
        hostPid = try c.decode(UInt32.self, forKey: .hostPid)
        ssServerHost = try c.decodeIfPresent(String.self, forKey: .ssServerHost)
        ssServerPort = try c.decodeIfPresent(UInt16.self, forKey: .ssServerPort) ?? 0
        rules = try c.decodeIfPresent([RuleConfig].self, forKey: .rules) ?? []
        mitm = try c.decodeIfPresent(MitmSnapshotConfig.self, forKey: .mitm) ?? .disabled
        mitmInternalToken = try c.decodeIfPresent(String.self, forKey: .mitmInternalToken)
        pacProxyDomains = try c.decodeIfPresent([String].self, forKey: .pacProxyDomains)
        pacDirectDomains = try c.decodeIfPresent([String].self, forKey: .pacDirectDomains)
    }

    static let empty = RuntimeSnapshot(
        cmd: "init",
        proxyActive: false,
        mode: .pac,
        localHttpHost: "127.0.0.1",
        localHttpPort: 0,
        defaultAction: .proxy,
        defaultProxyId: nil,
        proxies: [],
        hostPid: 0,
        ssServerHost: nil,
        ssServerPort: 0,
        rules: [],
        mitm: .disabled,
        mitmInternalToken: nil,
        pacProxyDomains: nil,
        pacDirectDomains: nil
    )
}

struct ResolvedProxy: Equatable {
    let host: String
    let port: UInt16
    let username: String?
    let password: String?
    let isLocalBuiltin: Bool
}

struct FlowInput {
    let pid: pid_t?
    let signingIdentifier: String?
    /// True ONLY when macOS `SecCodeCheckValidity` verified both exact ProxyTap bundle ID AND
    /// our Apple Developer Team ID (`3U9S9CK5PJ`) against the kernel audit token.
    let verifiedSelfComponent: Bool
    let appIdentities: [String]
    let hostname: String?
    let remoteIP: String?
    let remotePort: UInt16

    init(
        pid: pid_t?,
        signingIdentifier: String? = nil,
        verifiedSelfComponent: Bool = false,
        appIdentities: [String],
        hostname: String?,
        remoteIP: String?,
        remotePort: UInt16
    ) {
        self.pid = pid
        self.signingIdentifier = signingIdentifier
        self.verifiedSelfComponent = verifiedSelfComponent
        self.appIdentities = appIdentities
        self.hostname = hostname
        self.remoteIP = remoteIP
        self.remotePort = remotePort
    }
}

enum RuleDecision: Equatable {
    case proxy(ResolvedProxy)
    case direct
    case block
}

enum PrePeekDecision: Equatable {
    case direct
    case block
    case proxyFastPath(ResolvedProxy, String)
    case needsPeek
}

enum IPAddressUtil {
    static func normalize(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasPrefix("[") && s.hasSuffix("]") {
            s.removeFirst()
            s.removeLast()
        }
        // Strip IPv6 scope ID (e.g. fe80::1%en0)
        if let pct = s.firstIndex(of: "%") {
            s = String(s[..<pct])
        }
        while s.hasSuffix(".") {
            s.removeLast()
        }
        return s
    }

    /// Validates that a host token is safe for HTTP CONNECT authority / internal proxy headers:
    /// non-empty, no ASCII control characters, no whitespace, and no URI delimiters.
    static func isValidConnectHost(_ raw: String) -> Bool {
        guard !raw.isEmpty else { return false }
        for scalar in raw.unicodeScalars {
            let v = scalar.value
            if v < 0x20 || v == 0x7F {
                return false
            }
            if CharacterSet.whitespacesAndNewlines.contains(scalar) {
                return false
            }
            if scalar == "/" || scalar == "?" || scalar == "#" || scalar == "@" || scalar == "\\" {
                return false
            }
        }
        return true
    }

    static func parseIPv4(_ raw: String) -> UInt32? {
        var addr = in_addr()
        let s = normalize(raw)
        guard inet_pton(AF_INET, s, &addr) == 1 else {
            return nil
        }
        return UInt32(bigEndian: addr.s_addr)
    }

    static func parseIPv6(_ raw: String) -> [UInt8]? {
        var addr = in6_addr()
        let s = normalize(raw)
        guard inet_pton(AF_INET6, s, &addr) == 1 else {
            return nil
        }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    static func isIPLiteral(_ raw: String) -> Bool {
        parseIPv4(raw) != nil || parseIPv6(raw) != nil
    }

    private static func ipv4OrMapped(_ raw: String) -> UInt32? {
        if let v4 = parseIPv4(raw) {
            return v4
        }
        if let v6 = parseIPv6(raw),
           v6[0..<10].allSatisfy({ $0 == 0 }) && v6[10] == 0xFF && v6[11] == 0xFF {
            return (UInt32(v6[12]) << 24)
                | (UInt32(v6[13]) << 16)
                | (UInt32(v6[14]) << 8)
                | UInt32(v6[15])
        }
        return nil
    }

    private static func compareIPv6(_ a: [UInt8], _ b: [UInt8]) -> Int {
        for i in 0..<16 {
            if a[i] < b[i] { return -1 }
            if a[i] > b[i] { return 1 }
        }
        return 0
    }

    static func ipEquals(_ a: String, _ b: String) -> Bool {
        if let v4a = ipv4OrMapped(a), let v4b = ipv4OrMapped(b) {
            return v4a == v4b
        }
        if let v6a = parseIPv6(a), let v6b = parseIPv6(b) {
            return v6a == v6b
        }
        return false
    }

    static func isIPRange(_ raw: String) -> Bool {
        let parts = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        let lhs = String(parts[0])
        let rhs = String(parts[1])
        if let s = parseIPv4(lhs), let e = parseIPv4(rhs) {
            return s <= e
        }
        if let s = parseIPv6(lhs), let e = parseIPv6(rhs) {
            return compareIPv6(s, e) <= 0
        }
        return false
    }

    static func ipRangeContains(_ raw: String, ipString: String) -> Bool {
        let parts = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        let lhs = String(parts[0])
        let rhs = String(parts[1])
        if let s = parseIPv4(lhs), let e = parseIPv4(rhs), s <= e {
            guard let t = ipv4OrMapped(ipString) else { return false }
            return t >= s && t <= e
        }
        if let s = parseIPv6(lhs), let e = parseIPv6(rhs), compareIPv6(s, e) <= 0 {
            guard let t = parseIPv6(ipString) else { return false }
            return compareIPv6(t, s) >= 0 && compareIPv6(t, e) <= 0
        }
        return false
    }

    static func isBuiltinBypassHost(_ raw: String) -> Bool {
        let host = normalize(raw)
        guard !host.isEmpty else { return false }
        if host == "localhost" || host.hasSuffix(".localhost") || host.hasSuffix(".local") {
            return true
        }
        if let v4 = parseIPv4(host) {
            return isBypassIPv4(v4)
        }
        if let v6 = parseIPv6(host) {
            return isBypassIPv6(v6)
        }
        return false
    }

    static func isBypassIPv4(_ ip: UInt32) -> Bool {
        let b0 = (ip >> 24) & 0xFF
        let b1 = (ip >> 16) & 0xFF
        if b0 == 127 { return true }                       // 127.0.0.0/8 loopback
        if b0 == 10 { return true }                        // 10.0.0.0/8 private
        if b0 == 172 && (b1 >= 16 && b1 <= 31) { return true } // 172.16.0.0/12 private
        if b0 == 192 && b1 == 168 { return true }          // 192.168.0.0/16 private
        if b0 == 169 && b1 == 254 { return true }          // 169.254.0.0/16 link-local
        if ip == 0 || ip == 0xFFFF_FFFF { return true }    // 0.0.0.0 / broadcast
        if (b0 & 0xF0) == 0xE0 { return true }             // 224.0.0.0/4 multicast
        return false
    }

    static func isBypassIPv6(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return false }
        // :: (unspecified) or ::1 (loopback)
        let prefix15Zero = bytes[0..<15].allSatisfy { $0 == 0 }
        if prefix15Zero && (bytes[15] == 0 || bytes[15] == 1) {
            return true
        }
        // IPv4-mapped ::ffff:a.b.c.d
        let isV4Mapped = bytes[0..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xFF && bytes[11] == 0xFF
        if isV4Mapped {
            let v4 = (UInt32(bytes[12]) << 24)
                | (UInt32(bytes[13]) << 16)
                | (UInt32(bytes[14]) << 8)
                | UInt32(bytes[15])
            return isBypassIPv4(v4)
        }
        if bytes[0] == 0xFF { return true }                  // ff00::/8 multicast
        if (bytes[0] & 0xFE) == 0xFC { return true }         // fc00::/7 ULA
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 { return true } // fe80::/10 link-local
        return false
    }

    static func cidrContains(_ cidr: String, ipString: String) -> Bool {
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let prefix = Int(parts[1].trimmingCharacters(in: .whitespaces)) else {
            return false
        }
        let netStr = String(parts[0])
        if let netV4 = parseIPv4(netStr) {
            guard prefix >= 0 && prefix <= 32 else { return false }
            let targetV4: UInt32?
            if let directV4 = parseIPv4(ipString) {
                targetV4 = directV4
            } else if let v6 = parseIPv6(ipString),
                      v6[0..<10].allSatisfy({ $0 == 0 }) && v6[10] == 0xFF && v6[11] == 0xFF {
                targetV4 = (UInt32(v6[12]) << 24) | (UInt32(v6[13]) << 16) | (UInt32(v6[14]) << 8) | UInt32(v6[15])
            } else {
                targetV4 = nil
            }
            guard let t = targetV4 else { return false }
            if prefix == 0 { return true }
            let mask: UInt32 = UInt32.max << (32 - prefix)
            return (netV4 & mask) == (t & mask)
        }
        if let netV6 = parseIPv6(netStr), let targetV6 = parseIPv6(ipString) {
            guard prefix >= 0 && prefix <= 128 else { return false }
            let fullBytes = prefix / 8
            let remBits = prefix % 8
            for i in 0..<fullBytes {
                if netV6[i] != targetV6[i] { return false }
            }
            if remBits > 0 {
                let mask = UInt8(0xFF) &<< (8 - remBits)
                if (netV6[fullBytes] & mask) != (targetV6[fullBytes] & mask) {
                    return false
                }
            }
            return true
        }
        return false
    }
}

final class RuleEngine {
    static let selfSigningIdentifiers: [String] = [
        "com.nullptrpanic.proxytap",
        "com.nullptrpanic.proxytap.extension",
        "com.nullptrpanic.proxytap.daemon"
    ]

    private let lock = NSLock()
    private var snapshot: RuntimeSnapshot = .empty

    func update(snapshot newSnapshot: RuntimeSnapshot) {
        lock.lock()
        defer { lock.unlock() }
        snapshot = newSnapshot
    }

    func currentSnapshot() -> RuntimeSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return snapshot
    }

    /// Evaluates whether a flow can be decided before calling `flow.open` / peeking bytes.
    func evaluatePrePeek(_ flow: FlowInput) -> PrePeekDecision {
        lock.lock()
        let snap = snapshot
        lock.unlock()

        if isBuiltinBypass(flow: flow, hostPid: snap.hostPid) {
            return .direct
        }
        if !snap.proxyActive {
            return .direct
        }

        // Fast path: if macOS already gave us a non-IP `remoteHostname`, evaluate full rules now.
        let localProxyValid = isValidProxy(localBuiltinProxy(for: snap))
        let mitmActive = snap.mitm.enabled && localProxyValid
        let rewriteActive = snap.mitm.hasEnabledHeaderRewrites && localProxyValid
        if let rawHost = flow.hostname {
            let norm = IPAddressUtil.normalize(rawHost)
            if !norm.isEmpty && !IPAddressUtil.isIPLiteral(norm) {
                let resolvedFlow = FlowInput(
                    pid: flow.pid,
                    signingIdentifier: flow.signingIdentifier,
                    verifiedSelfComponent: flow.verifiedSelfComponent,
                    appIdentities: flow.appIdentities,
                    hostname: norm,
                    remoteIP: flow.remoteIP,
                    remotePort: flow.remotePort
                )
                let decision = evaluateUnlocked(
                    snap: snap,
                    flow: resolvedFlow
                )
                switch decision {
                case .direct:
                    if (mitmActive && shouldMitmDecryptUnlocked(snap: snap, flow: resolvedFlow))
                        || (rewriteActive && shouldHttpRewriteUnlocked(snap: snap, flow: resolvedFlow)) {
                        return .needsPeek
                    }
                    return .direct
                case .block:
                    return .block
                case .proxy(let target):
                    return .proxyFastPath(target, norm)
                }
            }
        }

        // Raw-IP flow: check if an explicit Direct or Block rule above any domain-dependent rule
        // already settles the flow without peeking.
        let inspectNeedsPeek = (mitmActive && mitmMightDecryptRawIP(snap: snap, flow: flow))
            || (rewriteActive && httpRewriteMightMatchRawIP(snap: snap, flow: flow))
        for rule in snap.rules where rule.enabled {
            guard matchesApps(rule.apps, identities: flow.appIdentities),
                  matchesPorts(rule.ports, port: flow.remotePort) else {
                continue
            }
            let hostKind = classifyHostPatterns(rule.hosts)
            switch hostKind {
            case .any:
                switch rule.action {
                case .direct: return inspectNeedsPeek ? .needsPeek : .direct
                case .block: return .block
                case .proxy: return .needsPeek // still peek to extract SNI / HTTP Host for CONNECT
                }
            case .ipOrCidrOnly:
                if matchesHosts(rule.hosts, hostname: nil, remoteIP: flow.remoteIP) {
                    switch rule.action {
                    case .direct: return inspectNeedsPeek ? .needsPeek : .direct
                    case .block: return .block
                    case .proxy: return .needsPeek
                    }
                }
            case .containsDomain:
                // Cannot evaluate domain rule without peeking first.
                return .needsPeek
            }
        }

        // No custom domain rule blocked settlement: if Default action is Direct, settle immediately
        // unless MITM or plaintext HTTP Header Rewrite might match on this flow.
        if snap.defaultAction == .direct {
            return inspectNeedsPeek ? .needsPeek : .direct
        }
        if snap.defaultAction == .block {
            return .block
        }

        return .needsPeek
    }

    func shouldMitmDecrypt(_ flow: FlowInput) -> Bool {
        lock.lock()
        let snap = snapshot
        lock.unlock()
        return shouldMitmDecryptUnlocked(snap: snap, flow: flow)
    }

    func shouldHttpRewrite(_ flow: FlowInput) -> Bool {
        lock.lock()
        let snap = snapshot
        lock.unlock()
        return shouldHttpRewriteUnlocked(snap: snap, flow: flow)
    }

    func localBuiltinProxy() -> ResolvedProxy? {
        lock.lock()
        let snap = snapshot
        lock.unlock()
        let proxy = localBuiltinProxy(for: snap)
        return isValidProxy(proxy) ? proxy : nil
    }

    func mitmInternalToken() -> String? {
        lock.lock()
        let token = snapshot.mitmInternalToken
        lock.unlock()
        guard let token, !token.isEmpty else { return nil }
        return token
    }

    private func localBuiltinProxy(for snap: RuntimeSnapshot) -> ResolvedProxy {
        ResolvedProxy(
            host: snap.localHttpHost.trimmingCharacters(in: .whitespaces),
            port: snap.localHttpPort,
            username: nil,
            password: nil,
            isLocalBuiltin: true
        )
    }

    private func shouldMitmDecryptUnlocked(snap: RuntimeSnapshot, flow: FlowInput) -> Bool {
        guard snap.proxyActive, snap.mitm.enabled else { return false }
        if isSelfProcess(flow: flow, hostPid: snap.hostPid) {
            return false
        }
        for rule in snap.mitm.rules where rule.enabled {
            if matchesApps(rule.apps, identities: flow.appIdentities)
                && matchesHosts(rule.hosts, hostname: flow.hostname, remoteIP: flow.remoteIP) {
                return rule.action == .decrypt
            }
        }
        return false
    }

    private func mitmMightDecryptRawIP(snap: RuntimeSnapshot, flow: FlowInput) -> Bool {
        guard snap.proxyActive, snap.mitm.enabled else { return false }
        if isSelfProcess(flow: flow, hostPid: snap.hostPid) {
            return false
        }
        for rule in snap.mitm.rules where rule.enabled {
            guard matchesApps(rule.apps, identities: flow.appIdentities) else { continue }
            switch classifyHostPatterns(rule.hosts) {
            case .any:
                return rule.action == .decrypt
            case .ipOrCidrOnly:
                if matchesHosts(rule.hosts, hostname: nil, remoteIP: flow.remoteIP) {
                    return rule.action == .decrypt
                }
            case .containsDomain:
                if rule.action == .decrypt {
                    return true
                }
            }
        }
        return false
    }

    /// Evaluates whether plaintext HTTP traffic on this flow matches a rule with enabled header
    /// rewrites (first-match-wins). Intentionally independent of `snap.mitm.enabled` and
    /// `rule.action` so plaintext `http://` is always rewritten even when MITM is disabled.
    private func shouldHttpRewriteUnlocked(snap: RuntimeSnapshot, flow: FlowInput) -> Bool {
        guard snap.proxyActive, snap.mitm.hasEnabledHeaderRewrites else { return false }
        if isSelfProcess(flow: flow, hostPid: snap.hostPid) {
            return false
        }
        for rule in snap.mitm.rules where rule.enabled {
            if matchesApps(rule.apps, identities: flow.appIdentities)
                && matchesHosts(rule.hosts, hostname: flow.hostname, remoteIP: flow.remoteIP) {
                return rule.hasEnabledHeaderRewrites
            }
        }
        return false
    }

    private func httpRewriteMightMatchRawIP(snap: RuntimeSnapshot, flow: FlowInput) -> Bool {
        guard snap.proxyActive, snap.mitm.hasEnabledHeaderRewrites else { return false }
        if isSelfProcess(flow: flow, hostPid: snap.hostPid) {
            return false
        }
        for rule in snap.mitm.rules where rule.enabled {
            guard matchesApps(rule.apps, identities: flow.appIdentities) else { continue }
            switch classifyHostPatterns(rule.hosts) {
            case .any:
                return rule.hasEnabledHeaderRewrites
            case .ipOrCidrOnly:
                if matchesHosts(rule.hosts, hostname: nil, remoteIP: flow.remoteIP) {
                    return rule.hasEnabledHeaderRewrites
                }
            case .containsDomain:
                if rule.hasEnabledHeaderRewrites {
                    return true
                }
            }
        }
        return false
    }

    func evaluateFull(_ flow: FlowInput) -> RuleDecision {
        lock.lock()
        let snap = snapshot
        lock.unlock()

        return evaluateUnlocked(snap: snap, flow: flow)
    }

    private func evaluateUnlocked(
        snap: RuntimeSnapshot,
        flow: FlowInput
    ) -> RuleDecision {
        // 1. Built-in immutable anti-loop bypass.
        if isBuiltinBypass(flow: flow, hostPid: snap.hostPid) {
            return .direct
        }
        // 2. Defensive master-switch guard.
        if !snap.proxyActive {
            return .direct
        }
        // 3. Ordered user custom Proxifier rules.
        for rule in snap.rules where rule.enabled {
            if matchesApps(rule.apps, identities: flow.appIdentities)
                && matchesPorts(rule.ports, port: flow.remotePort)
                && matchesHosts(rule.hosts, hostname: flow.hostname, remoteIP: flow.remoteIP) {
                switch rule.action {
                case .direct:
                    return .direct
                case .block:
                    return .block
                case .proxy:
                    let resolved = resolveProxy(snap: snap, proxyId: rule.proxyId)
                    return isValidProxy(resolved) ? .proxy(resolved) : .direct
                }
            }
        }
        // 4. Lowest-priority default fallback rule (decoupled from system proxy PAC/Global/Manual mode).
        switch snap.defaultAction {
        case .direct:
            return .direct
        case .block:
            return .block
        case .proxy:
            let defaultTarget = resolveProxy(snap: snap, proxyId: nil)
            guard isValidProxy(defaultTarget) else {
                return .direct
            }
            return .proxy(defaultTarget)
        }
    }

    private func resolveProxy(snap: RuntimeSnapshot, proxyId: String?) -> ResolvedProxy {
        let effectiveId = proxyId ?? snap.defaultProxyId
        if let id = effectiveId, !id.isEmpty, id != "local",
           let custom = snap.proxies.first(where: { $0.id == id && !$0.host.trimmingCharacters(in: .whitespaces).isEmpty && $0.port > 0 }) {
            return ResolvedProxy(
                host: custom.host.trimmingCharacters(in: .whitespaces),
                port: custom.port,
                username: custom.username?.isEmpty == false ? custom.username : nil,
                password: custom.password?.isEmpty == false ? custom.password : nil,
                isLocalBuiltin: false
            )
        }
        return ResolvedProxy(
            host: snap.localHttpHost.trimmingCharacters(in: .whitespaces),
            port: snap.localHttpPort,
            username: nil,
            password: nil,
            isLocalBuiltin: true
        )
    }

    private func isValidProxy(_ proxy: ResolvedProxy) -> Bool {
        !proxy.host.isEmpty && proxy.port > 0
    }

    /// Anti-loop self-process check: trusts ONLY the live host PID or a cryptographically
    /// verified ProxyTap component (`SecCodeCheckValidity` matching exact bundle ID + Team ID),
    /// never unverified signing identifiers, prefix matches, or forgeable process names.
    private func isSelfProcess(flow: FlowInput, hostPid: UInt32) -> Bool {
        if hostPid > 0, let pid = flow.pid, pid == pid_t(hostPid) {
            return true
        }
        return flow.verifiedSelfComponent
    }

    private func isBuiltinBypass(flow: FlowInput, hostPid: UInt32) -> Bool {
        if isSelfProcess(flow: flow, hostPid: hostPid) {
            return true
        }
        if let ip = flow.remoteIP, IPAddressUtil.isBuiltinBypassHost(ip) {
            return true
        }
        if let host = flow.hostname, IPAddressUtil.isBuiltinBypassHost(host) {
            return true
        }
        return false
    }

    private enum HostPatternKind {
        case any
        case ipOrCidrOnly
        case containsDomain
    }

    private func classifyHostPatterns(_ patterns: [String]) -> HostPatternKind {
        if patterns.isEmpty || patterns.contains(where: {
            let t = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty || t == "*"
        }) {
            return .any
        }
        for raw in patterns {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.contains("/") || IPAddressUtil.isIPLiteral(trimmed) || IPAddressUtil.isIPRange(trimmed) {
                continue
            }
            return .containsDomain
        }
        return .ipOrCidrOnly
    }

    private func matchesApps(_ patterns: [String], identities: [String]) -> Bool {
        if patterns.isEmpty || patterns.contains(where: {
            let t = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty || t == "*"
        }) {
            return true
        }
        guard !identities.isEmpty else { return false }
        let normIdents = identities.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        for raw in patterns {
            let pat = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if normIdents.contains(where: { wildcardMatch(pattern: pat, text: $0) }) {
                return true
            }
        }
        return false
    }

    private func matchesPorts(_ patterns: [String], port: UInt16) -> Bool {
        if patterns.isEmpty || patterns.contains(where: {
            let t = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty || t == "*"
        }) {
            return true
        }
        for raw in patterns {
            for token in raw.split(separator: ",") {
                let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
                if t == "*" { return true }
                if let dash = t.firstIndex(of: "-") {
                    let s1 = t[..<dash].trimmingCharacters(in: .whitespaces)
                    let s2 = t[t.index(after: dash)...].trimmingCharacters(in: .whitespaces)
                    if let p1 = UInt16(s1), let p2 = UInt16(s2), port >= min(p1, p2) && port <= max(p1, p2) {
                        return true
                    }
                } else if let exact = UInt16(t), exact == port {
                    return true
                }
            }
        }
        return false
    }

    private func matchesHosts(_ patterns: [String], hostname: String?, remoteIP: String?) -> Bool {
        if patterns.isEmpty || patterns.contains(where: {
            let t = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty || t == "*"
        }) {
            return true
        }
        let normHost = hostname.map { IPAddressUtil.normalize($0) }.flatMap { $0.isEmpty ? nil : $0 }
        let ipCandidate: String?
        if let ip = remoteIP.map({ IPAddressUtil.normalize($0) }), IPAddressUtil.isIPLiteral(ip) {
            ipCandidate = ip
        } else if let h = normHost, IPAddressUtil.isIPLiteral(h) {
            ipCandidate = h
        } else {
            ipCandidate = nil
        }

        for raw in patterns {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed == "*" { return true }
            if trimmed.contains("/") {
                if let ip = ipCandidate, IPAddressUtil.cidrContains(trimmed, ipString: ip) {
                    return true
                }
                continue
            }
            if IPAddressUtil.isIPRange(trimmed) {
                if let ip = ipCandidate, IPAddressUtil.ipRangeContains(trimmed, ipString: ip) {
                    return true
                }
                continue
            }
            if IPAddressUtil.isIPLiteral(trimmed) {
                if let ip = ipCandidate, IPAddressUtil.ipEquals(trimmed, ip) {
                    return true
                }
                continue
            }
            let pat = IPAddressUtil.normalize(trimmed)
            if let host = normHost {
                if wildcardMatch(pattern: pat, text: host) {
                    return true
                }
            }
        }
        return false
    }

    func pacShouldProxy(host: String, proxySet: Set<String>, directSet: Set<String>) -> Bool {
        let h = IPAddressUtil.normalize(host)
        if h.isEmpty || !h.contains(".") || IPAddressUtil.isBuiltinBypassHost(h) || IPAddressUtil.isIPLiteral(h) {
            return false
        }
        // Walk from most-specific domain label up to parent domains (matching generated PAC JS):
        // more-specific rule wins, and direct wins ties at the exact same specificity level.
        var current = h[...]
        while true {
            let candidate = String(current)
            if directSet.contains(candidate) {
                return false
            }
            if proxySet.contains(candidate) {
                return true
            }
            guard let dot = current.firstIndex(of: ".") else {
                return false
            }
            current = current[current.index(after: dot)...]
        }
    }

    private func wildcardMatch(pattern: String, text: String) -> Bool {
        let p = Array(pattern)
        let t = Array(text)
        var pi = 0
        var ti = 0
        var starIdx: Int? = nil
        var matchIdx = 0

        while ti < t.count {
            if pi < p.count && p[pi] == t[ti] {
                pi += 1
                ti += 1
            } else if pi < p.count && p[pi] == "*" {
                starIdx = pi
                matchIdx = ti
                pi += 1
            } else if let si = starIdx {
                pi = si + 1
                matchIdx += 1
                ti = matchIdx
            } else {
                return false
            }
        }
        while pi < p.count && p[pi] == "*" {
            pi += 1
        }
        return pi == p.count
    }
}

/// Public Darwin API process attribution: collects `sourceAppSigningIdentifier`,
/// executable basename/path (`proc_pidpath`), enclosing `.app` bundle name/CFBundleIdentifier,
/// and ancestor `ppid` chain (up to depth 8, cached ~5s) with zero private SPIs.
final class ProcessIdentityResolver {
    private static let selfTeamId = "3U9S9CK5PJ"
    private static let selfExactIdentifiers: Set<String> = Set(RuleEngine.selfSigningIdentifiers)
    private static let selfRequirement: SecRequirement? = {
        let clauses = RuleEngine.selfSigningIdentifiers
            .map { "identifier \"\($0)\"" }
            .joined(separator: " or ")
        let expr = "(\(clauses)) and anchor apple generic and certificate leaf[subject.OU] = \"\(selfTeamId)\""
        var req: SecRequirement?
        let status = SecRequirementCreateWithString(expr as CFString, SecCSFlags(), &req)
        return status == errSecSuccess ? req : nil
    }()

    private struct CacheEntry {
        let identities: [String]
        let expiresAt: CFAbsoluteTime
    }

    private struct SelfVerifyEntry {
        let verified: Bool
        let expiresAt: CFAbsoluteTime
    }

    private let lock = NSLock()
    private var pidCache: [pid_t: CacheEntry] = [:]
    private var bundleIdCache: [String: String] = [:]
    private var selfVerifyCache: [Data: SelfVerifyEntry] = [:]

    /// Cryptographically verifies whether the flow's kernel audit token belongs to an authentic
    /// ProxyTap component signed by our Apple Developer Team ID (`3U9S9CK5PJ`) with an exact
    /// component identifier. Fast-rejects non-ProxyTap signing IDs without touching Security.framework.
    func isVerifiedSelfComponent(signingIdentifier: String?, auditTokenData: Data?) -> Bool {
        guard let rawSig = signingIdentifier else {
            return false
        }
        let lower = rawSig.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard Self.selfExactIdentifiers.contains(lower) else {
            return false
        }
        guard let tokenData = auditTokenData,
              tokenData.count == MemoryLayout<audit_token_t>.size,
              let requirement = Self.selfRequirement else {
            return false
        }

        let now = CFAbsoluteTimeGetCurrent()
        lock.lock()
        if let cached = selfVerifyCache[tokenData], cached.expiresAt > now {
            let ok = cached.verified
            lock.unlock()
            return ok
        }
        if selfVerifyCache.count > 64 {
            selfVerifyCache = selfVerifyCache.filter { $0.value.expiresAt > now }
        }
        lock.unlock()

        var guestCode: SecCode?
        let attrs = [kSecGuestAttributeAudit as String: tokenData] as CFDictionary
        let copyStatus = SecCodeCopyGuestWithAttributes(nil, attrs, SecCSFlags(), &guestCode)
        let verified: Bool
        if copyStatus == errSecSuccess, let code = guestCode {
            verified = SecCodeCheckValidity(code, SecCSFlags(), requirement) == errSecSuccess
        } else {
            verified = false
        }

        lock.lock()
        selfVerifyCache[tokenData] = SelfVerifyEntry(verified: verified, expiresAt: now + 30.0)
        lock.unlock()
        return verified
    }

    func extractPid(from auditTokenData: Data?) -> pid_t? {
        guard let data = auditTokenData, data.count == MemoryLayout<audit_token_t>.size else {
            return nil
        }
        // In Darwin's `audit_token_t` (`uint32_t val[8]`), index 5 is the process PID.
        let pidOffset = 5 * MemoryLayout<Int32>.stride
        return data.withUnsafeBytes { rawBuf -> pid_t? in
            guard rawBuf.count >= pidOffset + MemoryLayout<Int32>.size else { return nil }
            let pid = pid_t(rawBuf.loadUnaligned(fromByteOffset: pidOffset, as: Int32.self))
            return pid > 0 ? pid : nil
        }
    }

    func resolveIdentities(signingIdentifier: String?, auditTokenData: Data?) -> (pid: pid_t?, identities: [String]) {
        let pid = extractPid(from: auditTokenData)
        var set = Set<String>()
        if let sig = signingIdentifier, !sig.isEmpty {
            set.insert(sig)
        }
        if let pid = pid {
            for id in cachedProcessChainIdentities(for: pid) {
                set.insert(id)
            }
        }
        return (pid, Array(set))
    }

    private func cachedProcessChainIdentities(for pid: pid_t) -> [String] {
        let now = CFAbsoluteTimeGetCurrent()
        lock.lock()
        if let entry = pidCache[pid], entry.expiresAt > now {
            let result = entry.identities
            lock.unlock()
            return result
        }
        if pidCache.count > 512 {
            pidCache = pidCache.filter { $0.value.expiresAt > now }
        }
        lock.unlock()

        var identities = Set<String>()
        var currentPid = pid
        var depth = 0
        while currentPid > 1 && depth < 8 {
            if let path = pidPath(currentPid) {
                identities.insert(path)
                let base = (path as NSString).lastPathComponent
                if !base.isEmpty {
                    identities.insert(base)
                }
                if let appBundlePath = enclosingAppBundlePath(for: path) {
                    let appDirName = (appBundlePath as NSString).lastPathComponent
                    identities.insert(appDirName)
                    if appDirName.hasSuffix(".app") {
                        identities.insert(String(appDirName.dropLast(4)))
                    }
                    if let bundleId = bundleIdentifier(forAppPath: appBundlePath) {
                        identities.insert(bundleId)
                    }
                }
            }
            guard let parent = parentPid(of: currentPid), parent > 1, parent != currentPid else {
                break
            }
            currentPid = parent
            depth += 1
        }

        let list = Array(identities)
        lock.lock()
        pidCache[pid] = CacheEntry(identities: list, expiresAt: now + 5.0)
        lock.unlock()
        return list
    }

    private func pidPath(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let ret = proc_pidpath(pid, &buf, UInt32(buf.count))
        guard ret > 0 else { return nil }
        return String(cString: buf)
    }

    private func parentPid(of pid: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard ret == size else { return nil }
        return pid_t(info.pbi_ppid)
    }

    private func enclosingAppBundlePath(for execPath: String) -> String? {
        guard let range = execPath.range(of: ".app/") else {
            return nil
        }
        return String(execPath[..<range.lowerBound]) + ".app"
    }

    private func bundleIdentifier(forAppPath appPath: String) -> String? {
        lock.lock()
        if let cached = bundleIdCache[appPath] {
            lock.unlock()
            return cached.isEmpty ? nil : cached
        }
        lock.unlock()

        let plistPath = (appPath as NSString).appendingPathComponent("Contents/Info.plist")
        var resolved = ""
        if let dict = NSDictionary(contentsOfFile: plistPath),
           let bid = dict["CFBundleIdentifier"] as? String {
            resolved = bid
        }
        lock.lock()
        bundleIdCache[appPath] = resolved
        lock.unlock()
        return resolved.isEmpty ? nil : resolved
    }
}

enum NetworkSettingsBuilder {
    static let builtinExcludedCIDRs: [(String, Int)] = [
        ("127.0.0.0", 8),
        ("::1", 128),
        ("10.0.0.0", 8),
        ("172.16.0.0", 12),
        ("192.168.0.0", 16),
        ("169.254.0.0", 16),
        ("fe80::", 10),
        ("fc00::", 7)
    ]

    /// Fingerprint of the dynamic excluded literal endpoints so `setTunnelNetworkSettings`
    /// is only re-applied when kernel-level exclusions actually change.
    static func exclusionFingerprint(for snapshot: RuntimeSnapshot) -> String {
        var items: [String] = []
        if let ssHost = snapshot.ssServerHost.map({ IPAddressUtil.normalize($0) }),
           IPAddressUtil.isIPLiteral(ssHost) {
            items.append("ss:\(ssHost):\(snapshot.ssServerPort)")
        }
        for proxy in snapshot.proxies {
            let host = IPAddressUtil.normalize(proxy.host)
            if IPAddressUtil.isIPLiteral(host) && !IPAddressUtil.isBuiltinBypassHost(host) {
                items.append("px:\(host):\(proxy.port)")
            }
        }
        items.sort()
        return items.joined(separator: "|")
    }

    static func buildSettings(for snapshot: RuntimeSnapshot) -> NETransparentProxyNetworkSettings {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

        // Apple-sanctioned wildcard rule: nil remote/local matches all outbound IPv4 + IPv6 TCP
        // traffic except loopback (avoids invalid `0.0.0.0` + port `"0"` rejection).
        let includeAllTCP: NENetworkRule
        if #available(macOS 15.0, *) {
            includeAllTCP = NENetworkRule(
                remoteNetworkEndpoint: nil,
                remotePrefix: 0,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
        } else {
            includeAllTCP = NENetworkRule(
                remoteNetwork: nil,
                remotePrefix: 0,
                localNetwork: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
        }
        settings.includedNetworkRules = [includeAllTCP]

        var excluded: [NENetworkRule] = []
        for (addr, prefix) in builtinExcludedCIDRs {
            excluded.append(makeExcludeRule(address: addr, port: "0", prefix: prefix))
        }

        // Exclude literal Shadowsocks server IP so proxy traffic never enters kernel flow-divert.
        if let ssHost = snapshot.ssServerHost.map({ IPAddressUtil.normalize($0) }),
           IPAddressUtil.isIPLiteral(ssHost),
           !IPAddressUtil.isBuiltinBypassHost(ssHost) {
            let prefix = IPAddressUtil.parseIPv4(ssHost) != nil ? 32 : 128
            let portStr = snapshot.ssServerPort > 0 && snapshot.ssServerPort != 53
                ? String(snapshot.ssServerPort)
                : "0"
            excluded.append(makeExcludeRule(address: ssHost, port: portStr, prefix: prefix))
        }

        // Exclude literal custom proxy IPs as extra defense-in-depth alongside Layer 3 immunity.
        for proxy in snapshot.proxies {
            let host = IPAddressUtil.normalize(proxy.host)
            if IPAddressUtil.isIPLiteral(host), !IPAddressUtil.isBuiltinBypassHost(host) {
                let prefix = IPAddressUtil.parseIPv4(host) != nil ? 32 : 128
                let portStr = proxy.port > 0 && proxy.port != 53 ? String(proxy.port) : "0"
                excluded.append(makeExcludeRule(address: host, port: portStr, prefix: prefix))
            }
        }

        settings.excludedNetworkRules = excluded
        return settings
    }

    private static func makeExcludeRule(address: String, port: String, prefix: Int) -> NENetworkRule {
        if #available(macOS 15.0, *) {
            let portNum = UInt16(port) ?? 0
            let nwPort: Network.NWEndpoint.Port = portNum == 0 ? .any : (Network.NWEndpoint.Port(rawValue: portNum) ?? .any)
            let endpoint = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(address), port: nwPort)
            return NENetworkRule(
                remoteNetworkEndpoint: endpoint,
                remotePrefix: prefix,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
        } else {
            let endpoint = NWHostEndpoint(hostname: address, port: port)
            return NENetworkRule(
                remoteNetwork: endpoint,
                remotePrefix: prefix,
                localNetwork: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
        }
    }
}

/// Serializes `setTunnelNetworkSettings` updates on a single control queue with explicit
/// `applied` / `inFlight` / `desired` tracking so late callbacks (`A -> B -> A`), consecutive
/// failures (`A -> B -> C`), and post-stop callbacks never diverge in-memory rules from OS state.
final class TunnelSettingsCoordinator {
    typealias ApplySettingsFn = (RuntimeSnapshot, @escaping (Error?) -> Void) -> Void

    private let ruleEngine: RuleEngine
    private let applySettings: ApplySettingsFn

    private var appliedSnapshot: RuntimeSnapshot
    private var appliedFingerprint: String?
    private var desiredSnapshot: RuntimeSnapshot
    private var inFlight = false
    private var stopped = false
    private var sessionEpoch: UInt64 = 0
    private var currentCompletions: [(Error?) -> Void] = []
    private var pendingCompletions: [(Error?) -> Void] = []

    init(ruleEngine: RuleEngine, applySettings: @escaping ApplySettingsFn) {
        let initial = ruleEngine.currentSnapshot()
        self.ruleEngine = ruleEngine
        self.applySettings = applySettings
        self.appliedSnapshot = initial
        self.desiredSnapshot = initial
    }

    var currentAppliedFingerprint: String? {
        appliedFingerprint
    }

    var currentAppliedSnapshot: RuntimeSnapshot {
        appliedSnapshot
    }

    func start(with snapshot: RuntimeSnapshot, completion: @escaping (Error?) -> Void) {
        sessionEpoch &+= 1
        let epoch = sessionEpoch
        stopped = false
        desiredSnapshot = snapshot
        appliedSnapshot = snapshot
        appliedFingerprint = nil
        ruleEngine.update(snapshot: snapshot)
        inFlight = true
        currentCompletions = [completion]
        pendingCompletions.removeAll()
        let fp = NetworkSettingsBuilder.exclusionFingerprint(for: snapshot)
        applySettings(snapshot) { [weak self] err in
            self?.finishApply(
                attempted: snapshot,
                fingerprint: fp,
                error: err,
                isStart: true,
                epoch: epoch
            )
        }
    }

    func stop() {
        sessionEpoch &+= 1
        stopped = true
        let err = NSError(
            domain: "com.nullptrpanic.proxytap.extension",
            code: -2,
            userInfo: [NSLocalizedDescriptionKey: "transparent proxy stopped"]
        )
        let waiters = currentCompletions + pendingCompletions
        currentCompletions.removeAll()
        pendingCompletions.removeAll()
        inFlight = false
        for cb in waiters {
            cb(err)
        }
    }

    func update(to snapshot: RuntimeSnapshot, completion: @escaping (Error?) -> Void) {
        guard !stopped else {
            let err = NSError(
                domain: "com.nullptrpanic.proxytap.extension",
                code: -2,
                userInfo: [NSLocalizedDescriptionKey: "transparent proxy stopped"]
            )
            completion(err)
            return
        }
        desiredSnapshot = snapshot
        ruleEngine.update(snapshot: snapshot)

        if inFlight {
            pendingCompletions.append(completion)
            return
        }

        let newFingerprint = NetworkSettingsBuilder.exclusionFingerprint(for: snapshot)
        if newFingerprint == appliedFingerprint {
            appliedSnapshot = snapshot
            completion(nil)
            return
        }

        launchApply(snapshot: snapshot, fingerprint: newFingerprint, completions: [completion])
    }

    private func launchApply(
        snapshot: RuntimeSnapshot,
        fingerprint: String,
        completions: [(Error?) -> Void]
    ) {
        let epoch = sessionEpoch
        inFlight = true
        currentCompletions = completions
        applySettings(snapshot) { [weak self] err in
            self?.finishApply(
                attempted: snapshot,
                fingerprint: fingerprint,
                error: err,
                isStart: false,
                epoch: epoch
            )
        }
    }

    private func finishApply(
        attempted: RuntimeSnapshot,
        fingerprint: String,
        error: Error?,
        isStart: Bool,
        epoch: UInt64
    ) {
        guard !stopped && epoch == sessionEpoch else {
            return
        }
        let finishedWaiters = currentCompletions
        currentCompletions.removeAll()

        if error == nil {
            appliedSnapshot = attempted
            appliedFingerprint = fingerprint
        }

        for cb in finishedWaiters {
            cb(error)
        }

        if isStart && error != nil {
            inFlight = false
            let queued = pendingCompletions
            pendingCompletions.removeAll()
            for cb in queued {
                cb(error)
            }
            return
        }

        if !pendingCompletions.isEmpty {
            let nextWaiters = pendingCompletions
            pendingCompletions.removeAll()
            let target = desiredSnapshot
            let targetFp = NetworkSettingsBuilder.exclusionFingerprint(for: target)
            if targetFp == appliedFingerprint {
                appliedSnapshot = target
                ruleEngine.update(snapshot: target)
                inFlight = false
                for cb in nextWaiters {
                    cb(nil)
                }
            } else {
                launchApply(snapshot: target, fingerprint: targetFp, completions: nextWaiters)
            }
            return
        }

        inFlight = false
        if error != nil {
            desiredSnapshot = appliedSnapshot
            ruleEngine.update(snapshot: appliedSnapshot)
        }
    }
}
