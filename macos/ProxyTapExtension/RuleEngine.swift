import Foundation

final class RuleEngine {
    static let selfSigningIdentifiers: [String] = [
        "com.nullptrpanic.proxytap",
        "com.nullptrpanic.proxytap.extension",
        "com.nullptrpanic.proxytap.daemon"
    ]

    private let lock = NSLock()
    private var snapshot: RuntimeSnapshot = .empty
    private var pacProxySet: Set<String> = []
    private var pacDirectSet: Set<String> = []

    func update(snapshot newSnapshot: RuntimeSnapshot) {
        let proxySet = Set(newSnapshot.pacProxyDomains)
        let directSet = Set(newSnapshot.pacDirectDomains)
        lock.lock()
        defer { lock.unlock() }
        snapshot = newSnapshot
        pacProxySet = proxySet
        pacDirectSet = directSet
    }

    func currentSnapshot() -> RuntimeSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return snapshot
    }

    func hasActiveUdpBlocking() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return snapshot.hasActiveUdpBlocking
    }

    /// Fast app-level pre-open check mirroring Rust `udp_flow_may_be_blocked`.
    /// Returns `false` when no enabled rule or default fallback could possibly block UDP for this
    /// app so `handleNewFlow` can immediately return `false` (zero UDP overhead for unrelated apps).
    func udpFlowMayBeBlocked(
        pid: pid_t?,
        verifiedSelfComponent: Bool,
        appIdentities: [String]
    ) -> Bool {
        lock.lock()
        let snap = snapshot
        lock.unlock()

        guard snap.hasActiveUdpBlocking else {
            return false
        }
        if verifiedSelfComponent || (snap.hostPid > 0 && pid == pid_t(snap.hostPid)) {
            return false
        }
        for rule in snap.rules where rule.enabled {
            guard matchesApps(rule.apps, identities: appIdentities) else {
                continue
            }
            guard hostsCanMatchUdp(rule.hosts) else {
                continue
            }
            if rule.udp.block {
                return true
            }
            if hostsMatchAll(rule.hosts) {
                return false
            }
        }
        return snap.defaultUdp.block
    }

    /// Evaluates whether an outbound UDP datagram should be allowed or blocked using the same
    /// top-to-bottom rule precedence as TCP (`apps` + IP/CIDR `hosts`, ignoring domain patterns,
    /// falling back to `defaultUdp`).
    func evaluateUdpDatagram(
        pid: pid_t?,
        verifiedSelfComponent: Bool,
        appIdentities: [String],
        remoteIP: String?,
        remotePort: UInt16
    ) -> UdpDecision {
        lock.lock()
        let snap = snapshot
        lock.unlock()

        if verifiedSelfComponent || (snap.hostPid > 0 && pid == pid_t(snap.hostPid)) {
            return .allow
        }
        if let ip = remoteIP, IPAddressUtil.isBuiltinBypassHost(ip) {
            return .allow
        }
        guard snap.proxyActive else {
            return .allow
        }

        for rule in snap.rules where rule.enabled {
            if matchesApps(rule.apps, identities: appIdentities),
               matchesUdpHosts(rule.hosts, remoteIP: remoteIP) {
                return evaluateUdpPolicy(rule.udp, remotePort: remotePort)
            }
        }
        return evaluateUdpPolicy(snap.defaultUdp, remotePort: remotePort)
    }

    /// Evaluates whether a flow can be decided before calling `flow.open` / peeking bytes.
    func evaluatePrePeek(_ flow: FlowInput) -> PrePeekDecision {
        lock.lock()
        let snap = snapshot
        let proxySet = pacProxySet
        let directSet = pacDirectSet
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
                    proxySet: proxySet,
                    directSet: directSet,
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

    private func matchesSingleHost(_ pattern: String, hostname: String?, remoteIP: String?) -> Bool {
        let trimmed = pattern.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed == "*" {
            return true
        }
        return matchesHosts([trimmed], hostname: hostname, remoteIP: remoteIP)
    }

    private func shouldMitmDecryptUnlocked(snap: RuntimeSnapshot, flow: FlowInput) -> Bool {
        guard snap.proxyActive, snap.mitm.enabled else { return false }
        if isSelfProcess(flow: flow, hostPid: snap.hostPid) {
            return false
        }
        for rule in snap.mitm.rules where rule.enabled {
            guard matchesApps(rule.apps, identities: flow.appIdentities) else { continue }
            let urls = rule.effectiveUrlRules
            let matched: Bool
            switch rule.action {
            case .bypass:
                matched = urls.contains(where: {
                    $0.enabled && matchesSingleHost($0.host, hostname: flow.hostname, remoteIP: flow.remoteIP)
                })
            case .decrypt:
                matched = urls.contains(where: {
                    $0.enabled && $0.scheme.matchesHttps()
                        && matchesSingleHost($0.host, hostname: flow.hostname, remoteIP: flow.remoteIP)
                })
            }
            if matched {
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
            let relevantHosts: [String]
            switch rule.action {
            case .bypass:
                relevantHosts = rule.effectiveUrlRules.filter(\.enabled).map(\.host)
            case .decrypt:
                relevantHosts = rule.effectiveUrlRules
                    .filter { $0.enabled && $0.scheme.matchesHttps() }
                    .map(\.host)
            }
            guard !relevantHosts.isEmpty else { continue }
            switch classifyHostPatterns(relevantHosts) {
            case .any:
                return rule.action == .decrypt
            case .ipOrCidrOnly:
                if matchesHosts(relevantHosts, hostname: nil, remoteIP: flow.remoteIP) {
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

    /// Evaluates whether plaintext HTTP traffic on this flow matches an enabled URL rule with
    /// active HTTP Block, Header Rewrite, or JSON Body Rewrite actions (first-match-wins).
    /// Intentionally independent of `snap.mitm.enabled` and `rule.action` so plaintext `http://`
    /// rules still apply even when MITM is disabled or the card skips HTTPS (`Bypass`).
    private func shouldHttpRewriteUnlocked(snap: RuntimeSnapshot, flow: FlowInput) -> Bool {
        guard snap.proxyActive, snap.mitm.hasEnabledHeaderRewrites else { return false }
        if isSelfProcess(flow: flow, hostPid: snap.hostPid) {
            return false
        }
        for rule in snap.mitm.rules where rule.enabled {
            guard matchesApps(rule.apps, identities: flow.appIdentities) else { continue }
            for u in rule.effectiveUrlRules where u.enabled && u.scheme.matchesHttp() {
                guard matchesSingleHost(u.host, hostname: flow.hostname, remoteIP: flow.remoteIP) else {
                    continue
                }
                if u.hasEnabledActiveAction {
                    return true
                }
                if u.isAllPaths && u.stopAfterMatch {
                    return false
                }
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
            for u in rule.effectiveUrlRules where u.enabled && u.scheme.matchesHttp() {
                switch classifyHostPatterns([u.host]) {
                case .any:
                    if u.hasEnabledActiveAction { return true }
                    if u.isAllPaths && u.stopAfterMatch { return false }
                case .ipOrCidrOnly:
                    if matchesSingleHost(u.host, hostname: nil, remoteIP: flow.remoteIP) {
                        if u.hasEnabledActiveAction { return true }
                        if u.isAllPaths && u.stopAfterMatch { return false }
                    }
                case .containsDomain:
                    if u.hasEnabledActiveAction { return true }
                }
            }
        }
        return false
    }

    func evaluateFull(_ flow: FlowInput) -> RuleDecision {
        lock.lock()
        let snap = snapshot
        let proxySet = pacProxySet
        let directSet = pacDirectSet
        lock.unlock()

        return evaluateUnlocked(snap: snap, proxySet: proxySet, directSet: directSet, flow: flow)
    }

    private func evaluateUnlocked(
        snap: RuntimeSnapshot,
        proxySet: Set<String>,
        directSet: Set<String>,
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
        // 4. Lowest-priority default fallback rule:
        //    When `defaultAction == .proxy` and `mode == .pac`, follow unified PAC domain sets
        //    (`pacProxyDomains` / `pacDirectDomains`) so Transparent Proxy and System Proxy make
        //    identical Direct-vs-Proxy decisions regardless of MITM state.
        switch snap.defaultAction {
        case .direct:
            return .direct
        case .block:
            return .block
        case .proxy:
            if snap.mode == .pac {
                guard pacDomainShouldProxy(host: flow.hostname, proxySet: proxySet, directSet: directSet) else {
                    return .direct
                }
            }
            let defaultTarget = resolveProxy(snap: snap, proxyId: nil)
            guard isValidProxy(defaultTarget) else {
                return .direct
            }
            return .proxy(defaultTarget)
        }
    }

    private func pacDomainShouldProxy(
        host: String?,
        proxySet: Set<String>,
        directSet: Set<String>
    ) -> Bool {
        guard let raw = host else { return false }
        let h = IPAddressUtil.normalize(raw)
        if h.isEmpty || !h.contains(".") || IPAddressUtil.isBuiltinBypassHost(h) || IPAddressUtil.isIPLiteral(h) {
            return false
        }
        var current: Substring = h[...]
        while true {
            let key = String(current)
            if directSet.contains(key) {
                return false
            }
            if proxySet.contains(key) {
                return true
            }
            guard let dot = current.firstIndex(of: ".") else {
                return false
            }
            current = current[current.index(after: dot)...]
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

    private func evaluateUdpPolicy(_ policy: UdpPolicyConfig, remotePort: UInt16) -> UdpDecision {
        if policy.block && !Self.matchesUdpAllowPorts(policy.allowPorts, port: remotePort) {
            return .block
        }
        return .allow
    }

    static func matchesUdpAllowPorts(_ patterns: [String], port: UInt16) -> Bool {
        for raw in patterns {
            for sub in raw.split(separator: ",") {
                let t = sub.trimmingCharacters(in: .whitespacesAndNewlines)
                if t.isEmpty || t.contains(where: { $0.isWhitespace }) {
                    continue
                }
                if let dash = t.firstIndex(of: "-") {
                    let s1 = String(t[..<dash])
                    let s2 = String(t[t.index(after: dash)...])
                    guard !s1.isEmpty,
                          !s2.isEmpty,
                          !s2.contains("-"),
                          s1.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                          s2.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                          let p1 = UInt16(s1),
                          let p2 = UInt16(s2),
                          p1 <= p2 else {
                        continue
                    }
                    if port >= p1 && port <= p2 {
                        return true
                    }
                } else {
                    guard t.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                          let exact = UInt16(t) else {
                        continue
                    }
                    if exact == port {
                        return true
                    }
                }
            }
        }
        return false
    }

    private func hostsMatchAll(_ patterns: [String]) -> Bool {
        patterns.isEmpty || patterns.contains(where: {
            let t = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty || t == "*"
        })
    }

    private func isIpHostPattern(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed == "*" {
            return true
        }
        return trimmed.contains("/") || IPAddressUtil.isIPLiteral(trimmed) || IPAddressUtil.isIPRange(trimmed)
    }

    private func hostsCanMatchUdp(_ patterns: [String]) -> Bool {
        hostsMatchAll(patterns) || patterns.contains(where: { isIpHostPattern($0) })
    }

    /// Matches UDP destination IP strictly against `*`, exact IP, CIDR, or IP range tokens.
    /// Domain patterns are ignored because UDP datagrams have no reliable hostname layer.
    private func matchesUdpHosts(_ patterns: [String], remoteIP: String?) -> Bool {
        if hostsMatchAll(patterns) {
            return true
        }
        let ipOnly = patterns.filter { isIpHostPattern($0) }
        guard !ipOnly.isEmpty else {
            return false
        }
        return matchesHosts(ipOnly, hostname: nil, remoteIP: remoteIP)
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
