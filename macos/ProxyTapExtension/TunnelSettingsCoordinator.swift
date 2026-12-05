import Foundation
import Network
import NetworkExtension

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

    /// Additional UDP-only kernel exclusions so multicast/broadcast protocols (mDNS/Bonjour,
    /// AirDrop, local discovery, DHCP) never enter UDP flow-divert when Default Fallback blocks UDP.
    static let udpOnlyExcludedCIDRs: [(String, Int)] = [
        ("224.0.0.0", 4),
        ("255.255.255.255", 32),
        ("ff00::", 8)
    ]

    /// Fingerprint of the dynamic excluded literal endpoints so `setTunnelNetworkSettings`
    /// is only re-applied when kernel-level exclusions actually change.
    static func exclusionFingerprint(for snapshot: RuntimeSnapshot) -> String {
        var items: [String] = [snapshot.hasActiveUdpBlocking ? "udp:1" : "udp:0"]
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

        let includeUdp = snapshot.hasActiveUdpBlocking
        var included: [NENetworkRule] = [makeIncludeAllRule(protocol: .TCP)]
        if includeUdp {
            included.append(makeIncludeAllRule(protocol: .UDP))
        }
        settings.includedNetworkRules = included

        let protocols: [NENetworkRule.`Protocol`] = includeUdp ? [.TCP, .UDP] : [.TCP]
        var excluded: [NENetworkRule] = []
        for proto in protocols {
            for (addr, prefix) in builtinExcludedCIDRs {
                excluded.append(makeExcludeRule(address: addr, port: "0", prefix: prefix, protocol: proto))
            }
            if proto == .UDP {
                for (addr, prefix) in udpOnlyExcludedCIDRs {
                    excluded.append(makeExcludeRule(address: addr, port: "0", prefix: prefix, protocol: proto))
                }
            }

            // Exclude literal Shadowsocks server IP so proxy traffic never enters kernel flow-divert.
            if let ssHost = snapshot.ssServerHost.map({ IPAddressUtil.normalize($0) }),
               IPAddressUtil.isIPLiteral(ssHost),
               !IPAddressUtil.isBuiltinBypassHost(ssHost) {
                let prefix = IPAddressUtil.parseIPv4(ssHost) != nil ? 32 : 128
                let portStr = snapshot.ssServerPort > 0 && snapshot.ssServerPort != 53
                    ? String(snapshot.ssServerPort)
                    : "0"
                excluded.append(makeExcludeRule(address: ssHost, port: portStr, prefix: prefix, protocol: proto))
            }

            // Exclude literal custom proxy IPs as extra defense-in-depth alongside Layer 3 immunity.
            for proxy in snapshot.proxies {
                let host = IPAddressUtil.normalize(proxy.host)
                if IPAddressUtil.isIPLiteral(host), !IPAddressUtil.isBuiltinBypassHost(host) {
                    let prefix = IPAddressUtil.parseIPv4(host) != nil ? 32 : 128
                    let portStr = proxy.port > 0 && proxy.port != 53 ? String(proxy.port) : "0"
                    excluded.append(makeExcludeRule(address: host, port: portStr, prefix: prefix, protocol: proto))
                }
            }
        }

        settings.excludedNetworkRules = excluded
        return settings
    }

    private static func makeIncludeAllRule(protocol proto: NENetworkRule.`Protocol`) -> NENetworkRule {
        if #available(macOS 15.0, *) {
            return NENetworkRule(
                remoteNetworkEndpoint: nil,
                remotePrefix: 0,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: proto,
                direction: .outbound
            )
        } else {
            return NENetworkRule(
                remoteNetwork: nil,
                remotePrefix: 0,
                localNetwork: nil,
                localPrefix: 0,
                protocol: proto,
                direction: .outbound
            )
        }
    }

    private static func makeExcludeRule(
        address: String,
        port: String,
        prefix: Int,
        protocol proto: NENetworkRule.`Protocol`
    ) -> NENetworkRule {
        if #available(macOS 15.0, *) {
            let portNum = UInt16(port) ?? 0
            let nwPort: Network.NWEndpoint.Port = portNum == 0 ? .any : (Network.NWEndpoint.Port(rawValue: portNum) ?? .any)
            let endpoint = Network.NWEndpoint.hostPort(host: Network.NWEndpoint.Host(address), port: nwPort)
            return NENetworkRule(
                remoteNetworkEndpoint: endpoint,
                remotePrefix: prefix,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: proto,
                direction: .outbound
            )
        } else {
            let endpoint = NWHostEndpoint(hostname: address, port: port)
            return NENetworkRule(
                remoteNetwork: endpoint,
                remotePrefix: prefix,
                localNetwork: nil,
                localPrefix: 0,
                protocol: proto,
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
