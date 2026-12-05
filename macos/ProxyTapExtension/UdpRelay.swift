import Foundation
import Network
import NetworkExtension
import OSLog

/// Enforces per-rule UDP blocking with allow-port pass-through on an intercepted `NEAppProxyUDPFlow`.
/// - When the first datagram on a socket is blocked (e.g. QUIC UDP 443), the flow is immediately
///   closed with `NEAppProxyFlowError.refused` so clients fail over to TCP/HTTPS right away.
/// - When a datagram is allowed (e.g. exception port 53 DNS, 123 NTP, or non-matching IP), it is
///   relayed via a bounded per-destination `NWConnection` UDP socket with idle cleanup.
final class UdpPolicySession: CancellableSession {
    private static let logger = Logger(subsystem: "com.nullptrpanic.proxytap.extension", category: "udp")
    private static let maxUpstreamsPerFlow = 32
    private static let maxPendingDatagramsPerUpstream = 16
    private static let idleTimeoutSeconds: TimeInterval = 30.0

    private final class UpstreamChannel {
        let key: String
        let connection: NWConnection
        var ready = false
        var pending: [Data] = []
        var lastActivity: CFAbsoluteTime

        init(key: String, connection: NWConnection, now: CFAbsoluteTime) {
            self.key = key
            self.connection = connection
            self.lastActivity = now
        }
    }

    private let flow: NEAppProxyUDPFlow
    private let pid: pid_t?
    private let verifiedSelfComponent: Bool
    private let appIdentities: [String]
    private let ruleEngine: RuleEngine
    private let registry: RelayRegistry
    private let queue: DispatchQueue

    private var sessionId: UInt64 = 0
    private var closed = false
    private var hasRelayedAllowedDatagram = false
    private var upstreams: [String: UpstreamChannel] = [:]
    private var idleTimer: DispatchSourceTimer?

    init(
        flow: NEAppProxyUDPFlow,
        pid: pid_t?,
        verifiedSelfComponent: Bool,
        appIdentities: [String],
        ruleEngine: RuleEngine,
        registry: RelayRegistry
    ) {
        self.flow = flow
        self.pid = pid
        self.verifiedSelfComponent = verifiedSelfComponent
        self.appIdentities = appIdentities
        self.ruleEngine = ruleEngine
        self.registry = registry
        self.queue = RelayQueuePool.nextQueue()
    }

    @discardableResult
    func start() -> Bool {
        guard registry.register(self, assignId: { self.sessionId = $0 }) != nil else {
            return false
        }
        if #available(macOS 15.0, *) {
            flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
                self?.queue.async {
                    self?.handleOpenComplete(error: error)
                }
            }
        } else {
            flow.open(withLocalEndpoint: nil) { [weak self] error in
                self?.queue.async {
                    self?.handleOpenComplete(error: error)
                }
            }
        }
        return true
    }

    func cancel() {
        queue.async { [weak self] in
            self?.teardown(error: nil)
        }
    }

    private func handleOpenComplete(error: Error?) {
        guard !closed else { return }
        if let error = error {
            teardown(error: error)
            return
        }
        startIdleTimer()
        readNextDatagrams()
    }

    private func startIdleTimer() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 10.0, repeating: 10.0)
        timer.setEventHandler { [weak self] in
            self?.reapIdleUpstreams()
        }
        idleTimer = timer
        timer.resume()
    }

    private func reapIdleUpstreams() {
        guard !closed else { return }
        let now = CFAbsoluteTimeGetCurrent()
        var staleKeys: [String] = []
        for (key, ch) in upstreams {
            if now - ch.lastActivity >= Self.idleTimeoutSeconds {
                staleKeys.append(key)
            }
        }
        for key in staleKeys {
            if let ch = upstreams.removeValue(forKey: key) {
                ch.connection.cancel()
            }
        }
        if hasRelayedAllowedDatagram && upstreams.isEmpty {
            teardown(error: nil)
        }
    }

    private func readNextDatagrams() {
        guard !closed else { return }
        if #available(macOS 15.0, *) {
            flow.readDatagrams { [weak self] (datagrams: [(Data, Network.NWEndpoint)]?, error: Error?) in
                self?.queue.async {
                    guard let self = self, !self.closed else { return }
                    if let error = error {
                        self.teardown(error: error)
                        return
                    }
                    guard let pairs = datagrams, !pairs.isEmpty else {
                        self.teardown(error: nil)
                        return
                    }
                    for (payload, endpoint) in pairs {
                        if self.closed { return }
                        self.processModernDatagram(payload: payload, endpoint: endpoint)
                    }
                    if !self.closed {
                        self.readNextDatagrams()
                    }
                }
            }
        } else {
            flow.readDatagrams { [weak self] (datagrams: [Data]?, endpoints, error: Error?) in
                self?.queue.async {
                    guard let self = self, !self.closed else { return }
                    if let error = error {
                        self.teardown(error: error)
                        return
                    }
                    guard let datas = datagrams, let eps = endpoints, !datas.isEmpty else {
                        self.teardown(error: nil)
                        return
                    }
                    let count = min(datas.count, eps.count)
                    for i in 0..<count {
                        if self.closed { return }
                        if let hostEp = eps[i] as? NWHostEndpoint {
                            self.processLegacyDatagram(payload: datas[i], endpoint: hostEp)
                        }
                    }
                    if !self.closed {
                        self.readNextDatagrams()
                    }
                }
            }
        }
    }

    @available(macOS 15.0, *)
    private func processModernDatagram(payload: Data, endpoint: Network.NWEndpoint) {
        guard let (remoteHost, remotePort) = Self.extractHostPort(from: endpoint) else {
            return
        }
        let remoteIP = IPAddressUtil.isIPLiteral(remoteHost) ? remoteHost : nil
        let decision = ruleEngine.evaluateUdpDatagram(
            pid: pid,
            verifiedSelfComponent: verifiedSelfComponent,
            appIdentities: appIdentities,
            remoteIP: remoteIP,
            remotePort: remotePort
        )
        if decision == .block {
            if !hasRelayedAllowedDatagram {
                let err = NSError(
                    domain: NEAppProxyErrorDomain,
                    code: NEAppProxyFlowError.refused.rawValue
                )
                teardown(error: err)
            }
            return
        }
        hasRelayedAllowedDatagram = true
        forwardDatagram(
            payload: payload,
            host: remoteHost,
            port: remotePort,
            writeBack: { [weak self] reply in
                guard let self = self, !self.closed else { return }
                self.flow.writeDatagrams([(reply, endpoint)]) { _ in }
            }
        )
    }

    @available(macOS, deprecated: 15.0)
    private func processLegacyDatagram(payload: Data, endpoint: NWHostEndpoint) {
        guard let remotePort = UInt16(endpoint.port) else {
            return
        }
        let remoteHost = IPAddressUtil.normalize(endpoint.hostname)
        let remoteIP = IPAddressUtil.isIPLiteral(remoteHost) ? remoteHost : nil
        let decision = ruleEngine.evaluateUdpDatagram(
            pid: pid,
            verifiedSelfComponent: verifiedSelfComponent,
            appIdentities: appIdentities,
            remoteIP: remoteIP,
            remotePort: remotePort
        )
        if decision == .block {
            if !hasRelayedAllowedDatagram {
                let err = NSError(
                    domain: NEAppProxyErrorDomain,
                    code: NEAppProxyFlowError.refused.rawValue
                )
                teardown(error: err)
            }
            return
        }
        hasRelayedAllowedDatagram = true
        forwardDatagram(
            payload: payload,
            host: remoteHost,
            port: remotePort,
            writeBack: { [weak self] reply in
                guard let self = self, !self.closed else { return }
                self.flow.writeDatagrams([reply], sentBy: [endpoint]) { _ in }
            }
        )
    }

    private func forwardDatagram(
        payload: Data,
        host: String,
        port: UInt16,
        writeBack: @escaping (Data) -> Void
    ) {
        guard let nwPort = Network.NWEndpoint.Port(rawValue: port) else { return }
        let key = "\(host):\(port)"
        let now = CFAbsoluteTimeGetCurrent()

        if let existing = upstreams[key] {
            existing.lastActivity = now
            if existing.ready {
                existing.connection.send(content: payload, completion: .contentProcessed { _ in })
            } else if existing.pending.count < Self.maxPendingDatagramsPerUpstream {
                existing.pending.append(payload)
            }
            return
        }

        if upstreams.count >= Self.maxUpstreamsPerFlow {
            if let oldest = upstreams.values.min(by: { $0.lastActivity < $1.lastActivity }) {
                upstreams.removeValue(forKey: oldest.key)
                oldest.connection.cancel()
            }
        }

        let conn = NWConnection(host: Network.NWEndpoint.Host(host), port: nwPort, using: .udp)
        let channel = UpstreamChannel(key: key, connection: conn, now: now)
        channel.pending.append(payload)
        upstreams[key] = channel

        conn.stateUpdateHandler = { [weak self, weak channel] state in
            guard let self = self, let channel = channel, !self.closed else { return }
            switch state {
            case .ready:
                channel.ready = true
                channel.lastActivity = CFAbsoluteTimeGetCurrent()
                let queued = channel.pending
                channel.pending.removeAll()
                for pkt in queued {
                    channel.connection.send(content: pkt, completion: .contentProcessed { _ in })
                }
                self.receiveFromUpstream(channel: channel, writeBack: writeBack)
            case .failed, .cancelled:
                if self.upstreams[channel.key] === channel {
                    self.upstreams.removeValue(forKey: channel.key)
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func receiveFromUpstream(
        channel: UpstreamChannel,
        writeBack: @escaping (Data) -> Void
    ) {
        guard !closed, upstreams[channel.key] === channel else { return }
        channel.connection.receiveMessage { [weak self, weak channel] content, _, _, error in
            guard let self = self, let channel = channel, !self.closed else { return }
            if let data = content, !data.isEmpty {
                channel.lastActivity = CFAbsoluteTimeGetCurrent()
                writeBack(data)
            }
            if error != nil {
                if self.upstreams[channel.key] === channel {
                    self.upstreams.removeValue(forKey: channel.key)
                }
                channel.connection.cancel()
                return
            }
            self.receiveFromUpstream(channel: channel, writeBack: writeBack)
        }
    }

    private func teardown(error: Error?) {
        guard !closed else { return }
        closed = true
        idleTimer?.cancel()
        idleTimer = nil
        let active = Array(upstreams.values)
        upstreams.removeAll()
        for ch in active {
            ch.connection.cancel()
        }
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        if sessionId != 0 {
            registry.unregister(sessionId)
            sessionId = 0
        }
    }

    @available(macOS 15.0, *)
    private static func extractHostPort(from endpoint: Network.NWEndpoint) -> (String, UInt16)? {
        switch endpoint {
        case .hostPort(let host, let port):
            let hostStr: String
            switch host {
            case .ipv4(let v4):
                hostStr = v4.debugDescription
            case .ipv6(let v6):
                if let mappedV4 = v6.asIPv4 {
                    hostStr = mappedV4.debugDescription
                } else {
                    hostStr = IPAddressUtil.normalize(v6.debugDescription)
                }
            case .name(let name, _):
                hostStr = IPAddressUtil.normalize(name)
            @unknown default:
                hostStr = IPAddressUtil.normalize(host.debugDescription)
            }
            return (hostStr, port.rawValue)
        default:
            return nil
        }
    }
}
