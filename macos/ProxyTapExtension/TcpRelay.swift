import Foundation
import Network
import NetworkExtension
import OSLog

/// Fixed pool of serial queues shared across all relay sessions so heavy browser fan-out never
/// creates hundreds of independent root `DispatchQueue`s inside the memory-constrained extension.
enum RelayQueuePool {
    static let queueCount = 16
    private static let queues: [DispatchQueue] = (0..<queueCount).map { idx in
        DispatchQueue(label: "com.nullptrpanic.proxytap.extension.relay.\(idx)")
    }
    private static let lock = NSLock()
    private static var cursor = 0

    static func nextQueue() -> DispatchQueue {
        lock.lock()
        let idx = cursor
        cursor = (cursor + 1) % queueCount
        lock.unlock()
        return queues[idx]
    }
}

protocol CancellableSession: AnyObject {
    func cancel()
}

final class RelayRegistry {
    private let lock = NSLock()
    private var nextId: UInt64 = 1
    private var accepting = true
    private var sessions: [UInt64: CancellableSession] = [:]

    func beginAccepting() {
        lock.lock()
        accepting = true
        lock.unlock()
    }

    func isAccepting() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return accepting
    }

    func register(_ session: CancellableSession, assignId: (UInt64) -> Void = { _ in }) -> UInt64? {
        lock.lock()
        defer { lock.unlock() }
        guard accepting else { return nil }
        let id = nextId
        nextId += 1
        assignId(id)
        sessions[id] = session
        return id
    }

    func unregister(_ id: UInt64) {
        lock.lock()
        sessions.removeValue(forKey: id)
        lock.unlock()
    }

    func cancelAll() {
        lock.lock()
        let active = Array(sessions.values)
        sessions.removeAll()
        lock.unlock()
        for session in active {
            session.cancel()
        }
    }

    /// Atomically stops accepting new sessions and cancels every registered relay so concurrent
    /// `handleNewFlow` invocations cannot register orphaned sessions during provider shutdown.
    func cancelAllAndStop() {
        lock.lock()
        accepting = false
        let active = Array(sessions.values)
        sessions.removeAll()
        lock.unlock()
        for session in active {
            session.cancel()
        }
    }
}

struct ProxyConnectPlan: Equatable {
    let dialProxy: ResolvedProxy
    let upstreamProxy: ResolvedProxy?
    let internalRoute: String
    let internalToken: String?
}

/// Handles a single intercepted `NEAppProxyTCPFlow`, supporting both fast-path (known `remoteHostname`)
/// and read-only first-packet peeking (TLS SNI / HTTP Host) without ever issuing overlapping
/// `flow.readData` calls.
final class RelaySession: CancellableSession {
    enum Mode {
        case fastPathProxy(
            target: ResolvedProxy,
            targetHost: String,
            appIdentities: [String],
            internalToken: String?,
            localProxy: ResolvedProxy?
        )
        case peekAndRoute(baseInput: FlowInput, ruleEngine: RuleEngine)
    }

    private static let logger = Logger(subsystem: "com.nullptrpanic.proxytap.extension", category: "relay")
    static let webPeekTimeoutMs = 3000
    static let defaultPeekTimeoutMs = 300
    static let directConnectTimeoutSec = 15
    static let proxyConnectTimeoutSec = 20
    static let halfCloseTimeoutSec = 15

    private let flow: NEAppProxyTCPFlow
    private let remoteIP: String
    private let remotePort: UInt16
    private let mode: Mode
    private let registry: RelayRegistry
    private let queue: DispatchQueue

    private var sessionId: UInt64 = 0
    private var connection: NWConnection?
    private var peekTimer: DispatchSourceTimer?
    private var connectTimer: DispatchSourceTimer?
    private var halfCloseTimer: DispatchSourceTimer?
    private var activeTargetDesc: String = ""

    private var closed = false
    private var flowReadInFlight = false
    private var flowEOF = false
    private var remoteEOF = false
    private var flowReadClosed = false
    private var flowWriteClosed = false
    private var routeResolved = false
    private var tunnelReady = false
    private var peekBuffer = Data()
    private var pendingOutbound = Data()
    private var handshakeBuffer = Data()

    init(
        flow: NEAppProxyTCPFlow,
        remoteIP: String,
        remotePort: UInt16,
        mode: Mode,
        registry: RelayRegistry
    ) {
        self.flow = flow
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.mode = mode
        self.registry = registry
        self.queue = RelayQueuePool.nextQueue()
        self.activeTargetDesc = "\(remoteIP):\(remotePort)"
    }

    static func peekTimeoutMs(forPort port: UInt16) -> Int {
        switch port {
        case 80, 443, 8080, 8443:
            return webPeekTimeoutMs
        default:
            return defaultPeekTimeoutMs
        }
    }

    static func makeTcpParameters() -> NWParameters {
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.enableKeepalive = true
        tcpOptions.keepaliveIdle = 30
        tcpOptions.keepaliveInterval = 10
        tcpOptions.keepaliveCount = 3
        return NWParameters(tls: nil, tcp: tcpOptions)
    }

    @discardableResult
    func start() -> Bool {
        guard registry.register(self, assignId: { id in
            self.sessionId = id
        }) != nil else {
            return false
        }
        openFlow { [weak self] error in
            guard let self = self else { return }
            self.queue.async {
                if let error = error {
                    Self.logger.warning("flow.open failed (\(self.activeTargetDesc, privacy: .public)): \(error.localizedDescription, privacy: .public)")
                    self.teardown(error: error)
                    return
                }
                if self.closed {
                    return
                }
                switch self.mode {
                case .fastPathProxy(let target, let targetHost, let appIdentities, let internalToken, let localProxy):
                    self.routeResolved = true
                    let plan = Self.resolveConnectPlan(
                        target: target,
                        localProxy: localProxy,
                        internalToken: internalToken,
                        internalRoute: "proxy"
                    )
                    self.connectViaHttpProxy(
                        plan: plan,
                        connectHost: targetHost,
                        appIdentities: appIdentities
                    )
                case .peekAndRoute:
                    self.startPeekPhase()
                }
            }
        }
        return true
    }

    func cancel() {
        // Strongly capture `self` so `RelayRegistry.cancelAll()` removing the last map reference
        // never allows deallocation before `teardown` runs on `queue`.
        queue.async {
            self.teardown(error: nil)
        }
    }

    private func openFlow(completion: @escaping (Error?) -> Void) {
        if #available(macOS 15.0, *) {
            flow.open(withLocalFlowEndpoint: nil, completionHandler: completion)
        } else {
            flow.open(withLocalEndpoint: nil, completionHandler: completion)
        }
    }

    // MARK: - Peek phase (TLS SNI / HTTP Host)

    private func startPeekPhase() {
        let timeoutMs = Self.peekTimeoutMs(forPort: remotePort)
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(timeoutMs))
        timer.setEventHandler { [weak self] in
            guard let self = self, !self.closed, !self.routeResolved else { return }
            // Timeout protects server-speaks-first TCP protocols (SSH, MySQL, SMTP, IMAP)
            // while allowing Chrome preconnected web sockets up to 3s to send ClientHello.
            self.finalizePeekAndRoute(extractedHost: nil)
        }
        peekTimer = timer
        timer.resume()

        issueFlowRead()
    }

    private func issueFlowRead() {
        guard !closed, !flowReadInFlight, !flowEOF else { return }
        flowReadInFlight = true
        flow.readData { [weak self] data, error in
            guard let self = self else { return }
            self.queue.async {
                self.flowReadInFlight = false
                if self.closed { return }
                if let error = error {
                    self.teardown(error: error)
                    return
                }
                guard let data = data, !data.isEmpty else {
                    self.flowEOF = true
                    if !self.routeResolved {
                        // Even if the client half-closes before sending bytes (e.g. a server-speaks-first
                        // banner protocol where the client immediately shuts down its write side), proceed
                        // with routing so the server's response still reaches the client.
                        self.finalizePeekAndRoute(extractedHost: nil)
                    } else if self.tunnelReady {
                        self.sendFinalEOFToRemote()
                    }
                    return
                }
                self.handleClientChunk(data)
            }
        }
    }

    private func handleClientChunk(_ chunk: Data) {
        if !routeResolved {
            peekBuffer.append(chunk)
            let sniff = ProtocolSniffer.sniffHostname(from: peekBuffer)
            switch sniff {
            case .hostname(let domain):
                finalizePeekAndRoute(extractedHost: domain)
            case .notDetected:
                finalizePeekAndRoute(extractedHost: nil)
            case .needMoreData:
                let peekLimit = (peekBuffer.first == 0x16)
                    ? ProtocolSniffer.maxTlsPeekBytes
                    : ProtocolSniffer.maxPeekBytes
                if peekBuffer.count >= peekLimit {
                    finalizePeekAndRoute(extractedHost: nil)
                } else {
                    issueFlowRead()
                }
            }
            return
        }

        if remoteEOF {
            armOrResetHalfCloseTimer()
        }

        // Route already decided: either queue until tunnelReady or forward with backpressure.
        if !tunnelReady {
            pendingOutbound.append(chunk)
            return
        }
        sendToRemote(chunk)
    }

    private func finalizePeekAndRoute(extractedHost: String?) {
        guard !routeResolved, !closed else { return }
        routeResolved = true
        peekTimer?.cancel()
        peekTimer = nil

        guard case .peekAndRoute(let baseInput, let ruleEngine) = mode else {
            return
        }

        let resolvedHost = extractedHost ?? baseInput.hostname
        if let h = resolvedHost, !h.isEmpty {
            activeTargetDesc = "\(h):\(remotePort)"
        }

        let fullInput = FlowInput(
            pid: baseInput.pid,
            signingIdentifier: baseInput.signingIdentifier,
            verifiedSelfComponent: baseInput.verifiedSelfComponent,
            appIdentities: baseInput.appIdentities,
            hostname: resolvedHost,
            remoteIP: baseInput.remoteIP,
            remotePort: baseInput.remotePort
        )
        let decision = ruleEngine.evaluateFull(fullInput)

        switch decision {
        case .block:
            teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.refused.rawValue))
        case .direct:
            let looksLikeTls = peekBuffer.count >= 2 && peekBuffer[0] == 0x16 && peekBuffer[1] == 0x03
            let looksLikeHttp = ProtocolSniffer.looksLikePlainHttp(peekBuffer)
            let hairpinForMitm = looksLikeTls && ruleEngine.shouldMitmDecrypt(fullInput)
            let hairpinForHttpRewrite = looksLikeHttp && ruleEngine.shouldHttpRewrite(fullInput)
            if (hairpinForMitm || hairpinForHttpRewrite),
               let localProxy = ruleEngine.localBuiltinProxy(),
               let token = ruleEngine.mitmInternalToken() {
                let connectHost = resolvedHost ?? remoteIP
                let plan = Self.resolveConnectPlan(
                    target: localProxy,
                    localProxy: localProxy,
                    internalToken: token,
                    internalRoute: "direct"
                )
                connectViaHttpProxy(
                    plan: plan,
                    connectHost: connectHost,
                    appIdentities: baseInput.appIdentities
                )
            } else {
                connectDirect()
            }
        case .proxy(let target):
            let connectHost = extractedHost ?? baseInput.hostname ?? remoteIP
            let plan = Self.resolveConnectPlan(
                target: target,
                localProxy: ruleEngine.localBuiltinProxy(),
                internalToken: ruleEngine.mitmInternalToken(),
                internalRoute: "proxy"
            )
            connectViaHttpProxy(
                plan: plan,
                connectHost: connectHost,
                appIdentities: baseInput.appIdentities
            )
        }
    }

    // MARK: - Outbound Connections (HTTP CONNECT or Direct)

    /// Resolves how an intercepted `.proxy(target)` or `.direct`-hairpin flow dials out:
    /// when routed to a third-party custom HTTP proxy (`!target.isLocalBuiltin`) and ProxyTap's
    /// local MITM/rewrite proxy is running, hairpin through `localProxy` FIRST (`route=upstream`)
    /// so ProxyTap's local MITM/Header-Rewrite rules and Traffic Dashboard apply before chaining
    /// onward to the third-party upstream proxy.
    static func resolveConnectPlan(
        target: ResolvedProxy,
        localProxy: ResolvedProxy?,
        internalToken: String?,
        internalRoute: String
    ) -> ProxyConnectPlan {
        if internalRoute == "proxy",
           !target.isLocalBuiltin,
           let local = localProxy,
           let token = internalToken,
           !token.isEmpty {
            return ProxyConnectPlan(
                dialProxy: local,
                upstreamProxy: target,
                internalRoute: "upstream",
                internalToken: token
            )
        }
        return ProxyConnectPlan(
            dialProxy: target,
            upstreamProxy: nil,
            internalRoute: internalRoute,
            internalToken: target.isLocalBuiltin ? internalToken : nil
        )
    }

    static func buildHttpConnectRequest(
        plan: ProxyConnectPlan,
        connectHost: String,
        remotePort: UInt16,
        remoteIP: String,
        appIdentities: [String]
    ) -> String? {
        guard IPAddressUtil.isValidConnectHost(connectHost) else {
            return nil
        }
        if let upstream = plan.upstreamProxy, !IPAddressUtil.isValidConnectHost(upstream.host) {
            return nil
        }
        if plan.internalRoute.contains("\r") || plan.internalRoute.contains("\n") {
            return nil
        }
        if let token = plan.internalToken, (token.contains("\r") || token.contains("\n")) {
            return nil
        }

        let formattedHost = connectHost.contains(":") && !connectHost.hasPrefix("[")
            ? "[\(connectHost)]"
            : connectHost
        let authority = "\(formattedHost):\(remotePort)"
        var req = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
        if !plan.dialProxy.isLocalBuiltin, let user = plan.dialProxy.username, !user.isEmpty {
            let pass = plan.dialProxy.password ?? ""
            let creds = "\(user):\(pass)"
            if let credData = creds.data(using: .utf8) {
                req += "Proxy-Authorization: Basic \(credData.base64EncodedString())\r\n"
            }
        }
        if plan.dialProxy.isLocalBuiltin, let token = plan.internalToken, !token.isEmpty {
            req += "X-ProxyTap-Token: \(token)\r\n"
            req += "X-ProxyTap-Route: \(plan.internalRoute)\r\n"
            if let upstream = plan.upstreamProxy {
                let upHost = upstream.host.contains(":") && !upstream.host.hasPrefix("[")
                    ? "[\(upstream.host)]"
                    : upstream.host
                req += "X-ProxyTap-Upstream: \(upHost):\(upstream.port)\r\n"
                if let user = upstream.username, !user.isEmpty {
                    let pass = upstream.password ?? ""
                    let creds = "\(user):\(pass)"
                    if let credData = creds.data(using: .utf8) {
                        req += "X-ProxyTap-Upstream-Auth: Basic \(credData.base64EncodedString())\r\n"
                    }
                }
            }
            let normRemoteIP = IPAddressUtil.normalize(remoteIP)
            if !normRemoteIP.isEmpty && IPAddressUtil.isIPLiteral(normRemoteIP) {
                req += "X-ProxyTap-Remote-IP: \(normRemoteIP)\r\n"
            }
            let sanitizedApps = sanitizeHeaderAppList(appIdentities)
            if !sanitizedApps.isEmpty {
                req += "X-ProxyTap-App: \(sanitizedApps)\r\n"
            }
        }
        req += "\r\n"
        return req
    }

    private func connectViaHttpProxy(
        plan: ProxyConnectPlan,
        connectHost: String,
        appIdentities: [String]
    ) {
        if let upstream = plan.upstreamProxy {
            activeTargetDesc = "proxy(\(plan.dialProxy.host):\(plan.dialProxy.port))->upstream(\(upstream.host):\(upstream.port))->\(connectHost):\(remotePort)"
        } else {
            activeTargetDesc = "proxy(\(plan.dialProxy.host):\(plan.dialProxy.port))->\(connectHost):\(remotePort)"
        }
        guard let nwPort = Network.NWEndpoint.Port(rawValue: plan.dialProxy.port) else {
            teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.invalidArgument.rawValue))
            return
        }
        let conn = NWConnection(
            host: Network.NWEndpoint.Host(plan.dialProxy.host),
            port: nwPort,
            using: Self.makeTcpParameters()
        )
        connection = conn
        armConnectTimeout(seconds: Self.proxyConnectTimeoutSec)

        conn.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                self.sendHttpConnectHandshake(
                    plan: plan,
                    connectHost: connectHost,
                    appIdentities: appIdentities
                )
            case .waiting(let err):
                if Self.isFastFailWaitingError(err) {
                    Self.logger.warning("proxy connect fast-failed (\(self.activeTargetDesc, privacy: .public)): \(err.localizedDescription, privacy: .public)")
                    self.teardown(error: err)
                }
            case .failed(let err):
                Self.logger.warning("proxy connect failed (\(self.activeTargetDesc, privacy: .public)): \(err.localizedDescription, privacy: .public)")
                self.teardown(error: err)
            case .cancelled:
                self.teardown(error: nil)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func sendHttpConnectHandshake(
        plan: ProxyConnectPlan,
        connectHost: String,
        appIdentities: [String]
    ) {
        guard let conn = connection, !closed else { return }
        guard let req = Self.buildHttpConnectRequest(
            plan: plan,
            connectHost: connectHost,
            remotePort: remotePort,
            remoteIP: remoteIP,
            appIdentities: appIdentities
        ), let reqData = req.data(using: .utf8) else {
            Self.logger.warning("rejected invalid CONNECT target or upstream host")
            teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.invalidArgument.rawValue))
            return
        }

        conn.send(content: reqData, completion: .contentProcessed { [weak self] err in
            guard let self = self, !self.closed else { return }
            if let err = err {
                Self.logger.warning("proxy CONNECT send failed (\(self.activeTargetDesc, privacy: .public)): \(err.localizedDescription, privacy: .public)")
                self.teardown(error: err)
                return
            }
            self.readConnectResponse()
        })
    }

    private func readConnectResponse() {
        guard let conn = connection, !closed else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
            guard let self = self, !self.closed else { return }
            if let data = data, !data.isEmpty {
                self.handshakeBuffer.append(data)
            }
            let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A]) // \r\n\r\n
            if let range = self.handshakeBuffer.range(of: delimiter) {
                let headerData = self.handshakeBuffer[..<range.lowerBound]
                let leftover = self.handshakeBuffer[range.upperBound...]
                self.handshakeBuffer.removeAll(keepingCapacity: false)

                guard let headerStr = String(data: headerData, encoding: .isoLatin1),
                      let firstRaw = headerStr.unicodeScalars.split(separator: "\n", maxSplits: 1).first,
                      Self.isHttp200StatusLine(String(firstRaw).trimmingCharacters(in: CharacterSet(charactersIn: "\r"))) else {
                    Self.logger.warning("HTTP CONNECT rejected (\(self.activeTargetDesc, privacy: .public))")
                    self.teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.hostUnreachable.rawValue))
                    return
                }

                self.connectTimer?.cancel()
                self.connectTimer = nil
                self.enterBidirectionalPump(initialServerBytes: Data(leftover))
                return
            }

            if let error = error {
                Self.logger.warning("proxy CONNECT response error (\(self.activeTargetDesc, privacy: .public)): \(error.localizedDescription, privacy: .public)")
                self.teardown(error: error)
                return
            }

            if isComplete || self.handshakeBuffer.count > 8192 {
                Self.logger.warning("proxy CONNECT closed before 200 (\(self.activeTargetDesc, privacy: .public))")
                self.teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.hostUnreachable.rawValue))
                return
            }
            self.readConnectResponse()
        }
    }

    private static func isHttp200StatusLine(_ line: String) -> Bool {
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2 else { return false }
        return parts[0].hasPrefix("HTTP/") && parts[1] == "200"
    }

    private static func sanitizeHeaderAppList(_ identities: [String]) -> String {
        var cleaned: [String] = []
        var totalLen = 0
        for raw in identities {
            let trimmed = raw
                .replacingOccurrences(of: "\r", with: "")
                .replacingOccurrences(of: "\n", with: "")
                .replacingOccurrences(of: "|", with: "_")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            if cleaned.count >= 16 {
                break
            }
            if totalLen + trimmed.count + 1 > 512 {
                continue
            }
            cleaned.append(trimmed)
            totalLen += trimmed.count + 1
        }
        return cleaned.joined(separator: "|")
    }

    private func connectDirect() {
        guard let nwPort = Network.NWEndpoint.Port(rawValue: remotePort) else {
            teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.invalidArgument.rawValue))
            return
        }
        let conn = NWConnection(
            host: Network.NWEndpoint.Host(remoteIP),
            port: nwPort,
            using: Self.makeTcpParameters()
        )
        connection = conn
        armConnectTimeout(seconds: Self.directConnectTimeoutSec)

        conn.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                self.connectTimer?.cancel()
                self.connectTimer = nil
                self.enterBidirectionalPump(initialServerBytes: nil)
            case .waiting(let err):
                if Self.isFastFailWaitingError(err) {
                    Self.logger.warning("direct connect fast-failed (\(self.activeTargetDesc, privacy: .public)): \(err.localizedDescription, privacy: .public)")
                    self.teardown(error: err)
                }
            case .failed(let err):
                Self.logger.warning("direct connect failed (\(self.activeTargetDesc, privacy: .public)): \(err.localizedDescription, privacy: .public)")
                self.teardown(error: err)
            case .cancelled:
                self.teardown(error: nil)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func armConnectTimeout(seconds: Int) {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(seconds))
        timer.setEventHandler { [weak self] in
            guard let self = self, !self.closed, !self.tunnelReady else { return }
            Self.logger.warning("connect timed out after \(seconds)s (\(self.activeTargetDesc, privacy: .public))")
            self.teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.timedOut.rawValue))
        }
        connectTimer = timer
        timer.resume()
    }

    private func armOrResetHalfCloseTimer() {
        guard !closed, flowEOF != remoteEOF else { return }
        halfCloseTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(Self.halfCloseTimeoutSec))
        timer.setEventHandler { [weak self] in
            guard let self = self, !self.closed else { return }
            self.teardown(error: nil)
        }
        halfCloseTimer = timer
        timer.resume()
    }

    // MARK: - Bidirectional Backpressure Pump

    private func enterBidirectionalPump(initialServerBytes: Data?) {
        guard !closed else { return }
        tunnelReady = true

        // 1. Start remote -> flow direction (flushing any bytes piggybacked after CONNECT 200).
        if let leftover = initialServerBytes, !leftover.isEmpty {
            flow.write(leftover) { [weak self] err in
                guard let self = self else { return }
                self.queue.async {
                    if self.closed { return }
                    if let err = err {
                        self.teardown(error: err)
                        return
                    }
                    self.pumpRemoteToFlow()
                }
            }
        } else {
            pumpRemoteToFlow()
        }

        // 2. Flush peekBuffer + any client bytes buffered during handshake verbatim.
        var initialOutbound = Data()
        if !peekBuffer.isEmpty {
            initialOutbound.append(peekBuffer)
            peekBuffer.removeAll(keepingCapacity: false)
        }
        if !pendingOutbound.isEmpty {
            initialOutbound.append(pendingOutbound)
            pendingOutbound.removeAll(keepingCapacity: false)
        }

        if !initialOutbound.isEmpty {
            sendToRemote(initialOutbound)
        } else if flowEOF {
            sendFinalEOFToRemote()
        } else {
            // Note: if the peek read is still in-flight (e.g. SSH timeout), `flowReadInFlight`
            // is true so `issueFlowRead()` safely avoids calling a duplicate `flow.readData`.
            issueFlowRead()
        }
    }

    private func sendToRemote(_ data: Data) {
        guard let conn = connection, !closed else { return }
        conn.send(content: data, completion: .contentProcessed { [weak self] err in
            guard let self = self, !self.closed else { return }
            if let err = err {
                self.teardown(error: err)
                return
            }
            if !self.pendingOutbound.isEmpty {
                let next = self.pendingOutbound
                self.pendingOutbound.removeAll(keepingCapacity: false)
                self.sendToRemote(next)
                return
            }
            if self.flowEOF {
                self.sendFinalEOFToRemote()
                return
            }
            self.issueFlowRead()
        })
    }

    private func sendFinalEOFToRemote() {
        guard let conn = connection, !closed else { return }
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] err in
            guard let self = self, !self.closed else { return }
            if let err = err {
                self.teardown(error: err)
                return
            }
            self.closeFlowRead(error: nil)
            self.armOrResetHalfCloseTimer()
            self.maybeFinishCleanly()
        })
    }

    private func pumpRemoteToFlow() {
        guard let conn = connection, !closed, !remoteEOF else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self, !self.closed else { return }
            // Flush any received bytes BEFORE propagating error/EOF so trailing response bytes
            // followed immediately by TCP RST (common on CDNs/load balancers) are never lost.
            if let data = data, !data.isEmpty {
                if self.flowEOF {
                    self.armOrResetHalfCloseTimer()
                }
                self.flow.write(data) { [weak self] writeErr in
                    guard let self = self else { return }
                    self.queue.async {
                        if self.closed { return }
                        if let writeErr = writeErr {
                            self.teardown(error: writeErr)
                            return
                        }
                        if let error = error {
                            self.teardown(error: error)
                        } else if isComplete {
                            self.handleRemoteEOF()
                        } else {
                            self.pumpRemoteToFlow()
                        }
                    }
                }
                return
            }
            if let error = error {
                self.teardown(error: error)
                return
            }
            if isComplete {
                self.handleRemoteEOF()
            } else {
                self.pumpRemoteToFlow()
            }
        }
    }

    private func handleRemoteEOF() {
        guard !closed, !remoteEOF else { return }
        remoteEOF = true
        closeFlowWrite(error: nil)
        armOrResetHalfCloseTimer()
        maybeFinishCleanly()
    }

    private func closeFlowRead(error: Error?) {
        guard !flowReadClosed else { return }
        flowReadClosed = true
        flow.closeReadWithError(error)
    }

    private func closeFlowWrite(error: Error?) {
        guard !flowWriteClosed else { return }
        flowWriteClosed = true
        flow.closeWriteWithError(error)
    }

    private func maybeFinishCleanly() {
        if flowEOF && remoteEOF {
            teardown(error: nil)
        }
    }

    private static func isFastFailWaitingError(_ err: NWError) -> Bool {
        switch err {
        case .posix(let code):
            switch code {
            case .ECONNREFUSED, .EHOSTUNREACH, .ENETUNREACH, .ENETDOWN, .ECONNRESET, .ECONNABORTED, .EPIPE:
                return true
            default:
                return false
            }
        default:
            return false
        }
    }

    /// Maps `NWError` / arbitrary errors into `NEAppProxyErrorDomain` per Apple's `NEAppProxyFlow`
    /// contract so the source app receives accurate BSD `errno` values (`ECONNREFUSED`, `ETIMEDOUT`, etc.).
    private static func mapToFlowError(_ error: Error?) -> Error? {
        guard let error = error else { return nil }
        let nsErr = error as NSError
        if nsErr.domain == NEAppProxyErrorDomain {
            return nsErr
        }
        if let nwErr = error as? NWError {
            let flowCode: NEAppProxyFlowError.Code
            switch nwErr {
            case .posix(let code):
                switch code {
                case .ECONNREFUSED:
                    flowCode = .refused
                case .ETIMEDOUT:
                    flowCode = .timedOut
                case .ECONNRESET, .EPIPE, .ECONNABORTED:
                    flowCode = .peerReset
                case .EHOSTUNREACH, .ENETUNREACH, .ENETDOWN:
                    flowCode = .hostUnreachable
                default:
                    flowCode = .aborted
                }
            case .dns:
                flowCode = .hostUnreachable
            default:
                flowCode = .aborted
            }
            return NSError(domain: NEAppProxyErrorDomain, code: flowCode.rawValue)
        }
        return NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.aborted.rawValue)
    }

    private func teardown(error: Error?) {
        if closed { return }
        closed = true

        peekTimer?.cancel()
        peekTimer = nil
        connectTimer?.cancel()
        connectTimer = nil
        halfCloseTimer?.cancel()
        halfCloseTimer = nil

        if let conn = connection {
            conn.stateUpdateHandler = nil
            conn.cancel()
            connection = nil
        }

        let mappedError = Self.mapToFlowError(error)
        closeFlowRead(error: mappedError)
        closeFlowWrite(error: mappedError)
        registry.unregister(sessionId)
    }
}
