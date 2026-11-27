import Foundation
import Network
import NetworkExtension
import OSLog

final class RelayRegistry {
    private let lock = NSLock()
    private var nextId: UInt64 = 1
    private var sessions: [UInt64: RelaySession] = [:]

    func register(_ session: RelaySession) -> UInt64 {
        lock.lock()
        let id = nextId
        nextId += 1
        sessions[id] = session
        lock.unlock()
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
}

/// Handles a single intercepted `NEAppProxyTCPFlow`, supporting both fast-path (known `remoteHostname`)
/// and read-only first-packet peeking (TLS SNI / HTTP Host, 4096B / 300ms timeout) without ever
/// issuing overlapping `flow.readData` calls.
final class RelaySession {
    enum Mode {
        case fastPathProxy(target: ResolvedProxy, targetHost: String)
        case peekAndRoute(baseInput: FlowInput, ruleEngine: RuleEngine)
    }

    private static let logger = Logger(subsystem: "com.nullptrpanic.proxytap.extension", category: "relay")
    private static let peekTimeoutMs = 300
    private static let connectTimeoutSec = 5

    private let flow: NEAppProxyTCPFlow
    private let remoteIP: String
    private let remotePort: UInt16
    private let mode: Mode
    private let registry: RelayRegistry
    private let queue = DispatchQueue(label: "com.nullptrpanic.proxytap.extension.relay")

    private var sessionId: UInt64 = 0
    private var connection: NWConnection?
    private var peekTimer: DispatchSourceTimer?
    private var connectTimer: DispatchSourceTimer?

    private var closed = false
    private var flowReadInFlight = false
    private var flowEOF = false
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
    }

    func start() {
        sessionId = registry.register(self)
        openFlow { [weak self] error in
            guard let self = self else { return }
            self.queue.async {
                if let error = error {
                    Self.logger.debug("flow.open failed: \(error.localizedDescription, privacy: .public)")
                    self.teardown(error: error)
                    return
                }
                if self.closed {
                    return
                }
                switch self.mode {
                case .fastPathProxy(let target, let targetHost):
                    self.routeResolved = true
                    self.connectViaHttpProxy(target: target, connectHost: targetHost)
                case .peekAndRoute:
                    self.startPeekPhase()
                }
            }
        }
    }

    func cancel() {
        queue.async { [weak self] in
            self?.teardown(error: nil)
        }
    }

    private func openFlow(completion: @escaping (Error?) -> Void) {
        if #available(macOS 15.0, *) {
            flow.open(withLocalFlowEndpoint: nil, completionHandler: completion)
        } else {
            flow.open(withLocalEndpoint: nil, completionHandler: completion)
        }
    }

    // MARK: - Peek phase (TLS SNI / HTTP Host, 4096B max, 300ms timeout)

    private func startPeekPhase() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(Self.peekTimeoutMs))
        timer.setEventHandler { [weak self] in
            guard let self = self, !self.closed, !self.routeResolved else { return }
            // Timeout protects server-speaks-first TCP protocols (SSH, MySQL, SMTP, IMAP).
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
                if peekBuffer.count >= ProtocolSniffer.maxPeekBytes {
                    finalizePeekAndRoute(extractedHost: nil)
                } else {
                    issueFlowRead()
                }
            }
            return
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

        let fullInput = FlowInput(
            pid: baseInput.pid,
            appIdentities: baseInput.appIdentities,
            hostname: extractedHost ?? baseInput.hostname,
            remoteIP: baseInput.remoteIP,
            remotePort: baseInput.remotePort
        )
        let decision = ruleEngine.evaluateFull(fullInput)

        switch decision {
        case .block:
            teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.refused.rawValue))
        case .direct:
            connectDirect()
        case .proxy(let target):
            let connectHost = extractedHost ?? remoteIP
            connectViaHttpProxy(target: target, connectHost: connectHost)
        }
    }

    // MARK: - Outbound Connections (HTTP CONNECT or Direct)

    private func connectViaHttpProxy(target: ResolvedProxy, connectHost: String) {
        guard let nwPort = Network.NWEndpoint.Port(rawValue: target.port) else {
            teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.invalidArgument.rawValue))
            return
        }
        let conn = NWConnection(host: Network.NWEndpoint.Host(target.host), port: nwPort, using: .tcp)
        connection = conn
        armConnectTimeout()

        conn.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                self.sendHttpConnectHandshake(target: target, connectHost: connectHost)
            case .failed(let err):
                Self.logger.debug("proxy connection failed: \(err.localizedDescription, privacy: .public)")
                self.teardown(error: err)
            case .cancelled:
                self.teardown(error: nil)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func sendHttpConnectHandshake(target: ResolvedProxy, connectHost: String) {
        guard let conn = connection, !closed else { return }
        let formattedHost = connectHost.contains(":") && !connectHost.hasPrefix("[")
            ? "[\(connectHost)]"
            : connectHost
        let authority = "\(formattedHost):\(remotePort)"
        var req = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
        if let user = target.username, !user.isEmpty {
            let pass = target.password ?? ""
            let creds = "\(user):\(pass)"
            if let credData = creds.data(using: .utf8) {
                req += "Proxy-Authorization: Basic \(credData.base64EncodedString())\r\n"
            }
        }
        req += "\r\n"

        guard let reqData = req.data(using: .utf8) else {
            teardown(error: nil)
            return
        }

        conn.send(content: reqData, completion: .contentProcessed { [weak self] err in
            guard let self = self, !self.closed else { return }
            if let err = err {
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
            if let error = error {
                self.teardown(error: error)
                return
            }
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
                    Self.logger.warning("HTTP CONNECT rejected by upstream proxy")
                    self.teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.hostUnreachable.rawValue))
                    return
                }

                self.connectTimer?.cancel()
                self.connectTimer = nil
                self.enterBidirectionalPump(initialServerBytes: Data(leftover))
                return
            }

            if isComplete || self.handshakeBuffer.count > 8192 {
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

    private func connectDirect() {
        guard let nwPort = Network.NWEndpoint.Port(rawValue: remotePort) else {
            teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.invalidArgument.rawValue))
            return
        }
        let conn = NWConnection(host: Network.NWEndpoint.Host(remoteIP), port: nwPort, using: .tcp)
        connection = conn
        armConnectTimeout()

        conn.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                self.connectTimer?.cancel()
                self.connectTimer = nil
                self.enterBidirectionalPump(initialServerBytes: nil)
            case .failed(let err):
                self.teardown(error: err)
            case .cancelled:
                self.teardown(error: nil)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    private func armConnectTimeout() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(Self.connectTimeoutSec))
        timer.setEventHandler { [weak self] in
            guard let self = self, !self.closed, !self.tunnelReady else { return }
            self.teardown(error: NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.timedOut.rawValue))
        }
        connectTimer = timer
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
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
    }

    private func pumpRemoteToFlow() {
        guard let conn = connection, !closed else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self, !self.closed else { return }
            if let error = error {
                self.teardown(error: error)
                return
            }
            if let data = data, !data.isEmpty {
                self.flow.write(data) { [weak self] writeErr in
                    guard let self = self else { return }
                    self.queue.async {
                        if let writeErr = writeErr {
                            self.teardown(error: writeErr)
                            return
                        }
                        if isComplete {
                            self.teardown(error: nil)
                        } else {
                            self.pumpRemoteToFlow()
                        }
                    }
                }
                return
            }
            if isComplete {
                self.teardown(error: nil)
            } else {
                self.pumpRemoteToFlow()
            }
        }
    }

    private func teardown(error: Error?) {
        if closed { return }
        closed = true

        peekTimer?.cancel()
        peekTimer = nil
        connectTimer?.cancel()
        connectTimer = nil

        if let conn = connection {
            conn.stateUpdateHandler = nil
            conn.cancel()
            connection = nil
        }

        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        registry.unregister(sessionId)
    }
}
