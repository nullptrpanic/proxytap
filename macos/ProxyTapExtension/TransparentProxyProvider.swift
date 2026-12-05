import Darwin
import Foundation
import Network
import NetworkExtension
import OSLog

final class TransparentProxyProvider: NETransparentProxyProvider {
    private static let logger = Logger(subsystem: "com.nullptrpanic.proxytap.extension", category: "provider")

    private let controlQueue = DispatchQueue(label: "com.nullptrpanic.proxytap.extension.control")
    private let ruleEngine = RuleEngine()
    private let identityResolver = ProcessIdentityResolver()
    private let relayRegistry = RelayRegistry()

    private lazy var settingsCoordinator: TunnelSettingsCoordinator = {
        TunnelSettingsCoordinator(ruleEngine: ruleEngine) { [weak self] snapshot, done in
            guard let self = self else {
                done(NSError(
                    domain: "com.nullptrpanic.proxytap.extension",
                    code: -3,
                    userInfo: [NSLocalizedDescriptionKey: "provider_deallocated"]
                ))
                return
            }
            let settings = NetworkSettingsBuilder.buildSettings(for: snapshot)
            self.setTunnelNetworkSettings(settings) { [weak self] error in
                guard let self = self else {
                    done(error)
                    return
                }
                self.controlQueue.async {
                    done(error)
                }
            }
        }
    }()
    private var watchedHostPid: pid_t = 0
    private var hostPidWatchdog: DispatchSourceProcess?

    private static var bundleVersion: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? ""
    }

    private static func makeAckPayload(ok: Bool, udpBlocking: Bool, error: String? = nil) -> Data {
        var payload: [String: Any] = [
            "ok": ok,
            "bundle_version": bundleVersion,
            "udp_blocking": udpBlocking
        ]
        if let error = error {
            payload["error"] = error
        }
        return (try? JSONSerialization.data(withJSONObject: payload))
            ?? Data("{\"ok\":false,\"error\":\"encode_failed\"}".utf8)
    }

    override func startProxy(
        options: [String: Any]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        controlQueue.async { [weak self] in
            guard let self = self else {
                completionHandler(nil)
                return
            }

            self.relayRegistry.beginAccepting()

            // Live runtime snapshots (carrying ephemeral `mitm_internal_token` and optional
            // custom proxy credentials) are delivered strictly in memory via `startVPNTunnel`
            // options — never persisted into `providerConfiguration`. Fail closed if missing so
            // any OS-initiated restart without host options drops to Disconnected and lets the
            // host app watchdog restart cleanly with fresh in-memory state.
            guard let initialJson = options?["config_json"] as? String,
                  let initialSnap = self.decodeSnapshot(from: initialJson) else {
                self.relayRegistry.cancelAllAndStop()
                let err = NSError(
                    domain: "com.nullptrpanic.proxytap.extension",
                    code: -2,
                    userInfo: [NSLocalizedDescriptionKey: "missing_runtime_config"]
                )
                completionHandler(err)
                return
            }
            if !self.armHostPidWatchdog(pid_t(initialSnap.hostPid)) {
                self.relayRegistry.cancelAllAndStop()
                let err = NSError(
                    domain: "com.nullptrpanic.proxytap.extension",
                    code: -1,
                    userInfo: [NSLocalizedDescriptionKey: "Host ProxyTap process is no longer running"]
                )
                completionHandler(err)
                return
            }

            Self.logger.info(
                "starting transparent proxy (ver=\(Self.bundleVersion, privacy: .public), mode=\(initialSnap.mode.rawValue, privacy: .public), local=\(initialSnap.localHttpHost, privacy: .public):\(initialSnap.localHttpPort), hostPid=\(initialSnap.hostPid), udpBlock=\(initialSnap.hasActiveUdpBlocking), defaultUdpBlock=\(initialSnap.defaultUdp.block))"
            )

            self.settingsCoordinator.start(with: initialSnap) { [weak self] error in
                if let error = error {
                    Self.logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
                    self?.relayRegistry.cancelAllAndStop()
                } else {
                    Self.logger.info(
                        "transparent proxy tunnel settings applied (ver=\(Self.bundleVersion, privacy: .public), udpIncluded=\(initialSnap.hasActiveUdpBlocking))"
                    )
                }
                completionHandler(error)
            }
        }
    }

    override func stopProxy(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        // Flip the registry gate synchronously before dispatching to `controlQueue` so concurrent
        // `handleNewFlow` callbacks immediately bypass instead of registering orphaned sessions.
        relayRegistry.cancelAllAndStop()
        controlQueue.async { [weak self] in
            guard let self = self else {
                completionHandler()
                return
            }
            Self.logger.info("stopping transparent proxy (reason=\(reason.rawValue))")
            self.settingsCoordinator.stop()
            self.cancelHostPidWatchdog()
            self.relayRegistry.cancelAllAndStop()
            completionHandler()
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        controlQueue.async { [weak self] in
            guard let self = self else {
                completionHandler?(nil)
                return
            }
            guard let json = String(data: messageData, encoding: .utf8),
                  let snapshot = self.decodeSnapshot(from: json) else {
                completionHandler?(Self.makeAckPayload(ok: false, udpBlocking: false, error: "invalid_json"))
                return
            }

            if !self.armHostPidWatchdog(pid_t(snapshot.hostPid)) {
                completionHandler?(Self.makeAckPayload(ok: false, udpBlocking: false, error: "host_exited"))
                return
            }

            self.settingsCoordinator.update(to: snapshot) { err in
                if let err = err {
                    Self.logger.warning("dynamic setTunnelNetworkSettings failed: \(err.localizedDescription, privacy: .public)")
                    completionHandler?(Self.makeAckPayload(
                        ok: false,
                        udpBlocking: snapshot.hasActiveUdpBlocking,
                        error: err.localizedDescription
                    ))
                    return
                }
                Self.logger.info(
                    "updated transparent proxy config (ver=\(Self.bundleVersion, privacy: .public), udpBlock=\(snapshot.hasActiveUdpBlocking), defaultUdpBlock=\(snapshot.defaultUdp.block))"
                )
                completionHandler?(Self.makeAckPayload(
                    ok: true,
                    udpBlocking: snapshot.hasActiveUdpBlocking
                ))
            }
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard relayRegistry.isAccepting() else {
            return false
        }

        if let udpFlow = flow as? NEAppProxyUDPFlow {
            return handleNewUdpFlow(udpFlow)
        }
        guard let tcpFlow = flow as? NEAppProxyTCPFlow else {
            return false
        }

        // Layer 2 anti-loop: unconditionally bypass verified ProxyTap components before doing work.
        let signingId = flow.metaData.sourceAppSigningIdentifier
        let auditTokenData = flow.metaData.sourceAppAuditToken
        let (pid, identities) = identityResolver.resolveIdentities(
            signingIdentifier: signingId,
            auditTokenData: auditTokenData
        )
        let verifiedSelf = identityResolver.isVerifiedSelfComponent(
            signingIdentifier: signingId,
            auditTokenData: auditTokenData
        )

        guard let (remoteIP, remotePort) = extractRemoteEndpoint(from: tcpFlow), remotePort > 0 else {
            return false
        }

        let input = FlowInput(
            pid: pid,
            signingIdentifier: signingId,
            verifiedSelfComponent: verifiedSelf,
            appIdentities: identities,
            hostname: tcpFlow.remoteHostname,
            remoteIP: remoteIP,
            remotePort: remotePort
        )

        switch ruleEngine.evaluatePrePeek(input) {
        case .direct:
            return false
        case .block:
            guard relayRegistry.isAccepting() else {
                return false
            }
            if #available(macOS 15.0, *) {
                tcpFlow.open(withLocalFlowEndpoint: nil) { _ in
                    let err = NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.refused.rawValue)
                    tcpFlow.closeReadWithError(err)
                    tcpFlow.closeWriteWithError(err)
                }
            } else {
                tcpFlow.open(withLocalEndpoint: nil) { _ in
                    let err = NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.refused.rawValue)
                    tcpFlow.closeReadWithError(err)
                    tcpFlow.closeWriteWithError(err)
                }
            }
            return true
        case .proxyFastPath(let target, let targetHost):
            let session = RelaySession(
                flow: tcpFlow,
                remoteIP: remoteIP,
                remotePort: remotePort,
                mode: .fastPathProxy(
                    target: target,
                    targetHost: targetHost,
                    appIdentities: identities,
                    internalToken: ruleEngine.mitmInternalToken(),
                    localProxy: ruleEngine.localBuiltinProxy()
                ),
                registry: relayRegistry
            )
            return session.start()
        case .needsPeek:
            let session = RelaySession(
                flow: tcpFlow,
                remoteIP: remoteIP,
                remotePort: remotePort,
                mode: .peekAndRoute(baseInput: input, ruleEngine: ruleEngine),
                registry: relayRegistry
            )
            return session.start()
        }
    }

    private func handleNewUdpFlow(_ udpFlow: NEAppProxyUDPFlow) -> Bool {
        guard ruleEngine.hasActiveUdpBlocking() else {
            return false
        }
        let signingId = udpFlow.metaData.sourceAppSigningIdentifier
        let auditTokenData = udpFlow.metaData.sourceAppAuditToken
        if identityResolver.isVerifiedSystemDnsDaemon(
            signingIdentifier: signingId,
            auditTokenData: auditTokenData
        ) {
            return false
        }
        let verifiedSelf = identityResolver.isVerifiedSelfComponent(
            signingIdentifier: signingId,
            auditTokenData: auditTokenData
        )
        if verifiedSelf {
            return false
        }
        let (pid, identities) = identityResolver.resolveIdentities(
            signingIdentifier: signingId,
            auditTokenData: auditTokenData
        )
        guard ruleEngine.udpFlowMayBeBlocked(
            pid: pid,
            verifiedSelfComponent: false,
            appIdentities: identities
        ) else {
            return false
        }
        let session = UdpPolicySession(
            flow: udpFlow,
            pid: pid,
            verifiedSelfComponent: false,
            appIdentities: identities,
            ruleEngine: ruleEngine,
            registry: relayRegistry
        )
        return session.start()
    }

    private func extractRemoteEndpoint(from flow: NEAppProxyTCPFlow) -> (String, UInt16)? {
        if #available(macOS 15.0, *) {
            switch flow.remoteFlowEndpoint {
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
                    hostStr = name
                @unknown default:
                    hostStr = host.debugDescription
                }
                return (hostStr, port.rawValue)
            default:
                return nil
            }
        } else {
            guard let hostEp = flow.remoteEndpoint as? NWHostEndpoint,
                  let port = UInt16(hostEp.port) else {
                return nil
            }
            return (hostEp.hostname, port)
        }
    }

    private func decodeSnapshot(from json: String) -> RuntimeSnapshot? {
        guard let data = json.data(using: .utf8) else { return nil }
        do {
            return try JSONDecoder().decode(RuntimeSnapshot.self, from: data)
        } catch {
            Self.logger.error("failed to decode RuntimeSnapshot: \(error.localizedDescription, privacy: .public)")
            return nil
        }
    }

    /// Watches the host `ProxyTap.app` PID so if it crashes or is killed (`SIGKILL`) without
    /// calling `stopVPNTunnel()`, this transparent proxy self-cancels cleanly and never orphans.
    /// Returns `false` if the host PID has already exited.
    @discardableResult
    private func armHostPidWatchdog(_ pid: pid_t) -> Bool {
        guard pid > 1 else { return true }
        if watchedHostPid == pid && hostPidWatchdog != nil {
            return true
        }
        cancelHostPidWatchdog()

        // If the process is already gone, tear down immediately.
        if kill(pid, 0) != 0 && errno == ESRCH {
            Self.logger.warning("host pid \(pid) already exited; canceling transparent proxy")
            cancelProxyWithError(nil)
            return false
        }

        let source = DispatchSource.makeProcessSource(
            identifier: pid,
            eventMask: .exit,
            queue: controlQueue
        )
        source.setEventHandler { [weak self] in
            guard let self = self else { return }
            Self.logger.info("host pid \(pid) exited; tearing down transparent proxy tunnel")
            self.cancelHostPidWatchdog()
            self.relayRegistry.cancelAllAndStop()
            self.cancelProxyWithError(nil)
        }
        watchedHostPid = pid
        hostPidWatchdog = source
        source.resume()

        // Re-check liveness AFTER `source.resume()` to close the race window where the host
        // was SIGKILL'd between the initial `kill(pid, 0)` probe and EVFILT_PROC registration.
        if kill(pid, 0) != 0 && errno == ESRCH {
            Self.logger.warning("host pid \(pid) exited while arming watchdog; canceling transparent proxy")
            cancelHostPidWatchdog()
            relayRegistry.cancelAllAndStop()
            cancelProxyWithError(nil)
            return false
        }
        return true
    }

    private func cancelHostPidWatchdog() {
        hostPidWatchdog?.cancel()
        hostPidWatchdog = nil
        watchedHostPid = 0
    }
}
