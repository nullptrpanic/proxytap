import Foundation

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

enum MitmRuleAction: String, Codable, Equatable {
    case decrypt
    case bypass
}

enum HeaderRewriteOp: String, Codable, Equatable {
    case set
    case replace
    case append
    case remove

    init(from decoder: Decoder) throws {
        let raw = (try? decoder.singleValueContainer().decode(String.self))?.lowercased() ?? "set"
        switch raw {
        case "replace", "modify":
            self = .replace
        case "append":
            self = .append
        case "remove":
            self = .remove
        default:
            self = .set
        }
    }
}

struct HeaderRewriteActionConfig: Codable, Equatable {
    let enabled: Bool
    let op: HeaderRewriteOp
    let name: String
    let value: String

    private static let forbiddenHeaderNames: Set<String> = [
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "upgrade",
        "te",
        "trailer",
    ]

    init(enabled: Bool = true, op: HeaderRewriteOp = .set, name: String, value: String = "") {
        self.enabled = enabled
        self.op = op
        self.name = name
        self.value = value
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        op = try c.decodeIfPresent(HeaderRewriteOp.self, forKey: .op) ?? .set
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        value = try c.decodeIfPresent(String.self, forKey: .value) ?? ""
    }

    /// Mirrors `proxytap-mitm::rewrite::validate_header_action` so invalid or forbidden
    /// header rewrites never trigger unnecessary flow interception in the Network Extension.
    var isActiveCandidate: Bool {
        guard enabled else { return false }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        if trimmed.hasPrefix(":") || Self.forbiddenHeaderNames.contains(trimmed.lowercased()) {
            return false
        }
        guard Self.isValidHeaderNameToken(trimmed) else { return false }
        if trimmed.caseInsensitiveCompare("host") == .orderedSame {
            if op == .append || op == .remove {
                return false
            }
            return Self.isValidHostAuthorityValue(value)
        }
        if op != .remove && !Self.isValidHeaderValue(value) {
            return false
        }
        return true
    }

    private static func isValidHeaderNameToken(_ name: String) -> Bool {
        guard !name.isEmpty else { return false }
        for b in name.utf8 {
            let isAlnum = (b >= 0x30 && b <= 0x39)
                || (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A)
            if isAlnum { continue }
            switch b {
            case 0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B,
                 0x2D, 0x2E, 0x5E, 0x5F, 0x60, 0x7C, 0x7E:
                continue
            default:
                return false
            }
        }
        return true
    }

    private static func isValidHeaderValue(_ value: String) -> Bool {
        for b in value.utf8 {
            if !(b == 0x09 || (b >= 0x20 && b != 0x7F)) {
                return false
            }
        }
        return true
    }

    private static func isValidHostAuthorityValue(_ value: String) -> Bool {
        guard !value.isEmpty, value == value.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return false
        }
        for b in value.utf8 {
            if b <= 0x20 || b >= 0x7F {
                return false
            }
        }
        if value.hasPrefix("[") {
            guard let closeIdx = value.firstIndex(of: "]") else { return false }
            let ipv6 = String(value[value.index(after: value.startIndex)..<closeIdx])
            guard IPAddressUtil.parseIPv6(ipv6) != nil else { return false }
            let tail = value[value.index(after: closeIdx)...]
            if tail.isEmpty { return true }
            guard tail.hasPrefix(":"), let port = UInt16(tail.dropFirst()), port > 0 else {
                return false
            }
            return true
        }
        let hostPart: Substring
        if let colon = value.lastIndex(of: ":"), !value[..<colon].contains(":") {
            let portStr = value[value.index(after: colon)...]
            guard let port = UInt16(portStr), port > 0 else { return false }
            hostPart = value[..<colon]
        } else {
            hostPart = value[...]
        }
        guard !hostPart.isEmpty,
              !hostPart.contains("/"),
              !hostPart.contains("@"),
              !hostPart.contains("?") else {
            return false
        }
        for b in hostPart.utf8 {
            let isAlnum = (b >= 0x30 && b <= 0x39)
                || (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A)
            if isAlnum { continue }
            switch b {
            case 0x2D, 0x2E, 0x5F, 0x7E, 0x25, 0x21, 0x24, 0x26,
                 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x3B, 0x3D:
                continue
            default:
                return false
            }
        }
        return true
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
    let rules: [MitmRuleConfig]

    static let disabled = MitmSnapshotConfig(enabled: false, rules: [])

    var hasEnabledHeaderRewrites: Bool {
        rules.contains(where: { $0.enabled && $0.hasEnabledHeaderRewrites })
    }

    init(enabled: Bool, rules: [MitmRuleConfig]) {
        self.enabled = enabled
        self.rules = rules
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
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
        mitmInternalToken: String? = nil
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
        mitmInternalToken: nil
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

