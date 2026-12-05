import Darwin
import Foundation
import Security

/// Centralized Apple Developer Team ID used across Network Extension code-signature checks.
enum ProxyTapIdentity {
    static let teamID = "3U9S9CK5PJ"
}

/// Public Darwin API process attribution: collects `sourceAppSigningIdentifier`,
/// executable basename/path (`proc_pidpath`), enclosing `.app` bundle name/CFBundleIdentifier,
/// and ancestor `ppid` chain (up to depth 8, cached ~5s) with zero private SPIs.
final class ProcessIdentityResolver {
    private static let selfTeamId = ProxyTapIdentity.teamID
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
    private static let systemDnsRequirement: SecRequirement? = {
        let expr = "identifier \"com.apple.mDNSResponder\" and anchor apple"
        var req: SecRequirement?
        let status = SecRequirementCreateWithString(expr as CFString, SecCSFlags(), &req)
        return status == errSecSuccess ? req : nil
    }()

    private struct ProcessCacheKey: Hashable {
        let pid: pid_t
        let pidVersion: Int32?
    }

    private struct CacheEntry {
        let leaf: [String]
        let ancestors: [String]
        let expiresAt: CFAbsoluteTime
    }

    private struct SelfVerifyEntry {
        let verified: Bool
        let expiresAt: CFAbsoluteTime
    }

    private let pidPathProvider: (pid_t) -> String?
    private let parentPidProvider: (pid_t) -> pid_t?
    private let bundleIdProvider: ((String) -> String?)?

    private let lock = NSLock()
    private var pidCache: [ProcessCacheKey: CacheEntry] = [:]
    private var bundleIdCache: [String: String] = [:]
    private var selfVerifyCache: [Data: SelfVerifyEntry] = [:]
    private var systemDnsVerifyCache: [Data: SelfVerifyEntry] = [:]

    init(
        pidPathProvider: ((pid_t) -> String?)? = nil,
        parentPidProvider: ((pid_t) -> pid_t?)? = nil,
        bundleIdProvider: ((String) -> String?)? = nil
    ) {
        self.pidPathProvider = pidPathProvider ?? Self.defaultPidPath
        self.parentPidProvider = parentPidProvider ?? Self.defaultParentPid
        self.bundleIdProvider = bundleIdProvider
    }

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

    /// Cryptographically verifies whether the flow's kernel audit token belongs to Apple's system
    /// DNS daemon (`com.apple.mDNSResponder`) so host OS DNS resolution is never broken by a
    /// catch-all UDP block rule.
    func isVerifiedSystemDnsDaemon(signingIdentifier: String?, auditTokenData: Data?) -> Bool {
        guard let rawSig = signingIdentifier else {
            return false
        }
        guard rawSig.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "com.apple.mdnsresponder" else {
            return false
        }
        guard let tokenData = auditTokenData,
              tokenData.count == MemoryLayout<audit_token_t>.size,
              let requirement = Self.systemDnsRequirement else {
            return false
        }

        let now = CFAbsoluteTimeGetCurrent()
        lock.lock()
        if let cached = systemDnsVerifyCache[tokenData], cached.expiresAt > now {
            let ok = cached.verified
            lock.unlock()
            return ok
        }
        if systemDnsVerifyCache.count > 64 {
            systemDnsVerifyCache = systemDnsVerifyCache.filter { $0.value.expiresAt > now }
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
        systemDnsVerifyCache[tokenData] = SelfVerifyEntry(verified: verified, expiresAt: now + 30.0)
        lock.unlock()
        return verified
    }

    func extractPid(from auditTokenData: Data?) -> pid_t? {
        extractPidAndVersion(from: auditTokenData)?.pid
    }

    func extractPidAndVersion(from auditTokenData: Data?) -> (pid: pid_t, pidVersion: Int32)? {
        guard let data = auditTokenData, data.count == MemoryLayout<audit_token_t>.size else {
            return nil
        }
        // In Darwin's `audit_token_t` (`uint32_t val[8]`), index 5 is PID and index 7 is pidversion.
        let pidOffset = 5 * MemoryLayout<Int32>.stride
        let versionOffset = 7 * MemoryLayout<Int32>.stride
        return data.withUnsafeBytes { rawBuf -> (pid: pid_t, pidVersion: Int32)? in
            guard rawBuf.count >= versionOffset + MemoryLayout<Int32>.size else { return nil }
            let pid = pid_t(rawBuf.loadUnaligned(fromByteOffset: pidOffset, as: Int32.self))
            guard pid > 0 else { return nil }
            let pidVersion = rawBuf.loadUnaligned(fromByteOffset: versionOffset, as: Int32.self)
            return (pid, pidVersion)
        }
    }

    private static func appendUnique(_ raw: String?, into list: inout [String], seen: inout Set<String>) {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              seen.insert(trimmed).inserted else {
            return
        }
        list.append(trimmed)
    }

    func resolveIdentities(signingIdentifier: String?, auditTokenData: Data?) -> (pid: pid_t?, identities: [String]) {
        let parsed = extractPidAndVersion(from: auditTokenData)
        var ordered: [String] = []
        var seen = Set<String>()
        if let parsed = parsed {
            let chain = cachedProcessChainIdentities(for: parsed.pid, pidVersion: parsed.pidVersion)
            chain.leaf.forEach { Self.appendUnique($0, into: &ordered, seen: &seen) }
            Self.appendUnique(signingIdentifier, into: &ordered, seen: &seen)
            chain.ancestors.forEach { Self.appendUnique($0, into: &ordered, seen: &seen) }
        } else {
            Self.appendUnique(signingIdentifier, into: &ordered, seen: &seen)
        }
        return (parsed?.pid, ordered)
    }

    private func cachedProcessChainIdentities(
        for pid: pid_t,
        pidVersion: Int32?
    ) -> (leaf: [String], ancestors: [String]) {
        let key = ProcessCacheKey(pid: pid, pidVersion: pidVersion)
        let now = CFAbsoluteTimeGetCurrent()
        lock.lock()
        if let entry = pidCache[key], entry.expiresAt > now {
            let result = (entry.leaf, entry.ancestors)
            lock.unlock()
            return result
        }
        if pidCache.count > 512 {
            pidCache = pidCache.filter { $0.value.expiresAt > now }
        }
        lock.unlock()

        var leaf: [String] = []
        var ancestorCompact: [String] = []
        var ancestorPaths: [String] = []
        var seen = Set<String>()

        var currentPid = pid
        var depth = 0
        while currentPid > 1 && depth < 8 {
            if let path = pidPathProvider(currentPid) {
                let base = (path as NSString).lastPathComponent
                let appBundlePath = enclosingAppBundlePath(for: path)
                let appDirName = appBundlePath.map { ($0 as NSString).lastPathComponent }
                let appShortName = appDirName.flatMap { $0.hasSuffix(".app") ? String($0.dropLast(4)) : nil }
                let bundleId = appBundlePath.flatMap { bundleIdentifier(forAppPath: $0) }

                if depth == 0 {
                    // Leaf executable path MUST remain index 0 for deterministic attribution.
                    for tok in [path, appShortName, appDirName, bundleId, base] {
                        Self.appendUnique(tok, into: &leaf, seen: &seen)
                    }
                } else {
                    // Compact ancestor tokens precede long paths so 512B header budgets keep app names.
                    for tok in [appShortName, bundleId, appDirName, base] {
                        Self.appendUnique(tok, into: &ancestorCompact, seen: &seen)
                    }
                    Self.appendUnique(path, into: &ancestorPaths, seen: &seen)
                }
            }
            guard let parent = parentPidProvider(currentPid), parent > 1, parent != currentPid else {
                break
            }
            currentPid = parent
            depth += 1
        }

        let ancestors = ancestorCompact + ancestorPaths
        if !leaf.isEmpty || !ancestors.isEmpty {
            lock.lock()
            pidCache[key] = CacheEntry(leaf: leaf, ancestors: ancestors, expiresAt: now + 5.0)
            lock.unlock()
        }
        return (leaf, ancestors)
    }

    private static func defaultPidPath(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let ret = proc_pidpath(pid, &buf, UInt32(buf.count))
        guard ret > 0 else { return nil }
        return String(cString: buf)
    }

    private static func defaultParentPid(_ pid: pid_t) -> pid_t? {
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
        if let provider = bundleIdProvider {
            return provider(appPath)
        }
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

