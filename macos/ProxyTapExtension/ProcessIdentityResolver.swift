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

