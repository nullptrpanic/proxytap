import Darwin
import Foundation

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

