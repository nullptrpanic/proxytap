import Foundation

enum SniffResult: Equatable {
    case hostname(String)
    case needMoreData
    case notDetected
}

enum ProtocolSniffer {
    static let maxPeekBytes = 8192
    static let maxTlsPeekBytes = 32768

    private enum RequestLineVerdict {
        case valid(method: String)
        case needMore
        case invalid
    }

    /// Read-only parser that inspects initial TCP client payload bytes for TLS ClientHello SNI
    /// or HTTP/1.x `Host:` header without modifying any bytes.
    static func sniffHostname(from data: Data) -> SniffResult {
        guard !data.isEmpty else {
            return .needMoreData
        }

        let first = data[data.startIndex]
        if first == 0x16 {
            return parseTLSClientHelloSNI(from: data)
        }
        return parseHTTPHostHeader(from: data)
    }

    /// Returns true when the initial TCP client bytes contain a valid RFC 9110 HTTP/1.x request
    /// line (`<tchar-method> <target> HTTP/1.[01]\r\n`), supporting standard and WebDAV methods
    /// while excluding `CONNECT`/`PRI` and non-HTTP inline protocols (such as Redis `GET key\r\n`).
    static func looksLikePlainHttp(_ data: Data) -> Bool {
        guard case .valid(let method) = classifyHttpRequestLine(from: data) else {
            return false
        }
        return method.caseInsensitiveCompare("CONNECT") != .orderedSame && method != "PRI"
    }

    private static func isHttpTokenByte(_ b: UInt8) -> Bool {
        if (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) {
            return true
        }
        switch b {
        case 0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B, 0x2D, 0x2E, 0x5E, 0x5F, 0x60, 0x7C, 0x7E:
            return true
        default:
            return false
        }
    }

    private static func classifyHttpRequestLine(from data: Data) -> RequestLineVerdict {
        guard !data.isEmpty else { return .needMore }
        let limit = min(data.count, maxPeekBytes)
        let bytes = Array(data.prefix(limit))

        var seenSpace = false
        var lineEnd: Int? = nil
        for i in 0..<bytes.count {
            let b = bytes[i]
            if b == 0x0A { // \n
                lineEnd = i
                break
            }
            if b == 0x00 || (b < 0x20 && b != 0x0D) || b == 0x7F {
                return .invalid
            }
            if !seenSpace {
                if b == 0x20 {
                    if i == 0 { return .invalid }
                    seenSpace = true
                } else if i >= 32 || !isHttpTokenByte(b) {
                    return .invalid
                }
            }
        }

        guard let lfIdx = lineEnd else {
            return data.count < maxPeekBytes ? .needMore : .invalid
        }
        var lineBytes = bytes[..<lfIdx]
        if lineBytes.last == 0x0D {
            lineBytes = lineBytes.dropLast()
        }
        guard let line = String(bytes: lineBytes, encoding: .isoLatin1) else {
            return .invalid
        }
        let parts = line.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 3 else {
            return .invalid
        }
        let method = String(parts[0])
        let target = parts[1]
        let version = parts[2]
        guard !method.isEmpty,
              method.count <= 32,
              method.utf8.allSatisfy(isHttpTokenByte),
              !target.isEmpty,
              version == "HTTP/1.1" || version == "HTTP/1.0" else {
            return .invalid
        }
        return .valid(method: method)
    }

    static func parseTLSClientHelloSNI(from data: Data) -> SniffResult {
        let bytes = Array(data)
        guard bytes.count >= 5 else {
            return .needMoreData
        }
        // Validate the first TLS Record Header: ContentType = Handshake (0x16),
        // LegacyVersion = 0x03 0x00..0x04.
        guard bytes[0] == 0x16, bytes[1] == 0x03, bytes[2] <= 0x04 else {
            return .notDetected
        }
        let firstRecLen = (Int(bytes[3]) << 8) | Int(bytes[4])
        guard firstRecLen > 0, firstRecLen <= 16384 + 2048 else {
            return .notDetected
        }

        // Reassemble consecutive TLS Handshake (0x16) records so ClientHellos fragmented across
        // multiple TLS records (e.g. post-quantum key shares or anti-DPI record splitting) still
        // yield their SNI.
        var handshakeBytes: [UInt8] = []
        handshakeBytes.reserveCapacity(min(bytes.count, maxTlsPeekBytes))
        var recOffset = 0
        var clientHelloComplete = false
        var handshakeTruncated = false

        while recOffset + 5 <= bytes.count {
            let contentType = bytes[recOffset]
            let major = bytes[recOffset + 1]
            let minor = bytes[recOffset + 2]
            let recordLen = (Int(bytes[recOffset + 3]) << 8) | Int(bytes[recOffset + 4])

            if contentType != 0x16 || major != 0x03 || minor > 0x04 || recordLen == 0 || recordLen > 16384 + 2048 {
                // Non-handshake or malformed record encountered before ClientHello completed.
                handshakeTruncated = true
                break
            }

            let payloadStart = recOffset + 5
            let remainingBudget = max(0, maxTlsPeekBytes - handshakeBytes.count)
            let available = min(recordLen, bytes.count - payloadStart)
            let toCopy = min(available, remainingBudget)
            if toCopy > 0 {
                handshakeBytes.append(contentsOf: bytes[payloadStart..<(payloadStart + toCopy)])
            }

            if handshakeBytes.count >= 4 {
                // HandshakeType == ClientHello (0x01)
                if handshakeBytes[0] != 0x01 {
                    return .notDetected
                }
                let expectedHandshakeLen = (Int(handshakeBytes[1]) << 16) | (Int(handshakeBytes[2]) << 8) | Int(handshakeBytes[3])
                if handshakeBytes.count >= 4 + expectedHandshakeLen {
                    clientHelloComplete = true
                    break
                }
            }

            if bytes.count < payloadStart + recordLen {
                // Current TLS record is still incomplete across TCP segments.
                break
            }
            if handshakeBytes.count >= maxTlsPeekBytes {
                break
            }
            recOffset = payloadStart + recordLen
        }

        let exhausted = clientHelloComplete || handshakeTruncated || bytes.count >= maxTlsPeekBytes

        var offset = 0
        guard handshakeBytes.count >= 4 else {
            return exhausted ? .notDetected : .needMoreData
        }
        guard handshakeBytes[0] == 0x01 else {
            return .notDetected
        }
        let handshakeLen = (Int(handshakeBytes[1]) << 16) | (Int(handshakeBytes[2]) << 8) | Int(handshakeBytes[3])
        offset = 4
        let handshakeEnd = min(offset + handshakeLen, handshakeBytes.count)

        // ClientVersion (2) + Random (32)
        guard offset + 34 <= handshakeEnd else {
            return exhausted ? .notDetected : .needMoreData
        }
        offset += 34

        // SessionID
        guard offset + 1 <= handshakeEnd else {
            return exhausted ? .notDetected : .needMoreData
        }
        let sessionIDLen = Int(handshakeBytes[offset])
        offset += 1 + sessionIDLen
        guard offset <= handshakeEnd else {
            return exhausted ? .notDetected : .needMoreData
        }

        // CipherSuites
        guard offset + 2 <= handshakeEnd else {
            return exhausted ? .notDetected : .needMoreData
        }
        let cipherSuitesLen = (Int(handshakeBytes[offset]) << 8) | Int(handshakeBytes[offset + 1])
        offset += 2 + cipherSuitesLen
        guard offset <= handshakeEnd else {
            return exhausted ? .notDetected : .needMoreData
        }

        // CompressionMethods
        guard offset + 1 <= handshakeEnd else {
            return exhausted ? .notDetected : .needMoreData
        }
        let compressionLen = Int(handshakeBytes[offset])
        offset += 1 + compressionLen
        guard offset <= handshakeEnd else {
            return exhausted ? .notDetected : .needMoreData
        }

        // Extensions
        if offset == handshakeEnd {
            return exhausted ? .notDetected : .needMoreData
        }
        guard offset + 2 <= handshakeEnd else {
            return exhausted ? .notDetected : .needMoreData
        }
        let extensionsLen = (Int(handshakeBytes[offset]) << 8) | Int(handshakeBytes[offset + 1])
        offset += 2
        let extensionsEnd = min(offset + extensionsLen, handshakeEnd)

        while offset + 4 <= extensionsEnd {
            let extType = (UInt16(handshakeBytes[offset]) << 8) | UInt16(handshakeBytes[offset + 1])
            let extLen = (Int(handshakeBytes[offset + 2]) << 8) | Int(handshakeBytes[offset + 3])
            offset += 4

            guard offset + extLen <= extensionsEnd else {
                return exhausted ? .notDetected : .needMoreData
            }

            if extType == 0x0000 { // server_name
                var sniOffset = offset
                let sniEnd = offset + extLen
                guard sniOffset + 2 <= sniEnd else {
                    return .notDetected
                }
                let listLen = (Int(handshakeBytes[sniOffset]) << 8) | Int(handshakeBytes[sniOffset + 1])
                sniOffset += 2
                let listEnd = min(sniOffset + listLen, sniEnd)

                while sniOffset + 3 <= listEnd {
                    let nameType = handshakeBytes[sniOffset]
                    let nameLen = (Int(handshakeBytes[sniOffset + 1]) << 8) | Int(handshakeBytes[sniOffset + 2])
                    sniOffset += 3
                    guard sniOffset + nameLen <= listEnd else {
                        return .notDetected
                    }
                    if nameType == 0x00, nameLen > 0 {
                        let nameBytes = handshakeBytes[sniOffset..<(sniOffset + nameLen)]
                        if let raw = String(bytes: nameBytes, encoding: .ascii),
                           let cleaned = normalizeDomainCandidate(raw) {
                            return .hostname(cleaned)
                        }
                    }
                    sniOffset += nameLen
                }
                return .notDetected
            }

            offset += extLen
        }

        return exhausted ? .notDetected : .needMoreData
    }

    static func parseHTTPHostHeader(from data: Data) -> SniffResult {
        switch classifyHttpRequestLine(from: data) {
        case .invalid:
            return .notDetected
        case .needMore:
            return .needMoreData
        case .valid:
            break
        }

        guard let text = String(data: data, encoding: .isoLatin1) else {
            return .notDetected
        }

        // Scan HTTP header lines using Unicode scalars so `\r\n` is never treated as a single
        // grapheme cluster that misses `\n` splitting. Never inspect an incomplete trailing line
        // that has not yet received its terminating `\n` across a TCP segment boundary.
        let scalarLines = text.unicodeScalars.split(separator: "\n", omittingEmptySubsequences: false)
        let endsWithNewline = text.unicodeScalars.last == "\n"
        let reachedHeaderEnd = text.contains("\r\n\r\n") || text.contains("\n\n")
        for (idx, rawScalars) in scalarLines.enumerated() {
            if idx == 0 {
                continue // request line
            }
            if idx == scalarLines.count - 1 && !endsWithNewline {
                break
            }
            var line = String(rawScalars)
            if line.hasSuffix("\r") {
                line.removeLast()
            }
            if line.isEmpty {
                if idx + 1 < scalarLines.count {
                    // Blank line before body -> stop scanning headers.
                    break
                }
                continue
            }
            if let colon = line.firstIndex(of: ":") {
                let name = line[..<colon].trimmingCharacters(in: .whitespaces)
                if name.caseInsensitiveCompare("Host") == .orderedSame {
                    let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if let host = stripHostPort(value), let cleaned = normalizeDomainCandidate(host) {
                        return .hostname(cleaned)
                    }
                    return .notDetected
                }
            }
        }

        if !reachedHeaderEnd && data.count < maxPeekBytes {
            return .needMoreData
        }
        return .notDetected
    }

    static func stripHostPort(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("[") {
            // IPv6 literal in Host header -> not a domain name.
            return nil
        }
        if let colon = trimmed.lastIndex(of: ":") {
            let portPart = trimmed[trimmed.index(after: colon)...]
            if !portPart.isEmpty && portPart.allSatisfy(\.isNumber) {
                return String(trimmed[..<colon])
            }
        }
        return trimmed
    }

    static func normalizeDomainCandidate(_ raw: String) -> String? {
        var host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty, host.count <= 253 else {
            return nil
        }
        // Reject IP literals (IPv4 or IPv6) so we only promote real hostnames.
        if IPAddressUtil.isIPLiteral(host) {
            return nil
        }
        // Basic printable ASCII hostname validation.
        for scalar in host.unicodeScalars {
            let v = scalar.value
            let ok = (v >= 0x30 && v <= 0x39) // 0-9
                || (v >= 0x61 && v <= 0x7A) // a-z
                || v == 0x2D // -
                || v == 0x2E // .
                || v == 0x5F // _
            if !ok {
                return nil
            }
        }
        return host
    }
}
