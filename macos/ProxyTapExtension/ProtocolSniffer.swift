import Foundation

enum SniffResult: Equatable {
    case hostname(String)
    case needMoreData
    case notDetected
}

enum ProtocolSniffer {
    static let maxPeekBytes = 8192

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
        // TLS Record Header: ContentType = Handshake (0x16), LegacyVersion = 0x03 0x00..0x04
        guard bytes[0] == 0x16, bytes[1] == 0x03, bytes[2] <= 0x04 else {
            return .notDetected
        }
        let recordLen = (Int(bytes[3]) << 8) | Int(bytes[4])
        guard recordLen > 0, recordLen <= 16384 + 2048 else {
            return .notDetected
        }
        let recordEnd = min(5 + recordLen, bytes.count)
        let recordComplete = bytes.count >= 5 + recordLen || bytes.count >= maxPeekBytes

        var offset = 5
        guard offset + 4 <= recordEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }
        // HandshakeType == ClientHello (0x01)
        guard bytes[offset] == 0x01 else {
            return .notDetected
        }
        let handshakeLen = (Int(bytes[offset + 1]) << 16) | (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
        offset += 4
        let handshakeEnd = min(offset + handshakeLen, recordEnd)

        // ClientVersion (2) + Random (32)
        guard offset + 34 <= handshakeEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }
        offset += 34

        // SessionID
        guard offset + 1 <= handshakeEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }
        let sessionIDLen = Int(bytes[offset])
        offset += 1 + sessionIDLen
        guard offset <= handshakeEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }

        // CipherSuites
        guard offset + 2 <= handshakeEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }
        let cipherSuitesLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2 + cipherSuitesLen
        guard offset <= handshakeEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }

        // CompressionMethods
        guard offset + 1 <= handshakeEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }
        let compressionLen = Int(bytes[offset])
        offset += 1 + compressionLen
        guard offset <= handshakeEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }

        // Extensions
        if offset == handshakeEnd {
            return recordComplete ? .notDetected : .needMoreData
        }
        guard offset + 2 <= handshakeEnd else {
            return recordComplete ? .notDetected : .needMoreData
        }
        let extensionsLen = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2
        let extensionsEnd = min(offset + extensionsLen, handshakeEnd)

        while offset + 4 <= extensionsEnd {
            let extType = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
            let extLen = (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
            offset += 4

            guard offset + extLen <= extensionsEnd else {
                return recordComplete ? .notDetected : .needMoreData
            }

            if extType == 0x0000 { // server_name
                var sniOffset = offset
                let sniEnd = offset + extLen
                guard sniOffset + 2 <= sniEnd else {
                    return .notDetected
                }
                let listLen = (Int(bytes[sniOffset]) << 8) | Int(bytes[sniOffset + 1])
                sniOffset += 2
                let listEnd = min(sniOffset + listLen, sniEnd)

                while sniOffset + 3 <= listEnd {
                    let nameType = bytes[sniOffset]
                    let nameLen = (Int(bytes[sniOffset + 1]) << 8) | Int(bytes[sniOffset + 2])
                    sniOffset += 3
                    guard sniOffset + nameLen <= listEnd else {
                        return .notDetected
                    }
                    if nameType == 0x00, nameLen > 0 {
                        let nameBytes = bytes[sniOffset..<(sniOffset + nameLen)]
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

        return recordComplete ? .notDetected : .needMoreData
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
