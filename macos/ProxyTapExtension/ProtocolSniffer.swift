import Foundation

enum SniffResult: Equatable {
    case hostname(String)
    case needMoreData
    case notDetected
}

enum ProtocolSniffer {
    static let maxPeekBytes = 8192

    private static let httpMethods: [String] = [
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT "
    ]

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
        guard let text = String(data: data, encoding: .isoLatin1) else {
            return .notDetected
        }

        // Check whether the buffer starts with (or is a valid prefix of) an HTTP/1.x request method.
        var matchesMethod = false
        var matchesPrefix = false
        for method in httpMethods {
            if text.hasPrefix(method) {
                matchesMethod = true
                break
            }
            if text.count < method.count && method.hasPrefix(text) {
                matchesPrefix = true
            }
        }
        if !matchesMethod {
            return matchesPrefix && data.count < maxPeekBytes ? .needMoreData : .notDetected
        }

        // Scan HTTP header lines using Unicode scalars so `\r\n` is never treated as a single
        // grapheme cluster that misses `\n` splitting.
        let scalarLines = text.unicodeScalars.split(separator: "\n", omittingEmptySubsequences: false)
        let reachedHeaderEnd = text.contains("\r\n\r\n") || text.contains("\n\n")
        for (idx, rawScalars) in scalarLines.enumerated() {
            if idx == 0 {
                continue // request line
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
