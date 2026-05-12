// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Sendable, Foundation-free [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)
/// HTTP Bearer Authentication primitives.
///
/// ```swift
/// import Bearer
///
/// let token = try Bearer.parseAuthorization("Bearer mF_9.B5f-4.1JqM")
/// let header = try Bearer.serializeAuthorization("mF_9.B5f-4.1JqM")
///
/// let chal = try Bearer.parseWWWAuthenticate(
///     "Bearer realm=\"example\", error=\"invalid_token\"")
/// // chal.realm == "example"; chal.error == "invalid_token"
/// ```
///
/// Per [RFC-0016](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0016-phase-11-anchor-auth-primitives.md),
/// this is Tranche 11B of Phase 11's auth-primitives wave.
public enum Bearer: Sendable {
    /// `WWW-Authenticate: Bearer ...` challenge value per RFC 6750 § 3.
    public struct Challenge: Sendable, Equatable {
        public var realm: String?
        public var scope: String?
        public var error: String?
        public var errorDescription: String?
        public var errorURI: String?

        public init(
            realm: String? = nil,
            scope: String? = nil,
            error: String? = nil,
            errorDescription: String? = nil,
            errorURI: String? = nil
        ) {
            self.realm = realm
            self.scope = scope
            self.error = error
            self.errorDescription = errorDescription
            self.errorURI = errorURI
        }
    }

    /// Parse an `Authorization: Bearer <token>` header value. Returns the
    /// opaque token. The token's internal structure (JWT, opaque OAuth
    /// token, etc.) is not validated — that's the caller's job.
    public static func parseAuthorization(_ headerValue: String) throws(BearerError) -> String {
        var s = Substring(headerValue)
        skipWhitespace(&s)
        guard consumeSchemeCaseInsensitive(&s, scheme: "bearer") else {
            throw .invalidScheme
        }
        guard let firstAfter = s.first, firstAfter == " " || firstAfter == "\t" else {
            throw .invalidScheme
        }
        skipWhitespace(&s)
        while let last = s.last, last == " " || last == "\t" {
            s = s.dropLast()
        }
        if s.isEmpty { throw .emptyToken }
        for c in s {
            if !isBearerTokenChar(c) && c != "=" {
                throw .invalidTokenCharacter
            }
        }
        return String(s)
    }

    /// Build an `Authorization: Bearer <token>` header value. Throws if
    /// `token` contains characters outside RFC 6750 § 2.1 `b64token`, or
    /// is empty.
    public static func serializeAuthorization(_ token: String) throws(BearerError) -> String {
        if token.isEmpty { throw .emptyToken }
        for c in token {
            if !isBearerTokenChar(c) && c != "=" {
                throw .invalidTokenCharacter
            }
        }
        return "Bearer " + token
    }

    /// Parse a `WWW-Authenticate: Bearer ...` challenge value per RFC 6750
    /// § 3. Recognized parameters: `realm`, `scope`, `error`,
    /// `error_description`, `error_uri`. Unknown parameters are ignored.
    public static func parseWWWAuthenticate(_ headerValue: String) throws(BearerError) -> Challenge {
        var s = Substring(headerValue)
        skipWhitespace(&s)
        guard consumeSchemeCaseInsensitive(&s, scheme: "bearer") else {
            throw .invalidScheme
        }
        skipWhitespace(&s)
        var challenge = Challenge()
        var sawRealm = false
        var sawScope = false
        var sawError = false
        var sawDescription = false
        var sawURI = false
        while !s.isEmpty {
            let nameStart = s.startIndex
            while let c = s.first, isTokenChar(c) { s = s.dropFirst() }
            let name = String(headerValue[nameStart..<s.startIndex])
            if name.isEmpty { throw .malformedChallenge }
            skipWhitespace(&s)
            guard s.first == "=" else { throw .malformedChallenge }
            s = s.dropFirst()
            skipWhitespace(&s)
            let value: String
            if s.first == "\"" {
                value = try parseQuotedString(&s)
            } else {
                let valStart = s.startIndex
                while let c = s.first, isTokenChar(c) { s = s.dropFirst() }
                value = String(headerValue[valStart..<s.startIndex])
                if value.isEmpty { throw .malformedChallenge }
            }
            switch asciiLowercased(name) {
            case "realm":
                if sawRealm { throw .duplicateParameter }
                challenge.realm = value
                sawRealm = true
            case "scope":
                if sawScope { throw .duplicateParameter }
                challenge.scope = value
                sawScope = true
            case "error":
                if sawError { throw .duplicateParameter }
                challenge.error = value
                sawError = true
            case "error_description":
                if sawDescription { throw .duplicateParameter }
                challenge.errorDescription = value
                sawDescription = true
            case "error_uri":
                if sawURI { throw .duplicateParameter }
                challenge.errorURI = value
                sawURI = true
            default:
                break  // Unknown auth-param; ignored per RFC 7235.
            }
            skipWhitespace(&s)
            if s.first == "," {
                s = s.dropFirst()
                skipWhitespace(&s)
            } else if !s.isEmpty {
                throw .malformedChallenge
            }
        }
        return challenge
    }

    // MARK: - Helpers

    private static func skipWhitespace(_ s: inout Substring) {
        while let c = s.first, c == " " || c == "\t" { s = s.dropFirst() }
    }

    private static func consumeSchemeCaseInsensitive(_ s: inout Substring, scheme: String) -> Bool {
        let n = scheme.count
        guard s.count >= n else { return false }
        var i = s.startIndex
        var got = ""
        for _ in 0..<n {
            let c = s[i]
            if let v = c.asciiValue, v >= 0x41 && v <= 0x5A {
                got.unicodeScalars.append(Unicode.Scalar(UInt32(v + 0x20))!)
            } else {
                got.append(c)
            }
            i = s.index(after: i)
        }
        if got != scheme { return false }
        s = s[i...]
        return true
    }

    private static func isBearerTokenChar(_ c: Character) -> Bool {
        guard let v = c.asciiValue else { return false }
        switch v {
        case 0x30...0x39, 0x41...0x5A, 0x61...0x7A: return true
        case 0x2D, 0x2E, 0x5F, 0x7E, 0x2B, 0x2F: return true
        default: return false
        }
    }

    private static func isTokenChar(_ c: Character) -> Bool {
        guard let v = c.asciiValue else { return false }
        switch v {
        case 0x30...0x39, 0x41...0x5A, 0x61...0x7A: return true
        case 0x21, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x2A, 0x2B, 0x2D, 0x2E, 0x5E, 0x5F, 0x60, 0x7C, 0x7E:
            return true
        default: return false
        }
    }

    private static func parseQuotedString(_ s: inout Substring) throws(BearerError) -> String {
        s = s.dropFirst()  // consume opening "
        var out = ""
        while let c = s.first {
            s = s.dropFirst()
            if c == "\"" { return out }
            if c == "\\" {
                guard let next = s.first else { throw .malformedChallenge }
                out.append(next)
                s = s.dropFirst()
                continue
            }
            out.append(c)
        }
        throw .malformedChallenge
    }

    private static func asciiLowercased(_ s: String) -> String {
        var out = ""
        out.reserveCapacity(s.count)
        for scalar in s.unicodeScalars {
            if scalar.value >= 0x41 && scalar.value <= 0x5A {
                out.unicodeScalars.append(Unicode.Scalar(scalar.value + 0x20)!)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }
}
