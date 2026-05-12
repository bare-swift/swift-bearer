// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

import Testing
@testable import Bearer

@Suite("BearerError")
struct BearerErrorTests {
    @Test("error cases compile-check")
    func cases() {
        let e: BearerError = .emptyToken
        switch e {
        case .invalidScheme, .invalidTokenCharacter, .emptyToken,
             .malformedChallenge, .duplicateParameter:
            #expect(true)
        }
    }
}

@Suite("Bearer.parseAuthorization")
struct BearerParseAuthorizationTests {
    @Test("RFC 6750 example token")
    func rfcExample() throws {
        let token = try Bearer.parseAuthorization("Bearer mF_9.B5f-4.1JqM")
        #expect(token == "mF_9.B5f-4.1JqM")
    }

    @Test("case-insensitive scheme")
    func caseInsensitive() throws {
        #expect(try Bearer.parseAuthorization("bearer abc") == "abc")
        #expect(try Bearer.parseAuthorization("BEARER abc") == "abc")
        #expect(try Bearer.parseAuthorization("BeArEr abc") == "abc")
    }

    @Test("token with all b64token grammar characters")
    func allGrammarChars() throws {
        // ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" / "="
        let token = "abcXYZ0123-._~+/="
        #expect(try Bearer.parseAuthorization("Bearer " + token) == token)
    }

    @Test("trailing whitespace is stripped")
    func trailingWhitespace() throws {
        #expect(try Bearer.parseAuthorization("Bearer abc  ") == "abc")
        #expect(try Bearer.parseAuthorization("Bearer abc\t") == "abc")
    }

    @Test("rejects wrong scheme")
    func wrongScheme() {
        #expect(throws: BearerError.invalidScheme) {
            try Bearer.parseAuthorization("Basic abc")
        }
    }

    @Test("rejects missing space after scheme")
    func noSpace() {
        #expect(throws: BearerError.invalidScheme) {
            try Bearer.parseAuthorization("Bearerabc")
        }
    }

    @Test("rejects empty token")
    func emptyToken() {
        #expect(throws: BearerError.emptyToken) {
            try Bearer.parseAuthorization("Bearer ")
        }
    }

    @Test("rejects invalid token character (space inside token)")
    func invalidChar() {
        #expect(throws: BearerError.invalidTokenCharacter) {
            try Bearer.parseAuthorization("Bearer ab cd")
        }
    }
}

@Suite("Bearer.serializeAuthorization")
struct BearerSerializeAuthorizationTests {
    @Test("typical token serializes")
    func typical() throws {
        let h = try Bearer.serializeAuthorization("mF_9.B5f-4.1JqM")
        #expect(h == "Bearer mF_9.B5f-4.1JqM")
    }

    @Test("rejects empty token")
    func emptyToken() {
        #expect(throws: BearerError.emptyToken) {
            try Bearer.serializeAuthorization("")
        }
    }

    @Test("rejects token with invalid character")
    func invalidChar() {
        #expect(throws: BearerError.invalidTokenCharacter) {
            try Bearer.serializeAuthorization("abc def")
        }
    }

    @Test("round-trips through parseAuthorization")
    func roundTrip() throws {
        let original = "mF_9.B5f-4.1JqM"
        let header = try Bearer.serializeAuthorization(original)
        let token = try Bearer.parseAuthorization(header)
        #expect(token == original)
    }
}

@Suite("Bearer.parseWWWAuthenticate")
struct BearerParseWWWAuthenticateTests {
    @Test("realm only")
    func realmOnly() throws {
        let c = try Bearer.parseWWWAuthenticate("Bearer realm=\"example\"")
        #expect(c.realm == "example")
        #expect(c.error == nil)
    }

    @Test("realm + error + error_description + error_uri + scope")
    func allParams() throws {
        let h = #"Bearer realm="example", scope="read write", error="invalid_token", error_description="The access token expired", error_uri="https://example.com/err""#
        let c = try Bearer.parseWWWAuthenticate(h)
        #expect(c.realm == "example")
        #expect(c.scope == "read write")
        #expect(c.error == "invalid_token")
        #expect(c.errorDescription == "The access token expired")
        #expect(c.errorURI == "https://example.com/err")
    }

    @Test("bearer-only (no params) returns empty challenge")
    func bearerOnly() throws {
        let c = try Bearer.parseWWWAuthenticate("Bearer")
        #expect(c.realm == nil)
        #expect(c.scope == nil)
    }

    @Test("case-insensitive scheme + param names")
    func caseInsensitive() throws {
        let c = try Bearer.parseWWWAuthenticate(#"bearer REALM="example""#)
        #expect(c.realm == "example")
    }

    @Test("unknown auth-param is ignored")
    func unknownParam() throws {
        let c = try Bearer.parseWWWAuthenticate(#"Bearer realm="x", custom="y""#)
        #expect(c.realm == "x")
        // No way to access `custom`; ignoring is correct.
    }

    @Test("unquoted token value")
    func unquotedValue() throws {
        let c = try Bearer.parseWWWAuthenticate("Bearer error=invalid_token")
        #expect(c.error == "invalid_token")
    }

    @Test("quoted string with backslash escape")
    func escapedQuote() throws {
        let c = try Bearer.parseWWWAuthenticate(#"Bearer realm="a\"b\\c""#)
        #expect(c.realm == #"a"b\c"#)
    }

    @Test("rejects wrong scheme")
    func wrongScheme() {
        #expect(throws: BearerError.invalidScheme) {
            try Bearer.parseWWWAuthenticate("Basic realm=\"x\"")
        }
    }

    @Test("rejects duplicate parameter")
    func duplicate() {
        #expect(throws: BearerError.duplicateParameter) {
            try Bearer.parseWWWAuthenticate(#"Bearer realm="a", realm="b""#)
        }
    }

    @Test("rejects unterminated quoted string")
    func unterminatedQuote() {
        #expect(throws: BearerError.malformedChallenge) {
            try Bearer.parseWWWAuthenticate(#"Bearer realm="oops"#)
        }
    }

    @Test("rejects missing `=` after param name")
    func missingEquals() {
        #expect(throws: BearerError.malformedChallenge) {
            try Bearer.parseWWWAuthenticate("Bearer realm")
        }
    }
}
