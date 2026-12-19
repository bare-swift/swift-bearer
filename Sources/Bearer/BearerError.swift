// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Errors thrown by ``Bearer`` parsing / serialization.
///
/// This enum is not frozen: a later minor release may add cases. Include a
/// `default:` case when you `switch` over it.
public enum BearerError: Error, Equatable, Sendable {
    /// `Authorization:` header did not begin with the case-insensitive
    /// `Bearer ` scheme, or `WWW-Authenticate:` likewise.
    case invalidScheme

    /// Bearer token contained characters outside the RFC 6750 § 2.1
    /// `b64token` grammar.
    case invalidTokenCharacter

    /// Bearer token was empty.
    case emptyToken

    /// `WWW-Authenticate: Bearer ...` challenge had a malformed parameter
    /// (unterminated quoted string, missing `=`, etc.).
    case malformedChallenge

    /// `WWW-Authenticate` challenge contained a duplicate `auth-param`
    /// (e.g. two `realm=`s) per RFC 7235 § 2.2.
    case duplicateParameter
}
