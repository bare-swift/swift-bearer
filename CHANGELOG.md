# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-19

First stable release under the bare-swift stability policy (docs/stability.md). The public API is unchanged from 0.1.0.

### Changed
- `BearerError` is documented as non-frozen: later minor releases may add cases, so `switch` statements over it should include a `default:` case.
- CI now checks API stability against the latest tag on every pull request.
- Minimum toolchain raised to Swift 6.4 (`swift-tools-version: 6.4`), per [RFC-0044](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0044-swift-6.4-toolchain-floor.md). CI now builds and tests on Swift 6.4 on macOS and Linux. No source or API changes.

## [0.1.0] - 2026-05-12

### Added
- `Bearer.parseAuthorization(_ headerValue: String) throws(BearerError) -> String` — RFC 6750 § 2 Authorization header parser. Case-insensitive scheme; whitespace tolerant; validates the `b64token` grammar.
- `Bearer.serializeAuthorization(_ token: String) throws(BearerError) -> String` — Authorization header serializer.
- `Bearer.parseWWWAuthenticate(_ headerValue: String) throws(BearerError) -> Challenge` — RFC 6750 § 3 / RFC 7235 § 2.2 challenge parser. Quoted-string + token auth-param values, with backslash-escape inside quoted strings.
- `Bearer.Challenge` value type with `realm`, `scope`, `error`, `errorDescription`, `errorURI` properties.
- `BearerError` typed-throws enum (5 cases: `invalidScheme`, `invalidTokenCharacter`, `emptyToken`, `malformedChallenge`, `duplicateParameter`).
- 24 tests across 4 suites covering RFC 6750 worked examples, case-insensitivity, full-grammar tokens, all-parameters parse, bearer-only (no params), unknown-param ignoring, escaped quotes, and error paths.

### Dependencies
None (besides swift-docc-plugin at build time).

### Limitations (out of scope for v0.1)
- JWT-specific parsing (use swift-jwt-verify).
- OAuth 2.0 flows.
- Form-encoded body / URI-query token transports (§ 2.2 / § 2.3).
