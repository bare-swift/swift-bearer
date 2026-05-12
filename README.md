# swift-bearer

RFC 6750 HTTP Bearer Authentication header parser + serializer + WWW-Authenticate challenge parser — Sendable, Foundation-free.

Part of the [bare-swift](https://github.com/bare-swift) ecosystem.

## Install

```swift
.package(url: "https://github.com/bare-swift/swift-bearer.git", from: "0.1.0")
```

Then depend on the `Bearer` product:

```swift
.product(name: "Bearer", package: "swift-bearer")
```

## Usage

```swift
import Bearer

// Parse incoming Authorization header:
let token = try Bearer.parseAuthorization("Bearer mF_9.B5f-4.1JqM")

// Build outgoing Authorization header:
let header = try Bearer.serializeAuthorization("mF_9.B5f-4.1JqM")
// "Bearer mF_9.B5f-4.1JqM"

// Parse WWW-Authenticate challenge:
let chal = try Bearer.parseWWWAuthenticate(
    "Bearer realm=\"example\", error=\"invalid_token\"")
// chal.realm == "example"; chal.error == "invalid_token"
```

## Public API

- `Bearer.parseAuthorization(_ headerValue: String) throws(BearerError) -> String`
- `Bearer.serializeAuthorization(_ token: String) throws(BearerError) -> String`
- `Bearer.parseWWWAuthenticate(_ headerValue: String) throws(BearerError) -> Challenge`
- `Bearer.Challenge` value type (`realm`, `scope`, `error`, `errorDescription`, `errorURI`).
- `BearerError` typed-throws enum (5 cases).

## Dependencies

None (besides swift-docc-plugin at build time). The package is pure-Swift and Foundation-free.

## Scope

- Parses + serializes `Authorization: Bearer <token>` per RFC 6750 § 2.
- Validates the `b64token` grammar (RFC 6750 § 2.1: `ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"` + optional `=` padding).
- Parses `WWW-Authenticate: Bearer realm=..., error=...` challenges per § 3 with RFC 7235 § 2.2 auth-param syntax (token / quoted-string with backslash escapes).
- Scheme and parameter names are case-insensitive on parse.
- Recognized challenge parameters: `realm`, `scope`, `error`, `error_description`, `error_uri`. Unknown parameters are ignored per RFC 7235.

The bearer token is treated as opaque — its internal structure (JWT, OAuth opaque, etc.) is the caller's responsibility. Use `swift-jwt-verify` for JWT verification.

## Out of scope for v0.1

- JWT-specific parsing (use swift-jwt-verify).
- OAuth 2.0 flows (token endpoint, refresh, PKCE).
- Form-encoded body and URI-query token transports (RFC 6750 § 2.2 / § 2.3) — discouraged by the RFC; header is recommended.

## Documentation

Full DocC documentation: <https://bare-swift.github.io/swift-bearer/>

## License

Apache 2.0 with LLVM exception. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
