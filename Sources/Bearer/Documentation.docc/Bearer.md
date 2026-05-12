# ``Bearer``

RFC 6750 HTTP Bearer Authentication header parser + serializer + WWW-Authenticate challenge parser — Sendable, Foundation-free.

## Overview

`Bearer` parses and serializes `Authorization: Bearer <token>` headers per [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) § 2, and parses `WWW-Authenticate: Bearer ...` challenges per § 3 (with RFC 7235 § 2.2 auth-param syntax).

```swift
import Bearer

let token = try Bearer.parseAuthorization("Bearer mF_9.B5f-4.1JqM")
let header = try Bearer.serializeAuthorization("mF_9.B5f-4.1JqM")

let chal = try Bearer.parseWWWAuthenticate(
    "Bearer realm=\"example\", error=\"invalid_token\"")
// chal.realm == "example"; chal.error == "invalid_token"
```

The bearer token is treated as **opaque** — its internal structure (JWT, OAuth opaque, etc.) is the caller's responsibility. For JWT verification, use swift-jwt-verify.

Per [RFC-0016](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0016-phase-11-anchor-auth-primitives.md), this is Tranche 11B of Phase 11's auth-primitives wave.

## Topics

### Authorization header

- ``Bearer/parseAuthorization(_:)``
- ``Bearer/serializeAuthorization(_:)``

### WWW-Authenticate challenge

- ``Bearer/parseWWWAuthenticate(_:)``
- ``Bearer/Challenge``

### Errors

- ``BearerError``
