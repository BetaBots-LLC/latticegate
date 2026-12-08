---
title: Rust and TypeScript, the same behaviour
status: living document
date: 2026-12-06
---

# Rust and TypeScript: the same behaviour

The auth kit exists twice: in Rust (`latticegate-jose`, `latticegate-tower`)
and in TypeScript (the `latticegate` npm package). Where a piece exists in
both, it behaves the same, as [ADR 0005](decisions/0005-http-middleware-and-its-dependencies.md)
requires: a token one side issues is accepted or refused by the other for
the same reasons, and a request gets the same answer from either
middleware. This page lists what is shared and every difference that
remains, with the reason it is deliberate. A difference that is not listed
is a bug.

## Issuing: `createIssuer` and `AccessTokenIssuer`

The same:

- Access tokens only: header `typ: "at+jwt"` (RFC 9068), no option to
  change it. For another kind of token, `jwt.sign` and
  `SigningKey::sign_jwt_with_header` are the low-level calls, which check
  nothing.
- The issuer sets `iss`, `aud`, `iat`, `exp` and a random 128-bit `jti`, and
  refuses claims that name `iss`, `aud`, `iat`, `exp`, `nbf` or `jti`, even
  with the value it would set itself.
- `sub` is required and not empty; `client_id`, if given, is not empty;
  `scope` is one or more scope tokens separated by single spaces (RFC 6749,
  Section 3.3).
- A lifetime of 300 seconds by default and at most 86,400.
- A token longer than a verifier accepts by default (16,384 bytes) is not
  signed, and the error names its largest claim.
- One issuer serves one audience; another API gets another issuer, which may
  load the same key. The public JWK Set lists the signing key, then the next
  keys, then the previous keys, and is served with the same headers
  (`application/json; charset=utf-8`, `Cache-Control: public, max-age=300`,
  `X-Content-Type-Options: nosniff`): `jwksResponse()` and `ServeJwks`.

Deliberate differences:

| Behaviour | TypeScript | Rust | Why |
| --- | --- | --- | --- |
| Lifetime and time of one token | `sign(claims, { expiresIn, currentDate })` per call, within the issuer's limit | set on the builder only | the token exchange (TypeScript only) mints tokens that must not outlive the provider's |
| Audience | one string, or one list that every token carries | one string | the list exists for an API that must accept one token under several names; prefer one issuer per API |
| The claims argument | one JSON copy of a plain object, so a `toJSON` or a getter cannot slip a value past a check | `AccessClaims`, a typed value | the same rule in each language's terms |
| `latticegate_test_token` in the claims | refused: only `latticegate/testing` sets it | refused by `AccessTokenIssuer::sign`: only `sign_test_token`, which `TestIssuer` uses, sets it | the same rule |

## Verifying a request: `requireAuth` / `createAuthenticator` and `AuthLayer`

The same: the bearer-token rules of RFC 6750 (one `Authorization: Bearer`
header, `b64token`, no token in the URL); the answer to every kind of
failure (400, 401, 403 with `insufficient_scope` and the required scopes,
503 with `Retry-After`, 500) and its `WWW-Authenticate`; `Cache-Control:
no-store` on every refusal; the `pq-web` profile as the default allow-list;
`typ: "at+jwt"` required; the clock tolerance (60 seconds, at most 600); a
token carrying `latticegate_test_token`, whatever its value, refused as an
invalid token (`ERR_JWT_TEST_TOKEN`, `Rejection::TestToken`) unless the
verifier was built by the test helpers; error advice that names the safe fix
first and a setting that widens the verifier only for when this service's
configuration is the mistake.

Deliberate differences:

| Behaviour | TypeScript | Rust | Why |
| --- | --- | --- | --- |
| Response bodies | a short JSON body that names no reason | empty | JavaScript frameworks expect a body; neither says why |
| A broken configuration at request time | 500 with `{"error":"server_error"}` | an empty 500 | as above |
| Typed, validated claims | a `claims` Standard Schema (zod, valibot, arktype) | your own `Deserialize` claims type | each language's way of describing data |
| An `Authorization` value over 16,448 characters | refused before parsing (`ERR_JWT_TOO_LARGE`, 401) | the server's own header limits apply | Node.js accepts headers of up to 16 KiB by default; Rust servers set their own limits |
| A link to the error reference | `error.docs` | none | the reference documents the npm codes |

## Fetching keys: `createRemoteJwkSet` and `RemoteJwks`

The same: https only (plain http for exactly `localhost`, `127.0.0.0/8` and
`[::1]`, otherwise only when explicitly allowed); no redirects unless
allowed, then on the same origin only; one fetch at a time; a cache of 300
seconds by default (at most a day) with an early refresh; one refetch for an
unknown `kid` per cool-down of 30 seconds; at most 128 KiB and 32 keys; a set
with private or symmetric key material refused whole; keys never used past
`maxAge`.

Deliberate differences:

| Behaviour | TypeScript | Rust | Why |
| --- | --- | --- | --- |
| A clock that goes back | the cached set is used until `maxAge` has passed on the wall clock | the cached set is no longer trusted | the TypeScript cache times entries with the wall clock (`Date.now`), the clock every runtime it supports has; Rust uses a monotonic clock |
| A refetch that fails while the cached set is still current | reported to `onError` | reported only for the requests it affects | the TypeScript middleware has one `onError` for everything |
| A fetched set whose keys fit none of the accepted algorithms | installed; each request then gets 500 | the previous set is kept | the TypeScript cache does not know which algorithms the verifier accepts; the configuration error says what to fix |
| Duplicate member names in the JWK Set document | parsed once with `JSON.parse` (the last value wins), and exactly what was parsed is used | the document is refused | JavaScript has no duplicate-detecting JSON parser in the platform |

## Testing: `latticegate/testing` and the `testing` feature

The same: a fresh ML-DSA key that exists only in memory; tokens marked with
`latticegate_test_token: true`; valid tokens and the failures worth testing
(expired beyond any tolerance, another audience, another issuer, claims
changed after signing); a verifier built by the helpers is the only one that
accepts the tokens (`authenticatorOptions()`, `TestIssuer::layer`); every
other verifier refuses them.

Deliberate differences:

| Behaviour | TypeScript | Rust | Why |
| --- | --- | --- | --- |
| Keeping it out of production | `createTestIssuer` runs only in a test run (`NODE_ENV=test` or a test runner's variable) unless `dangerouslyAllowOutsideTests: true` | the `testing` feature, enabled in `[dev-dependencies]` only | an npm package cannot be a development dependency only; a Cargo feature can |
| A failure | the call rejects with a `LatticegateError` | the method panics, as test helpers do | each language's convention for test code |
| Other cases | `classical` (a header naming RS256), `algorithm` (ML-DSA-44 or -87) | `token_without_scope` | each side covers what its users asked for; both are cheap to add to the other |
| The keys | `fetch`, the JWK Set at `<issuer>/.well-known/jwks.json` | `jwk_set()` | the TypeScript verifier fetches keys through a remote set even in tests |
| The adapter kit: the requests every adapter must answer correctly | `createAdapterFixture`, `adapterCases` and `checkAdapter`, for an adapter of any framework | none: the one Rust adapter is `AuthLayer`, which any Tower stack uses as it is | adapters for other frameworks are written in TypeScript; a Rust kit can follow the first Rust adapter that is not a Tower layer |
