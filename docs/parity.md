---
title: Rust and TypeScript, the same behaviour
status: living document
date: 2026-12-09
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

## Go: the same behaviour on the standard library

The Go module (`github.com/BetaBots-LLC/latticegate/go`, new in 0.2.0;
[guide](../go/README.md), [ADR 0015](decisions/0015-go-module.md)) is a
third implementation of the token layer, on Go's standard library alone
(`crypto/mldsa`, Go 1.27). What it has, beside the other two:

| Piece | TypeScript | Rust | Go |
| --- | --- | --- | --- |
| ML-DSA tokens and AKP JWKs (RFC 9964), thumbprints, JWK Sets | `jwt`, `jwk` | `latticegate-jose` | `latticegate`: `Sign`, `Verifier`, `ParsePrivateJWK`, `ParsePublicJWK`, `ParseJWKSet` |
| JWS of other payloads | — | `jws::sign`, `jws::verify` | `SignJWS`, `VerifyJWS` |
| The checks, their order and their error codes | `jwt.verify` (the Rust core in WebAssembly) | `Verifier` | `Verifier`: the same order and `ERR_*` codes |
| Strict JSON for headers, claims and keys | the Rust core's | `serde_json` with duplicates refused | `internal/strictjson`, the same rules (ADR 0015) |
| Access-token issuer, JWK Set, rotation | `createIssuer` | `AccessTokenIssuer` | `issuer.New` |
| A signing key in a key-management service (a signer; AWS KMS) | `createIssuer({ signer })`, `latticegate-aws-kms` | `AccessTokenIssuerBuilder::signer`, crate `latticegate-aws-kms` | not in Go |
| Cached remote JWK Set | `createRemoteJwkSet` | `RemoteJwks` | `jwks.New` |
| HTTP middleware | `requireAuth`, `createAuthenticator` | `AuthLayer`, `latticegate-actix` | `middleware.New`: `net/http`, and chi, gin and echo in a few lines |
| The adapter kit's 57 request cases | `checkAdapter` | from `vectors/adapter-cases/cases.json`, through axum, actix-web and tonic | run against `net/http`, chi, gin and echo from `vectors/adapter-cases/cases.json` |
| Test helper | `latticegate/testing` | the `testing` feature | `latticegatetest` |
| Policy profiles' decisions | `policy.check` | `latticegate-policy` | `policy.Check`, from the same TOML (as generated JSON) |
| Token exchange, classical verification, sessions, telemetry, SLH-DSA, ML-KEM, custom TOML profiles, token budgets | yes (no classical verification, no SLH-DSA) | yes | not in Go |

The same: tokens and JWKs cross between the three in every direction
(`scripts/interop.sh`, step 4: keys, thumbprints, valid tokens and nineteen
mutations each, refused with the same code); the bearer-token rules and
every answer of the middleware, checked by the adapter kit's cases; the
issuer's rules (`at+jwt`, the claims it sets and refuses, five minutes by
default and at most a day, the 16,384-byte limit); the remote JWK Set's
rules (https, redirects, cache, cool-down, limits, never past its lifetime);
`latticegate_test_token` refused everywhere but by a verifier built from the
test issuer.

Deliberate differences:

| Behaviour | TypeScript | Rust | Go | Why |
| --- | --- | --- | --- | --- |
| Durations and times | seconds as numbers, `Date` | `Duration`, seconds as `i64` | `time.Duration` (whole seconds), `time.Time` | each language's types |
| Lifetime and tolerance options | `expiresIn` and `clockTolerance` in seconds | the same | `time.Duration`; `NoClockTolerance` for none, since zero means the default | Go's zero values |
| The claims of a verified token | an object | your `Deserialize` type | `Claims`, a map from the strict reader, and the verified `Payload` bytes | Go's `encoding/json` matches struct fields without regard to case; decode `Payload` with `encoding/json/v2` for a struct |
| A failure in the issuer's claims | `ERR_INVALID_ARGUMENT` | `Error::Configuration` | `ERR_INVALID_ARGUMENT` | the npm package's codes |
| Wiping a private key | not possible in JavaScript | zeroized on drop | not possible: `crypto/mldsa` holds the seed | the key never prints or marshals its seed (`fmt`, `log/slog`, `encoding/json`), held by pointer or by value |
| Keeping the test helper out of production | a test run is detected | a Cargo feature for `[dev-dependencies]` | every function takes the test's `testing.TB`, and refuses outside a test binary (`testing.Testing`) | each language's mechanism |
| A failure in a test helper | a rejected promise | a panic | `t.Fatal` | each language's convention |
| `crypto/mldsa` with the FIPS 140-3 Go Cryptographic Module v1.0.0 (`GOFIPS140=v1.0.0`) | — | — | refused at start-up (`ERR_CONFIGURATION`) | that module version has no ML-DSA |
| A fetched set whose keys fit none of the accepted algorithms | installed; each request then gets 500 `ERR_CONFIGURATION` | the fetched set is refused and the previous one kept; with none, 503 `ERR_JWKS_INVALID` | as TypeScript; a fixed `*JWKSet` is refused when the verifier is made (`ERR_CONFIGURATION`) | the TypeScript and Go caches do not know which algorithms the verifier accepts. The status a failure gets is API ([versioning](versioning.md)), so the two answers stay as they are within 0.2 |
| Minimum runtime | Node.js 20 | Rust 1.85 | Go 1.27 | `crypto/mldsa` is new in Go 1.27 |

## Python: the Rust core, through PyO3

The Python package (`bindings/python/`, new in 0.2.0;
[guide](../bindings/python/README.md),
[ADR 0017](decisions/0017-python-package.md)) is not a fourth implementation: its checks are the Rust
core's (`latticegate-jose`, and `latticegate-tower`'s
`AuthLayer::authenticate_values`), compiled into the package. What it has,
in the column of each language:

| Piece | TypeScript | Rust | Go | Python |
| --- | --- | --- | --- | --- |
| ML-DSA tokens and AKP JWKs, thumbprints, JWK Sets | `jwt`, `jwk` | `latticegate-jose` | `latticegate` | `jwt.sign`, `jwt.verify`, `jwk.generate`, `load_private`, `to_public`, `thumbprint`, `key_set` |
| The checks, their order and their error codes | the Rust core in WebAssembly | `Verifier` | `Verifier` | the Rust core (`Verifier`) |
| Access-token issuer, JWK Set, rotation | `createIssuer` | `AccessTokenIssuer` | `issuer.New` | `create_issuer` (`AccessTokenIssuer`) |
| A signing key in a key-management service (a signer; AWS KMS) | `createIssuer({ signer })` | `AccessTokenIssuerBuilder::signer` | not in Go | not in Python |
| Cached remote JWK Set | `createRemoteJwkSet` | `RemoteJwks` | `jwks.New` | `create_remote_jwk_set` (Python, the standard library; the document checked by the Rust core) |
| HTTP middleware | `requireAuth`, `createAuthenticator` | `AuthLayer`, `latticegate-actix` | `middleware.New` | `create_authenticator`; FastAPI `require_auth`, ASGI `AuthMiddleware` (FastAPI, Starlette), WSGI `AuthMiddleware` (Flask, any WSGI application), Django `require_auth` and `AuthMiddleware`, Flask `require_auth` and `protect` |
| The adapter kit's 57 request cases | `checkAdapter` | from `cases.json`, through axum, actix-web and tonic | from `cases.json` | from `cases.json`, on FastAPI (dependency and middleware), Starlette, Django (middleware and decorator, `CsrfViewMiddleware` on) and Flask (the WSGI middleware, decorator and blueprint), each on a real server |
| Typed claims | a Standard Schema | your `Deserialize` type | `Claims`, `Payload` | a Pydantic model class (`claims=`) |
| Test helper | `latticegate/testing` | the `testing` feature | `latticegatetest` | `latticegate.testing` |
| Policy profiles | `policy.check` | `latticegate-policy` | `policy.Check` | not in Python: pass `algorithms=` |
| Token exchange, sessions, telemetry, the client fetch, SLH-DSA, ML-KEM, raw ML-DSA | yes (no SLH-DSA) | yes | not in Go | not in Python |

The same: everything the Go section lists, with Python as a fourth
producer and verifier in `scripts/interop.sh`, step 4.

Deliberate differences of Python:

| Behaviour | Python | Why |
| --- | --- | --- |
| Django's CSRF check (`CsrfViewMiddleware`) | a request is exempt only if its bearer token was verified and it carries no ambient credential, no cookie named in `LATTICEGATE["AMBIENT_COOKIES"]` (default: the session cookie); with one, Django's check applies as if the adapter were not there (the middleware leaves it to `CsrfViewMiddleware`; the decorator, whose view is `csrf_exempt`, runs the installed CSRF middleware itself, as Django REST framework's session authentication does) | the bearer token is not ambient, a browser never sends one by itself; the session cookie is, and a view may still identify the caller by it, so exempting a request that carries both would let another site act as the cookie's user. Of the other frameworks here only SvelteKit has a CSRF check of its own, which answers before any hook (a documented gap of `latticegate/sveltekit`) |
| A claims model and the required scopes | the scopes are checked first (403), then the model (401) | TypeScript checks its schema before the scopes; Python keeps the Rust layer's order, which checks scopes inside the core |
| An invalid key in a token's verification (`ERR_JWK_INVALID`) | 401, as Rust | the Rust layer's answer |
| A clock that goes back | as Rust: the cache uses a monotonic clock | Python has one in every runtime |
| A fetched set whose keys fit none of the accepted algorithms | installed, as TypeScript; each request then gets 503 `ERR_JWKS_INVALID` until it expires | the cache does not know the verifiers' algorithms; the answer is the Rust layer's for a set it cannot use |
| Duplicate member names in the JWK Set document, or in a configured key | refused, as Rust | the Rust core parses the text as it was given |
| One `kid` under two algorithms | refused in a fetched set (`ERR_JWKS_INVALID`), as TypeScript and Go, and by `jwk.key_set`, which makes a set to publish; configured keys follow the Rust core and Go: one `kid` may name one key of each algorithm | a key ID names one key in a set that is published; for configured keys the rule is the verifier's |
| Which requests a path option covers (`paths`, `PATHS`) | any reading of the path that falls under a prefix, without regard to case; no option: every request | a WSGI server hands the path on before it is normalized, and the framework's router normalizes it later; the other languages' middleware is mounted on the router instead |
| Refusing before the body is read | the ASGI middleware, the WSGI middleware (`latticegate.wsgi.AuthMiddleware`, the recommended form for Flask) and Django: always; the Flask decorator and blueprint forms: after the application's own `before_request` hooks; the FastAPI dependency: after FastAPI parses a body the route declares, and after dependencies listed before it | FastAPI solves dependencies after it reads the body; Flask runs application hooks before a blueprint's |
| Where the verified token goes | `scope["auth"]` (ASGI), `request.latticegate_auth` (Django; `request.auth` belongs to Django REST framework), `current_auth()` (Flask and WSGI: kept in the WSGI environ, not in `g`) | each framework's place for it, and one that the next request cannot inherit |
| Proxies named in the environment (`HTTPS_PROXY`, `HTTP_PROXY`, system settings) | not read: the JWK Set is fetched directly, as `latticegate-tower` does; for a proxy, `create_remote_jwk_set(fetch=...)` | a key fetch goes where the configuration says |
| The issuer's audience | one string per issuer | as one TypeScript audience; Rust's per-token choice among several is not exposed |
| Durations | `int` seconds; the remote set's options also take `float` | Python's numbers |
| Keeping the test helper out of production | runs only under pytest, `python -m unittest` or Django's test runner, unless `dangerously_allow_outside_tests=True` | Python's test runners |
| Wiping a private key | the seed lives in Rust memory, zeroized when the key is collected; the strings it came from or was exported to cannot be wiped | Python strings are immutable and copied by the interpreter |
| Minimum runtime | CPython 3.11 (one abi3 wheel per platform covers 3.11 to 3.15) | the versions not past their end of life; free-threaded builds build from the sdist |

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
- Several APIs: TypeScript makes another issuer with the same key; Rust may
  also configure one issuer with several audiences (see below).
- The lifetime and time of one token: `sign(claims, { expiresIn, currentDate })`
  and `sign_with(&claims, &IssueOptions)`, within the issuer's limit. The public JWK Set lists the signing key, then the next
  keys, then the previous keys, and is served with the same headers
  (`application/json; charset=utf-8`, `Cache-Control: public, max-age=300`,
  `X-Content-Type-Options: nosniff`): `jwksResponse()` and `ServeJwks`.

Deliberate differences:

| Behaviour | TypeScript | Rust | Why |
| --- | --- | --- | --- |
| Audience | one string, or one list that every token carries | one or several, each token carrying exactly one, chosen with `IssueOptions::audience` (`sign` without one refuses when there are several) | the list exists for an API that must accept one token under several names; the Rust form lets one issuer (one owner of the key) serve several APIs, as the token exchange needs |
| The claims argument | one JSON copy of a plain object, so a `toJSON` or a getter cannot slip a value past a check | `AccessClaims`, a typed value | the same rule in each language's terms |
| `latticegate_test_token` in the claims | refused: only `latticegate/testing` sets it | refused by `AccessTokenIssuer::sign`: only `sign_test_token`, which `TestIssuer` uses, sets it | the same rule |

## Signing with a key elsewhere: `signer` and `Signer`

Remote signers ([ADR 0019](decisions/0019-remote-signers.md)) and the
packages `latticegate-aws-kms` (npm and crates.io) are new in 0.2.0.

An issuer can sign through a signer instead of a local key: a key held by a
key-management service. TypeScript: `createIssuer({ issuer, audience,
signer })` with a `Signer` (`algorithm`, `publicKey`, `maxMessageLength`,
`sign(message, { signal })`); for AWS KMS, `createAwsKmsSigner({ client,
kmsKeyId })` from `latticegate-aws-kms`. Rust:
`AccessTokenIssuerBuilder::signer` with a `Signer` (`algorithm`,
`public_key`, `max_message_len`, `sign`), then `sign_async`; for AWS KMS,
`AwsKmsSigner::new(client, kms_key_id)` from the crate
`latticegate-aws-kms`. Recipe: [Sign tokens with a key in AWS KMS](recipes/sign-with-aws-kms.md).

The same:

- What the signer receives: the token's JWS signing input, whole (its
  header and claims), to sign with pure ML-DSA and the empty context; no
  external μ, no pre-hash form.
- What the issuer checks when it is created: an ML-DSA algorithm that is
  the public key's, a message limit above zero, a key or a signer (not
  both), the signer's time limit only with a signer, the signer's public key
  published once. Nothing is signed to create an issuer.
- What it checks for every token: the token's length against the verifiers'
  16,384 bytes, then the signing input against the signer's limit, both
  before anything is sent (`ERR_INVALID_ARGUMENT` / `Error::Configuration`,
  naming the largest claim); then the signature's length, then the whole
  token with the ordinary verifier (`jwt.verify` / `Verifier`) and the public
  key read at creation.
- The errors: `ERR_SIGNER_UNAVAILABLE` / `SignerUnavailable` (thrown, timed
  out, throttled, unreachable), `ERR_SIGNER_REFUSED` / `SignerRefused`
  (disabled, pending deletion, missing, denied),
  `ERR_SIGNER_SIGNATURE_INVALID` / `SignerSignatureInvalid` (a signature that
  is wrong, of the wrong length or by another key, an answer for another key
  or algorithm), with messages that say the same; the AWS signers report the
  service's error code and never the key's ARN or the message.
- The deadline: 5 seconds by default, at most 60; the signer's call is
  cancelled when it passes. At most 128 signatures wait at once by default
  (`maxSignaturesInFlight`, `max_signatures_in_flight`, from 1 to 10,000);
  one more is refused at once with `ERR_SIGNER_UNAVAILABLE` /
  `SignerUnavailable`.
- The AWS signers' table of service errors (ADR 0019, section 7): the same
  refusals are `ERR_SIGNER_REFUSED` / `SignerRefused`, everything else,
  credentials that cannot be fetched included, is `ERR_SIGNER_UNAVAILABLE` /
  `SignerUnavailable`. Both check a key ARN or key ID against the key that
  answers, and an optional pin of the public key's thumbprint
  (`expectedThumbprint`, `expected_thumbprint`), at start-up.
- The `kid`: the public key's `kid`, or its thumbprint; the AWS signers
  take a `kid` option, sign with the key ARN read at start-up, and expose it
  (`keyArn`, `key_arn()`) for logs only.
- The tests: the same cases with a fake signer in each language, and both
  AWS signers against the same local stand-in for KMS (`tools/kms-stand-in`),
  whose tokens verify in the other language.

Deliberate differences:

| Behaviour | TypeScript | Rust | Why |
| --- | --- | --- | --- |
| Signing with a signer | `issuer.sign`, which is asynchronous anyway | `sign_async` and `sign_with_async`; the synchronous `sign` and its siblings refuse with `Error::Configuration` and send nothing | Rust's synchronous API stays as it was for local keys |
| The deadline | `signerTimeout`, seconds; the signer's `signal` is aborted | `signer_timeout`, a `Duration`; the signer's future is dropped when the process's timer thread wakes it | each language's types; `latticegate-jose` has no runtime |
| How a signer says why | throws a `LatticegateError` with `ERR_SIGNER_UNAVAILABLE` or `ERR_SIGNER_REFUSED`; anything else thrown is `ERR_SIGNER_UNAVAILABLE` | returns a `SignerError` (`Unavailable`, `Refused`, `InvalidResponse`) | each language's errors |
| Reading the signer | each member of the object once, `sign` included, so a getter cannot change later | `algorithm`, `public_key` and `max_message_len` once, when the issuer is built | a JavaScript object can change under the issuer |
| A signer that panics or throws something unreadable | what it throws is rebuilt as a signer error (code, cleaned message, no `cause`); a getter or Proxy that throws is `ERR_SIGNER_UNAVAILABLE` | a panic in its future is `SignerUnavailable` (`catch_unwind`; aborts under `panic = "abort"`) | each language's failures |
| The timer | `setTimeout` | one timer thread per process for every remote signature (ADR 0019, section 6) | `latticegate-jose` has no runtime |
| The AWS client | a `KMSClient` (`@aws-sdk/client-kms`, a peer dependency) | an `aws_sdk_kms::Client` (`aws-sdk-kms`, without its default features) | each SDK |
| The time to read the public key at start-up | `timeout`, seconds | `timeout`, a `Duration`, which needs the client's asynchronous sleep (the SDK's default with Tokio) | each SDK's mechanism |
| Minimum runtime of the AWS signer | Node.js 20 | Rust 1.94.1, the MSRV of `aws-sdk-kms` (the core crates keep 1.85) | the SDKs' |

Go and Python have no signers: their issuers sign with local keys only.

## Verifying a request: `requireAuth` / `createAuthenticator` and `AuthLayer`

The Rust side has three adapters over one core (`latticegate-tower`,
[ADR 0013](decisions/0013-actix-web-and-tonic.md)): `AuthLayer` for Tower
and axum, `AuthMiddleware` and `Auth` of `latticegate-actix` for actix-web,
and the gRPC forms of the `tonic` feature (`auth.grpc()` and
`auth.interceptor()`). They share the reading of the header
(`AuthLayer::authenticate_values`), the checks, the error codes
(`Rejection::code`), the answers (`Rejection::response`) and the
telemetry, and the adapter kit's request cases, read from
`vectors/adapter-cases/cases.json`, run against all three: every one of the
57 through axum and through actix-web (its middleware, and its extractor
alone), and through tonic (its layer, and its interceptor but the outage)
the 38 a gRPC client can send. The other 19 are about HTTP itself: 14 use
another method than `GET` (a gRPC call is a `POST` of a message), one a
query string, and four bytes that gRPC's ASCII metadata cannot carry (two
outside visible ASCII, a tab, trailing spaces; HTTP/2 forbids the last,
RFC 9113, Section 8.2.1). Binary `authorization-bin` metadata, which only
gRPC has, is tested on its own.

### The `Authorization` header: the rules every middleware follows

The npm package (`bearerToken`), the Go middleware (`BearerToken`) and the
Rust core (`crates/tower/src/bearer.rs`, which the Python package uses)
check the header in this order, with the same codes. What "the same rules"
means is a file: `vectors/adapter-cases/bearer-values.json`, 2,038 sets of
header lines (none, one, two and three lines; the limit minus one, at and
plus one; the scheme's case; spaces, tabs and repeated spaces; commas with
and without `Bearer`; empty values; NUL, DEL, CR, LF and non-ASCII bytes;
the short entries of the `bearer` fuzz target's corpus), each with the
token the Rust core finds or the code and status it refuses with, written
by `crates/tower/src/bearer_values.rs` and checked in CI. The Rust, npm
and Go tests and the Python package (through the binding) run the whole
file and assert its count. The adapter kit's cases hold each answer through
real servers, and the `bearer` fuzz target (Rust) and `FuzzBearerToken`
(Go) check the parsers against an independent reading of these rules:

1. No `Authorization` field is `ERR_BEARER_MISSING` (401, `Bearer`), and
   two field lines are `ERR_BEARER_MULTIPLE` (400, `invalid_request`):
   RFC 9110, Section 11.6.2, "Authorization = credentials" (one value, not
   a list), and Section 5.3, "a sender MUST NOT generate multiple field
   lines with the same name … unless that field's definition allows
   multiple field line values to be recombined as a comma-separated list".
2. A value longer than the verifier's token limit and 64 bytes for the
   scheme (16,448 bytes; Rust: `max_token_len` and 64) is
   `ERR_JWT_TOO_LARGE` (401, `invalid_token`) before anything else is read:
   RFC 9110, Section 5.4, "A server that receives a request header field
   line, field value, or set of fields larger than it wishes to process
   MUST respond with an appropriate 4xx (Client Error) status code", here
   the answer a token over the limit gets. A token the header holds that
   is longer than the token limit (16,384 bytes) is refused so too, before
   any key is looked up or fetched: a request cannot make a remote JWK Set
   fetch with a token no verifier reads, and during a key outage it gets
   401, not 503, in every language.
3. A byte other than visible ASCII, space and tab is `ERR_BEARER_MALFORMED`
   (400): RFC 9110, Section 5.5, `field-vchar = VCHAR / obs-text`, and no
   `b64token` holds obs-text.
4. A comma followed, after spaces and tabs, by the word `Bearer` (any case)
   and then whitespace, a comma or the end is a second credential,
   `ERR_BEARER_MULTIPLE` (400), whatever the first: RFC 9110, Section
   11.6.2 allows one `credentials`, Section 5.3 lets a recipient "combine
   multiple field lines … separated by a comma" (so `Basic x, Bearer y`
   and `Bearer a,Bearer b` are what two lines become through a proxy or a
   WSGI server), and RFC 6750, Section 3.1 gives `invalid_request` to a
   request that "uses more than one method for including an access token,
   or is otherwise malformed". `Bearer=` is not one: an auth-param of
   another scheme. The rule does not parse other schemes' quoted strings,
   so a comma and `Bearer` inside one is refused too (400, not 401): it
   fails closed.
5. Another scheme is `ERR_BEARER_MISSING` (401, `Bearer` without an error
   code): RFC 6750, Section 3.1, "If the request lacks any authentication
   information (e.g., the client … attempted using an unsupported
   authentication method), the resource server SHOULD NOT include an error
   code".
6. Anything but `Bearer`, one or more spaces and one `b64token` is
   `ERR_BEARER_MALFORMED` (400): RFC 6750, Section 2.1, `credentials =
   "Bearer" 1*SP b64token` and `b64token = 1*( ALPHA / DIGIT / "-" / "." /
   "_" / "~" / "+" / "/" ) *"="`; the scheme is case-insensitive (RFC 9110,
   Section 11.1).

Two edges of these rules depend on what the server hands over, not on the
rules:

- The limit applies to one value, after the lines are counted. Two lines
  of 9,000 bytes each are `ERR_BEARER_MULTIPLE` (400) where the server keeps
  lines apart (Rust's servers, Go's `net/http`, Node.js `headersDistinct`,
  ASGI) and `ERR_JWT_TOO_LARGE` (401) where it joins them into one value of
  18,000 bytes (WSGI servers, Django's ASGI handler, a Fetch `Headers`).
  Both refuse.
- The npm package counts the header limit in UTF-16 code units of the
  string the runtime hands over (`value.length`), Rust and Go in bytes. They are the same where the
  runtime decodes one header byte as one character, as Node.js and undici
  do (Latin-1), and the file's sets with bytes from 0x80 are marked
  `nonAscii` for that reason. A runtime that decodes header bytes as UTF-8
  can give an over-long value with non-ASCII bytes another error code
  (never an acceptance); the package cannot know which decoding happened.

What reaches the application is the server's choice: gunicorn, Werkzeug,
waitress and Django's ASGI handler join repeated `Authorization` lines
with a comma, which the rules refuse as two credentials; a server that
kept only one of two lines would hand the application `Bearer A` of
`Bearer A` and `Bearer B`, and nothing in the application can see that the
other line existed.

Every refusal carries `Cache-Control: no-store`, `Content-Type:
application/json; charset=utf-8` and the same JSON body, `{"error": …, "message": …}`,
with a fixed text per kind of refusal that never says why (RFC 6750,
Section 3.1, for the error names): `unauthorized` (401, no credential),
`invalid_request` (400), `invalid_token` (401), `insufficient_scope` (403),
`temporarily_unavailable` (503) and `server_error` (500, a server set up
wrong). gRPC answers both kinds of `ERR_BEARER_MULTIPLE` as it answers
every refused credential, `UNAUTHENTICATED` with the code in
`latticegate-error-code`.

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
configuration is the mistake; the same error codes in `onError` and
`on_reject`.

Deliberate differences:

| Behaviour | TypeScript | Rust: Tower and axum | Rust: actix-web | Rust: tonic | Why |
| --- | --- | --- | --- | --- | --- |
| Response bodies | the JSON body of the rules above | the same | the same | none: a gRPC status (trailers only) with a fixed message per kind of refusal that names no value from the request | a gRPC refusal is a status and metadata, and a trailers-only response has no body to carry one |
| How a refusal is answered | 400, 401, 403, 503 with `WWW-Authenticate` or `Retry-After` | the same | the same (the core's answer, copied into actix-web's response) | `UNAUTHENTICATED` for 400 and 401, `PERMISSION_DENIED` for 403, `UNAVAILABLE` (with `retry-after` metadata) for 503 | gRPC's status codes for the same cases; there is no challenge header in gRPC |
| The error code sent to the client | none | none | none | the metadata entry `latticegate-error-code` | RFC 6750 fixes what an HTTP client is told; a gRPC client has no challenge to tell the cases apart |
| Where the token is read | the `Authorization` header | the same | the same | the ASCII `authorization` metadata; `authorization-bin`, alone or next to an ASCII entry, is refused as malformed (`ERR_BEARER_MALFORMED`: a credential in a form the layer never reads, not a second one) | gRPC carries headers as metadata, and binary metadata is a second channel |
| A key set fetched over the network | `jwksUri` | `RemoteJwks` | `RemoteJwks` | `RemoteJwks` with `auth.grpc()`; the interceptor takes keys held in memory only | a tonic interceptor is synchronous and cannot wait for a fetch |
| Refusing before the body is read | the adapters that hook in before parsing (Fastify `onRequest`, Elysia `onRequest`, NestJS `auth.middleware`) | the layer runs before the service | the middleware; the `Auth` extractor alone runs among the handler's extractors | the layer and the interceptor run before the message is decoded | each framework's order of hooks |
| A broken configuration at request time | 500 with `{"error":"server_error"}` | the same (`MissingAuthLayer`, in the response extensions) | the same (`MissingAuthMiddleware`) | `interceptor()` refuses a remote key set at start-up | a tonic interceptor cannot wait for a fetch, so the mistake is refused before the first request |
| Typed, validated claims | a `claims` Standard Schema (zod, valibot, arktype) | your own `Deserialize` claims type | the same | the same | each language's way of describing data |
| A link to the error reference | `error.docs` | none | none | none | the reference documents the npm codes |
| Minimum runtime | Node.js 20 | Rust 1.85 | Rust 1.89 | Rust 1.85 | every actix-web release for an older compiler has open security advisories |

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
| A clock that goes back | a cached set whose fetch time is now in the future is not used and is fetched again; a cool-down in progress ends at most one cool-down after the step | the cached set is no longer trusted, and a cool-down in progress still holds | the TypeScript cache times entries with the wall clock (`Date.now`), the clock every runtime it supports has, and a wall clock is corrected in normal operation; Rust uses a monotonic clock, which only a `Timer` of your own can set back |
| A host that is suspended (a laptop, a paused virtual machine) | the time asleep counts: a set older than `maxAge` is fetched again before it is used | on platforms whose monotonic clock stops during suspend, such as Linux and macOS, the time asleep does not count: after waking, a cached set may be used for the rest of its lifetime (5 minutes by default), so a key withdrawn meanwhile is trusted until then; token expiry is not affected, it is checked against the wall clock | the price of a clock nobody can set back. If hosts are suspended and a withdrawn key must stop at once, use a short `cache_lifetime`, or pass `RemoteJwksBuilder::timer` a clock that counts suspended time |
| A refetch that fails while the cached set is still current | reported to `onError` | reported only for the requests it affects | the TypeScript middleware has one `onError` for everything |
| A fetched set whose keys fit none of the accepted algorithms | installed; each request then gets 500 | the previous set is kept | the TypeScript cache does not know which algorithms the verifier accepts; the configuration error says what to fix |
| Duplicate member names in the JWK Set document | parsed once with `JSON.parse` (the last value wins), and exactly what was parsed is used | the document is refused | JavaScript has no duplicate-detecting JSON parser in the platform |
| Proxies named in the environment (`HTTPS_PROXY`, `HTTP_PROXY`) | the runtime's `fetch` decides; pass `fetch` to choose | never read; a `JwksFetcher` of your own for a proxy | Go and Python read none either (`jwks.Options.Transport`, `fetch=` for a proxy): a key fetch goes where the configuration says |

## The token exchange: `latticegate/exchange` and the `exchange` feature

The same:

- The presets (`clerk`, `auth0`, `supabase`, `workos`, `firebase`,
  `cognito`, `entra`, `okta`, `keycloak`, `oidc`) are data, in one file:
  `crates/tower/src/exchange/presets.json`. The Rust crate embeds it; the npm
  package reads a copy that `scripts/build-exchange-presets.py` generates
  (with the `clerk()`, `auth0()`, ... factories and their option types), and
  CI fails when the copy is out of date (`--check`). Both read it with the
  same interpreter rules (options and their checks, templates, token-kind
  rules), so a preset added to the file works in both without new code. The
  option names, their checks and the messages are the same; a `baseUrl`
  option's path is read from the text as written in both, not from a parsed
  URL, which would resolve `..` and percent-encode in TypeScript only.
- The provider token is checked in the same order with the same codes:
  size, the compact form and canonical base64url, a strict JSON header and
  payload (no duplicate member names, 32 levels deep at most, no byte order
  mark), `alg` from the preset's list (never `none` or HMAC), `crit`, `b64`,
  `typ`, `kid`, `iss`, the key from the provider's set only (one refetch per
  cool-down for an unknown `kid`), the signature, `exp`, `nbf`, `iat`, the
  audience rule, `sub`, the restricting claims (`cnf`,
  `authorization_details`, ID-token claims), `act`, the preset's kind rules,
  the requested audience and scope, the hooks. The provider's key set is
  validated alike (RSA 2048 to 8192 bits and exponent 65537, P-256 points on
  the curve, Ed25519 keys neither of small order nor non-canonical, private
  material refusing the whole set, two usable keys with one `kid` refused).
- Minted tokens: the same claims (`sub`, `act.sub`, `scope`,
  `latticegate_upstream`, mapped claims; `typ` `at+jwt`), a lifetime capped
  by the provider token's `exp`, and the same `onExchange` identifier of the
  provider's token (`jti:`, `sid:` or `signed:` and a SHA-256) whenever its
  `iat`, if the identifier uses it, is an integer of magnitude at most
  2^53 - 1 (every real token; shared cases check the boundaries and other
  spellings such as `1767225600.0` and `-0`), so a replay store can be
  shared between the two. For another `iat` (a fraction, a larger integer)
  the identifiers may differ.
- The token endpoint: the same parameters and checks, the same status,
  `error`, generic `error_description` and headers (`Cache-Control:
  no-store`, `Pragma: no-cache`, `Retry-After` on 503, `Allow: POST` on 405)
  for every request.
- Evidence: the cases of `test/exchange*.test.ts` that are a request and an
  answer live in one file, `crates/tower/tests/exchange-cases/cases.json`
  (its provider tokens stored in parts, header and payload JSON texts and
  signature, which both loaders put back alike, so that secret scanners do
  not read them as leaked credentials),
  run by both test suites, and a differential test
  (`crates/tower/tests/exchange_differential.rs`, CI job `js / exchange
  parity`) sends every case and seeded mutations of it (about 6,000
  requests) to both implementations and requires equal answers.

Deliberate differences:

| Behaviour | TypeScript | Rust | Why |
| --- | --- | --- | --- |
| Making a provider description | `clerk({ frontendApi, authorizedParties })` | `Upstream::preset("clerk").option("frontendApi", ..).option(..).build()?` | the factories are generated per preset in TypeScript; in Rust a preset added to the data needs no new function |
| `scopes` and `mapClaims` functions | may return a promise | `scopes_with` and `map_claims` are synchronous closures; `on_exchange` is async | they are functions of the claims; the replay check of `on_exchange` is the hook that needs I/O |
| What the hooks get wrong | a `toJSON`, a Proxy, a `BigInt`, a value of another type: checked after a JSON copy | the types (`Vec<String>`, `Map<String, Value>`) rule these out | each language's way to the same rule |
| The HTTP handler | `handler(request)` (Fetch) and `nodeHandler(req, res)` | `TokenExchange::handle` and `TokenEndpoint`, a Tower service (axum `route_service`, hyper) | each language's servers |
| `ready()` (the key works, Ed25519 is available) | a promise to await at start-up | none: the key is a `SigningKey` and Ed25519 is always there; `preload()` fetches the provider's keys | there is nothing left to check after `build()` |
| `onError` | `(error, request)`, also for start-up failures and refetches that fail while the cached set is in use | `on_error(error, request head)` for refusals only | as for `RemoteJwks`: the Rust cache reports failures to the requests they affect |
| A string with an unpaired surrogate escape (`"\ud800"`) in the provider token | accepted by `JSON.parse` | refused (`ERR_JWT_MALFORMED`) | a Rust string cannot hold it; refusing fails closed |
| A host outside ASCII in a preset's URL options | converted to its `xn--` form by the URL parser | refused at `build()`: write the `xn--` form | the crate has no IDNA tables |
| `ExchangeEvent.expiresAt` of a provider token with a fractional `exp` | the number as given | whole seconds, rounded down | Rust has no floating point in its public types; the token is refused from that second anyway |
| Numbers in the provider token | read as doubles by `JSON.parse` (beyond about 1.8e308: `Infinity`) | read as exact decimal text, with no floating point; a number of 10^308 or more counts as not finite (a time claim: `ERR_JWT_INVALID_CLAIM`; for the hooks and the kind rules: `null`) | Rust does no floating-point arithmetic on untrusted input; between 1e308 and 1.8e308 Rust is the stricter |
| A time claim (`exp`, `nbf`, `iat`; Firebase's `auth_time`) with a fraction | compared as the double it rounds to | accepted when it has at most six decimal places and is below 2^32 seconds (where the double cannot round to another second), refused (`ERR_JWT_INVALID_CLAIM`) otherwise, `1e-400` included | without floating point Rust cannot reproduce the rounding, so it refuses where the two could disagree; issuers send whole seconds |
| Integers above 2^53 in time claims | rounded to a double | exact | the same outcome either way (the far past or future); `ExchangeEvent.expiresAt` may differ by the rounding |
| Numbers in a preset's kind rules (`equals`, `in`, ...) | JavaScript's `===` on doubles | exact decimal comparison (`-0` equals `0`) | the same for every number of at most 15 significant digits; no preset compares numbers today |
| A clock that goes back, a refetch that fails while the set is current | as `createRemoteJwkSet` | as `RemoteJwks` (see above) | the provider's keys are cached by each language's remote key set |

## Telemetry: the `telemetry` option and the `telemetry` feature

The same: the instruments, spans, attribute keys and values of the
[telemetry reference](telemetry.md), from one list
([telemetry.json](telemetry.json)) that both test suites compare with what
they record; the algorithm of a refused token read from its header the same
way (either base64 alphabet, padding as `atob` accepts it, UTF-8 JSON without
a byte order mark, at most 4,096 characters) and mapped to the same closed
set; the same error codes (`ERR_*`), the Rust errors mapped to the npm
package's codes as its WebAssembly binding maps them; a span per verification
and per fetch, of kind internal, with an error status and no message unless
accepted or fetched; nothing an exporter, meter, recorder or subscriber
throws or panics with changes an answer; the token exchange records nothing
in either (ADR 0011).

Deliberate differences:

| Behaviour | TypeScript | Rust | Why |
| --- | --- | --- | --- |
| Turning it on | `telemetry: { meter, tracer }` on each authenticator and remote key set; `jwksUri` passes it on | the `telemetry` feature: every `AuthLayer` and `RemoteJwks` records | OpenTelemetry in JavaScript hands out instruments per `Meter`; the Rust facades are global, installed once by the application |
| Dependencies | none: structural types of the six methods used | `metrics` and `tracing`, optional | an npm package cannot have an optional dependency without making it a peer; a Cargo feature can |
| Units | UCUM: `{verification}`, `{fetch}`, `s` | the `metrics` facade's `Unit::Count` and `Unit::Seconds` | the facade has no annotation units; exporters translate both |
| Histogram buckets | advised to the SDK (100 µs to 5 s) | configured in the exporter (`telemetry::DURATION_BUCKETS_MICROS`) | the `metrics` facade does not carry advice |
| Outcome `error` (an answer of 500) | recorded for a broken configuration | never: a layer that would answer 500 does not build | the TypeScript authenticator evaluates its policy profile at run time |
| An invalid key in a token's verification (`ERR_JWK_INVALID`) | outcome `error` (answered 500) | outcome `refused` (answered 401) | each records the answer its middleware gives |
| The migration verifier | none | `telemetry::verify(&verifier, token)` records it, classical tokens as accepted and classical | the npm package verifies ML-DSA only |
| The `alg` of a header that only one JSON parser accepts (nesting deeper than 128 levels, an unpaired surrogate escape) | read | `other` | `serde_json` refuses what `JSON.parse` accepts there; the label of a malformed token is all that differs |
| Exceptions in telemetry | caught | panics caught, unless the binary aborts on panic | each language's failure mechanism |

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
| The adapter kit: the requests every adapter must answer correctly | `createAdapterFixture`, `adapterCases` and `checkAdapter`, for an adapter of any framework | the same cases, read from `vectors/adapter-cases/cases.json` by the axum, actix-web and tonic adapters' tests; no runner is published | the Rust adapters live in this repository; a public runner can follow when someone writes one outside it |

## Calling an API: `latticegate/client`

TypeScript only. `createAuthFetch` (attach the token to listed origins,
follow redirects only to them, refresh it once for every refused request) and
`readAuthFailure` have no Rust counterpart: the Rust crates verify and issue
tokens, and a Rust service that calls another sets the header on its own
HTTP client ([ADR 0010](decisions/0010-a-client-fetch-in-the-npm-package.md)).
It reads the answers both middlewares give alike: a 401 with
`WWW-Authenticate: Bearer error="invalid_token"` is what `AuthLayer` and
`requireAuth` send for a token that fails verification, so the client
refreshes against either.

## Pre-hash signatures: Rust only

HashML-DSA and HashSLH-DSA (a signature over a digest the caller computed:
`sign_prehashed`, `verify_prehashed`) exist in Rust only, in `latticegate`,
`latticegate-mldsa` and `latticegate-slhdsa`. The npm package's `mldsa`
signs and verifies pure ML-DSA only, and neither the command-line tool, the
Go module nor the Python package offers a pre-hash form: tokens are pure
ML-DSA (RFC 9964), and FIPS 204 and FIPS 205 prefer the pure forms. In
Rust, a pre-hash function weaker than the parameter set is refused when
signing and when verifying (`Error::WeakPreHash`; FIPS 204, Section 5.4,
FIPS 205, Section 10.2), and only the `hazmat` feature of the primitives
offers functions that skip that check, for test vectors.

## SLH-DSA: the `slh-dsa` feature

Rust and the command line only. With the `slh-dsa` feature, `latticegate`
signs and verifies with the six SLH-DSA SHAKE parameter sets (FIPS 205) and
reads and writes their keys as RFC 9909 specifies; `latticegate-cli` offers
them for `keygen`, `sign` and `verify`, and its released binaries include
them. The npm package and its WebAssembly module do not
([ADR 0012](decisions/0012-slh-dsa.md), section 6):

- SLH-DSA has no JOSE identifier, so nothing in the package that signs or
  verifies tokens could use it, and `latticegate-jose` refuses it too
  (`tests/jwk.rs` and `tests/verifier.rs` pin the refusal of the draft's
  names).
- The module would grow by the SLH-DSA code for that unused purpose.
- The signing time of the "s" sets in WebAssembly (half a second to a second
  natively, on the page's or worker's thread) has not been measured.

This changes when a JavaScript use that tokens do not cover is asked for
(signing files in Node.js, for example), with the module size and the
WebAssembly signing time measured and stated, or when SLH-DSA gets a JOSE
identifier. Until then, an SLH-DSA name passed to the npm package (for
example `"SLH-DSA-SHAKE-128s"` to `mldsa.generate`) is refused with
`ERR_ALGORITHM_NOT_ENABLED`, as the hybrid KEMs are.

## The AWS-LC backend: the `aws-lc` feature

Rust only. With the `aws-lc` feature of `latticegate` (and of
`latticegate-jose`, `latticegate-tower`, `latticegate-actix` and
`latticegate-cli`, which pass it on), ML-DSA and ML-KEM run in AWS-LC
through `aws-lc-rs` ([ADR 0016](decisions/0016-a-second-backend-aws-lc.md)).
Tokens do not change: an issuer on either backend signs pure ML-DSA with the
empty context, as RFC 9964 requires, and its tokens verify on the other
backend, in the npm package and in the Go module, in every direction
(`crates/jose/tests/backend.rs`; `LATTICEGATE_INTEROP_BACKEND=aws-lc
scripts/interop.sh` runs the token step with latticegate-jose on AWS-LC,
and the harness's `backend` step compares the two backends with the
independent implementations). Keys do not change either: the private JWK is
the seed under both backends. What differs is the Rust API under
`aws-lc`: the `*_with_rng` signing functions return `Error::Configuration`,
since AWS-LC draws the signing randomness itself, and `latticegate` refuses
contexts, HashML-DSA, external μ, ML-KEM seeds, SLH-DSA and the hybrids
(the table is in ADR 0016). Expanded ML-KEM private keys import under both
backends with the same outcome for the same bytes: the checks of
`latticegate-mlkem` (FIPS 203 Section 7.3, and that the secret part belongs
to the public part) run in this project's code before AWS-LC receives the
key ([ADR 0021](decisions/0021-expanded-ml-kem-key-import-check.md)). The npm package has no such backend: its
WebAssembly module is always the first-party code, and its runtime path
(ADR 0014) is a different mechanism. Nor has the Go module: it is always
Go's `crypto/mldsa`.
