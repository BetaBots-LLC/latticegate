---
title: Error reference
status: living document
date: 2026-12-06
---

# Error reference

Every function of the `latticegate` npm package rejects with a
`LatticegateError` that has a stable `code` and a coarse `kind`. This page
explains every code: what it means, the most likely cause, and what to
change. The Rust crates and the command-line tool report the same
conditions; the [table at the end](#rust-and-cli-equivalents) maps each code
to its Rust error variant and CLI exit status.

latticegate is experimental and unaudited. See
[compliance.md](compliance.md) for what the project claims.

## How to handle an error

In an HTTP API, the middleware (`requireAuth` from `latticegate/hono`,
`/express`, `/fastify` or `/tanstack-start`, `createAuthenticator` from
`latticegate/auth`, or `AuthLayer` in the Rust crate `latticegate-tower`)
answers refused requests itself and gives you the error in `onError`:

```ts no-run
requireAuth({ issuer, audience: "orders-api", jwksUri, onError: (error) => log.warn(error.code, error.kind) });
```

Code that calls `jwt.verify` or `mldsa.verify` itself catches the error:

```ts no-run
import { LatticegateError } from "latticegate";

try {
  await jwt.verify(token, publicKeys, { algorithms: ["ML-DSA-65"], issuer, audience: "orders-api" });
} catch (error) {
  if (!(error instanceof LatticegateError)) throw error;
  // Branch on error.code or error.kind. Never on error.message: messages improve between releases.
}
```

- **Match on `code`**, or on `kind` for coarse handling. Codes are stable
  API; new codes may be added in minor releases, so keep a default branch.
- **`error.docs` links here.** Every `LatticegateError` has a `docs`
  property: the URL of its code's section on this page
  (`https://latticegate.dev/docs/reference/errors#err_jwt_expired`),
  built from the code. Log it next to the code, or follow it from a stack
  trace. The message and `toString()` do not include it.
- **`latticegate/exchange` reuses the token codes.** A provider's token
  that fails a check gets the same `ERR_JWT_*` code `jwt.verify` would give
  (an HS256 token is `ERR_JWT_ALGORITHM_NOT_ALLOWED`, a Clerk token from
  another origin `ERR_JWT_AUDIENCE_MISMATCH`), and a provider's key set that
  cannot be fetched or used gets `ERR_JWKS_UNAVAILABLE` or `ERR_JWKS_INVALID`
  (a Supabase project still on the shared HS256 secret publishes no key at
  all). Its own refusals are the `ERR_EXCHANGE_*` codes. Its token endpoint
  answers each with an RFC 6749 error code; the table is in the
  [package README](../packages/latticegate/README.md#latticegateexchange-exchange-provider-tokens-for-post-quantum-tokens).
- **Only two codes mean possible forgery or tampering**:
  [`ERR_JWT_SIGNATURE_INVALID`](#err_jwt_signature_invalid) (a token) and
  [`ERR_SIGNATURE_INVALID`](#err_signature_invalid) (a message). Both have
  kind `signature`. Every other code means a configuration, input or policy
  problem, not an attack in progress.
- **Messages say what to change** and are safe to log: strings copied from a
  token are truncated to 64 characters and stripped of control characters,
  and no message contains key material. For a rejected token (kinds
  `malformed`, `policy`, `signature`) answer 401; `latticegate/auth` and its
  framework adapters send only a generic body and pass the code to `onError`
  for your log, which is the safer default, as a code tells a prober which
  check failed. For every other kind the problem is on your side, so log the
  message and answer with a generic 500 (see the recipe
  [Handle errors and map them to HTTP responses](recipes/handle-errors.md)).
- **Kinds** group the codes:

| Kind | Meaning | Typical HTTP status for a request that carried the token |
| --- | --- | --- |
| `argument` | A value passed in has the wrong type, length or name. A bug in the calling code. | 500 (your bug), or 400 if the value came from the client |
| `configuration` | Verifier or policy options are missing, unknown or contradictory, or a signer in a key-management service refused or answered what it should not. A bug in the calling code or its configuration. | 500 |
| `key` | A key could not be imported. | 500 if it is your key; 400 if a client sent it |
| `malformed` | The token is not well formed. Nothing was verified. | 401 |
| `policy` | A well-formed token was rejected by your options: algorithm, issuer, key, type, time, audience, claims schema; or a valid token lacks a required scope; or a token exchange asks for an audience, a scope or a subject your exchange's policy does not allow; or a session ended before an operation on it. | 401; 403 for `ERR_INSUFFICIENT_SCOPE` only; at the token endpoint of `latticegate/exchange`, 400 with `invalid_request`, `invalid_target` or `invalid_scope`; for `ERR_SESSION_GONE`, 401 with the clearing cookie |
| `signature` | The signature does not verify: possible forgery or tampering. | 401 |
| `request` | An HTTP request does not carry exactly one well-formed bearer token, or is not a valid RFC 8693 token-exchange request. Nothing was verified. | 401 without an error code (no token, another scheme); 400 `invalid_request` (a malformed `Authorization` header, more than one); at the token endpoint of `latticegate/exchange`, 400 `invalid_request` or `unsupported_grant_type`, or 405 |
| `unavailable` | The issuer's JWK Set could not be fetched or used (nothing about the token was decided), or a signer in a key-management service did not sign (no token was issued). | 503, with `Retry-After` |
| `client` | `latticegate/client` could not complete a call to an API: `getToken` or `refresh` failed, a request body could not be sent again, or a redirect was refused. Raised in the calling code, never by a server. | None: the calling code decides (sign in again, retry, report) |
| `random` | The runtime's random source failed. Nothing was generated. | 500 |
| `runtime` | The WebAssembly module could not be loaded. | 500 |
| `internal` | A bug in latticegate, or a hardware fault. | 500 |

## Kind `argument`

### ERR_INVALID_ARGUMENT

Raised by: any function.

**What it means:** a value passed in has the wrong type or form, or an
option name is not one the function supports (for every function except
`jwt.verify`, which reports unknown options as
[`ERR_CONFIGURATION`](#err_configuration)). The message names the argument.

**Most likely cause:** an option copied from another JWT library
(`expiresIn: "1h"`, `{ algorithm: ... }` on `jwt.sign`); a time in
milliseconds (`exp: Date.now()`); the whole `Authorization` header passed to
`jwt.verify` (`"Bearer eyJ..."`); a key or signature passed as base64 text
where bytes are expected; a `BigInt` or a cycle in the claims; a date that
is not `YYYY-MM-DD`. From the auth kit: `issuer.sign` without a `sub` (a
non-empty string), with a `scope` that is not scope names separated by
single spaces (RFC 6749, Section 3.3), or with `iss`, `aud`, `exp`, `iat`,
`nbf` or `jti` in the claims, which the issuer sets itself, even to the
same value (use `expiresIn` for the lifetime; another issuer for another
API), or with claims too large for a token (16,384 bytes) or, with a
`signer`, for its `maxMessageLength` (4,096 bytes of signing input for AWS
KMS; nothing is sent to the signer); claims that are not a plain object (a class instance, an array;
`issuer.sign` and `tokenFor` sign one JSON copy of an object literal), or
that carry `latticegate_test_token`, which only the test issuer sets; a
`latticegate/testing` token with two failure options; a session `update`,
`rotate` or `destroy` given something that is not a session object (a
session that has ended is [`ERR_SESSION_GONE`](#err_session_gone)).

**What to change:** read the message, which names the argument and the
expected form. Times are whole seconds since 1970; durations are seconds.
Pass only the token after `Bearer `. Decode base64 to a `Uint8Array` before
passing keys or signatures.

```ts no-run
const token = header.slice("Bearer ".length);                    // not the whole header value
await jwt.sign(claims, privateKey, { expiresIn: 3600 });         // seconds, not "1h"
```

### ERR_INVALID_LENGTH

Raised by: `mldsa.*`, `mlkem.*`, `jwk.fromKeyPair`, `jwk.fromPublicKey`.

**What it means:** raw key, signature-key or ciphertext bytes have the wrong
length for the algorithm named.

**Most likely cause:** an *expanded* private key exported by another library
(2,560, 4,032 or 4,896 bytes for ML-DSA-44/65/87; the message says so)
where latticegate takes the 32-byte seed; a key of another parameter set
(an ML-DSA-44 public key used with `"ML-DSA-65"`); bytes that were base64
text encoded once more.

**What to change:** pass the seed (32 bytes for ML-DSA, 64 for ML-KEM): the
RFC 9964 `priv` member, WebCrypto's `raw-seed` export, or what
`generateKeyPair` returned. Name the algorithm the key was made for. Sizes
are in `mldsa.sizes` and `mlkem.sizes`.

```ts no-run
mldsa.sizes["ML-DSA-65"]; // { publicKey: 1952, privateKey: 32, signature: 3309 }
```

### ERR_UNKNOWN_ALGORITHM

Raised by: any function that takes an algorithm name; `jwt.verify` for a
name in `algorithms`; `policy.check`.

**What it means:** the algorithm name is not one latticegate knows, or it is
`"none"` or an HMAC name (`HS256`), which are never accepted.

**Most likely cause:** a near miss (`"mldsa65"`, `"ML-DSA65"`,
`"Dilithium3"`); names are exact and case-sensitive. The message suggests
the closest registered name where one is close (`"mldsa65"` and
`"ML DSA 65"` get `did you mean "ML-DSA-65"?`, `"RS257"` gets `"RS256"`;
`HS256`, `ES256K`, `Dilithium3` and a name as close to two algorithms, such
as `"ML-DSA-64"`, get none), in Rust, the CLI and `policy.check` alike.
For `policy.check`: a name outside the registry (`EdDSA`, `HS256`,
`Kyber768`; see [profiles.md](profiles.md#writing-a-custom-profile) for the
names it holds).

**What to change:** use the exact names `"ML-DSA-44"`, `"ML-DSA-65"`,
`"ML-DSA-87"`, `"ML-KEM-512"`, `"ML-KEM-768"`, `"ML-KEM-1024"`.

```ts no-run
await mldsa.generateKeyPair("ML-DSA-65"); // not "mldsa65"
```

### ERR_WRONG_ALGORITHM_KIND

Raised by: `mldsa.*`, `mlkem.*`.

**What it means:** an ML-KEM name was given to an `mldsa` function, or an
ML-DSA name to an `mlkem` function.

**Most likely cause:** a copied call with the algorithm changed but not the
namespace.

**What to change:** signatures are `mldsa.*` with `"ML-DSA-*"`; key
establishment is `mlkem.*` with `"ML-KEM-*"`.

### ERR_ALGORITHM_NOT_ENABLED

Raised by: `jwt.verify` (a classical name in `algorithms`), `jwk.generate`,
`mlkem.*` (a hybrid name).

**What it means:** the algorithm exists, but this build of the npm package
does not include it. The npm package signs and verifies ML-DSA only and
offers no classical algorithms (`ES256`, `RS256`, `EdDSA` and the others),
no hybrid KEMs (`X-Wing`, `X25519MLKEM768`) and no SLH-DSA
(`SLH-DSA-SHAKE-128s` and the other FIPS 205 sets, which the Rust crate and
the command line offer for detached signatures; see
[parity](parity.md#slh-dsa-the-slh-dsa-feature)). The one exception is
`latticegate/exchange`, which verifies an identity provider's classical token
once, with WebCrypto, to exchange it for an ML-DSA token; `jwt.verify` never
accepts one.

**Most likely cause:** trying to verify existing classical tokens with the
npm package during a migration.

**What to change:** to accept classical and post-quantum tokens side by side,
use the Rust migration verifier (`latticegate-jose` with the `classical`
feature); see the recipe
[Verify during a migration](recipes/migration-verify.md), which also says
what the npm package does instead. If the classical tokens come from an
identity provider you keep, exchange them at your edge
([Exchange a Clerk session token](recipes/exchange-clerk-token.md) and its
siblings). For TLS, enable `X25519MLKEM768` in your server or load balancer;
it is not an application-level API.

### ERR_CONTEXT_TOO_LONG

Raised by: `mldsa.sign`, `mldsa.verify`.

**What it means:** the `context` option is longer than 255 bytes after
UTF-8 encoding (FIPS 204, Section 5.2).

**Most likely cause:** passing the message, or a per-message value, as the
context.

**What to change:** use a short, fixed string that names your application
and purpose, such as `"my-app/webhook/v1"`, and put per-message data in the
message.

```ts no-run
await mldsa.sign("ML-DSA-65", privateKey, body, { context: "my-app/webhook/v1" });
```

### ERR_UNKNOWN_PROFILE

Raised by: `policy.check`, `policy.tokenBudget`, `policy.describe`.

**What it means:** the profile name is not a built-in profile.

**Most likely cause:** a misspelling (`"pqweb"`, `"nist"`).

**What to change:** use one of `policy.profiles`: `"cnsa2-strict"`,
`"cnsa2-transitional"`, `"nist-default"`, `"eu-hybrid"`, `"pq-web"`,
`"compat"`; or pass `{ toml: "..." }` for a custom profile. See
[Choose a policy profile](recipes/policy-profiles.md).

### ERR_TOKEN_BUDGET

Raised by: `policy.tokenBudget`.

**What it means:** the size calculation cannot be done for the description
given: an `rsaModulusBits` outside the range the profile accepts (2,048 or
the profile's minimum, up to 16,384), sizes so large that they overflow, or
a profile that accepts no JOSE signature algorithm on the date asked.

**Most likely cause:** a placeholder or unit mistake in `payloadBytes`,
`otherHeaderBytes` or `rsaModulusBits`.

**What to change:** pass realistic sizes in bytes and bits, or pass `claims`
and let the package measure them.

## Kind `configuration`

### ERR_CONFIGURATION

Raised by: `jwt.verify`; and, at start-up, the factories of the auth kit
(`requireAuth` and `createAuthenticator`, `createRemoteJwkSet`,
`createIssuer`, `createSessionManager`, `createTestIssuer`) and the
middleware's `ready()`.

**What it means:** the options are missing, unknown or contradict each
other, so nothing could be checked or issued as asked. This is a bug in the
calling code or its configuration, never a problem with a token. The
factories throw it when they are called, including for `algorithms` that
the static `keys` can never satisfy. What takes a moment to find out (a
policy profile to load, static keys checked against it) is passed to
`onError` (with `request` undefined) right after the middleware is created
and makes `ready()` reject; `await auth.ready()` at start-up, or every
request is answered with 500. Keys fetched from `jwksUri` that fit none of
the accepted algorithms are found only when they arrive, and then too each
request gets 500.

**Most likely cause:** one of: `algorithms`, `issuer` or `audience` (or
`anyAudience: true`) is missing; both `audience` and `anyAudience` are set;
an option from another JWT library (`subject`, `maxTokenAge`,
`requiredClaims`, `ignoreExpiration`) or a misspelt one (`clockTolerence`;
the message names the closest correct one); `clockTolerance` in milliseconds
(it is seconds, at most 600); none of the keys passed is for an algorithm in
`algorithms`; two keys share a `kid`. For the kit: `ISSUER_PRIVATE_JWK` or
`SESSION_SECRET` not set or too short (the message gives the command that
makes one); `createIssuer` without `audience` (an issuer is made for one
API, or one list of APIs); a `jwksUri` over plain http to a host other than
exactly `localhost`, `127.0.0.0/8` or `[::1]`; a private JWK in `keys`,
`previousKeys` or `nextKeys`; a classical algorithm in `algorithms`; a
`claims` schema that is not a Standard Schema, or whose output changes or
adds a claim the token decides (`sub`, `exp`, ...: see
[`ERR_JWT_CLAIMS_REJECTED`](#err_jwt_claims_rejected)); `auth.from(req)`
(Express, Fastify) for a request the middleware did not let through;
`createTestIssuer` (`latticegate/testing`) outside a test run (`NODE_ENV`
is not exactly `test` and no test runner's variable is set, or the
environment cannot be read: set `NODE_ENV=test` for the test run, or pass
`dangerouslyAllowOutsideTests: true` only for an end-to-end test of a
production build), or its `fetch` asked for a URL other than its `jwksUri`;
a `claims` schema that throws (also from a getter of its result) or has not
answered within 5 seconds. From `createAwsKmsSigner` (`latticegate-aws-kms`):
a key that is not an ML-DSA signing key, an answer for another key than the
key ARN or key ID in `kmsKeyId` names, or a public key without the
`expectedThumbprint`: the client reaches another service, account or Region
than intended (`AWS_ENDPOINT_URL_KMS`, the shared config's `endpoint_url`).

Also raised by any `mldsa`, `mlkem`, `jwk` or `jwt` call, and `info()`, when
`LATTICEGATE_CRYPTO` is not `auto`, `wasm` or `runtime`; by `init({ crypto })`
after the first operation ran with another setting; and when the variable
(or `init({ crypto: "runtime" })`) forces the runtime's own ML-DSA and
ML-KEM and the runtime cannot make the call: a parameter set it does not
have or that failed its known-answer self-test (the reason is also in
`info().primitives`), a context string it cannot pass, a private JWK whose
`priv` the package cannot cut out of its text (written with escapes, or
occurring twice), or a call it threw on (that call only; retry it)
([ADR 0014](decisions/0014-runtime-cryptography-in-javascript.md)). Unset
the variable or set it to `auto` to let the WebAssembly build make those
calls, and call `init({ crypto })` first.

**What to change:** what the message names. Pass `algorithms`, `issuer` and
`audience` (or `jwksUri`) from your own configuration. Check anything else
(`sub`, roles, token age) in your code after verification. Treat this error
as a 500, never a 401.

```ts no-run
const { claims } = await jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer, audience: "orders-api" });
if (claims.sub !== expectedUser) throw new Error("wrong subject");   // instead of { subject }
```

### ERR_SIGNER_REFUSED

Raised by: `issuer.sign` of an issuer created with a `signer`
(`createIssuer`, [ADR 0019](decisions/0019-remote-signers.md)), and
`createAwsKmsSigner` (`latticegate-aws-kms`).

**What it means:** the key-management service refused to sign, or to give
the key's public key, and trying again will not change that. No token was
issued. The message names the service's error code (for AWS KMS,
`DisabledException`, `KMSInvalidStateException`, `NotFoundException`,
`AccessDeniedException`, ...) and what it means, never the key's ARN or the
message that was to be signed.

**Most likely cause:** the key was disabled or scheduled for deletion (a
rotation finished too early, or by mistake); the key identifier or the
client's Region names no key; the service's role may not use the key
(`kms:Sign`, `kms:GetPublicKey`), or a key policy matches on
`kms:RequestAlias` while the signer signs by key ARN; the service refused
the credentials (`UnrecognizedClientException`, `InvalidSignatureException`).

**What to change:** what the message names: enable the key or cancel its
deletion, or switch the issuer to the next key
([rotation](recipes/sign-with-aws-kms.md#rotation)); fix the key identifier
or the Region; allow the role `kms:GetPublicKey` and `kms:Sign` on the key's
ARN. Answer the request with 500, and alert: every token fails until the
configuration is fixed.

### ERR_SIGNER_SIGNATURE_INVALID

Raised by: `issuer.sign` of an issuer created with a `signer`.

**What it means:** what the signer returned is not a signature, by the
public key it stated when the issuer was created, of the bytes it was
given: a signature that does not verify, one of the wrong length, one by
another key, an answer that names another key or another signing algorithm,
or no bytes at all. The issuer verifies every signature before it returns a
token, so no token was issued. This is not a forged token (nothing was
received); it is the issuer refusing its own signer's answer.

**Most likely cause:** the signer was made for one key and signs with
another: a wrong key identifier or Region, a public key passed by hand that
is not the key's, an alias pointed at another key behind a custom signer, an
endpoint that is not the service. Rarely, a faulty or tampered-with signing
path.

**What to change:** check the key identifier, the Region and the endpoint
the signer was made with, and restart the issuer after changing its key
(publishing the new key first: [rotation](recipes/sign-with-aws-kms.md#rotation)).
If they are right, stop issuing and find out what answered: a signing
service that signs with a key you do not publish is an incident.

### ERR_COOKIE_TOO_LARGE

Raised by: `latticegate/session`, when a session manager is created.

**What it means:** the largest `Set-Cookie` header the session manager can
send would be larger than the 4,096 bytes per cookie that browsers must
store (RFC 6265, Section 6.1). A larger cookie may be dropped by the browser
without any error, so the manager refuses the configuration up front rather
than on the first sign-in.

**Most likely cause:** a very long cookie name. The cookie itself only
carries an opaque session reference; the token stays in the server-side
session.

**What to change:** choose a short cookie name. Never move the token into
the cookie to save a lookup; see
[Keep the token on the server](recipes/server-side-session.md).

### ERR_PROFILE_INVALID

Raised by: `policy.*` with `{ toml: "..." }`.

**What it means:** a custom profile file failed validation. The message
names the rule and, for TOML syntax errors, the line and column.

**Most likely cause:** `schema` missing or not `1`; an unknown key; the name
of a built-in profile; an algorithm name not in the registry; a
quantum-vulnerable algorithm in an `allowed` list instead of a transitional
group with dates; a rule without a `basis`.

**What to change:** start from a built-in profile file and change it; every
rule is listed in [Writing a custom profile](profiles.md#writing-a-custom-profile).

## Kind `key`

### ERR_INVALID_PUBLIC_KEY

Raised by: `mlkem.encapsulate`.

**What it means:** the ML-KEM public (encapsulation) key failed the modulus
check of FIPS 203, Section 7.2. It is not a valid key for that parameter
set.

**Most likely cause:** a corrupted or deliberately malformed key from the
other party, or bytes in another encoding (PEM, SubjectPublicKeyInfo DER,
base64) where the raw key is expected.

**What to change:** do not retry with the same key; ask the other party for
its key again, and pass the raw encapsulation key bytes. (ML-DSA public keys
are only checked for length, reported as
[`ERR_INVALID_LENGTH`](#err_invalid_length).)

### ERR_INVALID_PRIVATE_KEY

Raised by: `jwk.fromKeyPair`.

**What it means:** the private key is inconsistent: the `publicKey` passed
with it is not the public key derived from the seed.

**Most likely cause:** a public key and a seed from two different
`generateKeyPair` calls, or from two different parameter sets.

**What to change:** pass the pair one `mldsa.generateKeyPair` call returned,
or leave `publicKey` out and let it be derived.

### ERR_UNEXPECTED_ALGORITHM

Raised by: no function of npm package version 0.2.0.

**What it means:** a key was imported for one algorithm but belongs to
another (an ML-DSA-44 key where ML-DSA-87 is configured). The key was not
loaded. The code is reserved in the npm package for key imports that name
an expected algorithm (such as PKCS#8), which version 0.2.0 does not offer;
the Rust crate `latticegate` raises it as `Error::UnexpectedAlgorithm`.

**Most likely cause:** loading the key file of another parameter set.

**What to change:** load the key made for the configured algorithm. If
several algorithms are acceptable (Rust), import with the `*_any_algorithm`
function and check `key.algorithm()` against your own allow-list.

### ERR_JWK_INVALID

Raised by: `jwk.*`, `jwt.sign`, `jwt.verify`.

**What it means:** a JWK or JWK Set was rejected by the checks of RFC 9964:
not a JSON object; `kty` not `"AKP"`; `alg` missing or not an ML-DSA name;
`pub` of the wrong length; `priv` not the 32-byte seed; `pub` not matching
`priv` (Section 7.4); members of another key type; `use` or `key_ops` that
forbid the operation; a JWK Set with no usable ML-DSA key.

**Most likely cause:** a private JWK passed where a public one belongs
(`jwt.verify`, `jwk.keySet`, `jwk.toPublicKey`) or a public JWK passed to
`jwt.sign`; a classical JWK (`"kty": "EC"` or `"RSA"`); a JWK edited by hand.

**What to change:** sign with the private JWK from `jwk.generate()`; give
verifiers and JWK Sets only `await jwk.toPublic(privateKey)`.

```ts no-run
const publicKey = await jwk.toPublic(privateKey);                 // verifiers get this, never privateKey
const jwks = await jwk.keySet([publicKey]);
```

## Kind `malformed`

Nothing was verified when one of these is raised. The token is rejected.

### ERR_JWT_TOO_LARGE

Raised by: `jwt.verify`, and the middleware of every language (the
adapters, `latticegate-tower` and actix-web, Go, Python) for an
`Authorization` value over 16,448 characters, refused before it is read
(answered 401 `invalid_token`; in Rust, a verifier built with a larger
`max_token_len` raises the limit with it).

**What it means:** the token is longer than `maxTokenLength` (16,384 bytes
by default), or the middleware received an `Authorization` header longer
than such a token can be. The length is checked before any decoding or
parsing.

**Most likely cause:** something other than the token was passed (a whole
`Cookie` header, a request body), or the issuer puts large claims in the
token.

**What to change:** pass only the compact token. Keep claims small; the
ML-DSA signature alone takes 3.2 to 6.2 KB of the token. Raise `maxTokenLength`
only if your tokens are legitimately larger.

### ERR_JWT_MALFORMED

Raised by: `jwt.verify`.

**What it means:** the token is not a compact JWS: not exactly three
canonical base64url parts, a five-part encrypted JWE, a header or claims set
that is not a JSON object, or duplicate member names.

**Most likely cause:** a truncated token, most often because it was stored
in a cookie larger than the 4,096 bytes browsers must keep; quotes or
whitespace around the token; URL-encoding; base64 padding (`=`) added by
other tooling.

**What to change:** keep tokens out of cookies (send them in
`Authorization: Bearer`, or keep them on the server behind a session
cookie; see [Keep the token on the server](recipes/server-side-session.md));
trim the value; do not re-encode it.

### ERR_JWT_INVALID_CLAIM

Raised by: `jwt.verify`.

**What it means:** a registered claim has the wrong JSON type: `exp`, `nbf`
or `iat` is not an integer number of seconds, `aud` is not a string or an
array of strings, `iss` is not a string. `latticegate/auth` also raises it
for a `scope` claim that is not a string when the route requires scopes
(RFC 9068, Section 2.2.3), as `latticegate-tower` does.

**Most likely cause:** an issuer that writes times as strings or with a
fractional part.

**What to change:** fix the issuer. `jwt.sign` writes integer seconds and
refuses claims of the wrong type, so tokens it makes do not have this
problem. (Claims your own `claims` schema refuses are
[`ERR_JWT_CLAIMS_REJECTED`](#err_jwt_claims_rejected), kind `policy`.)

## Kind `policy`

The token is well formed, but the options you configured reject it. These
are normal rejections (401), not attacks.

### ERR_JWT_ALGORITHM_NOT_ALLOWED

Raised by: `jwt.verify`.

**What it means:** the token's `alg` header is not in the `algorithms`
option, or it is `"none"` (an unsigned token, never accepted).

**Most likely cause:** the issuer signs with another parameter set
(`ML-DSA-87` or `ML-DSA-44`) than the verifier allows; a classical token
(`RS256`, `ES256`) reached a post-quantum-only verifier.

**What to change:** if you expect that algorithm and your profile permits it
(ask `policy.check(profile, alg, "verify")`), add it to `algorithms`.
Otherwise the token is not for this verifier. For classical tokens during a
migration see [Verify during a migration](recipes/migration-verify.md).

### ERR_JWT_CRITICAL_HEADER

Raised by: `jwt.verify`.

**What it means:** the header's `crit` member names an extension this
verifier does not process (RFC 7515, Section 4.1.11), so it must reject the
token.

**Most likely cause:** an issuer that marks custom header members as
critical.

**What to change:** issue tokens without `crit`. `jwt.sign` never sets it.

### ERR_JWT_UNENCODED_PAYLOAD

Raised by: `jwt.verify`.

**What it means:** the header sets `"b64": false` (RFC 7797, unencoded
payload), which is not supported.

**Most likely cause:** a detached-payload JWS from another system.

**What to change:** issue an ordinary JWT. To sign arbitrary bytes, use
`mldsa.sign` with a context (see
[Sign and verify bytes](recipes/sign-bytes.md)).

### ERR_JWT_TYPE_MISMATCH

Raised by: `jwt.verify` with the `typ` option, and the middleware, which
requires `typ: "at+jwt"` by default.

**What it means:** the token's `typ` header is not the one required
(compared case-insensitively).

**Most likely cause:** tokens made with plain `jwt.sign`, which writes
`"JWT"`, sent to the middleware, which requires `"at+jwt"` (RFC 9068); or an
ID token sent where an access token is expected (the check working as
intended).

**What to change:** issue access tokens with `createIssuer` (which writes
`at+jwt`), or `jwt.sign(claims, key, { type: "at+jwt" })`. Set the
middleware's `typ` option only for an issuer that uses another type.

```ts no-run
const accessToken = await jwt.sign(claims, privateKey, { type: "at+jwt" });
await jwt.verify(accessToken, publicKey, { algorithms: ["ML-DSA-65"], issuer, audience, typ: "at+jwt" });
```

### ERR_JWT_MISSING_CLAIM

Raised by: `jwt.verify`.

**What it means:** a claim the verifier always requires is missing: `iss`,
`exp` or `aud`. The message names it.

**Most likely cause:** the issuer leaves out `aud` (or `iss`).

**What to change:** issue with `createIssuer`, which always writes `iss`,
`exp` and an `aud` (from the claims or its `audience` option); with
`jwt.sign`, include `iss` and `aud` (it adds `exp` itself). If an issuer issues tokens for one service only and omits
`aud`, that service may verify with `anyAudience: true`; `iss` and `exp` are
always required.

### ERR_JWT_UNKNOWN_ISSUER

Raised by: `jwt.verify`.

**What it means:** the token's `iss` is not equal to the `issuer` option.
The comparison is exact (a trailing slash matters).

**Most likely cause:** a token from another environment (staging against
production), or an `issuer` option that differs from what the issuer writes
in `iss`.

**What to change:** set `issuer` to the exact `iss` your issuer uses. Do not
copy it from the token you are checking.

### ERR_JWT_KEY_NOT_FOUND

Raised by: `jwt.verify`.

**What it means:** none of the keys passed has the token's `kid` and
algorithm.

**Most likely cause:** the issuer rotated its key and the verifier still has
an old copy of the JWK Set; keys from another environment; a key whose `alg`
differs from the token's `alg`.

**What to change:** with `jwksUri` or `createRemoteJwkSet` the set is
fetched again by itself, at most once per cool-down (30 s), so a rotation is
picked up after one refused attempt at most; keys passed as a fixed set must
be updated by you. The issuer should publish the next key before signing
with it (`nextKeys`), so that this never happens during a rotation. See
[Rotate a signing key](recipes/rotate-signing-key.md).

### ERR_JWT_AMBIGUOUS_KEY

Raised by: `jwt.verify`.

**What it means:** the token has no `kid` header and several of the keys
passed have its algorithm, so the key cannot be chosen without guessing.

**Most likely cause:** tokens from an issuer that does not set `kid`.
`jwt.sign` always sets it.

**What to change:** issue tokens with a `kid`, or pass only the one key that
the issuer uses.

### ERR_JWT_EXPIRED

Raised by: `jwt.verify`.

**What it means:** the token's `exp` plus `clockTolerance` is not after the
current time.

**Most likely cause:** an ordinary expired token (the default lifetime of
`jwt.sign` is 300 seconds); or a clock that is wrong on the issuer or the
verifier.

**What to change:** have the client obtain a new token (refresh, or sign in
again); answer 401. Keep clocks synchronized (NTP). Do not raise
`clockTolerance` to hide expiry; it is for skew only and capped at 600
seconds.

### ERR_JWT_NOT_YET_VALID

Raised by: `jwt.verify`.

**What it means:** the token's `nbf` minus `clockTolerance` is after the
current time.

**Most likely cause:** clock skew between issuer and verifier, or an issuer
that sets `nbf` in the future on purpose.

**What to change:** synchronize clocks; the default tolerance (60 seconds)
covers ordinary skew.

### ERR_JWT_ISSUED_IN_FUTURE

Raised by: `jwt.verify`; `latticegate/exchange` for a provider token.

**What it means:** the token's `iat` is later than the current time plus
`clockTolerance`. With the `firebase` preset of `latticegate/exchange`, also
a Firebase ID token whose `auth_time` (when the user signed in) is.

**Most likely cause:** the issuer's clock is ahead of the verifier's, or
`iat` was written in milliseconds by another issuer.

**What to change:** synchronize clocks; write `iat` in seconds.

### ERR_JWT_AUDIENCE_MISMATCH

Raised by: `jwt.verify`.

**What it means:** none of the token's `aud` values is in the `audience`
option: the token was issued for another service.

**Most likely cause:** a token for service A sent to service B (the check
working as intended), or an `audience` option that does not match what the
issuer writes.

**What to change:** set `audience` to the name the issuer uses for this
service. Never widen it to accept other services' tokens.

### ERR_JWT_CLAIMS_REJECTED

Raised by: `jwt.verify`, `createAuthenticator` and the framework adapters,
when you pass a `claims` schema (a Standard Schema, such as a zod, valibot
or arktype schema).

**What it means:** the token passed every other check (signature, issuer,
audience, expiry), but its claims do not match your `claims` schema. The
message names the paths of the schema's issues (`orgId, roles.1`), never
the values or the schema's own messages, which may quote them. The
middleware answers 401 `invalid_token`, before it checks scopes (403).

**Most likely cause:** the issuer does not put a claim the schema requires
in its tokens (an `orgId` it adds only for some users), or writes it in
another form (a number where the schema wants a string); or the schema is
stricter than the tokens you want to accept.

**What to change:** make the issuer write the claims as the schema
describes them (`createIssuer`'s `sign` takes any claims), or loosen the
schema (`.optional()`) for tokens that may lack the claim. A schema that
changes or supplies a claim the token decides (`iss`, `sub`, `aud`, `exp`,
`nbf`, `iat`, `jti`, `scope`, `client_id`, `act`, `may_act`, `auth_time`,
`acr`, `amr`, `roles`, `groups`, `entitlements`, `azp`, `sid`, `cnf`,
`latticegate_upstream`, `latticegate_test_token`) is a different error,
[`ERR_CONFIGURATION`](#err_configuration): for those, a schema may require
and narrow, never supply or change; put a transformed value under another
name.

```ts no-run
const auth = requireAuth({ issuer, audience: "orders-api", jwksUri, claims: z.object({ orgId: z.string() }) });
// onError: ERR_JWT_CLAIMS_REJECTED "... do not match the claims schema (zod) at orgId; ..."
```

### ERR_JWT_TEST_TOKEN

Raised by: `jwt.verify`, `createAuthenticator` and the framework adapters.

**What it means:** the token passed every check of the signature, issuer,
audience and time, and it carries the claim `latticegate_test_token`,
which marks the tokens of a test issuer (`createTestIssuer` from
`latticegate/testing`). Only a verifier built from that test issuer's
`authenticatorOptions()` accepts such a token; every other one refuses it,
even if it trusts the test issuer's key. The middleware answers 401
`invalid_token`.

**Most likely cause:** a test issuer reached code that verifies real
requests: it was imported into the app instead of a test, its key was
published at the app's `jwksUri` (or its `fetch` replaced the global one
outside a test), or a test builds its verifier with `jwksUri` or the test
issuer's `jwks()` instead of its `authenticatorOptions()`.

**What to change:** remove the test issuer from code that serves real
users; tokens come from your real issuer (`createIssuer`). In a test, build
the middleware from the test issuer's options:
`requireAuth({ ...issuer.authenticatorOptions(), scopes })`. In Rust, the same
rule refuses the token with `Rejection::TestToken` unless the layer came
from `TestIssuer::layer`.

### ERR_INSUFFICIENT_SCOPE

Raised by: `latticegate/auth` and the framework adapters, when a route
requires scopes.

**What it means:** the token verified, but its `scope` claim (one string
of space-separated scopes, RFC 9068, Section 2.2.3) does not grant every
scope the route requires. Scopes are compared exactly: `orders:readx` and
`Orders:Read` do not grant `orders:read`. (A `scope` claim that is not a
string is `ERR_JWT_INVALID_CLAIM` instead.)

**Most likely cause:** the client asked the issuer for fewer scopes than the
call needs, or the route requires a scope the issuer never grants.

**What to change:** the client must obtain a token whose `scope` claim
grants the scope. The adapters answer 403 with
`WWW-Authenticate: Bearer error="insufficient_scope", scope="<every required scope>"`
(RFC 6750, Sections 3 and 3.1), as `latticegate-tower` does. Do not answer
401: the token itself is valid.

### ERR_EXCHANGE_TARGET

Raised by: `latticegate/exchange` (`exchange`, and the token endpoint).

**What it means:** the exchange will not mint a token for the requested
target: the `audience` is not one of the exchange's `audiences`, no audience
was named while the exchange has several, more than one was named, or the
request named a `resource` (the exchange issues tokens for an `audience`
only). The token endpoint answers 400 `invalid_target` (RFC 8693, Section
2.2.2).

**Most likely cause:** a caller asking for a service the exchange was not
configured for, or a client library that sends `resource` or several
`audience` parameters.

**What to change:** request one audience per token, by its exact name. If
callers may legitimately reach that service, add it to `audiences`; each
minted token is for one service only, so a token cannot be replayed from one
to another.

### ERR_EXCHANGE_SCOPE

Raised by: `latticegate/exchange` (`exchange`, and the token endpoint).

**What it means:** the requested `scope` is not a list of scope names
separated by single spaces (RFC 6749, Section 3.3), or names a scope the
exchange's `scopes` policy does not allow for this subject. Nothing is
granted in part: the whole request is refused, and the token endpoint
answers 400 `invalid_scope`.

**Most likely cause:** a caller asking for more than the policy grants (for
example a scope the user's Auth0 token does not carry, with a `scopes`
function that passes Auth0's scopes through), or `scopes` not configured
(the default grants none).

**What to change:** request only scopes the policy allows, or extend
`scopes` (an array, or a function of the provider token's claims). Never
widen it to whatever is requested.

### ERR_EXCHANGE_TOKEN_KIND

Raised by: `latticegate/exchange`, after the provider's token verified.

**What it means:** the provider's token is genuine but the exchange will not
exchange it, because exchanging it would drop what its issuer required or
mislabel who it is for. In every preset: a sender-constrained token (`cnf`:
bound to a DPoP key or a mutual-TLS certificate whose possession the
exchange cannot check), a token with `authorization_details` (RFC 9396), an
ID token (`nonce`, `at_hash`, `c_hash`, `s_hash`), or a token in which
someone acts for the subject (`act`) when the exchange has
`actors: "refuse"`. Per preset: a Clerk token without `sid` (a JWT-template
token) or with a session status other than `active`; an Auth0
machine-to-machine token (`gty` `client-credentials`, a `sub` ending in
`@clients`) unless `allowClientCredentials`; a Supabase token without a
`session_id` (an API key), with the `anon` or `service_role` role, with a
`client_id` (Supabase's OAuth server, for a third-party client), or of an
anonymous user unless `allowAnonymous`; a WorkOS token without a session
(`sid`) or with an `aud` (from a JWT template); a Firebase ID token of an Identity Platform tenant's user
(`firebase.tenant`), or of an anonymous user unless `allowAnonymous`; an
Amazon Cognito token whose `token_use` is not `access`, that is bound to a
resource server (`aud`), or without `username` (machine-to-machine) unless
`allowClientCredentials`; a Microsoft Entra ID token with neither `scp` nor
`roles`, or without `scp` (an application's token) unless
`allowClientCredentials`; an Okta token without `cid` (an ID token), or
without `uid` (no user) unless `allowClientCredentials`. The token endpoint answers 400
`invalid_request`, as RFC 8693, Section 2.2.2 requires for a subject token
"unacceptable based on policy".

**Most likely cause:** the app sends the wrong token (an ID token, a
template token, an API key instead of the user's access token), the
provider binds its tokens to DPoP or mutual TLS, or a user is impersonated,
signed in anonymously, or not a user at all (a machine client).

**What to change:** exchange the user's access or session token: Clerk's
`getToken()` without a template, Supabase's `session.access_token`, an
Auth0, Amazon Cognito, Microsoft Entra ID or Okta access token for your API,
a WorkOS session's access token, a Firebase user's ID token
(`getIdToken()`). Sender-constrained tokens are not
supported: send an unbound access token to the exchange, or keep the bound
token for the API it was issued for. If services should receive machine or
anonymous subjects, set `allowClientCredentials` or `allowAnonymous` in the
preset; for impersonation, keep the default `actors: "carry"` and have
services read `act`.

### ERR_EXCHANGE_DENIED

Raised by: `latticegate/exchange`, when the `mapClaims` option, a `scopes`
function or `onExchange` throws, or a `scopes` function returns something
other than an array of scope names (checked after a JSON round trip).

**What it means:** your own code refused the subject, or failed while
deciding: no token was minted. The cause is attached to the error. The token
endpoint answers 400 `invalid_request`. A replay check in `onExchange` that
refuses a provider token it has seen before ends here.

**Most likely cause:** a deliberate refusal (a banned user, an unknown
organization), or a lookup in `mapClaims` that failed.

**What to change:** if it was deliberate, nothing. Otherwise read the
attached `cause`, and make `mapClaims` and `scopes` return a value for every
subject that should get a token.

### ERR_SESSION_GONE

Raised by: `latticegate/session`: `update` and `rotate`.

**What it means:** the session has ended (it was destroyed, rotated to a
new ID, or expired) between the moment you read it and this call, and
nothing was changed: an update does not bring a signed-out session back,
and of two concurrent rotations of one session, the second gets this
error. `destroy` never raises it: sign-out is idempotent, and a session
that has already ended is what it was asked for.

**Most likely cause:** a race with another request of the same user (a
sign-out in another tab, a concurrent rotation), or a session that reached
its absolute lifetime (`maxAge`) during the request.

**What to change:** treat it as a sign-out: answer with
`sessions.clearCookie` and ask the user to sign in again. It is not a bug in
your arguments (those are [`ERR_INVALID_ARGUMENT`](#err_invalid_argument)).

```ts no-run
try {
  await sessions.update(session, data);
} catch (error) {
  if (error instanceof LatticegateError && error.code === "ERR_SESSION_GONE") {
    return new Response(null, { status: 401, headers: { "set-cookie": sessions.clearCookie } });
  }
  throw error;
}
```

## Kind `signature`

These are the only codes that say a token or a message may have been forged
or tampered with.

### ERR_JWT_SIGNATURE_INVALID

Raised by: `jwt.verify`.

**What it means:** the token's signature does not verify with the selected
key. **Possible forgery or tampering.**

**Most likely cause:** the header, claims or signature were changed after
signing; the token was signed by a different key that reuses a trusted
`kid`; a key was rotated without changing its `kid`.

**What to change:** reject the request (401) and log it as a security event
with the `kid` and `iss`, never with the token. Do not retry with other keys
or fall back to another verifier. Give every new key a new `kid` (the
default `kid` is the key's thumbprint, which does this for you).

### ERR_SIGNATURE_INVALID

Raised by: `mldsa.verify`.

**What it means:** the signature does not verify for this public key,
message and context. **Possible forgery or tampering.** `mldsa.verify` never
resolves to `false`; it rejects with this code.

**Most likely cause:** the bytes verified are not exactly the bytes signed
(JSON re-serialized, whitespace or line endings changed, a string encoded
differently); a different `context` on each side; the wrong public key; or a
modified message or signature.

**What to change:** verify the exact bytes that were signed (sign and verify
the raw request body, not a parsed and re-serialized copy), with the same
context string on both sides. If those match, treat it as tampering.

```ts no-run
await mldsa.verify("ML-DSA-65", publicKey, rawBody, signature, { context: "my-app/webhook/v1" });
```

## Kind `request`

The request does not carry exactly one bearer token, or is not a valid
token-exchange request. Nothing was verified.

### ERR_BEARER_MISSING

Raised by: `latticegate/auth` and the framework adapters.

**What it means:** the request has no `Authorization` header, or one with a
scheme other than `Bearer`.

**Most likely cause:** an anonymous request, a browser request that carries
a session cookie instead of a token, or a client using `Basic` or another
scheme.

**What to change:** the adapters answer 401 with `WWW-Authenticate: Bearer`
and no error code (RFC 6750, Section 3.1). A token in the query string or the
body is never read (it ends up in logs and caches): send it in the header.
Browsers should use a session cookie that your
server turns into a token; see
[Keep the token on the server](recipes/server-side-session.md).

### ERR_BEARER_MALFORMED

Raised by: `latticegate/auth` and the framework adapters, when they read the
token from a request.

**What it means:** the request's `Authorization` header says `Bearer` but is
not a valid bearer credential (RFC 6750, Section 2.1): no token after the
scheme; whitespace, a comma, a quote or another character outside the
`b64token` syntax in the token (`=` is allowed only at its end); a tab
between `Bearer` and the token; or bytes that are not visible ASCII. A gRPC
request to `latticegate-tower`'s gRPC forms (feature `tonic`) that carries
binary `authorization-bin` metadata gets this code too, with the status
`UNAUTHENTICATED`. Nothing was verified.

**Most likely cause:** a client that sends `Bearer ` with an empty value, a
token wrapped in quotes, a token with a line break or a space in it, or a
header assembled from the wrong variable.

**What to change:** have the client send `Authorization: Bearer <token>`
with the compact JWT exactly as issued. The adapters answer 400 with
`WWW-Authenticate: Bearer error="invalid_request"` (RFC 6750, Section 3.1),
as `latticegate-tower` does: the request is malformed, not the token.

### ERR_BEARER_MULTIPLE

Raised by: `latticegate/auth` and the framework adapters, and the
middleware of the other languages (`latticegate-tower`'s
`MalformedCredentials::MultipleAuthorizationHeaders` and
`MultipleCredentials`, Go, Python).

**What it means:** the request carries more than one credential: two
`Authorization` header fields (`Authorization` is a singleton field,
RFC 9110, Section 5.3), or one field in which a comma is followed by the
word `Bearer` (`Basic x, Bearer y`, `Bearer a,Bearer b`), which is how a
proxy, a WSGI server or a Fetch `Headers` object joins two fields
(RFC 9110, Section 11.6.2: the field holds one credential).

**Most likely cause:** a proxy or client library that adds its own
`Authorization` header next to the application's.

**What to change:** send exactly one `Authorization: Bearer` header. The
adapters answer 400 with `WWW-Authenticate: Bearer error="invalid_request"`
(RFC 6750, Section 3.1).

### ERR_EXCHANGE_REQUEST

Raised by: the token endpoint of `latticegate/exchange` (`handler`,
`nodeHandler`).

**What it means:** the request is not a valid RFC 8693 token-exchange
request: a method other than `POST` (answered 405 with `Allow: POST`); a
content type other than `application/x-www-form-urlencoded`; an
`Authorization` header (this endpoint does not authenticate clients); a
missing `grant_type`, `subject_token` or `subject_token_type`; a parameter
given twice (RFC 6749, Section 3.2); a `subject_token_type` other than
`urn:ietf:params:oauth:token-type:access_token` or `…:jwt`; a
`requested_token_type` other than `…:access_token`; `actor_token`,
`client_secret` or `client_assertion`; a body over 32 KiB, malformed (an
empty pair, a pair without `=`, a bad percent escape, bytes a form never
holds), or not complete within 10 seconds. Nothing was verified; the answer
is 400 `invalid_request` (405 for the method).

**Most likely cause:** a client that sends JSON, puts the provider's token in
`Authorization: Bearer` instead of `subject_token`, uses an OAuth library's
client authentication, or asks to exchange an ID token.

**What to change:** send `POST` with `Content-Type:
application/x-www-form-urlencoded` and the body
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=<the provider's token>&subject_token_type=urn:ietf:params:oauth:token-type:access_token`
(and `audience`, `scope` if needed), each parameter once.

### ERR_EXCHANGE_GRANT_TYPE

Raised by: the token endpoint of `latticegate/exchange`.

**What it means:** `grant_type` is not
`urn:ietf:params:oauth:grant-type:token-exchange`. The endpoint does token
exchange only, and answers 400 `unsupported_grant_type` (RFC 6749, Section
5.2).

**Most likely cause:** a client pointed at this endpoint for another grant
(`authorization_code`, `client_credentials`, `refresh_token`): those belong
to your identity provider.

**What to change:** send `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
or send other grants to your identity provider's token endpoint.

## Kind `unavailable`

The issuer's keys could not be obtained, so nothing about the token was
decided; or a signer in a key-management service did not sign, so no token
was issued. Answer 503 and retry; do not answer 401, which would tell the
client that its token is bad.

### ERR_JWKS_UNAVAILABLE

Raised by: the middleware with `jwksUri`, and `jwt.verify` with a remote JWK
Set from `latticegate/jwks`.

**What it means:** the issuer's JWK Set could not be fetched: a network
error, no complete answer within the timeout (5 s by default), a status
other than 200, a redirect (refused unless `allowRedirects: true`, and then
followed only on the configured origin, at most 5 hops), or no new attempt yet
because the last one failed less than the cool-down (30 s) ago. Keys older
than `maxAge` (300 s) are never used instead.

**Most likely cause:** the issuer is down or unreachable from this service,
or the configured JWK Set URL is wrong.

**What to change:** check the configured URL and the network path to the
issuer. The adapters answer 503 with `Retry-After` set to the seconds until
the next fetch attempt is allowed. The URL comes from your configuration,
never from the token.

### ERR_JWKS_INVALID

Raised by: the middleware with `jwksUri`, `jwt.verify` with a remote JWK
Set from `latticegate/jwks`, and `latticegate/exchange` for the provider's
set (where usable means a classical key of an algorithm the preset allows,
with an RSA modulus of 2048 to 8192 bits; a Supabase project still on the
shared HS256 secret publishes no key, and the message says to switch it to
asymmetric JWT signing keys).

**What it means:** the issuer's JWK Set was fetched but cannot be used:
larger than 128 KiB, not JSON, not an object with a `keys` array, more than
32 keys, any private or symmetric key material (`priv`, `d`, `p`, `q`, `dp`,
`dq`, `qi`, `oth`, `k`, or `kty: "oct"`: the whole set is refused), two
keys with the same `kid`, or no
usable ML-DSA public key once the entries it cannot use (other algorithms,
`use: "enc"`, keys that do not import) are skipped.

**Most likely cause:** the URL points at the wrong document (an HTML error
page, an OpenID configuration document instead of its `jwks_uri`), or the
issuer publishes only classical keys. If the message says the set contains
private key material, the issuer has published a secret: treat that key as
compromised and have it replaced.

**What to change:** point the URL at the issuer's `jwks_uri`, and make sure
the issuer publishes its ML-DSA keys there (see
[Publish a JWK Set](recipes/publish-jwks.md)). Answer 503 until it does.

### ERR_SIGNER_UNAVAILABLE

Raised by: `issuer.sign` of an issuer created with a `signer`
(`createIssuer`, [ADR 0019](decisions/0019-remote-signers.md)), and
`createAwsKmsSigner` (`latticegate-aws-kms`).

**What it means:** the signer did not sign: it threw, it did not answer
within `signerTimeout` (5 seconds by default; its `signal` was aborted), the
service answered that it cannot sign now (for AWS KMS,
`ThrottlingException`, `KMSInternalException`, `KeyUnavailableException`,
`DependencyTimeoutException`, or no answer at all), or the client found no
credentials now (`CredentialsProviderError`: a metadata service or STS that
did not answer). Or `maxSignaturesInFlight` signatures (128 by default)
were already waiting, and the signer was not asked. No token was issued; a
later attempt may succeed.

**Most likely cause:** the service is throttling the account's requests
(each token is one request), is unreachable from this service (network,
DNS, a VPC endpoint, a proxy), or slow; the role's credentials could not be
fetched; or a custom signer threw.

**What to change:** answer 503 with `Retry-After`, and retry later. If it
persists, check the service's health and request quota, the network path
to it, and the client's retry and timeout settings; raise `signerTimeout`
(at most 60 seconds) only if the service is slow but answers, and
`maxSignaturesInFlight` (at most 10,000) only if this issuer must sign more
at once than the service answers in time.

## Kind `client`

Raised by `createAuthFetch` (`latticegate/client`) in the code that calls an
API, never by a server. None of them means that the token went somewhere it
should not: each is the client stopping before that could happen, or a
token that could not be obtained. The token is in no message.

### ERR_CLIENT_TOKEN_FAILED

Raised by: a call of the function `createAuthFetch` returned, for a request
to a listed origin.

**What it means:** `getToken` threw or rejected (its error is the `cause`),
or returned something that is neither a bearer token (RFC 6750, Section 2.1:
letters, digits, `-._~+/`, then `=` padding) nor `null`/`undefined`. Nothing
was sent. The next request calls `getToken` again.

**Most likely cause:** the place the token is kept could not be read (a
store that is down, a session that could not be loaded), or `getToken`
returns something other than the token itself: an object, an empty string,
`"Bearer <token>"` with its scheme, a token with a space or a line break.

**What to change:** return the token alone, or `null` when there is none (the
request is then sent without one). Fix what the `cause` names.

### ERR_CLIENT_REFRESH_FAILED

Raised by: a call of the function `createAuthFetch` returned, after the API
refused its token with 401 and `WWW-Authenticate: Bearer
error="invalid_token"`.

**What it means:** `refresh` threw or rejected (its error is the `cause`), or
resolved to something that is neither a bearer token nor `null`. Every
request refused before that refresh ended rejects with this one error
object, and none was sent again. A request sent afterwards that is refused
calls `refresh` again; it is never retried in a loop.

**Most likely cause:** the refresh token or session has expired or been
revoked, the authorization server is unreachable, or `refresh` returns a
whole token response instead of the access token.

**What to change:** have `refresh` resolve to the new access token, or to
`null` when the session is over (each waiting request then gets its 401 back,
and the app can ask the user to sign in). On this error, ask the user to sign
in again or try later, as the `cause` says.

### ERR_CLIENT_BODY_NOT_REPLAYABLE

Raised by: a call of the function `createAuthFetch` returned, for a request
with a body.

**What it means:** the request had to be sent again, after a refresh or to
follow a 307 or 308 redirect, but its body was larger than `maxReplayBytes`
(default 1 MiB) or could not be read, so it was not kept. The first send
went out with the whole body; nothing was sent again. After a refresh, the
new token is in place.

**Most likely cause:** an upload larger than the limit (a file, a stream) to
an API whose token had expired, or behind a 307/308 redirect.

**What to change:** send the request again with a new body (it carries the
new token), or raise `maxReplayBytes` for the client that sends such
bodies. For large uploads, get a fresh token first, or upload to a URL that
needs no redirect.

### ERR_CLIENT_REDIRECT_REFUSED

Raised by: a call of the function `createAuthFetch` returned, for a request
that carries the token.

**What it means:** the API answered with a redirect that the client does not
follow with the token: to an origin that is not in `origins`, a sixth
redirect, a `Location` that is not an http(s) URL or holds a user name or
password, any redirect in a browser (which hides the target of a manual
redirect), or any redirect of a request made with `redirect: "error"`.
Nothing was sent to the target. A request that carries the token is sent
with `redirect: "manual"`, so no runtime follows the redirect either.

**Most likely cause:** the API moved (a new host, http to https, a trailing
slash), or it hands out a download URL on another origin (a storage bucket,
a CDN).

**What to change:** call the final URL, and list its origin if the token
belongs there. To follow a redirect to another origin without the token,
pass `redirect: "manual"`, read `Location` and fetch it yourself. Never add
an origin to `origins` only to make a redirect work: every origin listed
receives the token.

## Kind `random`

### ERR_RANDOM_SOURCE

Raised by: any function that generates keys, signs or encapsulates.

**What it means:** `globalThis.crypto.getRandomValues` is missing or threw.
Nothing was generated, and there is no fallback to weaker randomness.

**Most likely cause:** Cloudflare Workers code that generates keys or signs
in the global scope (Workers refuse random values outside a request); a
runtime without Web Crypto.

**What to change:** call these functions inside a request handler on
Workers; use Node.js 20 or later. Never replace `crypto.getRandomValues`
with a polyfill or mock in a process that makes real keys.

## Kind `runtime`

### ERR_WASM_LOAD

Raised by: the first call of any function, or `init()`.

**What it means:** the WebAssembly module could not be loaded. The message
names the likely cause.

**Most likely cause:** a page's `Content-Security-Policy` without
`'wasm-unsafe-eval'`; a server bundler that inlined the package without
copying its `.wasm` file (Vite SSR with `ssr.noExternal`, single-file
esbuild bundles); a bundler that moved the file.

**What to change:** add `'wasm-unsafe-eval'` to `script-src`; keep
`latticegate` external to server bundles (Vite:
`ssr: { external: ["latticegate"] }`); or load the file yourself with
`await init(bytes)` before the first call. Details are in the package
README under "Server bundles" and "Content-Security-Policy".

## Kind `internal`

### ERR_PAIRWISE_CONSISTENCY

Raised by: key generation.

**What it means:** a newly generated key failed its pairwise-consistency
test. The key was discarded. This points to a hardware or memory fault.

**Most likely cause:** faulty memory or a corrupted runtime.

**What to change:** retry once. If it happens again on the same machine,
stop using that machine for key generation and report the issue.

### ERR_INTERNAL

Raised by: any function.

**What it means:** a bug in latticegate: the WebAssembly module trapped, or
an unexpected error occurred. The package's robustness tests try every
argument type in every position to keep this from happening.

**Most likely cause:** a defect in latticegate.

**What to change:** report it at
<https://github.com/BetaBots-LLC/latticegate/issues> with the message and the
call that caused it (never include keys or tokens). Treat the operation as
failed.

## In Go

The Go module ([guide](../go/README.md)) returns a `*latticegate.Error`
(possibly wrapped) whose `Code` is the code of this page and whose `Kind`
is its kind; `latticegate.CodeOf(err)` reads the code through wrapping, and
`Error.Docs()` is the URL of the code's section here. Match on the code,
never on the message. These are the codes it returns, and where:

| Code | Returned by (Go) |
| --- | --- |
| `ERR_INVALID_ARGUMENT` | `Sign` (claims that are not an object, of the wrong types, or in milliseconds; a lifetime outside 1 s to 24 h), `issuer.Issuer.Sign` (claims the issuer sets, an empty subject, a scope that is not scope tokens), `policy.Check` (a use that is not one), `DecodeBase64URL` |
| `ERR_INVALID_LENGTH` | `NewPublicKey`, `NewPrivateKeyFromSeed` (an expanded private key, or a key of another parameter set) |
| `ERR_UNKNOWN_ALGORITHM` | `ParseAlgorithm`, `policy.Check` (with the closest registered name as a suggestion) |
| `ERR_ALGORITHM_NOT_ENABLED` | `ParseAlgorithm` for a classical name: the Go module signs and verifies ML-DSA only |
| `ERR_CONFIGURATION` | `NewVerifier`, `middleware.New`, `issuer.New`, `jwks.New` (at start-up); at request time, keys that fit no allowed algorithm, or `crypto/mldsa` unavailable (`GOFIPS140=v1.0.0`) |
| `ERR_UNKNOWN_PROFILE` | `policy.Check`, `middleware.New` with a `Profile` that is not built in |
| `ERR_JWK_INVALID` | `ParsePrivateJWK`, `ParsePublicJWK`, `ParseJWKSet` |
| `ERR_JWT_*` (every code of kinds `malformed`, `policy` and `signature` above, `ERR_JWT_CLAIMS_REJECTED` aside) | `Verifier.Verify`, `VerifyJWS`, and the middleware; `ERR_JWT_TOO_LARGE` also for an `Authorization` value over 16,448 characters |
| `ERR_BEARER_MISSING`, `ERR_BEARER_MULTIPLE`, `ERR_BEARER_MALFORMED`, `ERR_INSUFFICIENT_SCOPE` | `middleware.BearerToken`, `middleware.Authenticator.Authenticate` |
| `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID` | `jwks.RemoteSet`, and a `Verifier` or middleware that uses one |
| `ERR_RANDOM_SOURCE` | `GenerateKey`, signing |
| `ERR_INTERNAL` | a bug: please report it |

The middleware answers each code as the npm package's does (400, 401, 403,
503 with `Retry-After`, 500 for the rest), with the same JSON bodies.

## In Python

The Python package ([guide](../bindings/python/README.md)) raises
`latticegate.LatticegateError`, whose `code` is the code of this page,
`kind` its kind, `message` what to do next (never a key or a token) and
`docs` the URL of the code's section here. Match on the code, never on the
message. The codes come from the Rust core it is built on; these are the
codes it raises, and where:

| Code | Raised by (Python) |
| --- | --- |
| `ERR_INVALID_ARGUMENT` | `jwt.sign` (claims that are not a dict, of the wrong types, or in milliseconds; a lifetime outside 1 s to 24 h), `Issuer.sign` (claims the issuer sets, an empty `sub`, a scope that is not scope tokens, a token over 16 KiB), private key text that is not UTF-8 or JSON, `jwk.key_set` with one `kid` twice, pickling or copying a private key or an issuer |
| `ERR_UNKNOWN_ALGORITHM`, `ERR_ALGORITHM_NOT_ENABLED` | `jwk.generate`, `jwt.verify` (a name that is not ML-DSA; classical names are refused) |
| `ERR_CONFIGURATION` | `jwt.verify`, `create_authenticator`, `create_issuer`, `create_remote_jwk_set`, the `paths` of the WSGI middleware and Django's `PATHS` (empty, or with a pattern), the ASGI middleware for a scope type it cannot check, `latticegate.testing` outside a test run, and every option that is not implemented (with what to use instead); at request time, a claims model that changes a claim the token decides (answered 500) |
| `ERR_JWK_INVALID` | `jwk.load_private`, `jwk.to_public`, `jwk.thumbprint`, `jwk.key_set`, `jwt.sign` with a public key; every function that takes a key, for a duplicate member name (`create_authenticator` and `create_issuer` report it as `ERR_CONFIGURATION`) |
| `ERR_JWT_*` (every code of kinds `malformed`, `policy` and `signature` above) | `jwt.verify` and the authenticator (`check`, `authenticate`, the framework adapters); `ERR_JWT_CLAIMS_REJECTED` for a `claims=` Pydantic model that refuses the claims; `ERR_JWT_TOO_LARGE` also for an `Authorization` value over 16,448 characters |
| `ERR_BEARER_MISSING`, `ERR_BEARER_MULTIPLE`, `ERR_BEARER_MALFORMED`, `ERR_INSUFFICIENT_SCOPE` | the authenticator and the adapters (`on_error=`) |
| `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID` | `RemoteJwkSet.current`, and `jwt.verify` or an authenticator that uses one |
| `ERR_RANDOM_SOURCE` | `jwk.generate`, signing |
| `ERR_INTERNAL` | a bug: please report it |

The adapters (FastAPI, Starlette and any ASGI application, Django, Flask)
answer each code as the npm package's middleware does, with the same JSON
bodies.

## Rust and CLI equivalents

The Rust crates return the same conditions as typed errors. The CLI
(`latticegate`) reports them with an exit status and, with `--json`, a stable
`error.code`; a rejected token is always exit status 1 with
`error.code: "token-rejected"` and a `kind` equal to the npm kind. "—" means
there is no direct equivalent.

| Code | Kind | `latticegate_jose::Error` | `latticegate::Error` | CLI exit status (`error.code`) | Possible forgery |
| --- | --- | --- | --- | --- | --- |
| [`ERR_INVALID_ARGUMENT`](#err_invalid_argument) | argument | — | `OperationNotSupported` (an ML-DSA-only operation such as external μ asked of an SLH-DSA key) | 2 (`usage`) | no |
| [`ERR_INVALID_LENGTH`](#err_invalid_length) | argument | — | `InvalidLength` | 3 (`invalid-key`, `invalid-input`) | no |
| [`ERR_UNKNOWN_ALGORITHM`](#err_unknown_algorithm) | argument | — | `UnknownAlgorithm` | 2 (`usage`) | no |
| [`ERR_WRONG_ALGORITHM_KIND`](#err_wrong_algorithm_kind) | argument | — | `WrongAlgorithmKind` | 3 (`wrong-key-kind`) | no |
| [`ERR_ALGORITHM_NOT_ENABLED`](#err_algorithm_not_enabled) | argument | — | `AlgorithmNotEnabled` | 2 (`algorithm-not-enabled`, or `usage` for a classical `--alg` without `--accept-classical`) | no |
| [`ERR_CONTEXT_TOO_LONG`](#err_context_too_long) | argument | — | `ContextTooLong` | 2 (`usage`) | no |
| [`ERR_UNKNOWN_PROFILE`](#err_unknown_profile) | argument | — | — (`latticegate_policy::ProfileError::UnknownBuiltin`) | 2 (`usage`) | no |
| [`ERR_TOKEN_BUDGET`](#err_token_budget) | argument | — | — (`latticegate_policy::size::SizeError`) | — | no |
| [`ERR_CONFIGURATION`](#err_configuration) | configuration | `Configuration` | — | 2 (`usage`) | no |
| [`ERR_SIGNER_REFUSED`](#err_signer_refused) | configuration | `SignerRefused` | — | — (the CLI signs with local keys) | no |
| [`ERR_SIGNER_SIGNATURE_INVALID`](#err_signer_signature_invalid) | configuration | `SignerSignatureInvalid` | — | — (the CLI signs with local keys) | no |
| [`ERR_COOKIE_TOO_LARGE`](#err_cookie_too_large) | configuration | — | — | — | no |
| [`ERR_PROFILE_INVALID`](#err_profile_invalid) | configuration | — | — (`latticegate_policy::ProfileError`) | — (the CLI reads built-in profiles only) | no |
| [`ERR_INVALID_PUBLIC_KEY`](#err_invalid_public_key) | key | — | `InvalidEncapsulationKey` | 3 (`invalid-input`) | no |
| [`ERR_INVALID_PRIVATE_KEY`](#err_invalid_private_key) | key | — | `InvalidPrivateKey`, `InconsistentPrivateKey` | 3 (`invalid-key`, `invalid-input`) | no |
| [`ERR_UNEXPECTED_ALGORITHM`](#err_unexpected_algorithm) | key | — | `UnexpectedAlgorithm` | 3 (`wrong-algorithm`) | no |
| [`ERR_JWK_INVALID`](#err_jwk_invalid) | key | `InvalidKey` | — | 3 (`invalid-key`, `private-key-given`, `public-key-given`, `no-usable-keys`) | no |
| [`ERR_JWT_TOO_LARGE`](#err_jwt_too_large) | malformed | `TokenTooLarge` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_MALFORMED`](#err_jwt_malformed) | malformed | `Malformed` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_INVALID_CLAIM`](#err_jwt_invalid_claim) | malformed | `InvalidClaim` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](#err_jwt_algorithm_not_allowed) | policy | `AlgorithmNotAllowed` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_CRITICAL_HEADER`](#err_jwt_critical_header) | policy | `CriticalHeaderNotSupported` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_UNENCODED_PAYLOAD`](#err_jwt_unencoded_payload) | policy | `UnencodedPayloadNotSupported` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_TYPE_MISMATCH`](#err_jwt_type_mismatch) | policy | `TypeMismatch` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_MISSING_CLAIM`](#err_jwt_missing_claim) | policy | `MissingClaim` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_UNKNOWN_ISSUER`](#err_jwt_unknown_issuer) | policy | `UnknownIssuer` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_KEY_NOT_FOUND`](#err_jwt_key_not_found) | policy | `KeyNotFound` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_AMBIGUOUS_KEY`](#err_jwt_ambiguous_key) | policy | `AmbiguousKey` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_EXPIRED`](#err_jwt_expired) | policy | `Expired` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_NOT_YET_VALID`](#err_jwt_not_yet_valid) | policy | `NotYetValid` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_ISSUED_IN_FUTURE`](#err_jwt_issued_in_future) | policy | `IssuedInFuture` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_AUDIENCE_MISMATCH`](#err_jwt_audience_mismatch) | policy | `AudienceMismatch` | — | 1 (`token-rejected`) | no |
| [`ERR_JWT_CLAIMS_REJECTED`](#err_jwt_claims_rejected) | policy | — | — | — (npm package only) | no |
| [`ERR_JWT_TEST_TOKEN`](#err_jwt_test_token) | policy | — | — (`latticegate_tower::Rejection::TestToken`) | — | no |
| [`ERR_INSUFFICIENT_SCOPE`](#err_insufficient_scope) | policy | — | — (`latticegate_tower::Rejection::InsufficientScope`) | — | no |
| [`ERR_EXCHANGE_TARGET`](#err_exchange_target) | policy | — | — (`latticegate_tower::exchange::ErrorCode::ExchangeTarget`) | — | no |
| [`ERR_EXCHANGE_SCOPE`](#err_exchange_scope) | policy | — | — (`latticegate_tower::exchange::ErrorCode::ExchangeScope`) | — | no |
| [`ERR_EXCHANGE_TOKEN_KIND`](#err_exchange_token_kind) | policy | — | — (`latticegate_tower::exchange::ErrorCode::ExchangeTokenKind`) | — | no |
| [`ERR_EXCHANGE_DENIED`](#err_exchange_denied) | policy | — | — (`latticegate_tower::exchange::ErrorCode::ExchangeDenied`) | — | no |
| [`ERR_SESSION_GONE`](#err_session_gone) | policy | — | — | — (npm package only) | no |
| [`ERR_JWT_SIGNATURE_INVALID`](#err_jwt_signature_invalid) | signature | `InvalidSignature` | — | 1 (`token-rejected`, kind `signature`) | **yes** |
| [`ERR_SIGNATURE_INVALID`](#err_signature_invalid) | signature | — | `InvalidSignature` | 1 (`invalid-signature`) | **yes** |
| [`ERR_BEARER_MISSING`](#err_bearer_missing) | request | — | — (`latticegate_tower::Rejection::MissingCredentials`, `OtherScheme`) | — | no |
| [`ERR_BEARER_MALFORMED`](#err_bearer_malformed) | request | — | — (`latticegate_tower::Rejection::MalformedCredentials`) | — | no |
| [`ERR_BEARER_MULTIPLE`](#err_bearer_multiple) | request | — | — (`latticegate_tower::MalformedCredentials::MultipleAuthorizationHeaders`, `MultipleCredentials`) | — | no |
| [`ERR_EXCHANGE_REQUEST`](#err_exchange_request) | request | — | — (`latticegate_tower::exchange::ErrorCode::ExchangeRequest`) | — | no |
| [`ERR_EXCHANGE_GRANT_TYPE`](#err_exchange_grant_type) | request | — | — (`latticegate_tower::exchange::ErrorCode::ExchangeGrantType`) | — | no |
| [`ERR_JWKS_UNAVAILABLE`](#err_jwks_unavailable) | unavailable | — | — (`latticegate_tower::Rejection::KeysUnavailable`) | — (the CLI reads JWK Sets from files) | no |
| [`ERR_JWKS_INVALID`](#err_jwks_invalid) | unavailable | — | — (`latticegate_tower::Rejection::KeysUnavailable`) | 3 (`no-usable-keys`) for a JWK Set file | no |
| [`ERR_SIGNER_UNAVAILABLE`](#err_signer_unavailable) | unavailable | `SignerUnavailable` | — | — (the CLI signs with local keys) | no |
| [`ERR_CLIENT_TOKEN_FAILED`](#err_client_token_failed) | client | — | — | — (npm package only) | no |
| [`ERR_CLIENT_REFRESH_FAILED`](#err_client_refresh_failed) | client | — | — | — (npm package only) | no |
| [`ERR_CLIENT_BODY_NOT_REPLAYABLE`](#err_client_body_not_replayable) | client | — | — | — (npm package only) | no |
| [`ERR_CLIENT_REDIRECT_REFUSED`](#err_client_redirect_refused) | client | — | — | — (npm package only) | no |
| [`ERR_RANDOM_SOURCE`](#err_random_source) | random | `Random` | `RandomSource` | 5 (`random-source`) | no |
| [`ERR_WASM_LOAD`](#err_wasm_load) | runtime | — | — | — (npm package only) | no |
| [`ERR_PAIRWISE_CONSISTENCY`](#err_pairwise_consistency) | internal | — | `PairwiseConsistency` | 5 (`random-source`) | no |
| [`ERR_INTERNAL`](#err_internal) | internal | — | — | 5 (`internal`) | no |

`latticegate::Error::NotSupportedByBackend` exists only in Rust builds with
the `aws-lc` feature ([ADR 0016](decisions/0016-a-second-backend-aws-lc.md)):
an operation the AWS-LC backend cannot perform (a non-empty context,
HashML-DSA, external μ, caller-supplied randomness, ML-KEM seeds, SLH-DSA,
the hybrids), or every operation of a family whose self-test the linked
AWS-LC failed (the message names the check; `backend::active().self_test_failures()`
lists them). It has no npm, Go or Python code; the CLI reports it with exit status 2 and
`error.code` `not-supported-by-backend`, and `latticegate-jose` as
`Configuration`. Build without `aws-lc` to use the operation.

`latticegate::Error::WeakPreHash` (and `PreHashTooWeak` of
`latticegate-mldsa` and `latticegate-slhdsa`) refuses a pre-hash function
weaker than the parameter set in `sign_prehashed`, `sign_prehashed_with_rng`
and `verify_prehashed`: the digest of HashML-DSA "needs to be generated
using" a function with at least λ bits of collision and second-preimage
strength (FIPS 204, Section 5.4), and that of HashSLH-DSA at least 8n
(FIPS 205, Section 10.2). Its fields name the parameter set and the bits it
needs. Use SHA2-512, SHA3-512 or SHAKE256, which suit every parameter set
(the message lists every adequate function), or sign the message itself
with `sign`. It is the same error for ML-DSA and SLH-DSA, signing and
verifying, under either backend. Pre-hash signing exists in Rust only, so it
has no npm, Go or Python code and no CLI exit status. Releases 0.1.0 and
0.1.1 of `latticegate-mldsa` accepted every pairing.

The token exchange of `latticegate-tower` (feature `exchange`) returns an
`ExchangeError` whose `code()` is an `ErrorCode` with the npm code as
`as_str()` (`ERR_JWT_*`, `ERR_JWKS_*`, `ERR_EXCHANGE_*`, `ERR_CONFIGURATION`,
`ERR_INTERNAL`), and `kind()` its kind: the two implementations refuse the
same provider tokens and requests with the same codes.

The middleware of `latticegate-tower` (`AuthLayer`, its gRPC forms) and of
`latticegate-actix` reports each refusal to `on_reject` as a `Rejection`
whose `code()` is the code of this page (`ERR_BEARER_*`, `ERR_JWT_*`,
`ERR_INSUFFICIENT_SCOPE`, `ERR_JWKS_*`); the gRPC forms also send it to the
client, in the metadata entry `latticegate-error-code`.

`latticegate scan` (the command-line tool only) has codes of its own, with
no npm equivalent: `invalid-suppressions` (exit status 3: the suppression
file is not valid, or in the scanned tree it is a symbolic link or a special
file), `cbom-inside-scanned-tree` (4: `--cbom` names a file inside the
scanned directory, as written or through a link; write it elsewhere or pass
`--force`), `feature-not-enabled` (2: `scan tls` in a build without the
`scan-tls` feature), and, when `scan tls` could not scan an endpoint (3),
`resolve-failed` (also: no answer within `--timeout`), `connection-failed`
(no address accepted a connection), `connection-closed`, `timeout`,
`not-tls`, `tls-refused` (the endpoint sent an alert; the alert is in the
message) and `tls-handshake-failed`. A `scan tls` whose handshake signature
did not verify is not an error object: it is a full report with exit status
3 and `signature.verified: false`. The
[scan guide](scan.md) says what each means and what to do.

`latticegate_jose::Error::kind()` returns the same kinds for the token
errors (`Malformed`, `Key`, `Policy`, `Signature`, `Configuration`,
`Random`), and `Unavailable` for `SignerUnavailable`. A Rust `Signer`
reports why it did not sign with a `SignerError` (`Unavailable`, `Refused`,
`InvalidResponse`), which the issuer returns as `SignerUnavailable`,
`SignerRefused` and `SignerSignatureInvalid`; the issuer's own refusals of
an answer are `SignerSignatureInvalid` too. In Rust, match on the variant or on `kind()`, not on the
`Display` text. The CLI's exit statuses are described in the
[CLI README](../crates/cli/README.md#exit-status).

`scripts/check-error-docs.py` fails if the codes on this page differ from
the `ErrorCode` type in `packages/latticegate/src/errors.ts`.
