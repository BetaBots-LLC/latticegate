# latticegate-jose

Post-quantum JSON Web Tokens for Rust: ML-DSA keys, signatures and JWTs
exactly as standardized in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)
(`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and the `AKP` key type), and a
verifier built for the migration: it accepts your existing classical tokens
and new post-quantum tokens side by side, under a policy you state, and
tells you how much classical traffic is left.

> [!warning] Status: unaudited
> This crate implements RFC 9964 on top of
> [`latticegate-mldsa`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/mldsa), which implements FIPS 204 and is tested
> against the NIST ACVP, Wycheproof and CCTV vectors. This crate is tested
> against the RFC 9964 examples and against two independent implementations
> (Node.js `node:crypto`/WebCrypto and panva/jose). None of it has been
> reviewed by a third party, and none of it is FIPS 140-3 validated. See
> [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

## Five-minute start

```toml
[dependencies]
latticegate-jose = "0.2"
```

Or run `cargo add latticegate-jose`. The API documentation is on
[docs.rs](https://docs.rs/latticegate-jose).

Issue an access token on one side, verify it on the other:

```rust
use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, Algorithm, Issuer, JwkSet, SigningKey, Verifier, profile,
};

fn main() -> Result<(), latticegate_jose::Error> {
    // Issuer: make a key once and keep its private JWK in your secret store.
    let private_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk();
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com") // the iss of every token
        .audience("orders-api") // the API the tokens are for
        .key(SigningKey::from_jwk(&private_jwk)?)
        .build()?;
    let token = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;
    let jwks = issuer.jwk_set().to_json(); // serve it at /.well-known/jwks.json

    // API: trust the issuer's published keys, name the allowed algorithms, say who you are.
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new("https://id.example.com").key_set(JwkSet::from_json(&jwks)?))
        .audience("orders-api")
        .require_type("at+jwt") // access tokens only, not ID tokens
        .build()?;

    let verified = verifier.verify(&token)?;
    assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
    assert!(verified.post_quantum);
    Ok(())
}
```

Everything above is a safe default: hedged signing with fresh randomness
from the operating system, a 32-byte seed as the private key, tokens typed
`at+jwt` that expire after five minutes and carry a random `jti`, an issuer
that owns `iss`, `aud`, `iat`, `exp` and `jti` (a claims set that names one
is refused, never merged), an allow-list taken from a named profile, and an
audience check. There is no setting to turn any of it off by accident: an
issuer without an audience, or with two, does not build, nor does a token
lifetime outside 1 to 86 400 seconds; a verifier builder that both names an
audience and calls `any_audience()` does not build, and the clock-skew
leeway is in seconds and capped at 600 (`MAX_LEEWAY_SECS`), so a value
entered in milliseconds is refused instead of quietly disabling expiry.

`.require_type("at+jwt")` (RFC 8725, Section 3.11) keeps an ID token or any
other JWT of the same issuer from being accepted as an access token. The
`latticegate-tower` layer requires it by default; a bare `Verifier` does not,
because many issuers do not set `typ`.

| You want | Call |
| --- | --- |
| A new key | `SigningKey::generate(Algorithm::MlDsa65)` |
| Store / load the private key | `key.to_jwk()` (zeroized string) / `SigningKey::from_jwk(&text)` |
| Issue access tokens | `AccessTokenIssuer::builder()…build()?`, then `issuer.sign(&AccessClaims::new(subject))` |
| Publish public keys | `issuer.jwk_set().to_json()`; with `latticegate-tower` (feature `axum`), the route `ServeJwks` |
| Rotate the signing key | `.next_key(..)` before switching, `.previous_key(..)` after ([Issue access tokens](#issue-access-tokens)) |
| Trust a published JWK Set | `Issuer::new(iss).key_set(JwkSet::from_json(&text)?)` |
| Sign claims you build yourself (no checks) | `key.sign_jwt(&claims)` (`typ: "JWT"`); low level: `key.sign_jwt_with_header(&header, &claims)` |
| Verify a JWT | `verifier.verify(&token)` or `verifier.verify_as::<MyClaims>(&token)` |
| Sign or verify a non-JWT payload | `jws::sign(&key, &Header::new(), payload)`, `jws::verify(&token, &public_key)` |
| Know a token's size before issuing | `key.jwt_len(&claims)`, `size::jwt_len(alg, &header, &claims)` |

Which parameter set? `profile::PQ_WEB` allows ML-DSA-65 (the default for new
keys) and ML-DSA-44; `profile::CNSA2` allows ML-DSA-87 only, the CNSA 2.0
parameter set. ML-DSA-44 is the only one whose JWTs fit a 4096-byte cookie
(see the table below); keep larger tokens out of cookies.

## Issue access tokens

`AccessTokenIssuer` is the Rust counterpart of `createIssuer` in the npm
module `latticegate/issuer`. It is built from an issuer name, exactly one
audience and one signing key, and every token it signs has:

- the header `typ: "at+jwt"` (RFC 9068, Section 2.1), `alg` and `kid` from
  the key;
- `iss` and `aud` from the configuration, `iat` now, `exp` `iat` plus the
  lifetime (`expires_in`, default 300 s, 1 to 86 400 s), a random 128-bit
  `jti`, and no `nbf`;
- `sub`, and optionally `client_id`, `scope` and your own claims, from
  `AccessClaims`.

`AccessClaims` has no field for the claims the issuer owns. Naming one of
them with `with(..)` (or in `extra`) makes `sign` return
`Error::Configuration` with what to do instead, so no call can mint a token
for another audience or one that outlives the issuer's limit. For another
API, build another issuer: each can load the same private JWK.

`jwk_set()` is the public JWK Set: the signing key's public key, then the
next keys, then the previous ones. A `JwkSet` holds public keys only.
Rotate without refusing a single token:

```rust
use latticegate_jose::{AccessTokenIssuer, AccessTokenIssuerBuilder, Algorithm, Error, SigningKey};

fn issuer(key: SigningKey) -> AccessTokenIssuerBuilder {
    AccessTokenIssuer::builder().issuer("https://id.example.com").audience("orders-api").key(key)
}

// 1. Publish the next key next to the current one. Nothing signs with it yet.
fn publish_next(current: SigningKey, next: &SigningKey) -> Result<AccessTokenIssuer, Error> {
    issuer(current).next_key(next.verifying_key()).build()
}

// 2. Once every verifier has the new set (10 minutes with the default caches):
//    sign with the next key; keep the old public key so its tokens still verify.
fn switch_keys(next: SigningKey, old: &SigningKey) -> Result<AccessTokenIssuer, Error> {
    issuer(next).previous_key(old.verifying_key()).build()
}

// 3. Once the old key's last token has expired (6 minutes with the defaults):
//    stop publishing it, and delete the old private key.
fn retire_old(next: SigningKey) -> Result<AccessTokenIssuer, Error> {
    issuer(next).build()
}

fn main() -> Result<(), Error> {
    // Both private JWKs live in your secret store.
    let old_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk();
    let next_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk();
    let load = |jwk: &str| SigningKey::from_jwk(jwk);
    assert_eq!(publish_next(load(&old_jwk)?, &load(&next_jwk)?)?.jwk_set().len(), 2);
    assert_eq!(switch_keys(load(&next_jwk)?, &load(&old_jwk)?)?.jwk_set().len(), 2);
    assert_eq!(retire_old(load(&next_jwk)?)?.jwk_set().len(), 1);
    Ok(())
}
```

A key published twice (as the signing key and a next or previous key, or
under two key IDs) does not build.

It follows the same rules as the TypeScript `createIssuer` (claims it sets
itself and refuses from the caller, a required `sub`, RFC 6749 scopes, the
`at+jwt` type, the lifetime limits, the 16 KiB size limit), and
`sign_with(&claims, &IssueOptions::new().expires_in(60).issued_at(now))`
is its `sign(claims, { expiresIn, currentDate })` (the token exchange of
`latticegate-tower` mints with it). An issuer may serve several APIs:
`.audience("orders-api").audience("billing-api")` on the builder, and each
token names its own with `IssueOptions::new().audience("billing-api")`;
`sign` without one then refuses to sign rather than guess. What still
differs: a TypeScript issuer given a list of audiences puts the whole list
in every token, where a Rust token always carries exactly one; and a time
before 1970 or an expiry after 9999-12-31 is refused.
Every shared rule and every difference:
[Rust and TypeScript: the same behaviour](https://latticegate.dev/docs/concepts/parity).

Every token is typed `at+jwt` as RFC 9068 defines and carries `iss`,
`aud`, `iat`, `exp` and `jti`; you supply `sub`, and `client_id` if the
token is for an OAuth client (RFC 9068, Section 2.2 requires it; the issuer
does not invent one).

`AccessTokenIssuer` is the one way to issue access tokens. The low-level
`SigningKey::sign_jwt_with_header` signs whatever claims and header you
give it and checks nothing: no `exp` or a century-long one, no `jti`, any
size. It is not a way around the issuer's rules; use it only for tokens the
issuer cannot express, and check their claims yourself.

### A key in a key-management service

Remote signers are new in 0.2.0.

`AccessTokenIssuerBuilder::signer` takes a [`Signer`](https://docs.rs/latticegate-jose/latest/latticegate_jose/trait.Signer.html)
in place of a `SigningKey`: a key held by a key-management service, which
signs the bytes it is given ([ADR 0019](https://latticegate.dev/docs/project/decisions/0019-remote-signers);
AWS KMS: the crate [`latticegate-aws-kms`](https://github.com/BetaBots-LLC/latticegate/tree/main/signers/aws-kms)).
The issuer reads the signer's algorithm and public key once, when it is
built, and checks that they agree. It signs with `sign_async` or
`sign_with_async`: the token's signing input (its header and claims) goes
to the signer, and the signature that comes back is verified with that
public key, by a `Verifier` that requires this issuer, the token's audience
and `at+jwt`, before the token is returned. A signer that fails or does not
answer within `signer_timeout` (default 5 s), or finds
`max_signatures_in_flight` (default 128) signatures already waiting, is
`Error::SignerUnavailable`,
a service that refuses is `Error::SignerRefused`, and a signature that is
wrong, of the wrong length or by another key is
`Error::SignerSignatureInvalid`; no token is returned. The trait's future is
a boxed `Send` future (`SignFuture`), so this crate needs no runtime; the
synchronous `sign` refuses an issuer built with a signer and sends nothing,
and works as before with a key.

## Migration walkthrough

A deployment that issues `ES256` or `RS256` tokens today moves in four
steps. Verifiers move before issuers: a verifier must accept ML-DSA before
any issuer sends it ML-DSA tokens.

### 1. Issue ML-DSA tokens

Generate an ML-DSA key, publish it next to the classical keys in the
issuer's JWK Set, and start signing with it (for the clients that are ready,
then for all).

```rust
use latticegate_jose::{Algorithm, Claims, JwkSet, SigningKey};

fn main() -> Result<(), latticegate_jose::Error> {
    let key = SigningKey::generate(Algorithm::MlDsa65)?;
    let private_jwk = key.to_jwk(); // store in your secret manager
    let jwks = JwkSet::new().with_key(key.verifying_key()).to_json(); // serve at your jwks_uri
    let claims = Claims::new("https://id.example.com", "user-123", "orders-api").expires_in(600);
    let token = key.sign_jwt(&claims)?;
    assert!(!private_jwk.is_empty() && jwks.contains("ML-DSA-65") && !token.is_empty());
    Ok(())
}
```

Classical keys in the same JWK Set do no harm: a JWK Set parser skips keys
it cannot use (RFC 7517, Section 5), and `JwkSet::skipped` tells you which
and why.

### 2. Accept both during the transition

On each API, allow the post-quantum profile and, explicitly, the classical
algorithm your issuers use today. Classical acceptance needs two deliberate
statements: the algorithm in the allow-list and the
`AcceptClassicalAndPostQuantum` phase. The built-in classical verifiers need
the `classical` feature (off by default):

```toml
latticegate-jose = { version = "0.2", features = ["classical"] }
```

```rust
use latticegate_jose::{Algorithm, Error, Issuer, JwkSet, MigrationPhase, Verifier, profile};

/// `issuer_jwks` is the issuer's published JWK Set, with its ES256 and
/// ML-DSA keys.
fn migrating_verifier(issuer_jwks: &str) -> Result<Verifier, Error> {
    Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256])
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(Issuer::new("https://id.example.com").key_set(JwkSet::from_json(issuer_jwks)?))
        .audience("orders-api")
        .build()
}
```

> [!warning] The migration window is only as strong as the weakest classical key you still trust
> While a verifier is in `AcceptClassicalAndPostQuantum`, every trusted
> classical key can be used to forge tokens for its issuer once classical
> signatures can be forged, even if that issuer already signs everything
> with ML-DSA. Pin each issuer that has finished migrating with
> `Issuer::post_quantum_only()`: its classical keys are then ignored, while
> other issuers' classical tokens are still accepted. Keep the window short.

```rust
use latticegate_jose::{Algorithm, Error, Issuer, JwkSet, MigrationPhase, Verifier, profile};

fn mixed_verifier(migrated_jwks: &str, legacy_jwks: &str) -> Result<Verifier, Error> {
    Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256])
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        // Signs only ML-DSA now: its old ES256 key can no longer be used.
        .issuer(
            Issuer::new("https://id.example.com")
                .key_set(JwkSet::from_json(migrated_jwks)?)
                .post_quantum_only(),
        )
        // Still issues ES256 tokens.
        .issuer(Issuer::new("https://legacy.example.com").key_set(JwkSet::from_json(legacy_jwks)?))
        .audience("orders-api")
        .build()
}
```

Each classical key is bound to one algorithm (RFC 8725, Section 3.1): a key
published without `alg` is skipped unless you name its algorithm with
`JwkSet::from_json_with_default_algorithm`. A token whose `alg` header
differs from its key's algorithm finds no key. Other classical algorithms
(`ES384`, `RS512` …) can be plugged in by implementing
`classical::ClassicalVerifier`.

### 3. Meter

Every verified token says what verified it, and the verifier keeps counts:

```rust
use latticegate_jose::{Claims, Error, Verifier};

fn authenticate(verifier: &Verifier, token: &str) -> Result<Claims, Error> {
    let verified = verifier.verify(token)?;
    if !verified.post_quantum {
        // Log it: verified.algorithm, verified.issuer and verified.key_id say
        // which classical issuer and key are still in use.
    }
    Ok(verified.claims)
}

fn report(verifier: &Verifier) -> String {
    let metrics = verifier.metrics();
    format!(
        "post-quantum {} / classical {} / rejected {}",
        metrics.post_quantum, metrics.classical, metrics.rejected
    )
}
```

When `metrics.classical` stays at zero for longer than your longest token
lifetime, nothing classical is left in flight for this API.

### 4. Switch to post-quantum only

Remove the classical algorithm and the phase. The default phase is
`PostQuantumOnly`, and a configuration that still allows a classical
algorithm in that phase does not build, so a forgotten line cannot quietly
re-open the classical path. Classical keys still present in the issuer's JWK
Set are inert. Then retire the classical keys from the JWK Set.

Do this per API: one `Verifier` serves one audience, so each API can move
when its clients have.

## Token sizes

Post-quantum signatures break deployments by size before anything else. The
exact sizes, from this crate's own size functions:

| Algorithm | Signature | Public key | JWT | `Authorization: Bearer` header | Fits a 4096-byte cookie |
| --- | ---: | ---: | ---: | ---: | --- |
| ES256 | 64 B | 64 B | 657 B | 679 B | yes |
| ML-DSA-44 | 2420 B | 1312 B | 3803 B | 3825 B | yes |
| ML-DSA-65 | 3309 B | 1952 B | 4988 B | 5010 B | **no** |
| ML-DSA-87 | 4627 B | 2592 B | 6746 B | 6768 B | **no** |

Computed by `size::jwt_len` for a 347-byte OIDC claims set and the header `{"alg", "kid" (43 characters), "typ": "JWT"}`; `tests/readme.rs` checks this table.

Browsers need only support 4096 bytes per cookie (RFC 6265, Section 6.1),
and nginx's default buffer for one header line is 8 KiB. Check your own
limits with `key.jwt_len(&claims)` before issuing, and prefer an opaque
session cookie with the token kept server-side. The verifier rejects tokens
over 16 KiB before decoding them (`VerifierBuilder::max_token_len`). The
project's named profiles ([docs/profiles.md](https://latticegate.dev/docs/reference/profiles)) also
set a maximum token size of 8000 bytes; `profile::PQ_WEB` and
`profile::CNSA2` carry only their algorithm lists, so add
`.max_token_len(8000)` if you follow a profile in full.

## What the verifier checks

In this order, stopping at the first failure:

1. Length, before anything is decoded.
2. Three canonical base64url parts (no padding, no whitespace, no non-zero
   trailing bits). A five-part JWE is named as such.
3. Header: a JSON object without duplicate member names; `alg` in your
   allow-list (`none` never is); `crit` well formed and listing only `b64`;
   `"b64": false` rejected; `typ` if you require one.
4. Claims: a JSON object without duplicate member names, with an `iss` you
   trust.
5. Key: chosen only among that issuer's keys whose own algorithm equals
   `alg`; the `kid` header, if present, must match. Keys embedded in the
   token (`jwk`) or referenced by URL (`jku`, `x5u`) are never used. A token
   without `kid` is accepted only if the issuer has exactly one key for its
   algorithm.
6. Signature (ML-DSA with the empty context, RFC 9964, Section 5).
7. `exp` (required), `nbf`, `iat` (not in the future) and `aud`, with a
   leeway (60 s by default, at most 600 s) and an injectable `Clock`.

Every failure is an `Error` whose `kind()` is `Malformed`, `Key`, `Policy`,
`Signature`, `Configuration` or `Random`. Messages say what to change, and
the strings they quote from a token are truncated and sanitized for logs.
No error depends on secret data.

## JWK details

- `AKP` keys (RFC 9964, Section 3): `alg` is required and must be an ML-DSA
  algorithm; `pub` must have the exact FIPS 204 length; `priv` must be the
  32-byte seed, and the public key derived from it must equal `pub`
  (Section 7.4); expanded private keys are refused. Members of other key
  types (`crv`, `x`, `n`, `d` …) are refused; `use` must be `sig` and
  `key_ops` must permit the operation; unregistered members are ignored.
- The key ID is the JWK's `kid`, or the RFC 7638 thumbprint over
  `{"alg","kty","pub"}` (RFC 9964, Section 6) when there is none.
- JWK Sets skip, and report, keys they cannot use, including any key that
  contains private material.

## Features

| Feature | Default | Adds |
| --- | --- | --- |
| `classical` | off | Verification-only `ES256` (`p256` 0.14), `Ed25519` and the deprecated `EdDSA` (`ed25519-dalek` 3, `verify_strict`), `RS256` and `PS256` (`rsa` 0.10, 2048 to 8192-bit keys). All quantum-vulnerable. |
| `hazmat-external-signature` | off | **Hazardous; not for applications.** For language bindings that run the ML-DSA operation in another implementation (the npm package uses the JavaScript runtime's own where it passes a self-test, [ADR 0014](https://latticegate.dev/docs/project/decisions/0014-runtime-cryptography-in-javascript)): `Verifier::verify_external` makes every other check of `verify`, in its order, and `ExternalVerification::finish` takes the primitive's verdict; `DetachedSigningKey` checks a private JWK without its seed and `prepare_jwt` builds the bytes to sign, which `jws::UnsignedJws::finish` completes. `finish(true)` believes the caller: `true` that is not ML-DSA.Verify over exactly the check's bytes accepts forged tokens. Not in the docs.rs build; `tools/no-hazmat` checks the default build lacks it. No dependencies. |
| `dit` | off | On AArch64 processors that have it (found at run time), sets the `DIT` bit (data-independent timing) around key generation, key import and signing, and restores it afterwards. Does nothing on other architectures; verification never needs it. One hardening measure, not a claim of constant-time behaviour ([ADR 0007](https://latticegate.dev/docs/project/decisions/0007-data-independent-timing-on-aarch64)). Since 0.1.1. |
| `aws-lc` | off | Key generation, signing and verification in AWS-LC, through the `aws-lc` backend of `latticegate` ([ADR 0016](https://latticegate.dev/docs/project/decisions/0016-a-second-backend-aws-lc)); needs a C compiler. A shortcut for `latticegate/aws-lc`: this crate does every ML-DSA operation through `latticegate`, so enabling that feature anywhere in your build has the same effect, and `latticegate::backend::active()` reports the backend tokens use. Keys (the seed is the private JWK) and tokens are the same as without it, and verify in both directions. `jws::sign_with_rng` and the issuer's `sign_with_rng` return `Error::Configuration`, because AWS-LC draws the signing randomness itself; `jws::sign` and `sign` work. |

Dependency review for `classical`, against the RustSec advisory database on
2026-12-04: `rsa` before 0.10 has the Marvin timing attack
(RUSTSEC-2023-0071), which concerns private-key operations, not
verification; 0.10 is used. `curve25519-dalek` before 5.1.0 miscomputes in
its AVX-512 backend (RUSTSEC-2026-0620; at worst a valid Ed25519 signature
is rejected); this crate requires 5.1. `crypto-bigint` before 0.7.6 had
timing issues (RUSTSEC-2026-0387); the version resolved is later.
`ed25519-dalek` before 2 had RUSTSEC-2022-0093. `rsa` 0.10 needs Rust 1.87,
above the workspace minimum of 1.85, so the `classical` feature does too
(the default build was checked with Rust 1.85; `classical` with 1.96).

## Security notes

- **Hedged signing only.** Every signature draws fresh randomness from the
  operating system (FIPS 204, Section 3.4). The empty context string is
  always used (RFC 9964, Section 5). There is no deterministic mode.
- **Seeds.** `SigningKey` holds the 32-byte seed and its expansion, is
  zeroized on drop, is neither `Clone` nor `PartialEq`, and prints only its
  algorithm and key ID. `to_jwk` returns a zeroizing string. The
  copies this crate makes of a private JWK's strings are wiped on every path,
  also when the JWK is refused; `tools/seed-wiping` checks this by looking at
  the memory they free. Copies that `serde_json` makes in its own buffer (of a
  `priv` written with escapes), and copies the compiler
  makes when a key is moved, are not reachable from safe Rust; after
  building a key the crate overwrites the stack the builder used, which is a
  best-effort mitigation, not a measured guarantee.
- **Side channels.** Signing inherits the properties and the stated limits
  of `latticegate-mldsa` (see its README). Verification handles public data
  only. Nothing here is described as constant-time.
- **Classical algorithms** are quantum-vulnerable. They are off by default,
  accepted only in an explicit migration phase, and reported on every token.
- **ES256 signatures are malleable.** If `(r, s)` verifies, so does
  `(r, n − s)`, so anyone holding an `ES256` token can make a second,
  different token string with the same claims. Both forms are accepted, as
  in other JOSE libraries, because issuers do not normalize `s`. Key replay
  detection, revocation and audit records on the `jti` claim, never on
  token or signature bytes. ML-DSA and the strict Ed25519 verification used
  here do not have this property.

## Not implemented

- JWS JSON serializations (general and flattened), so no multiple
  signatures per token; unencoded payloads (RFC 7797 `"b64": false`).
- JWE, and therefore encrypted tokens; COSE.
- Composite ML-DSA + classical algorithms (an Internet-Draft); HashML-DSA,
  which RFC 9964 deliberately does not register.
- Fetching JWK Sets over HTTP: this crate parses them;
  [`latticegate-tower`](https://github.com/BetaBots-LLC/latticegate/tree/main/crates/tower) fetches, caches and refreshes them
  (`RemoteJwks`).
- DPoP (RFC 9449) proof validation, although `Header::with_member("jwk", …)`
  lets you build a proof.
- Non-integer `exp`, `nbf` and `iat` values (RFC 7519 allows them) are
  rejected.
- `ES384`, `ES512`, `RS384`, `RS512`, `PS384`, `PS512` and `Ed448` have
  names but no built-in verifier; implement `classical::ClassicalVerifier`.

## Testing

| Suite | What it checks |
| --- | --- |
| `tests/rfc9964.rs` | The three examples of RFC 9964, Appendix A.1: published signatures verify; the public key, thumbprint (`kid`), private JWK, header and payload encoding, signing input and the (deterministic) signature are reproduced byte for byte |
| `tests/jwk.rs` | Every JWK and JWK Set rejection path; secret-type properties of `SigningKey`; failing random source |
| `tests/verifier.rs` | Every verifier rejection path: `none`, HMAC and unknown algorithms, algorithms outside the allow-list, `alg`/key mismatch, foreign-issuer keys, embedded `jwk`/`jku`, ambiguous keys, duplicate members, `crit`, `b64`, `typ`, tampered header, payload and signature, every truncation, oversized tokens, expiry, `nbf` and `iat` boundaries with leeway, audiences, configuration mistakes (including `audience` with `any_audience`, an out-of-range leeway and a migration phase without a post-quantum algorithm), an empty `kid`, the per-issuer post-quantum pin, migration and metering |
| `tests/classical.rs` | RFC 7515 Appendix A.2 (RS256) and A.3 (ES256), RFC 8037 Appendix A.4 (EdDSA), and Node-generated Ed25519 and PS256 vectors; RSA signatures of the wrong length; an Ed25519 signature with a small-order `R` that only strict verification rejects; the ES256 high-S twin (documented, accepted); key-import rejections; a real migration with the RFC 7515 ES256 token |
| `tests/node_interop.rs` | Tokens from this crate verified by Node.js `node:crypto` and WebCrypto and by panva/jose, and keys and tokens from both verified here, for all three parameter sets; skipped with a message if Node lacks ML-DSA or panva/jose is not installed (`npm ci --prefix tests/interop`) |
| `tests/robustness.rs` | 10 000 rounds each of random bytes, random base64url shapes, random JSON and mutated tokens, keys and sets through every parser; none may panic or accept |
| `tests/issuer.rs` | `AccessTokenIssuer`: the header and every claim of its tokens, a fresh `jti` each time, every claim the issuer owns refused (even with the value it would set), lifetime bounds, the published set (public members only, in order), every configuration that must not build, a failing random source (also on the `jti` draw alone), clock values outside 1970 to 9999, tokens over 16 KiB, claims nested too deep, rotation; the escape hatch; and that every error message names what to do next, the safe way first |
| `tests/readme.rs` | The size table above, and that computed sizes equal real token lengths |

```sh
cargo test -p latticegate-jose --all-features
```

Vector provenance is in [tests/vectors](tests/vectors): the RFC 9964
examples are extracted from the RFC text by
[`extract.py`](tests/vectors/rfc9964/extract.py), which reproduces the
vendored file byte for byte.

## Licence

Apache-2.0 OR MIT.
