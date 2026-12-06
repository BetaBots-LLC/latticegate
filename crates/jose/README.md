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
> [docs/compliance.md](https://github.com/BetaBots-LLC/latticegate/blob/main/docs/compliance.md).

## Five-minute start

```toml
[dependencies]
latticegate-jose = "0.1"
```

Or run `cargo add latticegate-jose`. The API documentation is on
[docs.rs](https://docs.rs/latticegate-jose).

Issue a token on one side, verify it on the other:

```rust
use latticegate_jose::{Algorithm, Claims, Issuer, SigningKey, Verifier, profile};

fn main() -> Result<(), latticegate_jose::Error> {
    // Issuer: make a key once and keep its private JWK in your secret store.
    let key = SigningKey::generate(Algorithm::MlDsa65)?;
    let token = key.sign_jwt(&Claims::new("https://id.example.com", "user-123", "orders-api"))?;

    // API: trust the issuer's public key, name the allowed algorithms, say who you are.
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new("https://id.example.com").key(key.verifying_key()))
        .audience("orders-api")
        .build()?;

    let verified = verifier.verify(&token)?;
    assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
    assert!(verified.post_quantum);
    Ok(())
}
```

Everything above is a safe default: hedged signing with fresh randomness
from the operating system, a 32-byte seed as the private key, tokens that
expire after five minutes, an allow-list taken from a named profile, and an
audience check. There is no setting to turn any of it off by accident: a
builder that both names an audience and calls `any_audience()` does not
build, and the clock-skew leeway is in seconds and capped at 600
(`MAX_LEEWAY_SECS`), so a value entered in milliseconds is refused instead
of quietly disabling expiry.

If an issuer signs several kinds of token (ID tokens and access tokens, for
example), also require the type you expect with
`.require_type("at+jwt")` (RFC 8725, Section 3.11). It is not on by default
because many issuers do not set `typ`.

| You want | Call |
| --- | --- |
| A new key | `SigningKey::generate(Algorithm::MlDsa65)` |
| Store / load the private key | `key.to_jwk()` (zeroized string) / `SigningKey::from_jwk(&text)` |
| Publish public keys | `JwkSet::new().with_key(key.verifying_key()).to_json()` |
| Trust a published JWK Set | `Issuer::new(iss).key_set(JwkSet::from_json(&text)?)` |
| Sign a JWT | `key.sign_jwt(&claims)`; a typed header: `key.sign_jwt_with_header(&Header::jwt().with_type("at+jwt"), &claims)` |
| Verify a JWT | `verifier.verify(&token)` or `verifier.verify_as::<MyClaims>(&token)` |
| Sign or verify a non-JWT payload | `jws::sign(&key, &Header::new(), payload)`, `jws::verify(&token, &public_key)` |
| Know a token's size before issuing | `key.jwt_len(&claims)`, `size::jwt_len(alg, &header, &claims)` |

Which parameter set? `profile::PQ_WEB` allows ML-DSA-65 (the default for new
keys) and ML-DSA-44; `profile::CNSA2` allows ML-DSA-87 only, the CNSA 2.0
parameter set. ML-DSA-44 is the only one whose JWTs fit a 4096-byte cookie
(see the table below); keep larger tokens out of cookies.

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
latticegate-jose = { version = "0.1", features = ["classical"] }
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
project's named profiles ([docs/profiles.md](https://github.com/BetaBots-LLC/latticegate/blob/main/docs/profiles.md)) also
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
  algorithm and key ID. `to_jwk` returns a zeroizing string. Copies that
  `serde_json` makes while parsing a private JWK, and copies the compiler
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
