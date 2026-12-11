# Migrate from jsonwebtoken (Rust)

**Use it when** your Rust code signs or verifies tokens with the
[`jsonwebtoken`](https://github.com/Keats/jsonwebtoken) crate today
(`encode`, `decode`, `Validation`) and you want ML-DSA tokens instead. Each
of these has a replacement in `latticegate-jose`, with three exceptions:
shared-secret (HS256) tokens, reading a token without verifying it
(`decode_header`, `dangerous::insecure_decode`), and PEM key files. Your
own claims type carries over unchanged. Written against `jsonwebtoken`
12.0.0, the current release on crates.io on 2026-12-07, and
`latticegate-jose` 0.1.1.

For access tokens, `AccessTokenIssuer` sets `iss`, `aud`, `iat`, `exp`,
`jti` and `typ: "at+jwt"` for you, and `AuthLayer` (`latticegate-tower`)
checks them in axum or any Tower stack
([`latticegate-jose`](../../crates/jose/README.md#issue-access-tokens),
[Protect an axum API](protect-an-axum-api.md)). This page maps the calls
one to one.

## The calls, side by side

| jsonwebtoken 12 | latticegate-jose |
| --- | --- |
| `jsonwebtoken = { version = "12", features = ["rust_crypto"] }` | `latticegate-jose = "0.2"`; during the change, `features = ["classical"]` |
| `EncodingKey::from_ec_pem(..)`, `from_rsa_pem(..)` | `SigningKey::from_jwk(&private_jwk)`, made once with `SigningKey::generate(Algorithm::MlDsa65)?.to_jwk()` |
| `encode(&Header::new(Algorithm::ES256), &claims, &key)` | `key.sign_jwt(&claims)`: the algorithm and `kid` are the key's |
| `header.kid = Some(..)` | `key.with_kid(..)`; without it, the key's RFC 9964 thumbprint |
| `header.typ = Some("at+jwt".into())` | `AccessTokenIssuer`, or `key.sign_jwt_with_header(&jws::Header::jwt().with_type("at+jwt"), &claims)`, which checks none of the claims |
| `DecodingKey::from_ec_pem(..)`, `DecodingKey::from_jwk(..)` | `Issuer::new(iss).key(verifying_key)`, or `.key_set(JwkSet::from_json(&jwks)?)` |
| `Validation::new(Algorithm::ES256)` | `Verifier::builder().allow(&[Algorithm::MlDsa65])`, or `.allow(profile::PQ_WEB)` |
| `validation.set_issuer(&[..])` | `.issuer(Issuer::new(..).key_set(..))`, once per issuer, each with its own keys; required |
| `validation.set_audience(&[..])` | `.audience(..)`, once per audience; required, or `.any_audience()` |
| `validation.leeway = 30` (default 60) | `.leeway(30)` (default 60, at most 600) |
| `validation.validate_exp = false` | None: `exp` is required and always checked |
| `validation.validate_nbf` (default `false`) | Always: `nbf` is checked when present |
| `validation.set_required_spec_claims(&[..])` | `exp`, `iss` and `aud` are always required; make any other claim a field of your type that is not an `Option` |
| `validation.sub = Some(..)` | Compare `claims.sub` after verifying |
| `decode::<Claims>(&token, &key, &validation)?.claims` | `verifier.verify_as::<Claims>(&token)?.claims` |
| `ErrorKind::ExpiredSignature`, `InvalidAudience`, `InvalidIssuer`, `InvalidSignature`, `InvalidAlgorithm`, `MissingRequiredClaim` | `Error::Expired`, `AudienceMismatch`, `UnknownIssuer`, `InvalidSignature`, `AlgorithmNotAllowed`, `MissingClaim` |
| `EncodingKey::from_secret`, `DecodingKey::from_secret` (HS256) | None: see [What does not carry over](#what-does-not-carry-over) |
| `decode_header(&token)`, `dangerous::insecure_decode(&token)` | None before verifying; `verified.header` after |

## Before

```toml
jsonwebtoken = { version = "12", features = ["rust_crypto"] }
serde = { version = "1", features = ["derive"] }
```

```rust no-run
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
    scope: String,
}

/// Auth server: sign with the ES256 private key (a PKCS#8 PEM file).
fn issue(claims: &Claims) -> Result<String, jsonwebtoken::errors::Error> {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("2025-01".to_owned());
    let key = EncodingKey::from_ec_pem(include_bytes!("private.pem"))?;
    encode(&header, claims, &key)
}

/// API: verify with the public key. `exp` is required and checked by default.
fn check(token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["https://id.example.com"]);
    validation.set_audience(&["orders-api"]);
    validation.leeway = 30;
    let key = DecodingKey::from_ec_pem(include_bytes!("public.pem"))?;
    Ok(decode::<Claims>(token, &key, &validation)?.claims)
}

// With a shared secret (HS256):
//     encode(&Header::default(), &claims, &EncodingKey::from_secret(secret)?)?
//     decode::<Claims>(&token, &DecodingKey::from_secret(secret)?, &Validation::new(Algorithm::HS256))?
// Without verifying:
//     jsonwebtoken::decode_header(&token)?
//     jsonwebtoken::dangerous::insecure_decode::<Claims>(&token)?
```

## After

```toml
latticegate-jose = "0.2"
serde = { version = "1", features = ["derive"] }
```

```rust
use latticegate_jose::{Algorithm, Error, Issuer, JwkSet, SigningKey, Verifier};
use serde::{Deserialize, Serialize};

// Your claims type does not change.
#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
    scope: String,
}

/// Auth server: sign with the ML-DSA private key. The header is {"alg", "kid", "typ": "JWT"},
/// with alg and kid from the key.
fn issue(key: &SigningKey, claims: &Claims) -> Result<String, Error> {
    key.sign_jwt(claims)
}

/// API: the Validation, the issuer and its keys in one value, built once at start-up.
fn verifier(issuer_jwks: &str) -> Result<Verifier, Error> {
    Verifier::builder()
        .allow(&[Algorithm::MlDsa65]) // Validation::new(Algorithm::ES256)
        .issuer(Issuer::new("https://id.example.com").key_set(JwkSet::from_json(issuer_jwks)?)) // set_issuer, DecodingKey
        .audience("orders-api") // set_audience
        .leeway(30) // validation.leeway
        .build()
}

fn check(verifier: &Verifier, token: &str) -> Result<Claims, Error> {
    Ok(verifier.verify_as::<Claims>(token)?.claims) // decode::<Claims>(..)?.claims
}

fn main() -> Result<(), Error> {
    // Once: make the key and keep its private JWK in your secret store, where private.pem was.
    let private_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk();
    let key = SigningKey::from_jwk(&private_jwk)?;
    // What verifiers trust instead of public.pem: serve it at /.well-known/jwks.json.
    let issuer_jwks = JwkSet::new().with_key(key.verifying_key()).to_json();

    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock after 1970").as_secs();
    let claims = Claims {
        iss: "https://id.example.com".into(),
        sub: "user-123".into(),
        aud: "orders-api".into(),
        iat: now,
        exp: now + 900,
        scope: "orders:read".into(),
    };
    let token = issue(&key, &claims)?;
    let verifier = verifier(&issuer_jwks)?;
    assert_eq!(check(&verifier, &token)?.scope, "orders:read");

    // What decode_header told you, after verifying: the header, algorithm and key of the token.
    let verified = verifier.verify_as::<Claims>(&token)?;
    println!("{} {:?} {:?}", verified.algorithm, verified.key_id, verified.header.typ());

    // Errors: one enum. ErrorKind::InvalidAudience is Error::AudienceMismatch, and so on.
    let billing = Verifier::builder()
        .allow(&[Algorithm::MlDsa65])
        .issuer(Issuer::new("https://id.example.com").key(key.verifying_key()))
        .audience("billing-api")
        .build()?;
    match billing.verify_as::<Claims>(&token) {
        Err(Error::AudienceMismatch) => println!("refused: the token is for another API"),
        Err(Error::Expired { exp, now }) => println!("expired at {exp}, now {now}"),
        Err(other) => return Err(other),
        Ok(_) => unreachable!("billing-api must refuse a token for orders-api"),
    }

    println!("{} bytes", token.len()); // about 4.7 KB: see Token size below
    Ok(())
}
```

## What differs, and why

- **One verifier, built once.** `Validation`, the issuer and the
  `DecodingKey` become one `Verifier`. It knows each issuer's keys, so a
  key of one issuer never verifies a token that names another. A mistake
  in its configuration (no algorithm, no audience, no issuer, an issuer
  without a key for an allowed algorithm) is an `Error::Configuration` at
  `build()`, at start-up, not a surprise on the first request.
- **No defaults to forget.** There is no default algorithm list, and `iss`
  and `aud` are always required and checked. With `jsonwebtoken`, a token
  without them passes unless you add them to `set_required_spec_claims`. A
  token for any audience is accepted only after `.any_audience()`, which is
  for an issuer that issues tokens for this service alone.
- **Your claims type carries over.** `sign_jwt` takes any `Serialize` type
  and `verify_as` any `DeserializeOwned` type. The registered claims are
  checked on the JSON before your type sees them. `latticegate_jose::Claims`
  is there if you have no type of your own.
- **Keys are JWKs.** A private key is a JWK holding the 32-byte ML-DSA seed;
  `to_jwk` returns it in a string that is wiped on drop, and `SigningKey` is
  wiped on drop and never printed. Verifiers get the public JWK or the
  issuer's JWK Set.
- **Times are whole seconds** (`exp`, `nbf`, `iat`), checked with the same
  60-second leeway by default; a leeway over 600 seconds does not build.
- **Keys come from your configuration only.** A key named or embedded in the
  token's header (`jwk`, `jku`, `x5u`) is never used.

## What does not carry over

- **Shared-secret tokens (HS256, HS384, HS512).** There is no post-quantum
  equivalent of a shared-secret signature here: `latticegate-jose` signs
  and verifies public-key tokens only, and its verifier refuses `HS*`
  tokens. They are also not what a quantum computer breaks: NIST IR 8547,
  Section 4.1.3, says approved symmetric primitives with at least 128 bits
  of classical security are believed to meet at least Category 1 against
  quantum attack. If one service signs and verifies its own HS256 tokens
  with a random secret of at least 32 bytes, you do not need to move them
  for quantum reasons; check the secret's length instead. If several
  services share the secret so that each can verify, each of them can also
  mint tokens: issue ML-DSA tokens from one place instead, and give the
  others the public key. If what you need is a key that two parties agree
  on for your own protocol, that is ML-KEM:
  [Establish a shared secret](shared-secret.md).
- **Reading a token without verifying it** (`decode_header`,
  `dangerous::insecure_decode`). The crate has no such function. Read the
  header and claims from `Verified` after `verify` or `verify_as`. To look
  inside a token while debugging, `latticegate jwt inspect token.jwt` (the
  [command-line tool](../../crates/cli/README.md)) shows the header and
  claims and says that nothing was verified.
- **PEM files.** ML-DSA keys are new keys, and `latticegate-jose` reads and
  writes them as JWKs (`SigningKey::from_jwk`, `to_jwk`). Your classical
  public key stays in use only to verify the old tokens during the change,
  and then it must be a JWK as well (below).
- **`validate_exp = false` and `reject_tokens_expiring_in_less_than`.**
  Neither exists: every token needs an `exp` in the future (within the
  leeway), and a token that is still valid is accepted however soon it
  expires.

## During the change: accept both

Move verifiers first: an API must accept ML-DSA tokens before any issuer
sends them. Then switch the issuer, then stop accepting the classical
algorithm on each API. Accept classical tokens for a bounded time and only
for tokens already issued.

The migration verifier accepts your existing classical tokens and the new
ML-DSA tokens side by side, under two deliberate statements: the classical
algorithm in the allow-list and the `AcceptClassicalAndPostQuantum` phase.
Classical algorithms are quantum-vulnerable: the verifier labels every token
they verify (`post_quantum: false`) and counts them. It needs the
`classical` feature (off by default, Rust 1.87 or later):

```toml
latticegate-jose = { version = "0.2", features = ["classical"] }
```

The classical key must be a JWK with its `alg`: `latticegate-jose` does not
read PEM. Convert `public.pem` once (Node.js does it with
`crypto.createPublicKey(pem).export({ format: "jwk" })`; add `"alg"`), or
use the JWK Set your issuer already publishes:

```rust
use latticegate_jose::{
    Algorithm, Error, Issuer, MigrationPhase, SigningKey, Verifier, VerifyingKey, classical,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
}

/// The ES256 public key `DecodingKey::from_ec_pem` read until now, as a JWK with its alg
/// (here the example key of RFC 7515, Appendix A.3).
const ES256_PUBLIC_JWK: &str = r#"{"kty":"EC","crv":"P-256","alg":"ES256","kid":"2025-01","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;

fn migrating_verifier(ml_dsa: VerifyingKey) -> Result<Verifier, Error> {
    Verifier::builder()
        .allow(&[Algorithm::MlDsa65])
        .allow(&[Algorithm::Es256]) // what Validation::new named: quantum-vulnerable, for the old tokens
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(
            Issuer::new("https://id.example.com")
                .key(ml_dsa)
                .classical_key(classical::from_jwk(ES256_PUBLIC_JWK)?),
        )
        .audience("orders-api")
        .build()
}

fn main() -> Result<(), Error> {
    let key = SigningKey::generate(Algorithm::MlDsa65)?;
    let verifier = migrating_verifier(key.verifying_key())?;

    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock after 1970").as_secs();
    let claims = Claims {
        iss: "https://id.example.com".into(),
        sub: "user-123".into(),
        aud: "orders-api".into(),
        iat: now,
        exp: now + 900,
    };
    // An ES256 token from your current issuer goes through the same call.
    let verified = verifier.verify_as::<Claims>(&key.sign_jwt(&claims)?)?;
    if !verified.post_quantum {
        // Log verified.algorithm, verified.issuer and verified.key_id: who still sends classical tokens?
    }
    let metrics = verifier.metrics();
    println!("post-quantum {} / classical {} / rejected {}", metrics.post_quantum, metrics.classical, metrics.rejected);

    // When the change is over, remove the ES256 line, the phase and the classical key. A classical
    // algorithm left in the allow-list without the phase does not build.
    let leftover = Verifier::builder()
        .allow(&[Algorithm::MlDsa65])
        .allow(&[Algorithm::Es256])
        .issuer(Issuer::new("https://id.example.com").key(key.verifying_key()))
        .audience("orders-api")
        .build();
    assert!(matches!(leftover, Err(Error::Configuration(_))));
    Ok(())
}
```

When `metrics.classical` stays at zero for longer than your longest
classical token lifetime, nothing classical is left in flight for this API.
An issuer that already signs everything with ML-DSA can be pinned with
`Issuer::post_quantum_only()` while others still send classical tokens.
The whole walkthrough, including several issuers, is in the
[`latticegate-jose` README](../../crates/jose/README.md#migration-walkthrough)
and in [Verify during a migration](migration-verify.md).

## Token size

ML-DSA signatures are thousands of bytes, so tokens grow from under a
kilobyte to several. Exact sizes from the crate's own size functions, for a
347-byte claims set
([`latticegate-jose` README](../../crates/jose/README.md#token-sizes)):

| Algorithm | Signature | JWT | Fits a 4,096-byte cookie |
| --- | ---: | ---: | --- |
| ES256 (classical) | 64 B | 657 B | yes |
| ML-DSA-44 | 2,420 B | 3,803 B | yes, barely |
| ML-DSA-65 | 3,309 B | 4,988 B | **no** |
| ML-DSA-87 | 4,627 B | 6,746 B | **no** |

`key.jwt_len(&claims)` gives the exact length of a token before you sign
it. A token you kept in a cookie does not fit any more: keep it on the
server behind an opaque session cookie
([Keep the token on the server](server-side-session.md)), or send it in
`Authorization: Bearer`. Check your own claims against your proxies and
load balancers with `latticegate_policy::check_token` or
`latticegate doctor` ([Check whether tokens fit](token-size.md)).

## What can go wrong

| Symptom | Error | Fix |
| --- | --- | --- |
| `build()` fails: no algorithms are allowed | `Error::Configuration` | `.allow(&[Algorithm::MlDsa65])` or `.allow(profile::PQ_WEB)`; there is no default list. |
| `build()` fails: no audience | `Error::Configuration` | `.audience("orders-api")`; `.any_audience()` only if the issuer issues tokens for this service alone. |
| `build()` fails: a classical algorithm without the migration phase | `Error::Configuration` | Add `.phase(MigrationPhase::AcceptClassicalAndPostQuantum)` during the change, or remove the classical algorithm. |
| `classical::from_jwk` refuses the key | `Error::InvalidKey` | Give it a public JWK with `alg` (or use `classical::from_jwk_as`), not PEM. |
| Every HS256 or ES256 token is refused | `Error::AlgorithmNotAllowed` | HS256 has no equivalent here; ES256 needs the classical feature and the phase above. |
| The claims do not fit your type | `Error::InvalidClaim` | A field your type requires is missing or has another type in the token. |
| A token without `exp` | `Error::MissingClaim` | Issue tokens with `exp`; `jsonwebtoken` required it by default too. |

The matching `ERR_*` codes of the npm package and the command-line tool are
listed in the [error reference](../errors.md#rust-and-cli-equivalents).
