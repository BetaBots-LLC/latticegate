//! Post-quantum JSON Web Tokens: ML-DSA keys, signatures and tokens as
//! standardized in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)
//! (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, key type `AKP`), and a verifier
//! built for migrating from classical tokens without opening a downgrade
//! path.
//!
//! **Status: unaudited.** This crate implements RFC 9964 on top of
//! `latticegate-mldsa`, which implements FIPS 204 and is tested against the
//! NIST ACVP, Wycheproof and CCTV vectors. Neither has been reviewed by a
//! third party, and neither is FIPS 140-3 validated.
//!
//! # Issue and verify a token
//!
//! ```
//! use latticegate_jose::{
//!     AccessClaims, AccessTokenIssuer, Algorithm, Issuer, SigningKey, Verifier, profile,
//! };
//!
//! // Issuer side: one key, kept in your secret store as a private JWK.
//! let issuer = AccessTokenIssuer::builder()
//!     .issuer("https://id.example.com")
//!     .audience("orders-api")
//!     .key(SigningKey::generate(Algorithm::MlDsa65)?)
//!     .build()?;
//! let token = issuer.sign(&AccessClaims::new("user-123"))?;
//! let published = issuer.jwk_set(); // serve it at /.well-known/jwks.json
//!
//! // Verifier side: the issuer's JWK Set, the allowed algorithms, the
//! // token type, and who you are.
//! let verifier = Verifier::builder()
//!     .allow(profile::PQ_WEB)
//!     .issuer(Issuer::new("https://id.example.com").key_set(published))
//!     .audience("orders-api")
//!     .require_type("at+jwt")
//!     .build()?;
//!
//! let verified = verifier.verify(&token)?;
//! assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
//! assert!(verified.post_quantum);
//! # Ok::<(), latticegate_jose::Error>(())
//! ```
//!
//! [`AccessTokenIssuer`] owns `iss`, `aud`, `iat`, `exp` and `jti`, and
//! types every token `at+jwt`. [`SigningKey::sign_jwt`] and the low-level
//! [`SigningKey::sign_jwt_with_header`] sign claims you build yourself, and
//! check none of them.
//!
//! # What the verifier enforces
//!
//! * **An explicit allow-list.** [`VerifierBuilder::allow`] has no default;
//!   name a [`profile`] or the algorithms. `none` is never accepted.
//! * **Keys bound to one algorithm.** Every trusted key carries its own
//!   algorithm (`AKP` keys must have `alg`, RFC 9964, Section 3), and a
//!   token verifies only with a key whose algorithm equals its `alg`
//!   header (RFC 8725, Section 3.1). The header's `kid` only picks among
//!   the keys you configured for the token's issuer.
//! * **Classical tokens only by explicit choice.** Allowing `ES256` or
//!   `RS256` requires [`MigrationPhase::AcceptClassicalAndPostQuantum`];
//!   every classical acceptance is reported in [`Verified::post_quantum`]
//!   and counted in [`Verifier::metrics`]. In
//!   [`MigrationPhase::PostQuantumOnly`] (the default) a configuration that
//!   still mentions a classical algorithm does not build.
//! * **Strict parsing.** Duplicate JSON members, non-canonical base64url,
//!   unknown `crit` extensions and `"b64": false` are rejected; tokens over
//!   16 KiB are rejected before any work.
//! * **Claims.** `exp` is required; `nbf`, `iat` and `aud` are checked
//!   with a leeway and an injectable [`Clock`].
//!
//! # Features
//!
//! * `classical` (off by default): verification-only `ES256`, `Ed25519`,
//!   `EdDSA`, `RS256` and `PS256` keys in [`classical`], for accepting
//!   existing tokens during a migration. Every one is quantum-vulnerable.
//!
//! # Security notes
//!
//! * Signing is always hedged (FIPS 204, Section 3.4) with randomness from
//!   the operating system, and uses the empty context string (RFC 9964,
//!   Section 5). Deterministic signing is not offered.
//! * Private keys are 32-byte seeds (RFC 9964, Section 4). [`SigningKey`]
//!   is zeroized on drop, is not `Clone` or `PartialEq`, and does not print
//!   key material. Copies made by `serde_json` while parsing a private JWK,
//!   and copies the compiler makes, are not reachable; this is best effort.
//! * Verification handles only public data. Signing inherits the
//!   side-channel properties and limits of `latticegate-mldsa` (see its
//!   README); nothing here is described as constant-time.

#![forbid(unsafe_code)]

mod alg;
mod b64;
pub mod classical;
mod error;
mod issuer;
mod json;
mod jwk;
pub mod jws;
mod jwt;
pub mod profile;
mod signer;
pub mod size;
mod verifier;

pub use alg::Algorithm;
pub use error::{Error, ErrorKind};
pub use issuer::{
    ACCESS_TOKEN_TYPE, AccessClaims, AccessTokenIssuer, AccessTokenIssuerBuilder, ISSUER_CLAIMS,
    IssueOptions, MAX_LIFETIME_SECS, TEST_TOKEN_CLAIM,
};
pub use jwk::{JwkSet, SigningKey, SkippedKey, VerifyingKey};
pub use jwt::{Audience, Claims, Clock, DEFAULT_LIFETIME_SECS, FixedClock, SystemClock};
pub use latticegate_rng::{RandomError, SecureRandom, SystemRandom};
pub use signer::{
    DEFAULT_MAX_SIGNATURES_IN_FLIGHT, DEFAULT_SIGNER_TIMEOUT, MAX_SIGNATURES_IN_FLIGHT,
    MAX_SIGNER_TIMEOUT, SignFuture, Signer, SignerError,
};
pub use verifier::{
    DEFAULT_LEEWAY_SECS, Issuer, MAX_LEEWAY_SECS, Metrics, MigrationPhase, Verified, Verifier,
    VerifierBuilder,
};
#[cfg(feature = "hazmat-external-signature")]
pub use {
    jwk::DetachedSigningKey,
    verifier::{ExternalVerification, SignatureCheck},
};

/// Compiles and runs the README examples as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
