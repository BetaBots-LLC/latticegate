//! The migration verifier: trusted issuers, an explicit algorithm
//! allow-list, a migration phase, claim validation and metering.
//!
//! With the `hazmat-external-signature` feature (off by default, and not for
//! applications) it also has [`Verifier::verify_external`], which makes
//! every check but the ML-DSA verification of the signature and leaves that
//! to the caller. It exists for the WebAssembly bindings of the npm package,
//! which run that one operation in the JavaScript runtime's own
//! implementation (decision record 0014). [`ExternalVerification::finish`]
//! believes the verdict it is given: `true` must be the result of
//! ML-DSA.Verify over exactly the public key, message and signature of
//! [`SignatureCheck`]; anything else, `finish(true)` above all, accepts
//! forged tokens.

use core::fmt;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::classical::ClassicalVerifier;
use crate::json::{self, JsonError};
use crate::jwk::TrustedKey;
use crate::jws::{self, Header};
use crate::jwt::{self, Clock, SystemClock, Validation};
use crate::{Algorithm, Claims, Error, JwkSet, VerifyingKey};

/// Default clock-skew allowance for `exp`, `nbf` and `iat`: 60 seconds.
pub const DEFAULT_LEEWAY_SECS: i64 = 60;

/// Largest clock-skew allowance [`VerifierBuilder::leeway`] accepts: 600
/// seconds (ten minutes). The leeway is in seconds; a larger value is far
/// more likely a unit mistake (milliseconds) than real clock skew, and a
/// large enough one would switch `exp` off.
pub const MAX_LEEWAY_SECS: i64 = 600;

/// Where a deployment is in its move to post-quantum tokens.
///
/// The default, when you do not set a phase, is
/// [`PostQuantumOnly`](Self::PostQuantumOnly).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MigrationPhase {
    /// Accept tokens signed with an allowed classical algorithm by a
    /// trusted classical key, alongside post-quantum tokens. Every
    /// classical token is reported ([`Verified::post_quantum`] is `false`)
    /// and counted ([`Metrics::classical`]) so that you know when it is
    /// safe to move on.
    AcceptClassicalAndPostQuantum,
    /// Accept post-quantum tokens only. A classical algorithm in the
    /// allow-list is refused when the verifier is built, so a configuration
    /// left over from the transition cannot re-open the classical path.
    /// Classical keys still configured for an issuer (for example in its
    /// JWK Set) are inert: no token can select them, because no classical
    /// algorithm is allowed.
    #[default]
    PostQuantumOnly,
}

/// An issuer you trust (the `iss` claim) and the keys it signs with.
///
/// ```
/// use latticegate_jose::{Algorithm, Issuer, SigningKey};
///
/// let key = SigningKey::generate(Algorithm::MlDsa65)?;
/// let issuer = Issuer::new("https://id.example.com").key(key.verifying_key());
/// # Ok::<(), latticegate_jose::Error>(())
/// ```
#[derive(Clone)]
pub struct Issuer {
    name: String,
    keys: Vec<TrustedKey>,
    post_quantum_only: bool,
}

impl Issuer {
    /// An issuer identified by its exact `iss` value.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            keys: Vec::new(),
            post_quantum_only: false,
        }
    }

    /// Trusts an ML-DSA key of this issuer.
    #[must_use]
    pub fn key(mut self, key: VerifyingKey) -> Self {
        self.keys.push(TrustedKey::PostQuantum(key));
        self
    }

    /// Trusts every key of a JWK Set published by this issuer.
    #[must_use]
    pub fn key_set(mut self, set: JwkSet) -> Self {
        self.keys.extend(set.keys);
        self
    }

    /// Trusts a classical (quantum-vulnerable) key of this issuer, for the
    /// migration. It is used only in
    /// [`MigrationPhase::AcceptClassicalAndPostQuantum`] and only for an
    /// algorithm you allowed.
    #[must_use]
    pub fn classical_key(mut self, key: impl ClassicalVerifier + 'static) -> Self {
        self.keys.push(TrustedKey::Classical(Arc::new(key)));
        self
    }

    /// Pins this issuer to post-quantum algorithms, whatever the verifier's
    /// phase: its classical keys (added with
    /// [`classical_key`](Self::classical_key) or found in its JWK Set) are
    /// ignored, so a forged classical token cannot impersonate it.
    ///
    /// Use it during the migration for every issuer that already signs
    /// everything with ML-DSA, while the verifier still accepts classical
    /// tokens from the others. In
    /// [`MigrationPhase::AcceptClassicalAndPostQuantum`], each trusted
    /// classical key remains a way to forge tokens for its issuer once
    /// classical signatures can be forged; this removes that way issuer by
    /// issuer, before the whole verifier switches.
    #[must_use]
    pub fn post_quantum_only(mut self) -> Self {
        self.post_quantum_only = true;
        self
    }

    /// The `iss` value.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<(Algorithm, Option<&str>)> = self
            .keys
            .iter()
            .map(|key| (key.algorithm(), key.kid()))
            .collect();
        f.debug_struct("Issuer")
            .field("name", &self.name)
            .field("keys", &keys)
            .field("post_quantum_only", &self.post_quantum_only)
            .finish()
    }
}

/// A token that verified and passed every check.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Verified<C> {
    /// The claims.
    pub claims: C,
    /// The protected header.
    pub header: Header,
    /// The algorithm that verified the signature.
    pub algorithm: Algorithm,
    /// `true` if that algorithm is post-quantum (ML-DSA). Log and meter
    /// this: it is how you know how much classical traffic remains.
    pub post_quantum: bool,
    /// The `iss` of the trusted issuer whose key verified the token.
    pub issuer: String,
    /// The ID of the key that verified the token, if it has one.
    pub key_id: Option<String>,
}

/// Counts kept by a [`Verifier`] since it was built, for live detection of
/// remaining classical traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Metrics {
    /// Tokens accepted with a post-quantum algorithm.
    pub post_quantum: u64,
    /// Tokens accepted with a classical (quantum-vulnerable) algorithm.
    pub classical: u64,
    /// Tokens rejected, for any reason.
    pub rejected: u64,
    /// Tokens accepted, per algorithm (only algorithms with a non-zero
    /// count are listed).
    pub accepted_by_algorithm: Vec<(Algorithm, u64)>,
}

struct Counters {
    accepted: [AtomicU64; Algorithm::ALL.len()],
    rejected: AtomicU64,
}

impl Counters {
    fn new() -> Self {
        Self {
            accepted: core::array::from_fn(|_| AtomicU64::new(0)),
            rejected: AtomicU64::new(0),
        }
    }
}

/// Verifies JWTs from trusted issuers under an explicit policy.
///
/// Build one with [`Verifier::builder`]. A verifier is immutable, cheap to
/// share between threads (`Arc<Verifier>`), and counts what it accepts and
/// rejects ([`metrics`](Self::metrics)).
///
/// Verification proceeds in this order, and stops at the first failure:
///
/// 1. The token's length is checked against the limit (16 KiB by default),
///    before any decoding.
/// 2. It is split into three canonical base64url parts; the header is
///    parsed as JSON without duplicate members.
/// 3. `alg` must be one you allowed (`none` never is); `crit` may list only
///    `b64`; `"b64": false` is rejected; `typ` is checked if you require one.
/// 4. The claims are parsed (JSON object, no duplicate members) and `iss`
///    must be a trusted issuer.
/// 5. The key is chosen among that issuer's keys only: those whose own
///    algorithm equals the header's `alg`, and, if the token has a `kid`,
///    whose key ID equals it. Without a `kid`, the issuer must have exactly
///    one such key.
/// 6. The signature is verified.
/// 7. `exp` (required), `nbf`, `iat` and `aud` are checked.
///
/// One verifier serves one audience (a resource server or API), so
/// "post-quantum only" can be switched on per audience.
pub struct Verifier {
    issuers: HashMap<String, Vec<TrustedKey>>,
    allowed: Vec<Algorithm>,
    phase: MigrationPhase,
    validation: Validation,
    clock: Arc<dyn Clock>,
    max_token_len: usize,
    required_type: Option<String>,
    counters: Counters,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut issuers: Vec<&str> = self.issuers.keys().map(String::as_str).collect();
        issuers.sort_unstable();
        f.debug_struct("Verifier")
            .field("issuers", &issuers)
            .field("allowed", &self.allowed)
            .field("phase", &self.phase)
            .field("audiences", &self.validation.audiences)
            .field("leeway", &self.validation.leeway)
            .field("max_token_len", &self.max_token_len)
            .finish_non_exhaustive()
    }
}

impl Verifier {
    /// Starts building a verifier. You must name the allowed algorithms
    /// ([`allow`](VerifierBuilder::allow)), at least one
    /// [`issuer`](VerifierBuilder::issuer), and the
    /// [`audience`](VerifierBuilder::audience).
    #[must_use]
    pub fn builder() -> VerifierBuilder {
        VerifierBuilder {
            issuers: Vec::new(),
            allowed: Vec::new(),
            phase: None,
            audiences: Vec::new(),
            any_audience: false,
            leeway: DEFAULT_LEEWAY_SECS,
            clock: Arc::new(SystemClock),
            max_token_len: jws::DEFAULT_MAX_TOKEN_LEN,
            required_type: None,
        }
    }

    /// Verifies a JWT and returns its claims as [`Claims`].
    ///
    /// # Errors
    ///
    /// Any [`Error`]; [`Error::kind`] says whether the token was malformed,
    /// rejected by policy, or had an invalid signature.
    pub fn verify(&self, token: &str) -> Result<Verified<Claims>, Error> {
        self.verify_as(token)
    }

    /// Verifies a JWT and deserializes its claims into your own type, or
    /// into `serde_json::Map<String, serde_json::Value>` for the raw JSON.
    ///
    /// The registered claims are checked on the JSON before your type
    /// sees them, so validation does not depend on how you declare them.
    ///
    /// # Errors
    ///
    /// As [`verify`](Self::verify); [`Error::InvalidClaim`] if the claims
    /// do not deserialize into `C`.
    pub fn verify_as<C: DeserializeOwned>(&self, token: &str) -> Result<Verified<C>, Error> {
        let outcome = self.verify_inner(token);
        match &outcome {
            Ok(verified) => {
                self.counters.accepted[verified.algorithm.index()].fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.counters.rejected.fetch_add(1, Ordering::Relaxed);
            }
        }
        outcome
    }

    fn verify_inner<C: DeserializeOwned>(&self, token: &str) -> Result<Verified<C>, Error> {
        self.verify_with(token, |key, signing_input, signature| match key {
            TrustedKey::PostQuantum(key) => key.verify(signing_input, signature),
            TrustedKey::Classical(key) => key
                .verify(signing_input, signature)
                .map_err(|_| Error::InvalidSignature),
        })
    }

    /// Every check of [`verify_as`](Self::verify_as), in its order, with the
    /// signature checked by `check_signature` (step 6).
    fn verify_with<C, F>(&self, token: &str, check_signature: F) -> Result<Verified<C>, Error>
    where
        C: DeserializeOwned,
        F: FnOnce(&TrustedKey, &[u8], &[u8]) -> Result<(), Error>,
    {
        let compact = jws::parse_compact(token, self.max_token_len)?;
        let header = compact.header;
        let alg = header
            .algorithm()
            .ok_or(Error::Malformed("the header has no alg"))?;
        if !self.allowed.contains(&alg) {
            return Err(Error::AlgorithmNotAllowed {
                algorithm: alg.name().to_owned(),
            });
        }
        if let Some(required) = &self.required_type {
            let matches = header
                .typ()
                .is_some_and(|typ| same_media_type(typ, required));
            if !matches {
                return Err(Error::TypeMismatch);
            }
        }
        let claims = json::parse_object(&compact.payload).map_err(|error| {
            Error::Malformed(match error {
                JsonError::Duplicate => "the claims have a duplicate member name",
                JsonError::NotObject => "the payload is not a JSON object, so it is not a JWT",
                JsonError::Syntax => "the payload is not valid UTF-8 JSON",
                JsonError::TooDeep => "the claims are nested more than 127 levels deep",
            })
        })?;
        let issuer = match claims.get("iss") {
            Some(Value::String(issuer)) => issuer.as_str(),
            Some(_) => return Err(Error::InvalidClaim("iss must be a string")),
            None => return Err(Error::MissingClaim("iss")),
        };
        let (issuer_name, keys) =
            self.issuers
                .get_key_value(issuer)
                .ok_or_else(|| Error::UnknownIssuer {
                    issuer: crate::error::sanitize(issuer),
                })?;
        let key = select_key(keys, alg, header.key_id())?;
        check_signature(key, compact.signing_input.as_bytes(), &compact.signature)?;
        jwt::validate(&claims, &self.validation, self.clock.now())?;
        let key_id = key.kid().map(str::to_owned);
        let claims: C = serde_json::from_value(Value::Object(claims))
            .map_err(|_| Error::InvalidClaim("the claims do not match the expected type"))?;
        Ok(Verified {
            claims,
            header,
            algorithm: alg,
            post_quantum: alg.is_post_quantum(),
            issuer: issuer_name.clone(),
            key_id,
        })
    }

    /// Counts since the verifier was built.
    #[must_use]
    pub fn metrics(&self) -> Metrics {
        let mut metrics = Metrics {
            post_quantum: 0,
            classical: 0,
            rejected: self.counters.rejected.load(Ordering::Relaxed),
            accepted_by_algorithm: Vec::new(),
        };
        for alg in Algorithm::ALL {
            let count = self.counters.accepted[alg.index()].load(Ordering::Relaxed);
            if count == 0 {
                continue;
            }
            if alg.is_post_quantum() {
                metrics.post_quantum = metrics.post_quantum.saturating_add(count);
            } else {
                metrics.classical = metrics.classical.saturating_add(count);
            }
            metrics.accepted_by_algorithm.push((alg, count));
        }
        metrics
    }

    /// The migration phase this verifier enforces.
    #[must_use]
    pub fn phase(&self) -> MigrationPhase {
        self.phase
    }

    /// The algorithms this verifier accepts.
    #[must_use]
    pub fn allowed_algorithms(&self) -> &[Algorithm] {
        &self.allowed
    }

    /// The longest token this verifier reads, in bytes
    /// ([`VerifierBuilder::max_token_len`], by default
    /// [`jws::DEFAULT_MAX_TOKEN_LEN`]); a longer one is refused with
    /// [`Error::TokenTooLarge`] before anything is decoded.
    #[must_use]
    pub fn max_token_len(&self) -> usize {
        self.max_token_len
    }

    /// **Hazardous: for the WebAssembly bindings, not for applications;
    /// use [`verify`](Self::verify).** Every check of
    /// [`verify_as`](Self::verify_as), in its order, except that the ML-DSA
    /// verification of step 6 is left to the caller, who runs it in another
    /// implementation (decision record 0014). Nothing returned here says
    /// that a token is valid until [`ExternalVerification::finish`] is given
    /// the true result of that verification.
    ///
    /// The checks before the signature run here and return their error as
    /// [`verify_as`](Self::verify_as) would. If they pass, the result holds
    /// the [`SignatureCheck`] to perform and the outcome of every check
    /// after it; [`ExternalVerification::finish`] combines that outcome with
    /// the caller's verdict, so that the order of the checks, and therefore
    /// which error a bad token gets, is the same as here. A classical key is
    /// checked here, and the result then needs no verdict. Not counted in
    /// [`metrics`](Self::metrics).
    ///
    /// # Errors
    ///
    /// As [`verify_as`](Self::verify_as), for the checks before the
    /// signature.
    #[cfg(feature = "hazmat-external-signature")]
    pub fn verify_external<C: DeserializeOwned>(
        &self,
        token: &str,
    ) -> Result<ExternalVerification<C>, Error> {
        let mut check = None;
        let if_valid = self.verify_with(token, |key, signing_input, signature| match key {
            TrustedKey::PostQuantum(key) => {
                check = Some(SignatureCheck {
                    algorithm: key.algorithm(),
                    public_key: key.to_bytes(),
                    message: signing_input.to_vec(),
                    signature: signature.to_vec(),
                });
                Ok(())
            }
            TrustedKey::Classical(key) => key
                .verify(signing_input, signature)
                .map_err(|_| Error::InvalidSignature),
        });
        match check {
            Some(check) => Ok(ExternalVerification {
                check: Some(check),
                if_valid,
            }),
            // An earlier check failed, or the key was classical and checked here.
            None => if_valid.map(|verified| ExternalVerification {
                check: None,
                if_valid: Ok(verified),
            }),
        }
    }
}

/// The ML-DSA verification a caller of [`Verifier::verify_external`] must
/// perform: `ML-DSA.Verify(public_key, message, signature, ctx = "")`
/// (FIPS 204, Algorithm 3; RFC 9964, Section 5 fixes the empty context).
/// Only [`Verifier::verify_external`] makes one.
#[cfg(feature = "hazmat-external-signature")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "a token is not verified until this signature is checked and its verdict passed to ExternalVerification::finish"]
pub struct SignatureCheck {
    algorithm: Algorithm,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

#[cfg(feature = "hazmat-external-signature")]
impl SignatureCheck {
    /// The ML-DSA parameter set: the header's `alg`, which is also the key's.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The encoded public key the verifier selected (FIPS 204 `pk`).
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The JWS signing input, `BASE64URL(header) || '.' || BASE64URL(payload)`.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// The decoded signature, of any length (a wrong length does not verify).
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// What [`Verifier::verify_external`] returns: the signature check to
/// perform, and, kept inside until [`finish`](Self::finish), the outcome of
/// the checks that follow it. Only [`Verifier::verify_external`] makes one.
#[cfg(feature = "hazmat-external-signature")]
#[derive(Debug)]
#[must_use = "the token is not verified: check the signature and call finish with the verdict"]
pub struct ExternalVerification<C> {
    check: Option<SignatureCheck>,
    if_valid: Result<Verified<C>, Error>,
}

#[cfg(feature = "hazmat-external-signature")]
impl<C> ExternalVerification<C> {
    /// The ML-DSA verification to perform, or `None` if the signature was
    /// already checked (a classical key).
    #[must_use]
    pub fn signature_check(&self) -> Option<&SignatureCheck> {
        self.check.as_ref()
    }

    /// The result of verification given the verdict of the
    /// [`SignatureCheck`]: [`Error::InvalidSignature`] if it was `false`,
    /// otherwise the outcome of the checks that follow the signature. The
    /// verdict is ignored when there was no check to perform.
    ///
    /// **`signature_valid` is believed.** It must be the result of
    /// ML-DSA.Verify (FIPS 204, Algorithm 3, empty context) over exactly the
    /// public key, message and signature that
    /// [`signature_check`](Self::signature_check) returned, made by a
    /// correct implementation. Passing `true` for any other reason, or a
    /// result over other bytes, makes this accept forged tokens: the
    /// [`Verified`] it returns then proves nothing. It exists for the
    /// WebAssembly bindings (decision record 0014); applications use
    /// [`Verifier::verify`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSignature`], or the first check after the signature
    /// that failed.
    pub fn finish(self, signature_valid: bool) -> Result<Verified<C>, Error> {
        match self.check {
            Some(_) if !signature_valid => Err(Error::InvalidSignature),
            _ => self.if_valid,
        }
    }
}

/// Chooses the verification key among one issuer's keys (RFC 8725,
/// Sections 3.1 and 3.10): the header's `alg` must be the key's own
/// algorithm, and `kid`, when present, must match exactly.
fn select_key<'a>(
    keys: &'a [TrustedKey],
    alg: Algorithm,
    kid: Option<&str>,
) -> Result<&'a TrustedKey, Error> {
    let mut candidates = keys.iter().filter(|key| key.algorithm() == alg);
    match kid {
        Some(kid) => candidates
            .find(|key| key.kid() == Some(kid))
            .ok_or_else(|| Error::KeyNotFound {
                kid: Some(crate::error::sanitize(kid)),
            }),
        None => {
            let first = candidates.next().ok_or(Error::KeyNotFound { kid: None })?;
            let others = candidates.count();
            if others == 0 {
                Ok(first)
            } else {
                Err(Error::AmbiguousKey {
                    candidates: others.saturating_add(1),
                })
            }
        }
    }
}

/// RFC 7515, Section 4.1.9: `typ` values compare case-insensitively, and
/// `application/` may be omitted.
fn same_media_type(received: &str, required: &str) -> bool {
    fn strip(value: &str) -> &str {
        let prefix = "application/";
        // `get`, not indexing: `typ` comes from the token, and its 13th byte
        // may fall inside a multi-byte character, where slicing a `str`
        // panics (found by the `jws` and `bearer` fuzz targets).
        match value.get(..prefix.len()) {
            Some(head) if head.eq_ignore_ascii_case(prefix) => &value[prefix.len()..],
            _ => value,
        }
    }
    strip(received).eq_ignore_ascii_case(strip(required))
}

/// Builds a [`Verifier`]. Every inconsistency is reported by
/// [`build`](Self::build) with what to change.
///
/// ```
/// use latticegate_jose::{Algorithm, Claims, Issuer, SigningKey, Verifier, profile};
///
/// let key = SigningKey::generate(Algorithm::MlDsa65)?;
/// let token = key.sign_jwt(&Claims::new("https://id.example.com", "user-123", "orders-api"))?;
///
/// let verifier = Verifier::builder()
///     .allow(profile::PQ_WEB)
///     .issuer(Issuer::new("https://id.example.com").key(key.verifying_key()))
///     .audience("orders-api")
///     .build()?;
/// let verified = verifier.verify(&token)?;
/// assert!(verified.post_quantum);
/// # Ok::<(), latticegate_jose::Error>(())
/// ```
pub struct VerifierBuilder {
    issuers: Vec<Issuer>,
    allowed: Vec<Algorithm>,
    phase: Option<MigrationPhase>,
    audiences: Vec<String>,
    any_audience: bool,
    leeway: i64,
    clock: Arc<dyn Clock>,
    max_token_len: usize,
    required_type: Option<String>,
}

impl fmt::Debug for VerifierBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifierBuilder")
            .field("issuers", &self.issuers)
            .field("allowed", &self.allowed)
            .field("phase", &self.phase)
            .field("audiences", &self.audiences)
            .finish_non_exhaustive()
    }
}

impl VerifierBuilder {
    /// Adds algorithms to the allow-list. There is no default list: name a
    /// profile ([`profile::PQ_WEB`](crate::profile::PQ_WEB),
    /// [`profile::CNSA2`](crate::profile::CNSA2)) or the algorithms
    /// themselves. Call it again to add more.
    #[must_use]
    pub fn allow(mut self, algorithms: &[Algorithm]) -> Self {
        for alg in algorithms {
            if !self.allowed.contains(alg) {
                self.allowed.push(*alg);
            }
        }
        self
    }

    /// Sets the migration phase. Without this call the verifier is
    /// [`MigrationPhase::PostQuantumOnly`].
    #[must_use]
    pub fn phase(mut self, phase: MigrationPhase) -> Self {
        self.phase = Some(phase);
        self
    }

    /// Trusts an issuer and its keys.
    #[must_use]
    pub fn issuer(mut self, issuer: Issuer) -> Self {
        self.issuers.push(issuer);
        self
    }

    /// Accepts tokens whose `aud` contains `audience` (RFC 8725, Section
    /// 3.9). Call it again to accept several. It cannot be combined with
    /// [`any_audience`](Self::any_audience).
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences.push(audience.into());
        self
    }

    /// Accepts tokens for any audience, including tokens without `aud`.
    /// Only for an issuer that issues tokens for this verifier alone: if the
    /// issuer serves other relying parties, their tokens are accepted here
    /// too (RFC 8725, Section 3.9). It cannot be combined with
    /// [`audience`](Self::audience): [`build`](Self::build) refuses the
    /// pair rather than silently dropping the audience check.
    #[must_use]
    pub fn any_audience(mut self) -> Self {
        self.any_audience = true;
        self
    }

    /// Clock-skew allowance, in **seconds**, for `exp`, `nbf` and `iat`
    /// (default [`DEFAULT_LEEWAY_SECS`]; at most [`MAX_LEEWAY_SECS`]).
    #[must_use]
    pub fn leeway(mut self, seconds: i64) -> Self {
        self.leeway = seconds;
        self
    }

    /// Uses another clock (default: the system clock).
    #[must_use]
    pub fn clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Longest token accepted, in bytes (default
    /// [`jws::DEFAULT_MAX_TOKEN_LEN`]). Checked before any work.
    #[must_use]
    pub fn max_token_len(mut self, bytes: usize) -> Self {
        self.max_token_len = bytes;
        self
    }

    /// Requires this `typ` header (RFC 8725, Section 3.11), for example
    /// `"at+jwt"` for OAuth access tokens (RFC 9068). Compared
    /// case-insensitively, with or without `application/`.
    #[must_use]
    pub fn require_type(mut self, typ: impl Into<String>) -> Self {
        self.required_type = Some(typ.into());
        self
    }

    /// Checks the configuration and builds the verifier.
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`], saying what to change, when: no algorithm
    /// is allowed; a classical algorithm is allowed without
    /// [`MigrationPhase::AcceptClassicalAndPostQuantum`], or that phase is
    /// set with no classical algorithm or no post-quantum algorithm
    /// allowed; no issuer is trusted, an issuer is listed twice, or an
    /// issuer has no key usable under the allowed algorithms (and its
    /// [`post_quantum_only`](Issuer::post_quantum_only) pin); a classical
    /// key claims a post-quantum algorithm; an issuer has two keys with the
    /// same algorithm and key ID; no audience is configured and
    /// [`any_audience`](Self::any_audience) was not called, or both were;
    /// the leeway is negative or above [`MAX_LEEWAY_SECS`]; or the token
    /// limit is zero.
    ///
    /// Classical keys of an issuer are kept only for allowed classical
    /// algorithms in the migration phase and are otherwise inert; they are
    /// not an error, so that the same issuer configuration works before and
    /// after the switch.
    pub fn build(self) -> Result<Verifier, Error> {
        let config = |message: String| Err(Error::Configuration(message));
        if self.allowed.is_empty() {
            return config(
                "no algorithms are allowed: call .allow(profile::PQ_WEB), .allow(profile::CNSA2) \
                 or .allow(&[Algorithm::MlDsa65]); there is deliberately no default list"
                    .to_owned(),
            );
        }
        let phase = self.phase.unwrap_or_default();
        let classical: Vec<Algorithm> = self
            .allowed
            .iter()
            .copied()
            .filter(|alg| !alg.is_post_quantum())
            .collect();
        match phase {
            MigrationPhase::PostQuantumOnly => {
                if let Some(alg) = classical.first() {
                    return config(format!(
                        "{alg} is quantum-vulnerable and the phase is PostQuantumOnly; remove it \
                         from the allowed algorithms. Accept it with \
                         .phase(MigrationPhase::AcceptClassicalAndPostQuantum) only during a \
                         migration, while your issuers still sign with it"
                    ));
                }
            }
            MigrationPhase::AcceptClassicalAndPostQuantum => {
                if classical.is_empty() {
                    return config(
                        "the phase accepts classical tokens but no classical algorithm is \
                         allowed; drop the phase (the default is post-quantum only). Only if \
                         your issuers still sign classical tokens, allow the ones they use today \
                         (for example .allow(&[Algorithm::Es256]))"
                            .to_owned(),
                    );
                }
                if classical.len() == self.allowed.len() {
                    return config(
                        "the phase accepts classical and post-quantum tokens but no \
                         post-quantum algorithm is allowed; add .allow(profile::PQ_WEB) (or \
                         profile::CNSA2) so that the migration can start"
                            .to_owned(),
                    );
                }
            }
        }
        if self.issuers.is_empty() {
            return config(
                "no issuer is trusted: add .issuer(Issuer::new(\"https://your-issuer\").key(...))"
                    .to_owned(),
            );
        }
        let mut issuers: HashMap<String, Vec<TrustedKey>> = HashMap::new();
        for issuer in self.issuers {
            let name = crate::error::sanitize(&issuer.name);
            for key in &issuer.keys {
                if let TrustedKey::Classical(key) = key {
                    if key.algorithm().is_post_quantum() {
                        return config(format!(
                            "a classical key of issuer \"{name}\" claims the post-quantum \
                             algorithm {}; ML-DSA keys are added with Issuer::key",
                            key.algorithm()
                        ));
                    }
                }
            }
            let post_quantum_only = issuer.post_quantum_only;
            let usable: Vec<TrustedKey> = issuer
                .keys
                .into_iter()
                .filter(|key| self.allowed.contains(&key.algorithm()))
                .filter(|key| !post_quantum_only || key.algorithm().is_post_quantum())
                .collect();
            if usable.is_empty() {
                return config(format!(
                    "issuer \"{name}\" has no key for any allowed algorithm; add its keys or \
                     allow the algorithm its keys use{}",
                    if post_quantum_only {
                        " (it is pinned with post_quantum_only, so its classical keys do not count)"
                    } else {
                        ""
                    }
                ));
            }
            for (index, key) in usable.iter().enumerate() {
                let duplicate = usable[..index].iter().any(|earlier| {
                    earlier.algorithm() == key.algorithm()
                        && earlier.kid().is_some()
                        && earlier.kid() == key.kid()
                });
                if duplicate {
                    return config(format!(
                        "issuer \"{name}\" has two {} keys with the same kid; key IDs must pick \
                         exactly one key",
                        key.algorithm()
                    ));
                }
            }
            if issuers.insert(issuer.name, usable).is_some() {
                return config(format!(
                    "issuer \"{name}\" is listed twice; put all its keys in one Issuer"
                ));
            }
        }
        if self.audiences.is_empty() && !self.any_audience {
            return config(
                "no audience is configured; add .audience(\"your-api\") so that tokens issued \
                 for other services are rejected (RFC 8725, Section 3.9). Only if this issuer \
                 issues tokens for this service alone may .any_audience() switch that check off"
                    .to_owned(),
            );
        }
        if !self.audiences.is_empty() && self.any_audience {
            return config(
                "both .audience(..) and .any_audience() are set; keep .audience(..), which \
                 rejects tokens issued for other services (RFC 8725, Section 3.9), and remove \
                 .any_audience(), which switches that check off"
                    .to_owned(),
            );
        }
        if self.leeway < 0 {
            return config(format!(
                "the leeway is {} seconds and must not be negative; use 0 to {MAX_LEEWAY_SECS} \
                 seconds (default {DEFAULT_LEEWAY_SECS})",
                self.leeway
            ));
        }
        if self.leeway > MAX_LEEWAY_SECS {
            return config(format!(
                "the leeway is {} seconds, above the maximum of {MAX_LEEWAY_SECS}; use \
                 {DEFAULT_LEEWAY_SECS} (the default) or less: it is in seconds, not milliseconds, \
                 and only covers clock skew between servers",
                self.leeway
            ));
        }
        if self.max_token_len == 0 {
            return config(
                "the token length limit is zero, so no token would be accepted; keep the default \
                 (16 KiB) or set the length of the largest token your issuers send"
                    .to_owned(),
            );
        }
        Ok(Verifier {
            issuers,
            allowed: self.allowed,
            phase,
            validation: Validation {
                audiences: (!self.any_audience).then_some(self.audiences),
                leeway: self.leeway,
            },
            clock: self.clock,
            max_token_len: self.max_token_len,
            required_type: self.required_type,
            counters: Counters::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::same_media_type;

    #[test]
    fn media_types_compare_like_rfc_7515() {
        assert!(same_media_type("at+jwt", "at+jwt"));
        assert!(same_media_type("AT+JWT", "at+jwt"));
        assert!(same_media_type("application/at+jwt", "at+jwt"));
        assert!(same_media_type("at+jwt", "Application/AT+jwt"));
        assert!(!same_media_type("jwt", "at+jwt"));
        assert!(!same_media_type("application/", "at+jwt"));
    }
}
