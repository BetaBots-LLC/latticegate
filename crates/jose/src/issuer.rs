//! Issuing OAuth 2.0 access tokens (RFC 9068) and publishing the keys that
//! verify them.

use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use latticegate_rng::{SecureRandom, SystemRandom};
use serde_json::{Map, Value};

use crate::jws::{self, Header};
use crate::jwt::{Clock, DEFAULT_LIFETIME_SECS, FixedClock, SystemClock};
use crate::signer::{
    DEFAULT_MAX_SIGNATURES_IN_FLIGHT, DEFAULT_SIGNER_TIMEOUT, MAX_SIGNATURES_IN_FLIGHT,
    MAX_SIGNER_TIMEOUT, RemoteKey,
};
use crate::{Algorithm, Error, Issuer, JwkSet, Signer, SigningKey, Verifier, VerifyingKey, b64};

/// The `typ` header of an OAuth 2.0 access token: `"at+jwt"` (RFC 9068,
/// Section 2.1). Every token of an [`AccessTokenIssuer`] carries it, and the
/// `latticegate-tower` layer requires it by default, so that an ID token or
/// another JWT of the same issuer is never taken for an access token
/// (RFC 8725, Section 3.11).
pub const ACCESS_TOKEN_TYPE: &str = "at+jwt";

/// The longest lifetime an [`AccessTokenIssuer`] gives a token: one day
/// (86 400 seconds), as in the TypeScript `createIssuer`. The default is
/// [`DEFAULT_LIFETIME_SECS`] (five minutes).
pub const MAX_LIFETIME_SECS: i64 = 86_400;

/// The claims an [`AccessTokenIssuer`] sets on every token itself. An
/// [`AccessClaims`] that names one of them in [`extra`](AccessClaims::extra)
/// is refused by [`AccessTokenIssuer::sign`].
pub const ISSUER_CLAIMS: [&str; 6] = ["iss", "aud", "iat", "exp", "nbf", "jti"];

/// The claim that marks a token as issued by a test helper
/// ([`AccessTokenIssuer::sign_test_token`]). [`AccessTokenIssuer::sign`]
/// refuses claims that name it, and every verifier of `latticegate-tower`
/// and of the npm package that was not built by a test issuer refuses a
/// token carrying it, whatever its value: a test issuer wired into a real
/// service by mistake fails loudly, and a real issuer cannot produce tokens
/// that look like test tokens.
pub const TEST_TOKEN_CLAIM: &str = "latticegate_test_token";

/// Bytes of randomness in every `jti`: 128 bits, as the TypeScript issuer.
const JTI_BYTES: usize = 16;

/// The latest time an [`AccessTokenIssuer`] signs at, or lets a token
/// expire at: 9999-12-31T23:59:59Z, in seconds since the Unix epoch. Every
/// value up to it is exact in a JavaScript number (below 2^53).
const LATEST_TIME: i64 = 253_402_300_799;

/// The claims a caller chooses for an access token issued by an
/// [`AccessTokenIssuer`]: the subject, optionally `client_id` and `scope`,
/// and claims of your own.
///
/// Every token is typed `at+jwt` as RFC 9068 defines and always carries
/// `iss`, `aud`, `iat`, `exp` and `jti`, which the issuer sets. You supply
/// `sub`, and `client_id` if the token is for an OAuth client: RFC 9068,
/// Section 2.2 requires `client_id` in a complete access token, and this
/// crate does not invent one, so a token without it is not a complete RFC
/// 9068 access token (verifiers of this project accept it all the same).
///
/// There is no field for `iss`, `aud`, `iat`, `exp`, `nbf` or `jti`: the
/// issuer owns them ([`ISSUER_CLAIMS`]). Naming one of them in
/// [`extra`](Self::extra) (for example with [`with`](Self::with)) makes
/// [`AccessTokenIssuer::sign`] return [`Error::Configuration`] instead of
/// signing, so no call can mint a token for another audience or one that
/// outlives the issuer's lifetime.
///
/// ```
/// use latticegate_jose::AccessClaims;
///
/// let claims = AccessClaims::new("user-123")
///     .client_id("orders-web")
///     .scope("orders:read orders:write")
///     .with("tenant", "acme");
/// assert_eq!(claims.sub, "user-123");
/// ```
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct AccessClaims {
    /// Subject (`sub`): the user, or the client for a token issued to a
    /// client on its own behalf (RFC 9068, Section 2.2). Must not be empty.
    pub sub: String,
    /// The OAuth client the token was issued to (`client_id`, RFC 9068,
    /// Section 2.2; RFC 8693, Section 4.3). RFC 9068 requires it; set it
    /// whenever the token is issued to an OAuth client.
    pub client_id: Option<String>,
    /// Space-delimited scopes (`scope`, RFC 9068, Section 2.2.3; RFC 6749,
    /// Section 3.3), such as `"orders:read orders:write"`.
    pub scope: Option<String>,
    /// Every other claim. Must not name a claim the issuer owns
    /// ([`ISSUER_CLAIMS`]) or one of the fields above.
    pub extra: Map<String, Value>,
}

impl AccessClaims {
    /// Claims about `subject` (`sub`), without a client, scope or other
    /// claims.
    #[must_use]
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            sub: subject.into(),
            client_id: None,
            scope: None,
            extra: Map::new(),
        }
    }

    /// Sets `client_id`.
    #[must_use]
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Sets `scope`: one or more scopes separated by single spaces
    /// (RFC 6749, Section 3.3), such as `"orders:read orders:write"`.
    #[must_use]
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Adds a claim of your own. The claims the issuer owns
    /// ([`ISSUER_CLAIMS`]), `sub`, `client_id` and `scope` cannot be set
    /// this way: [`AccessTokenIssuer::sign`] refuses such claims and says
    /// what to do instead.
    #[must_use]
    pub fn with(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.extra.insert(name.into(), value.into());
        self
    }

    /// The claims as a JSON object, without the issuer's claims; refuses
    /// anything the issuer owns or a malformed `scope`.
    fn checked(&self) -> Result<Map<String, Value>, Error> {
        if self.sub.is_empty() {
            return config(
                "the subject (sub) is empty; pass the ID of the user, or of the client for a \
                 token it gets on its own behalf, to AccessClaims::new",
            );
        }
        if self.client_id.as_deref() == Some("") {
            return config(
                "client_id is empty; pass the OAuth client's ID, or leave client_id out",
            );
        }
        if let Some(scope) = &self.scope {
            if !is_scope(scope) {
                return config(
                    "scope must be one or more scopes separated by single spaces, each visible \
                     ASCII without quotes or backslashes (RFC 6749, Section 3.3), such as \
                     \"orders:read orders:write\"; leave scope out for a token without scopes",
                );
            }
        }
        for name in self.extra.keys() {
            if let Some(message) = owned_claim_message(name) {
                return Err(Error::Configuration(message));
            }
        }
        let mut claims = self.extra.clone();
        claims.insert("sub".into(), self.sub.clone().into());
        if let Some(client_id) = &self.client_id {
            claims.insert("client_id".into(), client_id.clone().into());
        }
        if let Some(scope) = &self.scope {
            claims.insert("scope".into(), scope.clone().into());
        }
        Ok(claims)
    }
}

/// Why a claim in [`AccessClaims::extra`] cannot be set there, if it
/// cannot.
fn owned_claim_message(name: &str) -> Option<String> {
    let name_shown = crate::error::sanitize(name);
    Some(match name {
        "iss" => format!(
            "claim \"{name_shown}\" is set by the issuer (AccessTokenIssuerBuilder::issuer); remove \
             it from the claims, or build another AccessTokenIssuer for that issuer"
        ),
        "aud" => format!(
            "claim \"{name_shown}\" is set by the issuer (AccessTokenIssuerBuilder::audience); \
             remove it from the claims; for another API, add it with .audience(..) and choose it \
             per token with IssueOptions::audience"
        ),
        "iat" | "exp" | "nbf" => format!(
            "claim \"{name_shown}\" is set by the issuer: remove it from the claims. Tokens are \
             valid from the moment they are issued, for AccessTokenIssuerBuilder::expires_in \
             seconds (default {DEFAULT_LIFETIME_SECS}, at most {MAX_LIFETIME_SECS})"
        ),
        "jti" => format!(
            "claim \"{name_shown}\" is set by the issuer to 128 random bits for every token; \
             remove it from the claims"
        ),
        TEST_TOKEN_CLAIM => format!(
            "claim \"{name_shown}\" marks tokens of a test issuer, and every verifier outside \
             tests refuses a token that carries it; remove it from the claims (test helpers \
             sign with AccessTokenIssuer::sign_test_token)"
        ),
        "sub" | "client_id" | "scope" => format!(
            "claim \"{name_shown}\" has its own field: set it with AccessClaims::new (sub), \
             AccessClaims::client_id or AccessClaims::scope, not with AccessClaims::with"
        ),
        _ => return None,
    })
}

/// RFC 6749, Section 3.3: `scope = scope-token *( SP scope-token )`,
/// `scope-token = 1*( %x21 / %x23-5B / %x5D-7E )`.
fn is_scope(scope: &str) -> bool {
    scope.split(' ').all(|token| {
        !token.is_empty()
            && token.bytes().all(|byte| {
                byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
            })
    })
}

fn config<T>(message: &str) -> Result<T, Error> {
    Err(Error::Configuration(message.to_owned()))
}

/// The name (sanitized) and the approximate JSON size of the largest claim,
/// for the messages that refuse a token for its size.
fn largest_claim(claims: &Value) -> (String, usize) {
    let largest = claims.as_object().and_then(|claims| {
        claims
            .iter()
            .map(|(name, value)| (name, name.len().saturating_add(value.to_string().len())))
            .max_by_key(|(_, size)| *size)
    });
    largest.map_or((String::new(), 0), |(name, size)| {
        (crate::error::sanitize(name), size)
    })
}

/// Issues OAuth 2.0 access tokens (RFC 9068) signed with ML-DSA, and
/// publishes the keys that verify them. The Rust counterpart of
/// `createIssuer` in the `latticegate/issuer` npm module.
///
/// Every token has the header `typ` [`ACCESS_TOKEN_TYPE`] (`"at+jwt"`) and
/// the claims `iss` (this issuer), `aud` (one of its audiences: see
/// [`AccessTokenIssuerBuilder::audience`]), `iat` (now),
/// `exp` (`iat` plus the lifetime: 300 seconds by default, at most
/// [`MAX_LIFETIME_SECS`]) and a random 128-bit `jti`, plus the
/// [`AccessClaims`] you pass. The issuer owns those claims: you cannot set
/// or override them. Tokens it issues pass a
/// `latticegate_tower::AuthLayer` with its default settings, and a
/// [`Verifier`](crate::Verifier) that trusts [`jwk_set`](Self::jwk_set).
///
/// ```
/// use latticegate_jose::{AccessClaims, AccessTokenIssuer, Algorithm, SigningKey};
///
/// // At start-up: the private JWK comes from your secret store.
/// # let private_jwk = SigningKey::generate(Algorithm::MlDsa65)?.to_jwk();
/// let issuer = AccessTokenIssuer::builder()
///     .issuer("https://id.example.com")
///     .audience("orders-api")
///     .key(SigningKey::from_jwk(&private_jwk)?)
///     .build()?;
///
/// // After sign-in:
/// let token = issuer.sign(&AccessClaims::new("user-123").scope("orders:read"))?;
///
/// // GET /.well-known/jwks.json serves this (public keys only):
/// let jwks = issuer.jwk_set().to_json();
/// # assert!(!token.is_empty() && jwks.contains("ML-DSA-65") && !jwks.contains("priv"));
/// # Ok::<(), latticegate_jose::Error>(())
/// ```
///
/// # Key rotation
///
/// Publish the next key before signing with it, and keep publishing the
/// old one until its last token has expired. Each step is a new issuer
/// built with the same issuer name and audience:
///
/// 1. `.key(current).next_key(next.verifying_key())`: verifiers fetch the
///    next key; nothing signs with it yet.
/// 2. Once every verifier has the new set (its cache lifetime plus the
///    JWK Set's `max-age`, ten minutes with the defaults):
///    `.key(next).previous_key(current.verifying_key())`.
/// 3. Once the old key's last token has expired (its lifetime plus the
///    verifiers' leeway): `.key(next)`, and delete the old private key.
///
/// # A key held in a key-management service
///
/// [`AccessTokenIssuerBuilder::signer`] takes a [`Signer`] in place of a
/// [`SigningKey`] (decision record 0019; AWS KMS: the crate
/// `latticegate-aws-kms`). Such an issuer signs with
/// [`sign_async`](Self::sign_async) and [`sign_with_async`](Self::sign_with_async),
/// sends the token's signing input (its header and claims) to the signer,
/// and verifies the signature it gets back with the public key the signer
/// stated when the issuer was built, through a [`Verifier`], before it
/// returns the token. Rotation is the same three steps, with the next
/// signer's [`public_key`](Signer::public_key) as the next key.
pub struct AccessTokenIssuer {
    issuer: String,
    /// One or more, each once; a token carries one of them.
    audiences: Vec<String>,
    key: KeyHolder,
    next: Vec<VerifyingKey>,
    previous: Vec<VerifyingKey>,
    expires_in: i64,
    clock: Arc<dyn Clock>,
}

/// Where the issuer's private key is: in this process, or behind a signer.
enum KeyHolder {
    Local(SigningKey),
    Remote(RemoteKey),
}

impl fmt::Debug for KeyHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(key) => fmt::Debug::fmt(key, f),
            Self::Remote(remote) => fmt::Debug::fmt(remote, f),
        }
    }
}

impl KeyHolder {
    fn algorithm(&self) -> Algorithm {
        match self {
            Self::Local(key) => key.algorithm(),
            Self::Remote(remote) => remote.algorithm,
        }
    }

    fn kid(&self) -> &str {
        match self {
            Self::Local(key) => key.kid(),
            Self::Remote(remote) => remote.public.kid(),
        }
    }

    fn verifying_key(&self) -> VerifyingKey {
        match self {
            Self::Local(key) => key.verifying_key(),
            Self::Remote(remote) => remote.public.clone(),
        }
    }
}

/// A token ready to be signed: everything but the signature.
struct Unsigned {
    header: Header,
    payload: Vec<u8>,
    claims: Value,
    audience: String,
    issued_at: i64,
}

impl fmt::Debug for AccessTokenIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids = |keys: &[VerifyingKey]| -> Vec<String> {
            keys.iter().map(|key| key.kid().to_owned()).collect()
        };
        f.debug_struct("AccessTokenIssuer")
            .field("issuer", &self.issuer)
            .field("audiences", &self.audiences)
            .field("key", &self.key)
            .field("next", &kids(&self.next))
            .field("previous", &kids(&self.previous))
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

impl AccessTokenIssuer {
    /// Starts building an issuer. Required: the
    /// [`issuer`](AccessTokenIssuerBuilder::issuer) name, one
    /// [`audience`](AccessTokenIssuerBuilder::audience) and one signing
    /// [`key`](AccessTokenIssuerBuilder::key).
    #[must_use]
    pub fn builder() -> AccessTokenIssuerBuilder {
        AccessTokenIssuerBuilder {
            issuers: Vec::new(),
            audiences: Vec::new(),
            keys: Vec::new(),
            signers: Vec::new(),
            signer_timeout: None,
            max_signatures_in_flight: None,
            next: Vec::new(),
            previous: Vec::new(),
            expires_in: DEFAULT_LIFETIME_SECS,
            clock: Arc::new(SystemClock),
        }
    }

    /// Signs an access token for `claims`, with randomness from the
    /// operating system for the `jti` and the (hedged) signature.
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`] if `claims` names a claim the issuer owns
    /// ([`ISSUER_CLAIMS`]), the test marker ([`TEST_TOKEN_CLAIM`]), or sets
    /// `sub`, `client_id` or `scope` through
    /// [`AccessClaims::with`], if `sub` or `client_id` is empty, if `scope`
    /// is not space-delimited scopes, if the claims nest deeper than a
    /// verifier reads, if the token would be longer than a verifier accepts
    /// by default ([`jws::DEFAULT_MAX_TOKEN_LEN`], 16 KiB; the message names
    /// the largest claim), if the clock reads a time before 1970 or one
    /// whose expiry falls after 9999-12-31, or if the issuer has several
    /// audiences (each token must then name its own, with
    /// [`sign_with`](Self::sign_with)), or if the issuer was built with a
    /// [`Signer`], which answers asynchronously (use
    /// [`sign_async`](Self::sign_async)); [`Error::Random`] if the random
    /// source fails. Nothing is signed in any of these cases.
    pub fn sign(&self, claims: &AccessClaims) -> Result<String, Error> {
        self.sign_inner(
            claims,
            &mut SystemRandom,
            false,
            false,
            &IssueOptions::new(),
        )
    }

    /// As [`sign`](Self::sign), with a caller-supplied random source for
    /// the `jti` and the signature. Use an approved random bit generator: a
    /// predictable source makes `jti` values guessable.
    ///
    /// # Errors
    ///
    /// As [`sign`](Self::sign). With the `aws-lc` feature,
    /// [`Error::Configuration`]: AWS-LC draws the signing randomness itself
    /// (decision record 0016); use [`sign`](Self::sign).
    pub fn sign_with_rng<R: SecureRandom + ?Sized>(
        &self,
        claims: &AccessClaims,
        rng: &mut R,
    ) -> Result<String, Error> {
        self.sign_inner(claims, rng, true, false, &IssueOptions::new())
    }

    /// Signs a token marked as a test token: as [`sign`](Self::sign), plus
    /// the claim [`TEST_TOKEN_CLAIM`]` = true`. For test helpers only (the
    /// `testing` feature of `latticegate-tower` uses it): every verifier
    /// that was not built by a test issuer refuses the token.
    ///
    /// # Errors
    ///
    /// As [`sign`](Self::sign).
    pub fn sign_test_token(&self, claims: &AccessClaims) -> Result<String, Error> {
        self.sign_inner(claims, &mut SystemRandom, false, true, &IssueOptions::new())
    }

    /// As [`sign`](Self::sign), with an audience, a lifetime or a time of
    /// issue for this one token: the counterpart of the TypeScript
    /// `issuer.sign(claims, { expiresIn, currentDate })`, and the way to
    /// choose among several audiences. The token exchange of
    /// `latticegate-tower` uses it so that a minted token is for the
    /// requested service and never outlives the provider token it was
    /// exchanged for.
    ///
    /// ```
    /// use latticegate_jose::{AccessClaims, AccessTokenIssuer, Algorithm, IssueOptions, SigningKey};
    ///
    /// let issuer = AccessTokenIssuer::builder()
    ///     .issuer("https://id.example.com")
    ///     .audience("orders-api")
    ///     .audience("billing-api")
    ///     .key(SigningKey::generate(Algorithm::MlDsa65)?)
    ///     .build()?;
    /// let options = IssueOptions::new()
    ///     .audience("billing-api")
    ///     .expires_in(60)
    ///     .issued_at(1_767_225_600);
    /// let token = issuer.sign_with(&AccessClaims::new("user-123"), &options)?;
    /// // With several audiences, a token that names none is not signed.
    /// assert!(issuer.sign(&AccessClaims::new("user-123")).is_err());
    /// # assert!(!token.is_empty());
    /// # Ok::<(), latticegate_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// As [`sign`](Self::sign), and [`Error::Configuration`] if
    /// `options.expires_in` is outside 1 to [`MAX_LIFETIME_SECS`] seconds,
    /// or `options.audience` is not one of the issuer's audiences (or is
    /// missing while the issuer has several).
    pub fn sign_with(
        &self,
        claims: &AccessClaims,
        options: &IssueOptions,
    ) -> Result<String, Error> {
        self.sign_inner(claims, &mut SystemRandom, false, false, options)
    }

    /// As [`sign`](Self::sign), asynchronously: the way to sign with an
    /// issuer built with a [`Signer`] (a key in a key-management service),
    /// and the same as [`sign`](Self::sign) for one built with a
    /// [`SigningKey`].
    ///
    /// With a signer, the token's signing input (its header and claims) is
    /// sent to the signer, and the signature it returns is verified with
    /// the public key it stated when the issuer was built, by a
    /// [`Verifier`] that requires this issuer, the token's audience,
    /// `at+jwt` and the signer's algorithm, before the token is returned.
    ///
    /// # Errors
    ///
    /// As [`sign`](Self::sign) for the claims, and with a signer:
    /// [`Error::Configuration`] if the signing input is longer than the
    /// signer signs whole ([`Signer::max_message_len`]; nothing is sent);
    /// [`Error::SignerUnavailable`] if the signer failed, said it cannot
    /// sign now, or did not answer within the issuer's
    /// [`signer_timeout`](AccessTokenIssuerBuilder::signer_timeout);
    /// [`Error::SignerRefused`] if its service refused (the key disabled,
    /// pending deletion or missing, no permission);
    /// [`Error::SignerSignatureInvalid`] if what it returned is not a
    /// signature of those bytes by that public key (another key, another
    /// length, an answer for another key or algorithm). No token is
    /// returned in any of these cases.
    pub async fn sign_async(&self, claims: &AccessClaims) -> Result<String, Error> {
        self.sign_with_async(claims, &IssueOptions::new()).await
    }

    /// As [`sign_with`](Self::sign_with), asynchronously; see
    /// [`sign_async`](Self::sign_async).
    ///
    /// # Errors
    ///
    /// As [`sign_with`](Self::sign_with) and [`sign_async`](Self::sign_async).
    pub async fn sign_with_async(
        &self,
        claims: &AccessClaims,
        options: &IssueOptions,
    ) -> Result<String, Error> {
        let remote = match &self.key {
            KeyHolder::Local(_) => {
                return self.sign_inner(claims, &mut SystemRandom, false, false, options);
            }
            KeyHolder::Remote(remote) => remote,
        };
        let unsigned = self.prepare(claims, &mut SystemRandom, false, options)?;
        let mut token = jws::signing_input(
            &unsigned.header,
            remote.algorithm,
            remote.public.kid(),
            &unsigned.payload,
        );
        if let Some(max) = remote.max_message_len {
            if token.len() > max {
                return Err(self.too_large_for_signer(token.len(), max, &unsigned.claims));
            }
        }
        let signature = remote.sign(token.as_bytes()).await?;
        let expected = remote.algorithm.signature_len().unwrap_or(0);
        if signature.len() != expected {
            return Err(Error::SignerSignatureInvalid(format!(
                "it returned {} bytes, and an {} signature is {expected}",
                signature.len(),
                remote.algorithm
            )));
        }
        token.push('.');
        token.push_str(&b64::encode(&signature));
        self.check_own_token(&token, remote, &unsigned)?;
        Ok(token)
    }

    /// Verifies a token signed by the signer with the public key it stated
    /// when the issuer was built, by the verifier that checks every token:
    /// this issuer, the token's audience, `at+jwt`, the signer's algorithm,
    /// and its time of issue as the current time.
    fn check_own_token(
        &self,
        token: &str,
        remote: &RemoteKey,
        unsigned: &Unsigned,
    ) -> Result<(), Error> {
        let verifier = Verifier::builder()
            .allow(&[remote.algorithm])
            .issuer(Issuer::new(self.issuer.clone()).key(remote.public.clone()))
            .audience(unsigned.audience.clone())
            .require_type(ACCESS_TOKEN_TYPE)
            .clock(FixedClock(unsigned.issued_at))
            .build()?;
        match verifier.verify(token) {
            Ok(_) => Ok(()),
            Err(Error::InvalidSignature) => Err(Error::SignerSignatureInvalid(format!(
                "its signature does not verify under the {} public key with kid \"{}\"",
                remote.algorithm,
                crate::error::sanitize(remote.public.kid())
            ))),
            Err(other) => Err(Error::Configuration(format!(
                "the issuer's own token failed its verification ({other}); this is a bug in \
                 latticegate-jose, please report it; no token was issued"
            ))),
        }
    }

    /// The refusal of a signing input longer than the signer signs whole.
    fn too_large_for_signer(&self, len: usize, max: usize, claims: &Value) -> Error {
        let (name, size) = largest_claim(claims);
        Error::Configuration(format!(
            "the token's signing input would be {len} bytes, more than the {max} bytes the signer \
             signs whole (Signer::max_message_len), so nothing was sent to it; its largest claim \
             is \"{name}\" (about {size} bytes of JSON): keep access tokens small, and put large \
             data behind an identifier the API can look up"
        ))
    }

    /// Signs `claims`, drawing the `jti` from `rng`, and the signature's
    /// randomness from `rng` too when `rng_signs` (the `*_with_rng`
    /// functions), otherwise from the backend's own source (`jws::sign`).
    fn sign_inner<R: SecureRandom + ?Sized>(
        &self,
        claims: &AccessClaims,
        rng: &mut R,
        rng_signs: bool,
        test_token: bool,
        options: &IssueOptions,
    ) -> Result<String, Error> {
        let KeyHolder::Local(key) = &self.key else {
            return config(
                "this issuer signs with a remote signer (AccessTokenIssuerBuilder::signer), which \
                 answers asynchronously: call sign_async(&claims).await or sign_with_async(&claims, \
                 &options).await; nothing was signed",
            );
        };
        let unsigned = self.prepare(claims, rng, test_token, options)?;
        if rng_signs {
            jws::sign_with_rng(key, &unsigned.header, &unsigned.payload, rng)
        } else {
            jws::sign(key, &unsigned.header, &unsigned.payload)
        }
    }

    /// Checks `claims` and builds the token's header and payload, drawing
    /// the `jti` from `rng`.
    fn prepare<R: SecureRandom + ?Sized>(
        &self,
        claims: &AccessClaims,
        rng: &mut R,
        test_token: bool,
        options: &IssueOptions,
    ) -> Result<Unsigned, Error> {
        let mut claims = claims.checked()?;
        if test_token {
            claims.insert(TEST_TOKEN_CLAIM.into(), true.into());
        }
        let audience = self.audience_for(options)?.to_owned();
        let (iat, exp) = self.times(options)?;
        let mut jti = [0u8; JTI_BYTES];
        rng.fill(&mut jti).map_err(|_| Error::Random)?;
        claims.insert("iss".into(), self.issuer.clone().into());
        claims.insert("aud".into(), audience.clone().into());
        claims.insert("iat".into(), iat.into());
        claims.insert("exp".into(), exp.into());
        claims.insert("jti".into(), b64::encode(&jti).into());
        let claims = Value::Object(claims);
        let payload = crate::jwt::serialize_claims(&claims)?;
        let header = Header::new().with_type(ACCESS_TOKEN_TYPE);
        self.check_size(&header, &payload, &claims)?;
        Ok(Unsigned {
            header,
            payload,
            claims,
            audience,
            issued_at: iat,
        })
    }

    /// The `aud` of one token: the audience `options` names, which must be
    /// one of the issuer's, or the issuer's only one. With several and none
    /// named, nothing is signed: a default could mint a token for the
    /// wrong API.
    fn audience_for(&self, options: &IssueOptions) -> Result<&str, Error> {
        let listed = || {
            self.audiences
                .iter()
                .map(|audience| format!("\"{}\"", crate::error::sanitize(audience)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        match (&options.audience, self.audiences.as_slice()) {
            (Some(chosen), _) => self
                .audiences
                .iter()
                .find(|audience| *audience == chosen)
                .map(String::as_str)
                .ok_or_else(|| {
                    Error::Configuration(format!(
                        "IssueOptions::audience names \"{}\", which is not one of this issuer's \
                         audiences ({}); name one of them, or add it with \
                         AccessTokenIssuerBuilder::audience",
                        crate::error::sanitize(chosen),
                        listed()
                    ))
                }),
            (None, [only]) => Ok(only.as_str()),
            (None, _) => Err(Error::Configuration(format!(
                "this issuer has several audiences ({}), so each token must name its own: sign \
                 with sign_with(&claims, &IssueOptions::new().audience(\"orders-api\")); nothing \
                 was signed",
                listed()
            ))),
        }
    }

    /// `iat` and `exp` from the clock: refused unless both lie between
    /// 1970-01-01 and 9999-12-31, so that a broken clock can neither issue
    /// a token that never expires nor one dated before the epoch.
    fn times(&self, options: &IssueOptions) -> Result<(i64, i64), Error> {
        let lifetime = options.expires_in.unwrap_or(self.expires_in);
        if !(1..=MAX_LIFETIME_SECS).contains(&lifetime) {
            return Err(Error::Configuration(format!(
                "IssueOptions::expires_in is {lifetime} seconds; a token lifetime must be from 1 to \
                 {MAX_LIFETIME_SECS} seconds (one day), in seconds, not milliseconds"
            )));
        }
        let now = options.issued_at.unwrap_or_else(|| self.clock.now());
        if !(0..=LATEST_TIME).contains(&now) {
            return Err(Error::Configuration(format!(
                "the issuer's clock reads {now} seconds since 1970-01-01T00:00:00Z, outside 0 to \
                 {LATEST_TIME} (9999-12-31T23:59:59Z), so no token was signed; fix the system \
                 clock, or the Clock passed to AccessTokenIssuerBuilder::clock"
            )));
        }
        let exp = now
            .checked_add(lifetime)
            .filter(|exp| *exp <= LATEST_TIME)
            .ok_or_else(|| {
                Error::Configuration(format!(
                    "a token issued at {now} would expire after 9999-12-31T23:59:59Z, so no \
                     token was signed; fix the system clock, or the Clock passed to \
                     AccessTokenIssuerBuilder::clock"
                ))
            })?;
        Ok((now, exp))
    }

    /// Refuses a token longer than a verifier accepts by default
    /// ([`jws::DEFAULT_MAX_TOKEN_LEN`]), naming its largest claim.
    fn check_size(&self, header: &Header, payload: &[u8], claims: &Value) -> Result<(), Error> {
        let algorithm = self.key.algorithm();
        let header_len = header.to_json(algorithm, self.key.kid()).len();
        let signature_len = algorithm.signature_len().unwrap_or(0);
        let len = crate::size::compact_len(header_len, payload.len(), signature_len);
        let max = jws::DEFAULT_MAX_TOKEN_LEN;
        if len.is_some_and(|len| len <= max) {
            return Ok(());
        }
        let (name, size) = largest_claim(claims);
        Err(Error::Configuration(format!(
            "the token would be {} bytes, more than the {max} bytes a verifier accepts by \
             default (jws::DEFAULT_MAX_TOKEN_LEN), so every default verifier would refuse it; \
             its largest claim is \"{name}\" (about {size} bytes of JSON): keep access tokens \
             small, and put large data behind an identifier the API can look up",
            len.map_or_else(|| "over usize::MAX".to_owned(), |len| len.to_string()),
        )))
    }

    /// The public JWK Set to serve at `/.well-known/jwks.json`: the signing
    /// key's public key, then the [`next`](AccessTokenIssuerBuilder::next_key)
    /// keys, then the [`previous`](AccessTokenIssuerBuilder::previous_key)
    /// keys. A [`JwkSet`] holds public keys only, so it never contains
    /// private material; [`JwkSet::to_json`] is the document.
    #[must_use]
    pub fn jwk_set(&self) -> JwkSet {
        let mut set = JwkSet::new().with_key(self.key.verifying_key());
        for key in self.next.iter().chain(&self.previous) {
            set = set.with_key(key.clone());
        }
        set
    }

    /// The `iss` of every token.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The `aud` of the tokens: the first audience of the builder (the only
    /// one, unless several were configured: see
    /// [`audiences`](Self::audiences)).
    #[must_use]
    pub fn audience(&self) -> &str {
        self.audiences.first().map_or("", String::as_str)
    }

    /// Every audience a token may be signed for, in the order of the
    /// builder.
    #[must_use]
    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// The `kid` of the signing key, in the header of every token.
    #[must_use]
    pub fn key_id(&self) -> &str {
        self.key.kid()
    }

    /// The signing key's algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    /// The signing key's public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// The lifetime of every token, in seconds.
    #[must_use]
    pub fn expires_in(&self) -> i64 {
        self.expires_in
    }

    /// Whether the issuer signs through a [`Signer`]
    /// ([`AccessTokenIssuerBuilder::signer`]); it then signs with
    /// [`sign_async`](Self::sign_async) and
    /// [`sign_with_async`](Self::sign_with_async) only.
    #[must_use]
    pub fn signs_remotely(&self) -> bool {
        matches!(self.key, KeyHolder::Remote(_))
    }
}

/// The audience, lifetime or time of issue of one token, for
/// [`AccessTokenIssuer::sign_with`]: the TypeScript issuer's
/// `sign(claims, { expiresIn, currentDate })` options, and the audience
/// among an issuer's several. Unset fields take the issuer's only audience,
/// its lifetime and its clock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct IssueOptions {
    /// The `aud` of this token: one of the issuer's audiences. Required
    /// when the issuer has several.
    pub audience: Option<String>,
    /// The lifetime of this token in seconds, from 1 to
    /// [`MAX_LIFETIME_SECS`], instead of the issuer's.
    pub expires_in: Option<i64>,
    /// The `iat` of this token, in seconds since 1970, instead of the
    /// issuer's clock.
    pub issued_at: Option<i64>,
}

impl IssueOptions {
    /// No override: the issuer's lifetime and clock.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`audience`](Self::audience).
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Sets [`expires_in`](Self::expires_in).
    #[must_use]
    pub fn expires_in(mut self, seconds: i64) -> Self {
        self.expires_in = Some(seconds);
        self
    }

    /// Sets [`issued_at`](Self::issued_at).
    #[must_use]
    pub fn issued_at(mut self, seconds: i64) -> Self {
        self.issued_at = Some(seconds);
        self
    }
}

/// Builds an [`AccessTokenIssuer`]. Every inconsistency is reported by
/// [`build`](Self::build), with what to change.
pub struct AccessTokenIssuerBuilder {
    issuers: Vec<String>,
    audiences: Vec<String>,
    keys: Vec<SigningKey>,
    signers: Vec<Arc<dyn Signer>>,
    signer_timeout: Option<Duration>,
    max_signatures_in_flight: Option<usize>,
    next: Vec<VerifyingKey>,
    previous: Vec<VerifyingKey>,
    expires_in: i64,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for AccessTokenIssuerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenIssuerBuilder")
            .field("issuers", &self.issuers)
            .field("audiences", &self.audiences)
            .field("keys", &self.keys)
            .field("signers", &self.signers.len())
            .field("signer_timeout", &self.signer_timeout)
            .field("max_signatures_in_flight", &self.max_signatures_in_flight)
            .field("next", &self.next)
            .field("previous", &self.previous)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

impl AccessTokenIssuerBuilder {
    /// The `iss` of every token, usually your origin, such as
    /// `"https://id.example.com"`. Required, once.
    #[must_use]
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuers.push(issuer.into());
        self
    }

    /// An `aud` of the tokens: the API they are for, such as
    /// `"orders-api"`. Required. Call it again for each further API: every
    /// token then names its own with
    /// [`IssueOptions::audience`](crate::IssueOptions::audience), and
    /// [`sign`](AccessTokenIssuer::sign) without one refuses to sign rather
    /// than pick one. Each token carries exactly one audience.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences.push(audience.into());
        self
    }

    /// The private key every token is signed with, usually
    /// `SigningKey::from_jwk(&private_jwk)?` with the JWK from your secret
    /// store. Required, once.
    #[must_use]
    pub fn key(mut self, key: SigningKey) -> Self {
        self.keys.push(key);
        self
    }

    /// Signs through `signer` instead of a [`key`](Self::key): a key held in
    /// a key-management service or a hardware module, whose private key this
    /// process never holds (decision record 0019; AWS KMS: the crate
    /// `latticegate-aws-kms`). The issuer reads the signer's algorithm and
    /// public key once, here, and [`build`](Self::build) checks that they
    /// agree; tokens are then signed with
    /// [`sign_async`](AccessTokenIssuer::sign_async), and every signature
    /// is verified with that public key before a token is returned. Give
    /// either a key or a signer, once.
    #[must_use]
    pub fn signer(mut self, signer: impl Signer + 'static) -> Self {
        self.signers.push(Arc::new(signer));
        self
    }

    /// How long the issuer waits for its [`signer`](Self::signer) to sign
    /// one token before it gives up with [`Error::SignerUnavailable`] and
    /// drops (cancels) the signer's future: more than zero and at most
    /// [`MAX_SIGNER_TIMEOUT`](crate::MAX_SIGNER_TIMEOUT); default
    /// [`DEFAULT_SIGNER_TIMEOUT`](crate::DEFAULT_SIGNER_TIMEOUT) (five
    /// seconds). Only with a signer.
    #[must_use]
    pub fn signer_timeout(mut self, timeout: Duration) -> Self {
        self.signer_timeout = Some(timeout);
        self
    }

    /// How many signatures the issuer waits for from its
    /// [`signer`](Self::signer) at once: one more fails at once with
    /// [`Error::SignerUnavailable`], without asking the signer, so that a
    /// flood of requests while the service is slow or throttling ties up
    /// neither the service's quota nor the issuer's memory. From 1 to
    /// [`MAX_SIGNATURES_IN_FLIGHT`](crate::MAX_SIGNATURES_IN_FLIGHT);
    /// default [`DEFAULT_MAX_SIGNATURES_IN_FLIGHT`](crate::DEFAULT_MAX_SIGNATURES_IN_FLIGHT)
    /// (128: at 50 ms a signature, more than 2,500 signatures a second).
    /// Only with a signer.
    #[must_use]
    pub fn max_signatures_in_flight(mut self, max: usize) -> Self {
        self.max_signatures_in_flight = Some(max);
        self
    }

    /// Publishes the public key you will sign with next, so that every
    /// verifier has it before the first token signed with it arrives. Call
    /// it again for more keys.
    #[must_use]
    pub fn next_key(mut self, key: VerifyingKey) -> Self {
        self.next.push(key);
        self
    }

    /// Publishes the public key you signed with before, so that its tokens
    /// keep verifying until they expire. Call it again for more keys.
    #[must_use]
    pub fn previous_key(mut self, key: VerifyingKey) -> Self {
        self.previous.push(key);
        self
    }

    /// The lifetime of every token, in **seconds**: from 1 to
    /// [`MAX_LIFETIME_SECS`] (one day); default [`DEFAULT_LIFETIME_SECS`]
    /// (five minutes). Short-lived tokens limit what a stolen one is worth.
    #[must_use]
    pub fn expires_in(mut self, seconds: i64) -> Self {
        self.expires_in = seconds;
        self
    }

    /// Uses another clock for `iat` and `exp` (default: the system clock).
    /// For tests.
    #[must_use]
    pub fn clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Checks the configuration and builds the issuer.
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`], saying what to change, when the issuer
    /// name, the audience or the signing key is missing, empty or given
    /// more than once; when both a key and a signer are given; when the
    /// signer's algorithm is not ML-DSA or not its public key's, or it
    /// states a message limit of zero; when the signer's time limit is zero,
    /// over [`MAX_SIGNER_TIMEOUT`](crate::MAX_SIGNER_TIMEOUT) or given
    /// without a signer, or its bound on signatures in flight is outside 1 to
    /// [`MAX_SIGNATURES_IN_FLIGHT`](crate::MAX_SIGNATURES_IN_FLIGHT) or given
    /// without a signer; when the lifetime is outside 1 to
    /// [`MAX_LIFETIME_SECS`] seconds; or when a key is published twice (the
    /// same key ID, or the same public key, among the signing key, the next
    /// keys and the previous keys).
    pub fn build(mut self) -> Result<AccessTokenIssuer, Error> {
        let issuer = match self.issuers.as_slice() {
            [] => {
                return config(
                    "no issuer name: add .issuer(\"https://id.example.com\"), the iss of every \
                     token (usually your origin; verifiers trust it by this exact value)",
                );
            }
            [one] if one.is_empty() => {
                return config(
                    "the issuer name is empty: pass the iss of your tokens, such as \
                     \"https://id.example.com\", to .issuer(..)",
                );
            }
            [one] => one.clone(),
            [..] => {
                return config(
                    ".issuer(..) was called more than once: an AccessTokenIssuer signs as one \
                     issuer; build one per issuer name",
                );
            }
        };
        if self.audiences.is_empty() {
            return config(
                "no audience: add .audience(\"orders-api\"), the API the tokens are for; \
                 verifiers refuse tokens issued for other APIs (RFC 8725, Section 3.9)",
            );
        }
        if self.audiences.iter().any(String::is_empty) {
            return config(
                "the audience is empty: pass the API the tokens are for, such as \
                 \"orders-api\", to .audience(..)",
            );
        }
        for (index, audience) in self.audiences.iter().enumerate() {
            if self.audiences[..index].contains(audience) {
                return Err(Error::Configuration(format!(
                    "the audience \"{}\" is given twice to .audience(..); name each API once",
                    crate::error::sanitize(audience)
                )));
            }
        }
        if !self.keys.is_empty() && !self.signers.is_empty() {
            return config(
                "both .key(..) and .signer(..) were given: an issuer signs with one key, held \
                 either in this process (.key) or in a key-management service (.signer); keep one",
            );
        }
        if self.keys.len() > 1 {
            return config(
                ".key(..) was called more than once: an issuer signs with one key; publish the \
                 key you will switch to with .next_key(..) and the one you signed with before \
                 with .previous_key(..)",
            );
        }
        if self.signers.len() > 1 {
            return config(
                ".signer(..) was called more than once: an issuer signs with one key; publish the \
                 key you will switch to with .next_key(next_signer.public_key()) and the one you \
                 signed with before with .previous_key(..)",
            );
        }
        if self.signer_timeout.is_some() && self.signers.is_empty() {
            return config(
                ".signer_timeout(..) bounds the time of a remote signer, and this issuer has none: \
                 remove it, or add .signer(..)",
            );
        }
        if self.max_signatures_in_flight.is_some() && self.signers.is_empty() {
            return config(
                ".max_signatures_in_flight(..) bounds the signatures a remote signer makes at once, \
                 and this issuer has none: remove it, or add .signer(..)",
            );
        }
        let max_in_flight = self
            .max_signatures_in_flight
            .unwrap_or(DEFAULT_MAX_SIGNATURES_IN_FLIGHT);
        if !(1..=MAX_SIGNATURES_IN_FLIGHT).contains(&max_in_flight) {
            return Err(Error::Configuration(format!(
                "max_signatures_in_flight is {max_in_flight}; it must be from 1 to \
                 {MAX_SIGNATURES_IN_FLIGHT} (default {DEFAULT_MAX_SIGNATURES_IN_FLIGHT})"
            )));
        }
        let timeout = self.signer_timeout.unwrap_or(DEFAULT_SIGNER_TIMEOUT);
        if timeout.is_zero() || timeout > MAX_SIGNER_TIMEOUT {
            return Err(Error::Configuration(format!(
                "signer_timeout is {} ms; it must be more than zero and at most {} s (default {} s)",
                timeout.as_millis(),
                MAX_SIGNER_TIMEOUT.as_secs(),
                DEFAULT_SIGNER_TIMEOUT.as_secs()
            )));
        }
        let key = match (self.keys.pop(), self.signers.pop()) {
            (Some(key), _) => KeyHolder::Local(key),
            (None, Some(signer)) => {
                KeyHolder::Remote(RemoteKey::new(signer, timeout, max_in_flight)?)
            }
            (None, None) => {
                return config(
                    "no signing key: add .key(SigningKey::from_jwk(&private_jwk)?) with the private \
                     JWK from your secret store (make one with \
                     SigningKey::generate(Algorithm::MlDsa65)?.to_jwk(), or `latticegate keygen`), \
                     or .signer(..) for a key held in a key-management service",
                );
            }
        };
        if !(1..=MAX_LIFETIME_SECS).contains(&self.expires_in) {
            return Err(Error::Configuration(format!(
                "expires_in is {} seconds; a token lifetime must be from 1 to {MAX_LIFETIME_SECS} \
                 seconds (one day), and it is in seconds, not milliseconds (default \
                 {DEFAULT_LIFETIME_SECS})",
                self.expires_in
            )));
        }
        let mut published: Vec<VerifyingKey> = vec![key.verifying_key()];
        for candidate in self.next.iter().chain(&self.previous) {
            let duplicate = published
                .iter()
                .any(|known| known.kid() == candidate.kid() || known == candidate);
            if duplicate {
                return Err(Error::Configuration(format!(
                    "the key with kid \"{}\" is published twice (as the signing key, a next key \
                     or a previous key, or the same public key under two key IDs); list each key \
                     once",
                    crate::error::sanitize(candidate.kid())
                )));
            }
            published.push(candidate.clone());
        }
        Ok(AccessTokenIssuer {
            issuer,
            audiences: self.audiences,
            key,
            next: self.next,
            previous: self.previous,
            expires_in: self.expires_in,
            clock: self.clock,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{is_scope, owned_claim_message};

    #[test]
    fn scopes_follow_rfc_6749() {
        for ok in ["orders:read", "a b", "!#[]~", "https://api.example.com/x"] {
            assert!(is_scope(ok), "{ok}");
        }
        for bad in ["", " a", "a ", "a  b", "a\"b", "a\\b", "caf\u{e9}", "a\tb"] {
            assert!(!is_scope(bad), "{bad:?}");
        }
    }

    #[test]
    fn every_owned_claim_has_a_message() {
        for name in super::ISSUER_CLAIMS {
            assert!(owned_claim_message(name).is_some(), "{name}");
        }
        assert!(owned_claim_message("tenant").is_none());
    }
}
