//! Test helpers for applications (feature `testing`): an issuer with a
//! fresh in-memory key, the failure cases worth testing, and a layer that
//! trusts it. For tests only.

use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, Algorithm, Clock, DEFAULT_LIFETIME_SECS, JwkSet,
    MAX_LEEWAY_SECS, SigningKey, SystemClock, VerifyingKey,
};

use crate::rejection::is_scope_token;
use crate::{AuthLayer, AuthLayerBuilder};

/// How far in the past [`TestIssuer::expired_token`] issues: one lifetime,
/// the largest leeway any layer accepts, and a minute more, so that the
/// token has expired whatever the layer's leeway.
const EXPIRED_BY: i64 = DEFAULT_LIFETIME_SECS + MAX_LEEWAY_SECS + 60;

/// The system clock, this many seconds behind.
struct Behind(i64);

impl Clock for Behind {
    fn now(&self) -> i64 {
        SystemClock.now().saturating_sub(self.0)
    }
}

/// An issuer for testing routes protected by [`AuthLayer`], without an
/// identity provider or a network: a fresh ML-DSA-65 key that lives only in
/// memory, your issuer name and audience, valid access tokens, the
/// failure cases worth testing, and [`layer`](Self::layer), an
/// [`AuthLayer`] that trusts this key and nothing else.
///
/// **For tests only.** Enable the `testing` feature in
/// `[dev-dependencies]`, never in `[dependencies]`:
///
/// ```toml
/// [dev-dependencies]
/// latticegate-tower = { version = "0.1", features = ["testing"] }
/// ```
///
/// Every token carries the claim [`TEST_TOKEN_CLAIM`](crate::TEST_TOKEN_CLAIM)` = true` and is signed
/// by a key no other process has. Only a layer from [`layer`](Self::layer)
/// or [`layer_builder`](Self::layer_builder) accepts it: every other
/// [`AuthLayer`] refuses a marked token
/// ([`Rejection::TestToken`](crate::Rejection::TestToken)), even one that
/// trusts this issuer's key.
///
/// | Method | The layer answers | Why |
/// | --- | --- | --- |
/// | [`token`](Self::token) | your service's answer | valid |
/// | [`expired_token`](Self::expired_token) | 401 | `exp` has passed, beyond any leeway |
/// | [`wrong_audience_token`](Self::wrong_audience_token) | 401 | issued for another API |
/// | [`wrong_issuer_token`](Self::wrong_issuer_token) | 401 | another `iss`, same key |
/// | [`tampered_token`](Self::tampered_token) | 401 | claims changed after signing |
/// | [`token_without_scope`](Self::token_without_scope) | 403 if the layer requires that scope | the scope removed |
///
/// ```
/// use latticegate_tower::TestIssuer;
/// use latticegate_tower::jose::AccessClaims;
///
/// let issuer = TestIssuer::new("https://id.example.com", "orders-api");
/// let claims = AccessClaims::new("user-123").scope("orders:read");
/// let valid = issuer.token(&claims);
/// let expired = issuer.expired_token(&claims);
/// let layer = issuer.layer_builder().require_scopes(["orders:read"]).build()?;
/// # let _ = (valid, expired, layer);
/// # Ok::<(), latticegate_tower::ConfigError>(())
/// ```
#[derive(Debug)]
pub struct TestIssuer {
    current: AccessTokenIssuer,
    expired: AccessTokenIssuer,
    other_issuer: AccessTokenIssuer,
    other_audience: AccessTokenIssuer,
}

impl TestIssuer {
    /// A test issuer named `issuer` (the `iss` of its tokens) issuing
    /// tokens for `audience`, with a new ML-DSA-65 key.
    ///
    /// # Panics
    ///
    /// If `issuer` or `audience` is empty, or the operating system's random
    /// source fails.
    #[must_use]
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        let issuer = issuer.into();
        let audience = audience.into();
        let key = SigningKey::generate(Algorithm::MlDsa65)
            .unwrap_or_else(|error| panic!("TestIssuer::new: {error}"));
        let private_jwk = key.to_jwk();
        let build = |name: &str, aud: &str, clock: Option<Behind>| {
            let key = SigningKey::from_jwk(&private_jwk)
                .unwrap_or_else(|error| panic!("TestIssuer::new: {error}"));
            let mut builder = AccessTokenIssuer::builder()
                .issuer(name)
                .audience(aud)
                .key(key);
            if let Some(clock) = clock {
                builder = builder.clock(clock);
            }
            builder
                .build()
                .unwrap_or_else(|error| panic!("TestIssuer::new: {error}"))
        };
        let other_issuer = different(&issuer, "https://other-issuer.invalid");
        let other_audience = different(&audience, "other-api.invalid");
        Self {
            current: build(&issuer, &audience, None),
            expired: build(&issuer, &audience, Some(Behind(EXPIRED_BY))),
            other_issuer: build(&other_issuer, &audience, None),
            other_audience: build(&issuer, &other_audience, None),
        }
    }

    /// The `iss` of the tokens.
    #[must_use]
    pub fn issuer(&self) -> &str {
        self.current.issuer()
    }

    /// The `aud` of the tokens (except
    /// [`wrong_audience_token`](Self::wrong_audience_token)).
    #[must_use]
    pub fn audience(&self) -> &str {
        self.current.audience()
    }

    /// The public key of this issuer.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.current.verifying_key()
    }

    /// The public JWK Set of this issuer, for testing a
    /// [`RemoteJwks`](crate::RemoteJwks) with your own
    /// [`JwksFetcher`](crate::JwksFetcher).
    #[must_use]
    pub fn jwk_set(&self) -> JwkSet {
        self.current.jwk_set()
    }

    /// An [`AuthLayer`] with the default settings that trusts this issuer's
    /// key: as a production layer built with the same issuer name and
    /// audience, but with a static key instead of
    /// [`RemoteJwks`](crate::RemoteJwks).
    ///
    /// # Panics
    ///
    /// Never for a `TestIssuer` that was built; the layer configuration is
    /// always valid.
    #[must_use]
    pub fn layer(&self) -> AuthLayer {
        self.layer_builder()
            .build()
            .unwrap_or_else(|error| panic!("TestIssuer::layer: {error}"))
    }

    /// [`AuthLayer::builder`] with this issuer's name, audience and key
    /// already set, for the settings your production layer adds
    /// ([`require_scopes`](AuthLayerBuilder::require_scopes),
    /// [`claims`](AuthLayerBuilder::claims),
    /// [`on_reject`](AuthLayerBuilder::on_reject) …). Do not add another
    /// key source: the layer would not build. Unlike any other layer, it
    /// accepts tokens marked with [`TEST_TOKEN_CLAIM`](crate::TEST_TOKEN_CLAIM).
    #[must_use]
    pub fn layer_builder(&self) -> AuthLayerBuilder {
        AuthLayer::builder()
            .issuer(self.issuer())
            .audience(self.audience())
            .key(self.verifying_key())
            .accept_test_tokens()
    }

    /// A valid access token for `claims`, as
    /// [`AccessTokenIssuer::sign`] issues it, marked with
    /// [`TEST_TOKEN_CLAIM`](crate::TEST_TOKEN_CLAIM).
    ///
    /// # Panics
    ///
    /// If [`AccessTokenIssuer::sign`] refuses `claims` (for example a
    /// claim the issuer owns, such as `exp`); the message says why.
    #[must_use]
    pub fn token(&self, claims: &AccessClaims) -> String {
        sign(&self.current, claims)
    }

    /// A token for `claims` that expired before the largest leeway a layer
    /// accepts: refused with 401 (`Expired`).
    ///
    /// # Panics
    ///
    /// As [`token`](Self::token).
    #[must_use]
    pub fn expired_token(&self, claims: &AccessClaims) -> String {
        sign(&self.expired, claims)
    }

    /// A token for `claims` signed by this issuer's key for another
    /// audience: refused with 401 (`AudienceMismatch`).
    ///
    /// # Panics
    ///
    /// As [`token`](Self::token).
    #[must_use]
    pub fn wrong_audience_token(&self, claims: &AccessClaims) -> String {
        sign(&self.other_audience, claims)
    }

    /// A token for `claims` signed by this issuer's key under another
    /// issuer name: refused with 401 (`UnknownIssuer`).
    ///
    /// # Panics
    ///
    /// As [`token`](Self::token).
    #[must_use]
    pub fn wrong_issuer_token(&self, claims: &AccessClaims) -> String {
        sign(&self.other_issuer, claims)
    }

    /// A token whose claims were changed after signing (the subject
    /// replaced by `"admin"`, the signature kept): refused with 401
    /// (`InvalidSignature`).
    ///
    /// # Panics
    ///
    /// As [`token`](Self::token).
    #[must_use]
    pub fn tampered_token(&self, claims: &AccessClaims) -> String {
        let genuine = self.token(claims);
        let mut changed = claims.clone();
        changed.sub = if claims.sub == "admin" {
            "root".to_owned()
        } else {
            "admin".to_owned()
        };
        let forged = self.token(&changed);
        // The forged header and claims with the genuine signature.
        let signed_part = forged.rsplit_once('.').map_or("", |(head, _)| head);
        let signature = genuine.rsplit_once('.').map_or("", |(_, tail)| tail);
        format!("{signed_part}.{signature}")
    }

    /// A valid token for `claims` with every scope named in `scopes` (one
    /// scope, or several separated by spaces) removed from its `scope`
    /// claim: refused with 403 (`InsufficientScope`) by a layer that
    /// requires one of them.
    ///
    /// # Panics
    ///
    /// If `scopes` is not one or more scopes separated by single spaces
    /// (RFC 6749, Section 3.3); otherwise as [`token`](Self::token).
    #[must_use]
    pub fn token_without_scope(&self, claims: &AccessClaims, scopes: &str) -> String {
        let removed: Vec<&str> = scopes.split(' ').collect();
        assert!(
            removed.iter().all(|scope| is_scope_token(scope)),
            "TestIssuer::token_without_scope: {scopes:?} is not one or more scopes separated by \
             single spaces (RFC 6749, Section 3.3); pass the scopes to remove, such as \
             \"orders:read\" or \"orders:read orders:write\""
        );
        let mut reduced = claims.clone();
        reduced.scope = claims.scope.as_deref().and_then(|granted| {
            let kept: Vec<&str> = granted
                .split(' ')
                .filter(|one| !removed.contains(one))
                .collect();
            (!kept.is_empty()).then(|| kept.join(" "))
        });
        self.token(&reduced)
    }
}

fn sign(issuer: &AccessTokenIssuer, claims: &AccessClaims) -> String {
    issuer
        .sign_test_token(claims)
        .unwrap_or_else(|error| panic!("TestIssuer: {error}"))
}

/// `preferred`, or a variant of it if it equals `taken`.
fn different(taken: &str, preferred: &str) -> String {
    if taken == preferred {
        format!("{preferred}.2")
    } else {
        preferred.to_owned()
    }
}
