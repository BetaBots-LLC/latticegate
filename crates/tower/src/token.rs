//! The verified token the layer puts in the request extensions.

use latticegate_jose::{Algorithm, Claims};
use serde::Deserialize;
use serde::de::{DeserializeOwned, Deserializer, Error as _};
use serde_json::Value;

/// The claim every token of a `TestIssuer` (feature `testing`) carries, with
/// the value `true`. Every [`AuthLayer`](crate::AuthLayer) that was not
/// built by a `TestIssuer` refuses a token that carries it, whatever its
/// value ([`Rejection::TestToken`](crate::Rejection::TestToken)), so that a
/// test issuer wired into a real service by mistake fails loudly, even if
/// its key is trusted too. The npm package applies the same rule to the
/// same claim name.
pub const TEST_TOKEN_CLAIM: &str = latticegate_jose::TEST_TOKEN_CLAIM;

/// A token that passed every check of the layer. [`AuthLayer`](crate::AuthLayer)
/// inserts it into the request extensions before calling your service:
/// `request.extensions().get::<VerifiedToken>()`, or the
/// [`Auth`](crate::Auth) extractor with the `axum` feature.
///
/// `C` is the claims type: [`Claims`] by default, or your own type chosen
/// with [`AuthLayerBuilder::claims`](crate::AuthLayerBuilder::claims). The
/// claims were deserialized by
/// [`Verifier::verify_as`](latticegate_jose::Verifier::verify_as), after
/// the registered claims were checked on the JSON.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct VerifiedToken<C = Claims> {
    /// The claims.
    pub claims: C,
    /// The algorithm that verified the signature (an ML-DSA algorithm).
    pub algorithm: Algorithm,
    /// `true` when that algorithm is post-quantum, which this layer
    /// requires; kept so that logs and metrics can say so explicitly.
    pub post_quantum: bool,
    /// The `iss` of the issuer whose key verified the token.
    pub issuer: String,
    /// The ID of the key that verified the token, if it has one.
    pub key_id: Option<String>,
    /// The `scope` claim (RFC 9068, Section 2.2.3; RFC 8693, Section 4.2):
    /// space-delimited scopes. `None` when the token has none, or when it
    /// is not a string and no scope is required.
    pub scope: Option<String>,
}

impl<C> VerifiedToken<C> {
    /// The scopes of the `scope` claim.
    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scope
            .as_deref()
            .unwrap_or("")
            .split(' ')
            .filter(|scope| !scope.is_empty())
    }

    /// `true` if the token grants `scope`. For a check per handler; scopes
    /// every route needs belong in
    /// [`AuthLayerBuilder::require_scopes`](crate::AuthLayerBuilder::require_scopes).
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes().any(|granted| granted == scope)
    }
}

/// The `scope` claim as found in the token.
pub(crate) enum ScopeClaim {
    Absent,
    Text(String),
    /// Present but not a string.
    NotText,
}

/// The claims in the caller's type plus the `scope` claim, deserialized
/// from the same verified JSON object in one pass of
/// [`Verifier::verify_as`](latticegate_jose::Verifier::verify_as).
pub(crate) struct WithScope<C> {
    pub(crate) scope: ScopeClaim,
    /// The token carries [`TEST_TOKEN_CLAIM`].
    pub(crate) test_token: bool,
    pub(crate) claims: C,
}

impl<'de, C: DeserializeOwned> Deserialize<'de> for WithScope<C> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let scope = match value.get("scope") {
            None => ScopeClaim::Absent,
            Some(Value::String(text)) => ScopeClaim::Text(text.clone()),
            Some(_) => ScopeClaim::NotText,
        };
        let test_token = value.get(TEST_TOKEN_CLAIM).is_some();
        let claims = C::deserialize(value).map_err(D::Error::custom)?;
        Ok(Self {
            scope,
            test_token,
            claims,
        })
    }
}
