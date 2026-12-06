//! JWT claims (RFC 7519), clocks, and claim validation.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::json::{self, JsonError};
use crate::jws::{self, Header};
use crate::{Error, SigningKey};

/// How long a token from [`Claims::new`] is valid unless you say otherwise:
/// five minutes. Short-lived tokens limit what a stolen token is worth.
pub const DEFAULT_LIFETIME_SECS: i64 = 300;

/// The source of the current time, in seconds since the Unix epoch.
/// Injectable so that tests and replay tools can fix the time.
pub trait Clock: Send + Sync {
    /// The current time in seconds since 1970-01-01T00:00:00Z.
    fn now(&self) -> i64;
}

/// The system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> i64 {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        i64::try_from(seconds).unwrap_or(i64::MAX)
    }
}

/// A clock stopped at a fixed time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedClock(pub i64);

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        self.0
    }
}

/// The `aud` claim: one audience or several (RFC 7519, Section 4.1.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// A single audience, serialized as a string.
    One(String),
    /// Several audiences, serialized as an array.
    Many(Vec<String>),
}

impl Audience {
    /// `true` if `audience` is one of the audiences.
    #[must_use]
    pub fn contains(&self, audience: &str) -> bool {
        match self {
            Self::One(one) => one == audience,
            Self::Many(many) => many.iter().any(|one| one == audience),
        }
    }
}

/// A JWT claims set: the registered claims of RFC 7519, Section 4.1, and
/// any others in [`extra`](Self::extra).
///
/// ```
/// use latticegate_jose::Claims;
///
/// let claims = Claims::new("https://id.example.com", "user-123", "orders-api")
///     .expires_in(600)
///     .with("scope", "orders:read");
/// assert_eq!(claims.exp, claims.iat.map(|iat| iat + 600));
/// ```
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Claims {
    /// Issuer (`iss`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// Subject (`sub`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Audience (`aud`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    /// Expiration time (`exp`), seconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    /// Not before (`nbf`), seconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    /// Issued at (`iat`), seconds since the Unix epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    /// JWT ID (`jti`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Every other claim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Claims {
    /// Claims for a token issued now by `issuer` about `subject` for
    /// `audience`, expiring after [`DEFAULT_LIFETIME_SECS`].
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        subject: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self::new_at(issuer, subject, audience, &SystemClock)
    }

    /// As [`new`](Self::new), with the issue time taken from `clock`.
    #[must_use]
    pub fn new_at(
        issuer: impl Into<String>,
        subject: impl Into<String>,
        audience: impl Into<String>,
        clock: &dyn Clock,
    ) -> Self {
        let now = clock.now();
        Self {
            iss: Some(issuer.into()),
            sub: Some(subject.into()),
            aud: Some(Audience::One(audience.into())),
            exp: Some(now.saturating_add(DEFAULT_LIFETIME_SECS)),
            iat: Some(now),
            ..Self::default()
        }
    }

    /// Sets `exp` to `seconds` after `iat` (or after now, if `iat` is not
    /// set).
    #[must_use]
    pub fn expires_in(mut self, seconds: i64) -> Self {
        let start = self.iat.unwrap_or_else(|| SystemClock.now());
        self.exp = Some(start.saturating_add(seconds));
        self
    }

    /// Adds a claim. Set the registered claims (`iss`, `sub`, `aud`, `exp`,
    /// `nbf`, `iat`, `jti`) through their fields instead: a claims set that
    /// would contain a name twice is refused when signing.
    #[must_use]
    pub fn with(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.extra.insert(name.into(), value.into());
        self
    }
}

/// What the claims of a verified token must satisfy.
#[derive(Clone, Debug)]
pub(crate) struct Validation {
    /// `None`: any audience (explicit opt-out).
    pub(crate) audiences: Option<Vec<String>>,
    pub(crate) leeway: i64,
}

/// Validates the registered claims (RFC 7519, Section 4.1; RFC 8725,
/// Sections 3.8 and 3.9). `iss` was already used to choose the key and is
/// not checked again here.
pub(crate) fn validate(
    claims: &Map<String, Value>,
    rules: &Validation,
    now: i64,
) -> Result<(), Error> {
    for name in ["sub", "jti"] {
        if claims.get(name).is_some_and(|value| !value.is_string()) {
            return Err(Error::InvalidClaim(if name == "sub" {
                "sub must be a string"
            } else {
                "jti must be a string"
            }));
        }
    }
    let exp = numeric_date(claims, "exp", "exp must be an integer NumericDate")?
        .ok_or(Error::MissingClaim("exp"))?;
    if now >= exp.saturating_add(rules.leeway) {
        return Err(Error::Expired { exp, now });
    }
    if let Some(nbf) = numeric_date(claims, "nbf", "nbf must be an integer NumericDate")? {
        if now.saturating_add(rules.leeway) < nbf {
            return Err(Error::NotYetValid { nbf, now });
        }
    }
    if let Some(iat) = numeric_date(claims, "iat", "iat must be an integer NumericDate")? {
        if iat > now.saturating_add(rules.leeway) {
            return Err(Error::IssuedInFuture { iat, now });
        }
    }
    let audience = match claims.get("aud") {
        None => None,
        Some(Value::String(one)) => Some(vec![one.as_str()]),
        Some(Value::Array(many)) => {
            let mut audiences = Vec::with_capacity(many.len());
            for one in many {
                let Value::String(one) = one else {
                    return Err(Error::InvalidClaim(
                        "aud must be a string or an array of strings",
                    ));
                };
                audiences.push(one.as_str());
            }
            Some(audiences)
        }
        Some(_) => {
            return Err(Error::InvalidClaim(
                "aud must be a string or an array of strings",
            ));
        }
    };
    if let Some(accepted) = &rules.audiences {
        let audience = audience.ok_or(Error::MissingClaim("aud"))?;
        if !audience
            .iter()
            .any(|one| accepted.iter().any(|accepted| accepted == one))
        {
            return Err(Error::AudienceMismatch);
        }
    }
    Ok(())
}

/// Reads an integer NumericDate. Non-integer values, which RFC 7519 allows,
/// are rejected: no mainstream issuer emits them and accepting them would
/// need floating-point rounding rules.
fn numeric_date(
    claims: &Map<String, Value>,
    name: &str,
    message: &'static str,
) -> Result<Option<i64>, Error> {
    match claims.get(name) {
        None => Ok(None),
        Some(Value::Number(number)) => number
            .as_i64()
            .map(Some)
            .ok_or(Error::InvalidClaim(message)),
        Some(_) => Err(Error::InvalidClaim(message)),
    }
}

/// Serializes claims for signing, refusing anything that is not a JSON
/// object or that names a member twice (which this crate's own verifier,
/// and RFC 7519, Section 4, reject).
pub(crate) fn serialize_claims<C: Serialize + ?Sized>(claims: &C) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_vec(claims).map_err(|_| {
        Error::Configuration(
            "the claims could not be serialized as JSON; use claim values that serde_json can \
             write (strings, numbers, booleans, arrays, maps with string keys)"
                .to_owned(),
        )
    })?;
    match json::parse_object(&bytes) {
        Ok(_) => Ok(bytes),
        Err(JsonError::Duplicate) => Err(Error::Configuration(
            "the claims contain the same name twice; set registered claims (iss, sub, aud, exp, \
             nbf, iat, jti) through their fields, not with Claims::with"
                .to_owned(),
        )),
        Err(JsonError::TooDeep) => Err(Error::Configuration(format!(
            "the claims nest arrays or objects more than {} levels deep, more than this crate's \
             verifier (and most JSON parsers) will read, so the token could never be verified; \
             flatten the claims, or put the nested data behind an identifier the API can look up",
            json::MAX_DEPTH
        ))),
        Err(JsonError::NotObject | JsonError::Syntax) => Err(Error::Configuration(
            "JWT claims must serialize to a JSON object (RFC 7519, Section 4); pass Claims, a \
             struct or a map, not a string, number or array"
                .to_owned(),
        )),
    }
}

impl SigningKey {
    /// Signs `claims` as a JWT with the default header
    /// `{"alg", "kid", "typ": "JWT"}` (RFC 7519, Section 7.1), hedged ML-DSA.
    ///
    /// ```
    /// use latticegate_jose::{Algorithm, Claims, SigningKey};
    ///
    /// let key = SigningKey::generate(Algorithm::MlDsa65)?;
    /// let token = key.sign_jwt(&Claims::new("https://id.example.com", "user-123", "orders-api"))?;
    /// assert_eq!(token.split('.').count(), 3);
    /// # Ok::<(), latticegate_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`] if `claims` does not serialize to a JSON
    /// object without duplicate names; [`Error::Random`] if the random
    /// source fails.
    pub fn sign_jwt<C: Serialize + ?Sized>(&self, claims: &C) -> Result<String, Error> {
        self.sign_jwt_with_header(&Header::jwt(), claims)
    }

    /// As [`sign_jwt`](Self::sign_jwt), with your own header: the low-level
    /// escape hatch. **You own every claim.** Nothing here sets or checks
    /// `iss`, `aud`, `iat`, `exp`, `jti` or `sub`, limits the lifetime or the
    /// size, or refuses a claim: a token without `exp` is signed (and then
    /// refused by every verifier), and one valid for a century is signed
    /// (and accepted).
    ///
    /// To issue access tokens, use
    /// [`AccessTokenIssuer`](crate::AccessTokenIssuer): it types them
    /// `at+jwt`, sets `iss`, `aud`, `iat`, `exp` (at most a day) and a random
    /// `jti`, and refuses claims that would override them. Use this method
    /// only for tokens the issuer cannot express, and then check those
    /// claims yourself.
    ///
    /// ```
    /// use latticegate_jose::jws::Header;
    /// use latticegate_jose::{Algorithm, Claims, SigningKey};
    ///
    /// let key = SigningKey::generate(Algorithm::MlDsa65)?;
    /// // A DPoP-style or other special-purpose token whose claims you check yourself.
    /// let claims = Claims::new("https://id.example.com", "user-123", "orders-api");
    /// let token = key.sign_jwt_with_header(&Header::jwt().with_type("example+jwt"), &claims)?;
    /// assert_eq!(token.split('.').count(), 3);
    /// # Ok::<(), latticegate_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// As [`sign_jwt`](Self::sign_jwt).
    pub fn sign_jwt_with_header<C: Serialize + ?Sized>(
        &self,
        header: &Header,
        claims: &C,
    ) -> Result<String, Error> {
        let payload = serialize_claims(claims)?;
        jws::sign(self, header, &payload)
    }

    /// The exact length in bytes of the token [`sign_jwt`](Self::sign_jwt)
    /// would return for `claims`, computed without signing. ML-DSA
    /// signatures have a fixed length, so this is exact.
    ///
    /// # Errors
    ///
    /// As [`sign_jwt`](Self::sign_jwt), except that no randomness is used.
    pub fn jwt_len<C: Serialize + ?Sized>(&self, claims: &C) -> Result<usize, Error> {
        crate::size::jwt_len(
            self.algorithm(),
            &Header::jwt().with_key_id(self.kid()),
            claims,
        )
    }
}
