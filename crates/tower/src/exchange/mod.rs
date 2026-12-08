//! Keep your identity provider; make everything behind it post-quantum
//! (feature `exchange`).
//!
//! Hosted identity providers (Clerk, Auth0, Supabase Auth, Okta, Entra)
//! sign their access tokens with the classical, quantum-vulnerable
//! algorithms RS256 or ES256, and their customers cannot change that. A
//! [`TokenExchange`] verifies the provider's classical token once, at your
//! edge, and mints a new, short-lived ML-DSA access token for one of your
//! services in exchange (an OAuth 2.0 token exchange, RFC 8693). Every
//! service behind the edge then verifies ML-DSA tokens only, with an
//! [`AuthLayer`](crate::AuthLayer); the provider's sign-in stays classical. It is the Rust counterpart of the npm
//! package's `latticegate/exchange`, with the same presets (read from the
//! same data), checks, codes and HTTP answers; `docs/parity.md` lists what
//! differs.
//!
//! ```
//! use latticegate_tower::exchange::{ExchangeOptions, TokenExchange, Upstream};
//! use latticegate_tower::jose::{Algorithm, SigningKey};
//!
//! # async fn run(clerk_session_token: &str) -> Result<(), Box<dyn std::error::Error>> {
//! let tokens = TokenExchange::builder()
//!     .upstream(
//!         Upstream::preset("clerk")
//!             .option("frontendApi", "https://clerk.example.com")
//!             .option("authorizedParties", ["https://app.example.com"])
//!             .build()?,
//!     )
//!     .issuer("https://edge.example.com")
//!     .key(SigningKey::generate(Algorithm::MlDsa65)?) // from your secret store
//!     .audience("orders-api")
//!     .build()?;
//! let minted = tokens
//!     .exchange(clerk_session_token, &ExchangeOptions::new().audience("orders-api"))
//!     .await?;
//! # let _ = minted.access_token;
//! # Ok(())
//! # }
//! ```
//!
//! **What stays classical.** The provider's login and its token are still
//! signed with a classical, quantum-vulnerable algorithm (RS256, ES256 or
//! EdDSA): someone who can forge the provider's signature (with a
//! quantum computer, or the provider's key) gets a token the exchange will
//! exchange. The exchange moves everything behind it to post-quantum
//! signatures and is the one place to change when the provider signs with
//! ML-DSA. Every minted token says where it came from in its
//! [`UPSTREAM_CLAIM`] claim. This module is the one place in the crate
//! where a classical signature is accepted (ADR 0006); nothing signs with
//! one.

use core::fmt;
use core::future::Future;
use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use latticegate_jose::{
    AccessClaims, AccessTokenIssuer, Algorithm, Clock, IssueOptions, JwkSet, MAX_LIFETIME_SECS,
    SigningKey, SystemClock, TEST_TOKEN_CLAIM, VerifyingKey,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::error::invalid;
use crate::remote::{BoxFuture, FetchError, JwksFetcher, RemoteJwks, Timer, TokioTimer, redact};
use crate::{ConfigError, DEFAULT_COOLDOWN};

mod classical;
mod decimal;
mod error;
mod http_endpoint;
mod json;
mod preset;

pub(crate) use classical::ClassicalKeys;
use classical::{Policy, Verified};
use decimal::Decimal;
use error::refuse;
pub use error::{ErrorCode, ExchangeError};
pub use http_endpoint::{ExchangeFailure, TokenEndpoint};
use json::{json_string, quote, to_base64url};
pub use preset::{Upstream, UpstreamBuilder, preset_names};

/// The `grant_type` of a token exchange (RFC 8693, Section 2.1).
pub const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// The token type of an OAuth access token (RFC 8693, Section 3): what the
/// exchange issues, and a `subject_token_type` it accepts.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// The token type of a JWT (RFC 8693, Section 3); accepted as a
/// `subject_token_type`.
pub const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
/// The claim every minted token carries: `{"iss": <the provider's iss>,
/// "alg": <the provider token's alg>}`. Every `alg` it can hold is
/// classical and quantum-vulnerable, so a verifier can tell a token whose
/// origin was a provider's RS256 or ES256 signature from one an ML-DSA
/// issuer signed directly. A private claim name (RFC 7519, Section 4.3). It
/// is not `act` (RFC 8693, Section 4.1), which says who acts for the
/// subject.
pub const UPSTREAM_CLAIM: &str = "latticegate_upstream";
/// The largest token-exchange request body read, in bytes (a 16 KiB
/// provider token and the other parameters fit).
pub const MAX_EXCHANGE_BODY: usize = 32_768;
/// How long the token endpoint waits for a request body before answering
/// 400.
pub const EXCHANGE_BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest JSON of the claims [`map_claims`](TokenExchangeBuilder::map_claims)
/// adds, in bytes.
pub const MAX_MAPPED_CLAIMS_BYTES: usize = 4096;
/// The default lifetime of a minted token, in seconds.
pub const DEFAULT_EXPIRES_IN: i64 = 300;
/// The default clock tolerance for the provider token's times, in seconds.
pub const DEFAULT_CLOCK_TOLERANCE: i64 = 60;
/// The largest clock tolerance accepted, in seconds.
pub const MAX_CLOCK_TOLERANCE: i64 = 600;
/// The longest list of scopes a request may name, in characters.
const SCOPE_LIMIT: usize = 4096;

/// Claims the exchange sets itself, which
/// [`map_claims`](TokenExchangeBuilder::map_claims) may not return: the
/// registered claims that decide who a token is for and how long it lives,
/// the RFC 8693 delegation and confirmation claims (`act`, `may_act`,
/// `cnf`), the granted `scope`, names of header parameters,
/// [`UPSTREAM_CLAIM`], and the test-token marker, which every real verifier
/// refuses.
pub const OWNED_CLAIMS: [&str; 16] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "scope",
    "act",
    "may_act",
    "cnf",
    "typ",
    "alg",
    "kid",
    UPSTREAM_CLAIM,
    TEST_TOKEN_CLAIM,
];

/// What the exchange does with a registered claim of a provider token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClaimAction {
    /// Verified as described.
    Checked,
    /// A token carrying it is not exchanged.
    Refused,
    /// Passed on, validated, in the minted token.
    Carried,
    /// Neither checked nor copied.
    Ignored,
}

impl ClaimAction {
    /// `"checked"`, `"refused"`, `"carried"` or `"ignored"`, as the npm
    /// package's `RESTRICTING_CLAIMS` say it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::Refused => "refused",
            Self::Carried => "carried",
            Self::Ignored => "ignored",
        }
    }
}

/// One row of [`RESTRICTING_CLAIMS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClaimRule {
    /// The claim name (or names).
    pub claim: &'static str,
    /// Where it is registered.
    pub source: &'static str,
    /// What the exchange does with it.
    pub action: ClaimAction,
    /// Why.
    pub why: &'static str,
}

const fn rule(
    claim: &'static str,
    source: &'static str,
    action: ClaimAction,
    why: &'static str,
) -> ClaimRule {
    ClaimRule {
        claim,
        source,
        action,
        why,
    }
}

/// Every registered JWT and OAuth claim that restricts how a token may be
/// used, or says who uses it, and what the exchange does with it. A
/// restriction the exchange cannot enforce is refused, never dropped:
/// exchanging such a token for a plain bearer token would remove it. The
/// npm package's `RESTRICTING_CLAIMS`; the shared test cases check that
/// both say the same.
pub const RESTRICTING_CLAIMS: [ClaimRule; 17] = [
    rule(
        "iss",
        "RFC 7519, Section 4.1.1",
        ClaimAction::Checked,
        "compared exactly with the preset's issuer",
    ),
    rule(
        "aud",
        "RFC 7519, Section 4.1.3",
        ClaimAction::Checked,
        "must contain the preset's audience (Clerk: azp instead; Amazon Cognito and WorkOS: client_id instead)",
    ),
    rule(
        "azp",
        "OpenID Connect Core, Section 2",
        ClaimAction::Checked,
        "Clerk: must be one of authorizedParties; other presets ignore it",
    ),
    rule(
        "exp",
        "RFC 7519, Section 4.1.4",
        ClaimAction::Checked,
        "required; a minted token never outlives it",
    ),
    rule(
        "nbf",
        "RFC 7519, Section 4.1.5",
        ClaimAction::Checked,
        "not before, with the clock tolerance",
    ),
    rule(
        "iat",
        "RFC 7519, Section 4.1.6",
        ClaimAction::Checked,
        "not in the future, with the clock tolerance",
    ),
    rule(
        "sub",
        "RFC 7519, Section 4.1.2",
        ClaimAction::Carried,
        "required; it is the minted token's sub",
    ),
    rule(
        "cnf",
        "RFC 7800; DPoP (RFC 9449, jkt); mutual TLS (RFC 8705, x5t#S256)",
        ClaimAction::Refused,
        "the token is bound to a key its holder must prove; the exchange cannot check that proof, so it will not unbind the token",
    ),
    rule(
        "authorization_details",
        "RFC 9396",
        ClaimAction::Refused,
        "limits what the token may be used for in a form the exchange cannot carry or enforce",
    ),
    rule(
        "act",
        "RFC 8693, Section 4.1",
        ClaimAction::Carried,
        "someone acts for the subject (impersonation, an agent): the minted token says so with act.sub, or the exchange refuses it (actors: \"refuse\")",
    ),
    rule(
        "may_act",
        "RFC 8693, Section 4.4",
        ClaimAction::Ignored,
        "it authorizes a delegation the exchange never performs (actor_token is refused); it is not copied",
    ),
    rule(
        "scope",
        "RFC 8693, Section 4.2; RFC 9068",
        ClaimAction::Ignored,
        "not copied: the exchange's scopes policy decides (a scopes function can pass the provider's through)",
    ),
    rule(
        "client_id",
        "RFC 9068, Section 2.2",
        ClaimAction::Checked,
        "Amazon Cognito and WorkOS: must be one of the preset's client IDs; Supabase: a token with it is refused; other presets ignore it. Never copied",
    ),
    rule(
        "nonce, at_hash, c_hash, s_hash",
        "OpenID Connect Core (nonce, at_hash, c_hash); FAPI 1.0 Advanced (s_hash)",
        ClaimAction::Refused,
        "only ID tokens carry them, and ID tokens for a client are never exchanged (Firebase ID tokens, which the firebase preset accepts, carry none of them)",
    ),
    rule(
        "jti",
        "RFC 7519, Section 4.1.7",
        ClaimAction::Ignored,
        "not copied (minted tokens get their own); it identifies the token to onExchange",
    ),
    rule(
        "auth_time",
        "OpenID Connect Core, Section 2; RFC 9470",
        ClaimAction::Checked,
        "Firebase: required, and not later than now plus the clock tolerance; other presets ignore it. Not copied; map it with mapClaims if services need it",
    ),
    rule(
        "acr, amr",
        "OpenID Connect Core, Section 2; RFC 9470",
        ClaimAction::Ignored,
        "not copied; map them with mapClaims if services need them",
    ),
];

/// The claims of a verified provider token, as the
/// [`scopes_with`](TokenExchangeBuilder::scopes_with) and
/// [`map_claims`](TokenExchangeBuilder::map_claims) functions receive them.
pub type UpstreamClaims = Map<String, Value>;

/// An error a hook of the exchange returns to refuse a subject.
pub type HookError = Box<dyn std::error::Error + Send + Sync>;

type ScopesFn = Arc<dyn Fn(&UpstreamClaims) -> Result<Vec<String>, HookError> + Send + Sync>;
type MapFn = Arc<dyn Fn(&UpstreamClaims) -> Result<Map<String, Value>, HookError> + Send + Sync>;
type ExchangeHook = Arc<dyn Fn(ExchangeEvent) -> BoxFuture<Result<(), HookError>> + Send + Sync>;
type ErrorHook = Arc<dyn Fn(&ExchangeError, Option<&http::request::Parts>) + Send + Sync>;

/// What to do with a provider token in which someone acts for the subject
/// (its `act` claim, RFC 8693, Section 4.1: an impersonation by an
/// administrator, an agent session).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Actors {
    /// The default: the minted token gets `act: {"sub": <the actor's sub>}`,
    /// so it tells the truth about who is acting and a service can refuse
    /// it or record it.
    #[default]
    Carry,
    /// Such tokens are not exchanged ([`ErrorCode::ExchangeTokenKind`]), for
    /// services that do not read `act`.
    Refuse,
}

/// What [`on_exchange`](TokenExchangeBuilder::on_exchange) receives, once
/// per accepted exchange, before the token is signed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExchangeEvent {
    /// A stable identifier of the provider's token, for a replay check:
    /// from its issuer and `jti`, or `sid` and `iat`, or a SHA-256 of its
    /// signed part, so it is the same for every spelling of its signature
    /// (an ES256 signature has two). The npm package computes the same
    /// identifier whenever `iat`, if it is used, is an integer of magnitude
    /// at most 2^53 - 1, which it is in every real token; for another `iat`
    /// (a fraction, or a larger integer) the two may differ.
    pub id: String,
    /// The provider's issuer.
    pub issuer: String,
    /// The provider token's `sub`, which the minted token carries.
    pub subject: String,
    /// The `sub` of the party acting for the subject (`act`), if any.
    pub actor: Option<String>,
    /// The audience requested.
    pub audience: String,
    /// The provider token's `exp`, in whole seconds since 1970: no need to
    /// remember `id` after it.
    pub expires_at: i64,
}

/// What a caller asks [`TokenExchange::exchange`] for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExchangeOptions {
    audience: Option<String>,
    scope: Option<String>,
}

impl ExchangeOptions {
    /// No audience (allowed when the exchange has one) and no scope.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The service the token is for: one of the exchange's audiences.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// The scopes requested, separated by single spaces (RFC 6749,
    /// Section 3.3).
    #[must_use]
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }
}

/// Where a minted token came from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UpstreamOrigin {
    /// The provider's issuer.
    pub issuer: String,
    /// The classical, quantum-vulnerable algorithm (RS256, ES256 or EdDSA)
    /// that signed the provider's token.
    pub algorithm: Algorithm,
}

/// A minted token and what an RFC 8693 response says about it. Its `Debug`
/// does not print the bearer token, only its length.
#[derive(Clone)]
#[non_exhaustive]
pub struct ExchangedToken {
    /// The ML-DSA access token (`typ` `at+jwt`). Send it as
    /// `Authorization: Bearer`; never give it to page JavaScript.
    pub access_token: String,
    /// `"Bearer"`.
    pub token_type: &'static str,
    /// [`ACCESS_TOKEN_TYPE`].
    pub issued_token_type: &'static str,
    /// Seconds until it expires: at most the exchange's lifetime, and never
    /// past the provider token's `exp`.
    pub expires_in: i64,
    /// Its `exp`, in seconds since 1970.
    pub expires_at: i64,
    /// Its `aud`.
    pub audience: String,
    /// The granted scopes, separated by spaces, if any.
    pub scope: Option<String>,
    /// Its `sub`: the provider token's.
    pub subject: String,
    /// Its `act.sub`: who acts for the subject, if anyone does.
    pub actor: Option<String>,
    /// Where it came from.
    pub upstream: UpstreamOrigin,
}

impl fmt::Debug for ExchangedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangedToken")
            .field(
                "access_token",
                &format_args!("[redacted, {} bytes]", self.access_token.len()),
            )
            .field("token_type", &self.token_type)
            .field("issued_token_type", &self.issued_token_type)
            .field("expires_in", &self.expires_in)
            .field("expires_at", &self.expires_at)
            .field("audience", &self.audience)
            .field("scope", &self.scope)
            .field("subject", &self.subject)
            .field("actor", &self.actor)
            .field("upstream", &self.upstream)
            .finish()
    }
}

/// The scopes a caller may be granted.
#[derive(Clone)]
enum Scopes {
    Fixed(Vec<String>),
    Function(ScopesFn),
}

/// An RFC 8693 token exchange: verifies an identity provider's token and
/// mints an ML-DSA access token for one of your services. Built with
/// [`TokenExchange::builder`]; serve it over HTTP with
/// [`TokenEndpoint`], publish its keys with
/// [`ServeJwks`](crate::ServeJwks) and [`jwk_set`](Self::jwk_set).
///
/// It holds the signing key: it is not `Clone` and its `Debug` prints no
/// key. Share it behind an `Arc` ([`TokenEndpoint`] does).
pub struct TokenExchange {
    issuer: String,
    audiences: Vec<String>,
    upstream: Upstream,
    policy: Policy,
    /// One issuer with every audience; each minted token names its own.
    signer: AccessTokenIssuer,
    expires_in: i64,
    scopes: Scopes,
    map_claims: Option<MapFn>,
    actors: Actors,
    on_exchange: Option<ExchangeHook>,
    on_error: Option<ErrorHook>,
    jwks: RemoteJwks,
    shown: String,
    clock: Arc<dyn Clock>,
    timer: Arc<dyn Timer>,
}

impl fmt::Debug for TokenExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchange")
            .field("issuer", &self.issuer)
            .field("audiences", &self.audiences)
            .field("upstream", &self.upstream.provider())
            .field("upstream_issuer", &self.upstream.issuer())
            .field("expires_in", &self.expires_in)
            .field("actors", &self.actors)
            .finish_non_exhaustive()
    }
}

impl TokenExchange {
    /// Starts building an exchange. Required: the
    /// [`upstream`](TokenExchangeBuilder::upstream), the
    /// [`issuer`](TokenExchangeBuilder::issuer) of minted tokens, the
    /// signing [`key`](TokenExchangeBuilder::key) and at least one
    /// [`audience`](TokenExchangeBuilder::audience).
    #[must_use]
    pub fn builder() -> TokenExchangeBuilder {
        TokenExchangeBuilder::default()
    }

    /// The `iss` of minted tokens.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The audiences a caller may request.
    #[must_use]
    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    /// The provider whose tokens are exchanged.
    #[must_use]
    pub fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    /// The public JWK Set of minted tokens: serve it where your services'
    /// `jwks_uri` points (`ServeJwks::new(&exchange.jwk_set())?`).
    #[must_use]
    pub fn jwk_set(&self) -> JwkSet {
        self.signer.jwk_set()
    }

    /// Fetches the provider's keys now unless a current copy is cached, so
    /// that a wrong provider configuration shows at start-up (for example
    /// in a readiness check) rather than in the first exchange.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::JwksUnavailable`] or [`ErrorCode::JwksInvalid`].
    pub async fn preload(&self) -> Result<(), ExchangeError> {
        self.jwks
            .current()
            .await
            .map(|_| ())
            .map_err(|error| classical::key_set_error(&error, &self.shown))
    }

    /// Verifies the provider's token and mints an ML-DSA access token for
    /// the requested audience and scope. Refusals are reported to
    /// [`on_error`](TokenExchangeBuilder::on_error) too; give one to
    /// [`failure`](Self::failure) for its HTTP answer.
    ///
    /// # Errors
    ///
    /// An [`ExchangeError`]: `ERR_JWT_*` (the provider token), `ERR_JWKS_*`
    /// (the provider's keys cannot be had), `ERR_EXCHANGE_*` (audience,
    /// scope, token kind, a hook that refused), `ERR_CONFIGURATION`
    /// (`map_claims` returned a claim it may not set).
    pub async fn exchange(
        &self,
        subject_token: &str,
        options: &ExchangeOptions,
    ) -> Result<ExchangedToken, ExchangeError> {
        let result = self
            .run(
                subject_token,
                options.audience.as_deref(),
                options.scope.as_deref(),
            )
            .await;
        if let Err(error) = &result {
            self.report(error, None);
        }
        result
    }

    /// Calls the `on_error` hook; a panic in it does not change the answer.
    pub(crate) fn report(&self, error: &ExchangeError, request: Option<&http::request::Parts>) {
        if let Some(hook) = &self.on_error {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook(error, request)));
        }
    }

    pub(crate) fn timer(&self) -> &Arc<dyn Timer> {
        &self.timer
    }

    async fn run(
        &self,
        subject_token: &str,
        audience: Option<&str>,
        scope: Option<&str>,
    ) -> Result<ExchangedToken, ExchangeError> {
        let listed = || {
            self.audiences
                .iter()
                .map(|a| json_string(a))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let audience = match (audience, self.audiences.as_slice()) {
            (Some(audience), _) => audience.to_owned(),
            (None, [only]) => only.clone(),
            (None, _) => {
                return refuse(
                    ErrorCode::ExchangeTarget,
                    format!(
                        "no audience was requested, and this exchange mints for {}: name one",
                        listed()
                    ),
                );
            }
        };
        if !self.audiences.contains(&audience) {
            return refuse(
                ErrorCode::ExchangeTarget,
                format!(
                    "the requested audience {} is not one of the exchange's audiences ({}); add it \
                     to audiences if callers may reach that service",
                    quote(Some(&Value::String(audience.clone()))),
                    listed()
                ),
            );
        }
        let scopes = match scope {
            None => Vec::new(),
            Some(scope) => parse_scope(scope).ok_or_else(|| {
                ExchangeError::new(
                    ErrorCode::ExchangeScope,
                    "the requested scope is not a list of scope names separated by single spaces \
                     (RFC 6749, Section 3.3)",
                )
            })?,
        };
        let now = self.clock.now();
        let verified =
            classical::verify(subject_token, &self.jwks, &self.shown, &self.policy, now).await?;
        self.upstream.check_kind(&verified.claims)?;
        if let (Some(actor), Actors::Refuse) = (&verified.actor, self.actors) {
            return refuse(
                ErrorCode::ExchangeTokenKind,
                format!(
                    "in the {} token someone acts for the subject (act.sub {}: an impersonation \
                     or an agent session), and this exchange has Actors::Refuse",
                    self.policy.provider,
                    quote(Some(&Value::String(actor.clone())))
                ),
            );
        }
        if !scopes.is_empty() {
            let allowed = match &self.scopes {
                Scopes::Fixed(fixed) => fixed.clone(),
                Scopes::Function(function) => {
                    let returned =
                        function(&verified.claims).map_err(|error| denied("scopes", &*error))?;
                    scope_list(&returned).ok_or_else(|| {
                        ExchangeError::new(
                            ErrorCode::ExchangeDenied,
                            "scopes refused the subject (it returned something other than scope \
                             names, RFC 6749, Section 3.3); no token was minted",
                        )
                    })?
                }
            };
            let refused: Vec<String> = scopes
                .iter()
                .filter(|scope| !allowed.contains(scope))
                .map(|scope| quote(Some(&Value::String(scope.clone()))))
                .collect();
            if !refused.is_empty() {
                let permitted = if allowed.is_empty() {
                    "none".to_owned()
                } else {
                    allowed
                        .iter()
                        .map(|s| json_string(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                return refuse(
                    ErrorCode::ExchangeScope,
                    format!(
                        "the requested scope {} is not one the exchange may grant this subject \
                         ({permitted}); nothing was granted",
                        refused.join(", ")
                    ),
                );
            }
        }
        let extra = match &self.map_claims {
            None => Map::new(),
            Some(map) => {
                let mapped =
                    map(&verified.claims).map_err(|error| denied("map_claims", &*error))?;
                mapped_claims(mapped)?
            }
        };
        let lifetime = self
            .expires_in
            .min(verified.expires_at.floor.saturating_sub(now));
        if lifetime < 1 {
            return refuse(
                ErrorCode::JwtExpired,
                format!(
                    "the {} token expires in less than a second; a minted token never outlives \
                     it. The client must get a fresh token from the provider",
                    self.policy.provider
                ),
            );
        }
        if let Some(hook) = &self.on_exchange {
            let event = ExchangeEvent {
                id: token_id(self.upstream.issuer(), &verified),
                issuer: self.upstream.issuer().to_owned(),
                subject: verified.subject.clone(),
                actor: verified.actor.clone(),
                audience: audience.clone(),
                expires_at: verified.expires_at.floor,
            };
            hook(event)
                .await
                .map_err(|error| denied("on_exchange", &*error))?;
        }
        self.mint(&verified, extra, &scopes, lifetime, now, audience)
    }

    #[allow(clippy::too_many_arguments, reason = "one private step of run")]
    fn mint(
        &self,
        verified: &Verified,
        mut extra: Map<String, Value>,
        scopes: &[String],
        lifetime: i64,
        now: i64,
        audience: String,
    ) -> Result<ExchangedToken, ExchangeError> {
        let mut claims = AccessClaims::new(verified.subject.clone());
        if let Some(client_id) = extra.remove("client_id") {
            match client_id {
                Value::String(client_id) if !client_id.is_empty() => {
                    claims = claims.client_id(client_id);
                }
                _ => {
                    return refuse(
                        ErrorCode::Configuration,
                        "map_claims returned a client_id that is not a non-empty string (RFC \
                         9068, Section 2.2); return the OAuth client's ID, or leave it out",
                    );
                }
            }
        }
        for (name, value) in extra {
            claims = claims.with(name, value);
        }
        if let Some(actor) = &verified.actor {
            claims = claims.with("act", json!({ "sub": actor }));
        }
        let scope = (!scopes.is_empty()).then(|| scopes.join(" "));
        if let Some(scope) = &scope {
            claims = claims.scope(scope.clone());
        }
        let algorithm = verified.algorithm;
        claims = claims.with(
            UPSTREAM_CLAIM,
            json!({ "iss": self.upstream.issuer(), "alg": algorithm.name() }),
        );
        let options = IssueOptions::new()
            .audience(audience.clone())
            .expires_in(lifetime)
            .issued_at(now);
        let access_token = self.signer.sign_with(&claims, &options).map_err(|error| {
            ExchangeError::new(
                ErrorCode::Internal,
                format!("the minted token could not be signed: {error}"),
            )
        })?;
        Ok(ExchangedToken {
            access_token,
            token_type: "Bearer",
            issued_token_type: ACCESS_TOKEN_TYPE,
            expires_in: lifetime,
            expires_at: now.saturating_add(lifetime),
            audience,
            scope,
            subject: verified.subject.clone(),
            actor: verified.actor.clone(),
            upstream: UpstreamOrigin {
                issuer: self.upstream.issuer().to_owned(),
                algorithm,
            },
        })
    }
}

/// `ERR_EXCHANGE_DENIED`: a hook returned an error, which refuses the
/// subject.
fn denied(hook: &str, error: &(dyn std::error::Error + Send + Sync)) -> ExchangeError {
    let reason: String = error.to_string().chars().take(200).collect();
    ExchangeError::new(
        ErrorCode::ExchangeDenied,
        format!("{hook} refused the subject (it returned an error: {reason}); no token was minted"),
    )
}

/// What `map_claims` returned, checked: no claim the exchange owns, and at
/// most [`MAX_MAPPED_CLAIMS_BYTES`] of JSON.
fn mapped_claims(mapped: Map<String, Value>) -> Result<Map<String, Value>, ExchangeError> {
    if let Some(name) = mapped
        .keys()
        .find(|name| OWNED_CLAIMS.contains(&name.as_str()))
    {
        return refuse(
            ErrorCode::Configuration,
            format!(
                "map_claims returned {}, which the exchange sets itself ({}): iss, aud and the \
                 times come from the exchange's options, sub and act from the provider token, \
                 scope from the scopes policy. Return other claims only",
                json_string(name),
                OWNED_CLAIMS.join(", ")
            ),
        );
    }
    if Value::Object(mapped.clone()).to_string().len() > MAX_MAPPED_CLAIMS_BYTES {
        return refuse(
            ErrorCode::Configuration,
            format!(
                "map_claims returned more than {MAX_MAPPED_CLAIMS_BYTES} bytes of claims; ML-DSA \
                 tokens are large already: keep only what services need"
            ),
        );
    }
    Ok(mapped)
}

fn is_scope_char(c: char) -> bool {
    c == '!' || ('#'..='[').contains(&c) || (']'..='~').contains(&c)
}

/// `scope = scope-token *( SP scope-token )` (RFC 6749, Section 3.3);
/// duplicates removed.
fn parse_scope(value: &str) -> Option<Vec<String>> {
    if json::js_length(value) > SCOPE_LIMIT {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for token in value.split(' ') {
        if token.is_empty() || !token.chars().all(is_scope_char) {
            return None;
        }
        if !out.iter().any(|known| known == token) {
            out.push(token.to_owned());
        }
    }
    Some(out)
}

/// A list of scope names, each one scope token; duplicates removed.
fn scope_list(values: &[String]) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        if parse_scope(value)?.len() != 1 {
            return None;
        }
        if !out.contains(value) {
            out.push(value.clone());
        }
    }
    Some(out)
}

/// A number as JavaScript's `String(n)` writes it, from its decimal text,
/// for an integer of magnitude at most 2^53 - 1 (every real `iat`); any
/// other number keeps its text as the token wrote it, which JavaScript may
/// write differently (its identifiers then differ between the languages).
fn js_number(text: &str) -> String {
    Decimal::parse(text)
        .and_then(|number| number.safe_integer())
        .map_or_else(|| text.to_owned(), |value| value.to_string())
}

/// The stable identifier of a provider token (see [`ExchangeEvent::id`]):
/// each input separated by a NUL byte, hashed with SHA-256.
fn token_id(issuer: &str, verified: &Verified) -> String {
    let claims = &verified.claims;
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|jti| !jti.is_empty());
    let sid = claims.get("sid").and_then(Value::as_str);
    let iat = claims
        .get("iat")
        .filter(|iat| iat.is_number())
        .and(verified.numbers.iter().find(|(name, _)| name == "iat"))
        .map(|(_, text)| text.as_str());
    let (kind, parts): (&str, Vec<String>) = match (jti, sid, iat) {
        (Some(jti), _, _) => ("jti", vec![issuer.to_owned(), jti.to_owned()]),
        (None, Some(sid), Some(iat)) => (
            "sid",
            vec![issuer.to_owned(), sid.to_owned(), js_number(iat)],
        ),
        _ => (
            "signed",
            vec![issuer.to_owned(), verified.signing_input.clone()],
        ),
    };
    let mut input = kind.to_owned();
    for part in parts {
        input.push('\0');
        input.push_str(&part);
    }
    format!("{kind}:{}", to_base64url(&Sha256::digest(input.as_bytes())))
}

/// A [`Timer`] or [`JwksFetcher`] given to the builder, shared with the
/// provider's key set.
struct Shared<T: ?Sized>(Arc<T>);

impl Timer for Shared<dyn Timer> {
    fn now(&self) -> Duration {
        self.0.now()
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<()> {
        self.0.sleep(duration)
    }
}

impl JwksFetcher for Shared<dyn JwksFetcher> {
    fn fetch(
        &self,
        uri: &Uri,
        max_body_len: usize,
    ) -> BoxFuture<Result<http::Response<Vec<u8>>, FetchError>> {
        self.0.fetch(uri, max_body_len)
    }
}

/// Builds a [`TokenExchange`]. Every mistake is reported by
/// [`build`](Self::build), naming what to change, so that it fails at
/// start-up.
#[derive(Default)]
pub struct TokenExchangeBuilder {
    upstream: Option<Upstream>,
    issuers: Vec<String>,
    keys: Vec<SigningKey>,
    audiences: Vec<String>,
    expires_in: Option<i64>,
    scopes: Option<Scopes>,
    scope_values: Vec<String>,
    map_claims: Option<MapFn>,
    clock_tolerance: Option<i64>,
    actors: Actors,
    on_exchange: Option<ExchangeHook>,
    on_error: Option<ErrorHook>,
    previous: Vec<VerifyingKey>,
    next: Vec<VerifyingKey>,
    fetcher: Option<Arc<dyn JwksFetcher>>,
    timer: Option<Arc<dyn Timer>>,
    clock: Option<Arc<dyn Clock>>,
}

impl fmt::Debug for TokenExchangeBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchangeBuilder")
            .field("upstream", &self.upstream.as_ref().map(Upstream::provider))
            .field("issuers", &self.issuers)
            .field("audiences", &self.audiences)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

impl TokenExchangeBuilder {
    /// The identity provider whose tokens are exchanged: an [`Upstream`]
    /// made from a preset. Required.
    #[must_use]
    pub fn upstream(mut self, upstream: Upstream) -> Self {
        self.upstream = Some(upstream);
        self
    }

    /// The `iss` of the tokens the exchange mints, such as
    /// `"https://edge.example.com"`: what your services name as their
    /// issuer. Must differ from the provider's issuer. Required, once.
    #[must_use]
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuers.push(issuer.into());
        self
    }

    /// The ML-DSA signing key of the minted tokens, usually
    /// `SigningKey::from_jwk(&private_jwk)?` with the JWK from your secret
    /// store. Required, once.
    #[must_use]
    pub fn key(mut self, key: SigningKey) -> Self {
        self.keys.push(key);
        self
    }

    /// A service a caller may request a token for, such as `"orders-api"`.
    /// Call it once per service. Each minted token is for exactly one of
    /// them (its `aud`); a caller names it, and may leave it out when there
    /// is only one. At least one is required.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences.push(audience.into());
        self
    }

    /// Lifetime of minted tokens in seconds; never past the provider
    /// token's `exp`. Default [`DEFAULT_EXPIRES_IN`] (300), at most 86 400.
    #[must_use]
    pub fn expires_in(mut self, seconds: i64) -> Self {
        self.expires_in = Some(seconds);
        self
    }

    /// The scopes a caller may be granted, the same for every subject.
    /// Default: none. A request for a scope outside them is refused
    /// (`invalid_scope`); nothing is granted that was not requested.
    #[must_use]
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scope_values = scopes.into_iter().map(Into::into).collect();
        self.scopes = Some(Scopes::Fixed(Vec::new()));
        self
    }

    /// The scopes a caller may be granted, per subject: a function of the
    /// provider token's claims (for example the scopes in an Auth0 token's
    /// `scope`). An error it returns refuses the subject
    /// ([`ErrorCode::ExchangeDenied`]), as does a value that is not scope
    /// names.
    #[must_use]
    pub fn scopes_with<F, E>(mut self, scopes: F) -> Self
    where
        F: Fn(&UpstreamClaims) -> Result<Vec<String>, E> + Send + Sync + 'static,
        E: Into<HookError>,
    {
        self.scopes = Some(Scopes::Function(Arc::new(move |claims| {
            scopes(claims).map_err(Into::into)
        })));
        self
    }

    /// Claims to add to the minted token, from the provider token's claims.
    /// Default: none (the token carries `sub` and nothing else of the
    /// provider's). It may not return [`OWNED_CLAIMS`]
    /// ([`ErrorCode::Configuration`]); the JSON of what it returns is at most
    /// [`MAX_MAPPED_CLAIMS_BYTES`]. An error it returns refuses the subject
    /// ([`ErrorCode::ExchangeDenied`]).
    #[must_use]
    pub fn map_claims<F, E>(mut self, map: F) -> Self
    where
        F: Fn(&UpstreamClaims) -> Result<Map<String, Value>, E> + Send + Sync + 'static,
        E: Into<HookError>,
    {
        self.map_claims = Some(Arc::new(move |claims| map(claims).map_err(Into::into)));
        self
    }

    /// Seconds of clock skew allowed when checking the provider token's
    /// `exp`, `nbf` and `iat`. Default [`DEFAULT_CLOCK_TOLERANCE`] (60), at
    /// most [`MAX_CLOCK_TOLERANCE`] (600).
    #[must_use]
    pub fn clock_tolerance(mut self, seconds: i64) -> Self {
        self.clock_tolerance = Some(seconds);
        self
    }

    /// What to do with a provider token in which someone acts for the
    /// subject. Default [`Actors::Carry`].
    #[must_use]
    pub fn actors(mut self, actors: Actors) -> Self {
        self.actors = actors;
        self
    }

    /// Called once per accepted exchange, after every check and before the
    /// token is signed. Return an error to refuse the exchange
    /// ([`ErrorCode::ExchangeDenied`]), for example when
    /// [`id`](ExchangeEvent::id) was seen before: a provider's token can
    /// otherwise be exchanged any number of times until it expires.
    ///
    /// ```
    /// # use latticegate_tower::exchange::TokenExchange;
    /// let builder = TokenExchange::builder().on_exchange(|event| async move {
    ///     // Remember event.id until event.expires_at in your store; refuse a repeat.
    ///     let seen_before = false;
    ///     if seen_before { Err("this token was exchanged before") } else { Ok(()) }
    /// });
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn on_exchange<F, Fut, E>(mut self, hook: F) -> Self
    where
        F: Fn(ExchangeEvent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: Into<HookError>,
    {
        self.on_exchange = Some(Arc::new(move |event| {
            let future = hook(event);
            Box::pin(async move { future.await.map_err(Into::into) })
        }));
        self
    }

    /// Called with every refusal and, for the token endpoint, the request's
    /// head, before it is answered; the response never says why. For your
    /// log. A panic in it is caught.
    #[must_use]
    pub fn on_error<F>(mut self, hook: F) -> Self
    where
        F: Fn(&ExchangeError, Option<&http::request::Parts>) + Send + Sync + 'static,
    {
        self.on_error = Some(Arc::new(hook));
        self
    }

    /// Publishes the public key you signed with before, so that its tokens
    /// keep verifying (as [`AccessTokenIssuerBuilder::previous_key`](latticegate_jose::AccessTokenIssuerBuilder::previous_key)).
    #[must_use]
    pub fn previous_key(mut self, key: VerifyingKey) -> Self {
        self.previous.push(key);
        self
    }

    /// Publishes the public key you will sign with next (as
    /// [`AccessTokenIssuerBuilder::next_key`](latticegate_jose::AccessTokenIssuerBuilder::next_key)).
    #[must_use]
    pub fn next_key(mut self, key: VerifyingKey) -> Self {
        self.next.push(key);
        self
    }

    /// The HTTP client for the provider's JWK Set. Default: the built-in
    /// [`HttpsFetcher`](crate::HttpsFetcher) (feature `fetch`); required
    /// without it.
    #[must_use]
    pub fn fetcher(mut self, fetcher: impl JwksFetcher) -> Self {
        self.fetcher = Some(Arc::new(fetcher));
        self
    }

    /// The time source of the provider's key cache and of the token
    /// endpoint's body timeout. Default [`TokioTimer`]. For tests, and for
    /// another executor.
    #[must_use]
    pub fn timer(mut self, timer: impl Timer) -> Self {
        self.timer = Some(Arc::new(timer));
        self
    }

    /// The clock for the provider token's times and the minted token's
    /// `iat` (default: the system clock). For tests.
    #[must_use]
    pub fn clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// Checks the configuration and builds the exchange. Fetches nothing
    /// ([`TokenExchange::preload`] does).
    ///
    /// # Errors
    ///
    /// [`ConfigError`], naming what to change: no upstream; an issuer that
    /// is missing, empty, given twice or equal to the provider's; no
    /// signing key, or two; no audience, an empty one or one given twice;
    /// a lifetime outside 1 to 86 400 seconds; a clock tolerance outside 0
    /// to 600; scopes that are not scope names; a key published twice; no
    /// HTTP client (without the `fetch` feature).
    pub fn build(self) -> Result<TokenExchange, ConfigError> {
        let Some(upstream) = self.upstream else {
            return invalid(
                "no upstream: add .upstream(Upstream::preset(\"clerk\").option(..).build()?), the \
                 provider whose tokens are exchanged; a description is made by a preset only, so \
                 that no provider rule can be left out",
            );
        };
        let issuer = match self.issuers.as_slice() {
            [one] if !one.is_empty() => one.clone(),
            [_, _, ..] => {
                return invalid(
                    ".issuer(..) was called more than once: the exchange mints tokens as one issuer",
                );
            }
            _ => {
                return invalid(
                    "the issuer is required: the iss of the tokens the exchange mints, such as \
                     \"https://edge.example.com\", which your services name as their issuer",
                );
            }
        };
        if issuer == upstream.issuer() {
            return invalid(
                "the issuer must differ from the provider's issuer: minted ML-DSA tokens would \
                 claim to come from the provider",
            );
        }
        let mut keys = self.keys;
        let key = match keys.len() {
            1 => keys.remove(0),
            0 => {
                return invalid(
                    "no signing key: add .key(SigningKey::from_jwk(&private_jwk)?) with the \
                     exchange's private ML-DSA JWK from your secret store (make one with \
                     SigningKey::generate(Algorithm::MlDsa65)?.to_jwk(), or `latticegate keygen`)",
                );
            }
            _ => {
                return invalid(
                    ".key(..) was called more than once: the exchange signs with one key; publish \
                     the next one with .next_key(..) and the previous one with .previous_key(..)",
                );
            }
        };
        let audiences = self.audiences;
        let unique = audiences
            .iter()
            .enumerate()
            .all(|(index, audience)| !audiences[..index].contains(audience));
        if audiences.is_empty() || audiences.iter().any(String::is_empty) || !unique {
            return invalid(
                "audiences is required: the services a caller may request a token for, such as \
                 .audience(\"orders-api\") (non-empty names, each once)",
            );
        }
        let expires_in = self.expires_in.unwrap_or(DEFAULT_EXPIRES_IN);
        if !(1..=MAX_LIFETIME_SECS).contains(&expires_in) {
            return invalid(format!(
                "expires_in must be whole seconds between 1 and {MAX_LIFETIME_SECS}, got {expires_in}"
            ));
        }
        let clock_tolerance = self.clock_tolerance.unwrap_or(DEFAULT_CLOCK_TOLERANCE);
        if !(0..=MAX_CLOCK_TOLERANCE).contains(&clock_tolerance) {
            return invalid(format!(
                "clock_tolerance must be whole seconds between 0 and {MAX_CLOCK_TOLERANCE}, got \
                 {clock_tolerance}"
            ));
        }
        let scopes = match self.scopes {
            None => Scopes::Fixed(Vec::new()),
            Some(Scopes::Fixed(_)) => {
                Scopes::Fixed(scope_list(&self.scope_values).ok_or_else(|| {
                    ConfigError::Invalid(
                        "scopes must be scope names (RFC 6749, Section 3.3: no spaces, quotes or \
                         backslashes), such as .scopes([\"orders:read\"]), or use .scopes_with(..) \
                         for a function of the provider token's claims"
                            .to_owned(),
                    )
                })?)
            }
            Some(function) => function,
        };
        let mut signer = AccessTokenIssuer::builder()
            .issuer(issuer.clone())
            .key(key)
            .expires_in(expires_in);
        for audience in &audiences {
            signer = signer.audience(audience.clone());
        }
        for key in self.next {
            signer = signer.next_key(key);
        }
        for key in self.previous {
            signer = signer.previous_key(key);
        }
        let signer = signer.build()?;
        let timer: Arc<dyn Timer> = match &self.timer {
            Some(timer) => Arc::clone(timer),
            None => Arc::new(TokioTimer::new()),
        };
        let mut jwks = RemoteJwks::builder(upstream.jwks_uri()).cooldown(DEFAULT_COOLDOWN);
        if let Some(fetcher) = self.fetcher {
            jwks = jwks.fetcher(Shared(fetcher));
        }
        if let Some(timer) = self.timer {
            jwks = jwks.timer(Shared(timer));
        }
        let algorithms = upstream.algorithms().to_vec();
        let empty_hint = upstream.empty_hint.clone();
        let jwks = jwks.build_classical(Arc::new(move |text: &str| {
            classical::validate_set(text, &algorithms, &empty_hint)
        }))?;
        let mut policy = upstream.policy.clone();
        policy.clock_tolerance = clock_tolerance;
        Ok(TokenExchange {
            shown: redact(upstream.jwks_uri()),
            issuer,
            audiences,
            policy,
            upstream,
            signer,
            expires_in,
            scopes,
            map_claims: self.map_claims,
            actors: self.actors,
            on_exchange: self.on_exchange,
            on_error: self.on_error,
            jwks,
            clock: self.clock.unwrap_or_else(|| Arc::new(SystemClock)),
            timer,
        })
    }
}

#[cfg(test)]
mod tests {

    use super::{js_number, parse_scope, scope_list};

    #[test]
    fn scopes_follow_rfc_6749() {
        assert_eq!(parse_scope("a b a").expect("scopes"), ["a", "b"]);
        for bad in ["", " a", "a ", "a  b", "a\"b", "a\\b", "\u{e9}", "a\tb"] {
            assert!(parse_scope(bad).is_none(), "{bad:?}");
        }
        assert!(scope_list(&["has space".to_owned()]).is_none());
        assert_eq!(
            scope_list(&["a".to_owned(), "a".to_owned()]).expect("list"),
            ["a"]
        );
    }

    #[test]
    fn safe_integers_are_written_as_javascript_does() {
        for (text, written) in [
            ("1767225600", "1767225600"),
            ("1767225600.0", "1767225600"),
            ("1.7672256e9", "1767225600"),
            ("-0", "0"),
            ("9007199254740991", "9007199254740991"),
            ("-9007199254740991", "-9007199254740991"),
            // Beyond 2^53 - 1, or not an integer: the token's own text.
            ("9007199254740993", "9007199254740993"),
            ("1.50", "1.50"),
        ] {
            assert_eq!(js_number(text), written, "{text}");
        }
    }
}
