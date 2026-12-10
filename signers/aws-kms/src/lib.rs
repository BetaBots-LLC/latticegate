//! A [`Signer`] for AWS KMS: issue post-quantum access tokens (ML-DSA,
//! RFC 9964) with a key held in AWS KMS (decision record 0019 of
//! latticegate).
//!
//! ```no_run
//! use latticegate_aws_kms::AwsKmsSigner;
//! use latticegate_jose::{AccessClaims, AccessTokenIssuer};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Region, credentials, retries and timeouts are the AWS SDK's, as for any client.
//!     let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
//!     let client = aws_sdk_kms::Client::new(&config);
//!
//!     let signer = AwsKmsSigner::builder(client, "alias/token-issuer")
//!         // The thumbprint of the key you expect, taken once from a trusted environment.
//!         .expected_thumbprint("<thumbprint>")
//!         .build()
//!         .await?;
//!     let issuer = AccessTokenIssuer::builder()
//!         .issuer("https://id.example.com")
//!         .audience("orders-api")
//!         .signer(signer)
//!         .build()?;
//!     let token = issuer.sign_async(&AccessClaims::new("user-123")).await?;
//!     # let _ = token;
//!     Ok(())
//! }
//! ```
//!
//! [`AwsKmsSigner::new`] reads the key's public key once (`GetPublicKey`)
//! and checks it: an asymmetric signing key (`KeyUsage` `SIGN_VERIFY`) with
//! key spec `ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87`, signing algorithm
//! `ML_DSA_SHAKE_256`, a SubjectPublicKeyInfo of that parameter set, the key
//! a key ARN or key ID names, and, if given, the expected thumbprint. From
//! then on it signs with that key's ARN (`Sign`, `MessageType` `RAW`), so
//! that an alias pointed at another key later does not change the key it
//! signs with, and checks that each answer names that key and that
//! algorithm. The issuer of `latticegate-jose` verifies every signature
//! with the public key read here before it returns a token.
//!
//! **A Tokio runtime is needed**: the AWS SDK's default client (its HTTP
//! client and its timer) panics when it is polled outside one. The issuer
//! turns a panic of a signer into [`Error::SignerUnavailable`], but call it
//! from a Tokio task.
//!
//! **Status: unaudited, and not yet exercised against the real service**:
//! its tests run the real SDK client against a local stand-in for KMS. A
//! mismatch with what KMS signs would end in
//! [`Error::SignerSignatureInvalid`] for every token, not in an accepted
//! token. This crate makes no claim about AWS KMS beyond what AWS
//! documents; see the README.

#![forbid(unsafe_code)]

use core::fmt;
use std::time::Duration;

use aws_sdk_kms::Client;
use aws_sdk_kms::config::http::HttpResponse;
use aws_sdk_kms::config::timeout::TimeoutConfig;
use aws_sdk_kms::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{KeySpec, KeyUsageType, MessageType, SigningAlgorithmSpec};
use latticegate_jose::{Algorithm, Error, SignFuture, Signer, SignerError, VerifyingKey};

/// The longest message AWS KMS signs whole (`MessageType` `RAW`): 4096
/// bytes (the `Sign` API reference: "Messages can be 0-4096 bytes", with a
/// minimum length of 1). The issuer refuses a token whose signing input is
/// longer before it sends anything.
pub const MAX_MESSAGE_LEN: usize = 4096;

/// How long reading the public key may take by default: five seconds.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// An ML-DSA key in AWS KMS, as a [`Signer`] for
/// [`AccessTokenIssuerBuilder::signer`](latticegate_jose::AccessTokenIssuerBuilder::signer).
#[derive(Clone)]
pub struct AwsKmsSigner {
    client: Client,
    key_arn: String,
    algorithm: Algorithm,
    public: VerifyingKey,
}

impl fmt::Debug for AwsKmsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsSigner")
            .field("algorithm", &self.algorithm.name())
            .field("kid", &self.public.kid())
            .finish_non_exhaustive()
    }
}

impl AwsKmsSigner {
    /// Reads the public key of `kms_key_id` (a key ID, a key ARN, an alias
    /// name `alias/...` or an alias ARN) with `client`, checks it, and
    /// returns the signer. The `kid` of the tokens is the key's RFC 9964
    /// thumbprint; [`builder`](Self::builder) sets another, and the time
    /// limit of this first call.
    ///
    /// # Errors
    ///
    /// As [`AwsKmsSignerBuilder::build`].
    pub async fn new(client: Client, kms_key_id: impl Into<String>) -> Result<Self, Error> {
        Self::builder(client, kms_key_id).build().await
    }

    /// Starts a signer for `kms_key_id`, with options.
    #[must_use]
    pub fn builder(client: Client, kms_key_id: impl Into<String>) -> AwsKmsSignerBuilder {
        AwsKmsSignerBuilder {
            client,
            kms_key_id: kms_key_id.into(),
            kid: None,
            expected_thumbprint: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// The ARN of the key the signer signs with, as `GetPublicKey`
    /// answered it: for your logs. It is never put in tokens or in the JWK
    /// Set, where it would name your account and region.
    #[must_use]
    pub fn key_arn(&self) -> &str {
        &self.key_arn
    }
}

/// Options of an [`AwsKmsSigner`]; [`build`](Self::build) reads the key.
pub struct AwsKmsSignerBuilder {
    client: Client,
    kms_key_id: String,
    kid: Option<String>,
    expected_thumbprint: Option<String>,
    timeout: Duration,
}

impl fmt::Debug for AwsKmsSignerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsSignerBuilder")
            .field("kid", &self.kid)
            .field("expected_thumbprint", &self.expected_thumbprint)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl AwsKmsSignerBuilder {
    /// The `kid` of the tokens and of the published key, instead of the
    /// key's thumbprint.
    #[must_use]
    pub fn kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }

    /// The RFC 9964 thumbprint (RFC 7638) of the public key the signer must
    /// find, checked by [`build`](Self::build). Recommended in production:
    /// without it, whatever key the client reaches at start-up (another
    /// endpoint from `AWS_ENDPOINT_URL_KMS` or the shared config, another
    /// account) becomes the key the issuer publishes. Take it once, from a
    /// trusted environment, with `signer.public_key().thumbprint()`.
    #[must_use]
    pub fn expected_thumbprint(mut self, thumbprint: impl Into<String>) -> Self {
        self.expected_thumbprint = Some(thumbprint.into());
        self
    }

    /// How long reading the public key may take: more than zero and at most
    /// a minute; default [`DEFAULT_TIMEOUT`]. It needs the client's
    /// asynchronous sleep (the AWS SDK's default with Tokio). The time of
    /// each signature is the issuer's
    /// [`signer_timeout`](latticegate_jose::AccessTokenIssuerBuilder::signer_timeout).
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads and checks the key's public key.
    ///
    /// # Errors
    ///
    /// [`Error::Configuration`] for an empty key identifier, an empty `kid`,
    /// a thumbprint that is not 43 base64url characters, a time limit out of
    /// range, a key that is not an ML-DSA signing key, an answer for another
    /// key than a key ARN or key ID names, or a public key whose thumbprint
    /// is not the expected one; [`Error::SignerRefused`] when KMS refuses (no such key, a key
    /// disabled or pending deletion, no permission);
    /// [`Error::SignerUnavailable`] when it does not answer in time.
    pub async fn build(self) -> Result<AwsKmsSigner, Error> {
        if self.kms_key_id.is_empty() || self.kms_key_id.len() > 2048 {
            return configuration(
                "the KMS key identifier must be a key ID, a key ARN, an alias name (alias/...) or an \
                 alias ARN, at most 2048 characters",
            );
        }
        if self.kid.as_deref() == Some("") {
            return configuration(
                "the kid is empty: pass a non-empty kid, or none for the thumbprint",
            );
        }
        if let Some(thumbprint) = &self.expected_thumbprint {
            let base64url = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
            if thumbprint.len() != 43 || !thumbprint.bytes().all(base64url) {
                return configuration(
                    "the expected thumbprint must be the key's RFC 9964 thumbprint, 43 base64url \
                     characters, as signer.public_key().thumbprint() gives it",
                );
            }
        }
        if self.timeout.is_zero() || self.timeout > Duration::from_secs(60) {
            return configuration("the timeout must be more than zero and at most 60 seconds");
        }
        let answer = self
            .client
            .get_public_key()
            .key_id(&self.kms_key_id)
            .customize()
            .config_override(
                aws_sdk_kms::config::Builder::default().timeout_config(
                    TimeoutConfig::builder()
                        .operation_timeout(self.timeout)
                        .build(),
                ),
            )
            .send()
            .await
            .map_err(|error| {
                Error::from(match service_error("GetPublicKey", &error) {
                    SignerError::Refused(what) => {
                        SignerError::Refused(format!("{what}; the signer was not made"))
                    }
                    SignerError::Unavailable(what) => {
                        SignerError::Unavailable(format!("{what}; the signer was not made"))
                    }
                    other => other,
                })
            })?;
        if answer.key_usage() != Some(&KeyUsageType::SignVerify) {
            return Err(Error::Configuration(format!(
                "the KMS key's usage is {}, not SIGN_VERIFY; make an asymmetric signing key with key \
                 spec ML_DSA_65 (aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY)",
                shown(answer.key_usage().map(KeyUsageType::as_str))
            )));
        }
        let algorithm = match answer.key_spec() {
            Some(KeySpec::MlDsa44) => Algorithm::MlDsa44,
            Some(KeySpec::MlDsa65) => Algorithm::MlDsa65,
            Some(KeySpec::MlDsa87) => Algorithm::MlDsa87,
            other => {
                return Err(Error::Configuration(format!(
                    "the KMS key's spec is {}; latticegate signs with ML-DSA only: make a key with key \
                     spec ML_DSA_44, ML_DSA_65 or ML_DSA_87",
                    shown(other.map(KeySpec::as_str))
                )));
            }
        };
        if !answer
            .signing_algorithms()
            .contains(&SigningAlgorithmSpec::MlDsaShake256)
        {
            return configuration(
                "the KMS key does not offer the signing algorithm ML_DSA_SHAKE_256; use an ML-DSA \
                 signing key",
            );
        }
        let key_arn = match answer.key_id() {
            Some(arn) if arn.starts_with("arn:") => arn.to_owned(),
            _ => {
                return configuration(
                    "KMS answered GetPublicKey without the key's ARN; check the client's endpoint",
                );
            }
        };
        if !answers_for(&self.kms_key_id, &key_arn) {
            return configuration(
                "KMS answered GetPublicKey for another key than the key identifier names: the client \
                 reaches another service, account or Region than intended (check \
                 AWS_ENDPOINT_URL_KMS, the shared config's endpoint_url and the Region); the signer \
                 was not made",
            );
        }
        let public = public_key(algorithm, answer.public_key())?;
        if let Some(expected) = &self.expected_thumbprint {
            let found = public.thumbprint();
            if &found != expected {
                return Err(Error::Configuration(format!(
                    "the public key KMS answered has the thumbprint {found}, not the expected {expected}: \
                     the client reaches another key, account or service than intended (check the key \
                     identifier, AWS_ENDPOINT_URL_KMS, the shared config's endpoint_url and the Region), \
                     or the key was replaced; the signer was not made"
                )));
            }
        }
        let public = match self.kid {
            Some(kid) => public.with_kid(kid),
            None => public,
        };
        Ok(AwsKmsSigner {
            client: self.client,
            key_arn,
            algorithm,
            public,
        })
    }
}

/// Whether the key ARN `GetPublicKey` answered is one `kms_key_id` can name:
/// a key ARN names exactly that ARN, a key ID (or multi-Region key ID) the
/// ARN that ends with it; an alias can name any key (pin it with
/// [`AwsKmsSignerBuilder::expected_thumbprint`]).
fn answers_for(kms_key_id: &str, key_arn: &str) -> bool {
    let hex = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let parts: Vec<&str> = kms_key_id.split(':').collect();
    let is_key_arn = parts.len() == 6
        && parts[0] == "arn"
        && parts[1].starts_with("aws")
        && parts[2] == "kms"
        && parts[4].len() == 12
        && parts[4].bytes().all(|byte| byte.is_ascii_digit())
        && parts[5].starts_with("key/");
    if is_key_arn {
        return key_arn == kms_key_id;
    }
    let groups: Vec<&str> = kms_key_id.split('-').collect();
    let is_uuid = groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups.iter().all(|group| hex(group));
    let is_multi_region = kms_key_id
        .strip_prefix("mrk-")
        .is_some_and(|rest| rest.len() == 32 && hex(rest));
    if is_uuid || is_multi_region {
        return key_arn.ends_with(&format!(":key/{kms_key_id}"));
    }
    true
}

/// The public key of a SubjectPublicKeyInfo that must be an `algorithm`
/// key (RFC 9881, Section 4), read with `latticegate`'s strict DER parser.
fn public_key(algorithm: Algorithm, spki: Option<&Blob>) -> Result<VerifyingKey, Error> {
    let expected = match algorithm {
        Algorithm::MlDsa44 => latticegate::SignatureAlgorithm::MlDsa44,
        Algorithm::MlDsa65 => latticegate::SignatureAlgorithm::MlDsa65,
        _ => latticegate::SignatureAlgorithm::MlDsa87,
    };
    let refused = || {
        Error::Configuration(format!(
            "KMS answered a public key that is not an {algorithm} SubjectPublicKeyInfo (RFC 9881), \
             although the key spec says {algorithm}; check the client's endpoint, and report it if \
             it is AWS KMS"
        ))
    };
    let der = spki.ok_or_else(refused)?;
    let key = latticegate::VerifyingKey::from_public_key_der(expected, der.as_ref())
        .map_err(|_| refused())?;
    VerifyingKey::from_bytes(algorithm, &key.to_bytes()).map_err(|_| refused())
}

impl Signer for AwsKmsSigner {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn public_key(&self) -> VerifyingKey {
        self.public.clone()
    }

    fn max_message_len(&self) -> Option<usize> {
        Some(MAX_MESSAGE_LEN)
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move {
            let answer = self
                .client
                .sign()
                .key_id(&self.key_arn)
                .message(Blob::new(message))
                .message_type(MessageType::Raw)
                .signing_algorithm(SigningAlgorithmSpec::MlDsaShake256)
                .send()
                .await
                .map_err(|error| service_error("Sign", &error))?;
            if answer.key_id() != Some(self.key_arn.as_str()) {
                return Err(invalid(
                    "KMS answered for another key than the one read at start-up (was the alias \
                     pointed at another key, or the endpoint changed?)",
                ));
            }
            if answer.signing_algorithm() != Some(&SigningAlgorithmSpec::MlDsaShake256) {
                return Err(invalid(&format!(
                    "KMS answered with the signing algorithm {}, not ML_DSA_SHAKE_256",
                    shown(answer.signing_algorithm().map(SigningAlgorithmSpec::as_str))
                )));
            }
            answer
                .signature()
                .map(|signature| signature.as_ref().to_vec())
                .ok_or_else(|| invalid("KMS answered without a signature"))
        })
    }
}

/// What to do after a service error that trying again does not fix.
fn refused_advice(code: &str) -> Option<&'static str> {
    Some(match code {
        "DisabledException" => {
            "the key is disabled: enable it, or switch the issuer to its successor"
        }
        "KMSInvalidStateException" => {
            "the key's state does not allow it (pending deletion, or unavailable): cancel the \
             deletion, or switch the issuer to its successor"
        }
        "NotFoundException" => {
            "there is no such key in this account and region: check the key identifier and the \
             client's region"
        }
        "InvalidArnException" => "the key ARN is not valid: check the key identifier",
        "AccessDeniedException" => {
            "this service may not use the key: allow kms:GetPublicKey and kms:Sign on its key ARN \
             for this service's role"
        }
        "InvalidKeyUsageException" => {
            "the key is not an ML-DSA signing key (KeyUsage SIGN_VERIFY, key spec ML_DSA_65)"
        }
        "UnsupportedOperationException" => {
            "the key does not support this operation: use an ML-DSA signing key"
        }
        "InvalidGrantTokenException" => "a grant token is not valid: check the grants on the key",
        "ValidationException" => "the request was not valid for this key",
        "UnrecognizedClientException" => {
            "the access key is not recognized: check the client's credentials"
        }
        "InvalidSignatureException" => {
            "the request signature was refused: check the client's credentials and clock"
        }
        "IncompleteSignatureException" => {
            "the request signature is incomplete: check the client's credentials"
        }
        "MissingAuthenticationTokenException" => {
            "the request carried no credentials: give the client credentials"
        }
        _ => return None,
    })
}

/// A failed KMS call, as a [`SignerError`]: its error code and what to do,
/// without the request's details (no key ARN, no account, no message).
fn service_error<E>(operation: &str, error: &SdkError<E, HttpResponse>) -> SignerError
where
    E: ProvideErrorMetadata,
{
    let unavailable = |what: String| {
        SignerError::Unavailable(format!(
            "{what}; try again later, and if it persists check the KMS service health, its \
             request quotas and the client's credentials, retries and timeouts"
        ))
    };
    match error {
        SdkError::ServiceError(service) => {
            let code = service.err().code().unwrap_or("an unnamed error");
            let code = if code
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
                && code.len() <= 64
            {
                code
            } else {
                "an unnamed error"
            };
            let status = service.raw().status().as_u16();
            let reported = format!("AWS KMS {operation} failed with {code} (HTTP {status})");
            match refused_advice(code) {
                Some(advice) => SignerError::Refused(format!("{reported}: {advice}")),
                None => unavailable(reported),
            }
        }
        SdkError::TimeoutError(_) => unavailable(format!("AWS KMS {operation} timed out")),
        SdkError::DispatchFailure(_) => unavailable(format!(
            "AWS KMS {operation} could not be sent (network, DNS, TLS, or no credentials)"
        )),
        SdkError::ResponseError(_) => {
            unavailable(format!("AWS KMS {operation}'s answer could not be read"))
        }
        SdkError::ConstructionFailure(_) => unavailable(format!(
            "the AWS KMS {operation} request could not be built (check the client's Region, \
             credentials and asynchronous sleep)"
        )),
        _ => unavailable(format!("AWS KMS {operation} failed")),
    }
}

fn invalid(what: &str) -> SignerError {
    SignerError::InvalidResponse(format!(
        "{what}: check the key identifier and the client's Region and endpoint, and restart the \
         issuer after changing the key"
    ))
}

fn configuration<T>(message: &str) -> Result<T, Error> {
    Err(Error::Configuration(message.to_owned()))
}

fn shown(value: Option<&str>) -> String {
    value.map_or_else(
        || "absent".to_owned(),
        |value| {
            let clean: String = value
                .chars()
                .take(64)
                .map(|c| if c.is_ascii_graphic() { c } else { '?' })
                .collect();
            format!("\"{clean}\"")
        },
    )
}

/// Compiles the README examples as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
