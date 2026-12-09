//! Size budgets for signed tokens.
//!
//! Post-quantum signatures break deployments by size, not by CPU: an ML-DSA-65
//! JWT does not fit in a cookie, and an ML-DSA-65 DPoP proof does not fit in
//! nginx's default header buffer. This module computes token sizes exactly
//! from the registry, estimates DPoP proofs and JWK Sets, and compares the
//! worst case under a profile with a table of real default limits
//! ([`limits`]), each with the URL of the documentation it was confirmed
//! against.
//!
//! SLH-DSA (FIPS 205) is never in a token budget: no JOSE identifier exists
//! for it, so it signs files, releases, firmware and documents, not tokens.
//! [`check_detached`] shows what its signature would cost against the same
//! limits, to explain why.
//!
//! All arithmetic is on bytes of the serialized form: compact JWS is
//! `BASE64URL(header) "." BASE64URL(payload) "." BASE64URL(signature)`
//! (RFC 7515 §7.1), with base64url without padding (RFC 7515 §2), so `n`
//! bytes encode to `ceil(4n / 3)` characters.
//!
//! The arithmetic saturates at `usize::MAX` instead of overflowing, so an
//! absurd input can never wrap around to a small size that "fits".
//! [`check_token`] rejects a request whose size saturates.

use core::fmt;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::date::CivilDate;
use crate::profile::{BasisEntry, CookiePolicy, Profile};
use crate::registry::{Algorithm, JwkShape, Kind, Protocol};

/// RSA modulus assumed for worst-case sizes when the caller does not say.
pub const DEFAULT_RSA_MODULUS_BITS: u32 = 4096;

/// Largest RSA modulus [`check_token`] sizes. Larger keys are not used for
/// JOSE in practice, and the bound keeps the arithmetic meaningful.
pub const MAX_RSA_MODULUS_BITS: u32 = 16_384;

/// Smallest RSA modulus RFC 7518 §3.3 permits: "A key of size 2048 bits or
/// larger MUST be used".
pub const RFC7518_MIN_RSA_MODULUS_BITS: u32 = 2048;

/// Length of `n` bytes in base64url without padding: `ceil(4n / 3)`,
/// saturating at `usize::MAX`.
#[must_use]
pub const fn base64url_len(n: usize) -> usize {
    (n / 3).saturating_mul(4).saturating_add(match n % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    })
}

/// Length of a compact JWS with the given header JSON, payload and signature
/// lengths in bytes, saturating at `usize::MAX`.
#[must_use]
pub const fn compact_jws_len(header_json: usize, payload: usize, signature: usize) -> usize {
    base64url_len(header_json)
        .saturating_add(1)
        .saturating_add(base64url_len(payload))
        .saturating_add(1)
        .saturating_add(base64url_len(signature))
}

/// Why a size could not be computed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SizeError {
    /// The algorithm has no JOSE identifier, so there is no JWS to measure.
    NotJose(&'static str),
    /// The profile accepts no JOSE signature algorithm on the date given.
    NoJoseAlgorithm {
        /// The profile.
        profile: String,
        /// The date.
        as_of: CivilDate,
    },
    /// The embedded limits table failed to load (a defect in this crate).
    Limits(String),
    /// [`TokenSpec::rsa_modulus_bits`] is outside the range this profile and
    /// this crate accept, so RSA sizes would be understated or meaningless.
    RsaModulus {
        /// The value given.
        bits: u32,
        /// The smallest accepted: the profile's minimum, or RFC 7518's 2048.
        min: u32,
        /// The largest accepted ([`MAX_RSA_MODULUS_BITS`]).
        max: u32,
    },
    /// A size in the request does not fit in `usize`; the inputs are not a
    /// real request.
    TooLarge,
    /// [`check_detached`] was asked about an algorithm that is not a
    /// detached-only signature algorithm.
    NotDetached(&'static str),
    /// [`check_detached`] was asked for a DPoP proof, which embeds the public
    /// key as a JWK; a detached-only algorithm has no JWK form.
    NoJwk(&'static str),
}

impl fmt::Display for SizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJose(name) => write!(
                f,
                "{name} has no JOSE identifier; token sizes are computed for JOSE algorithms only"
            ),
            Self::NoJoseAlgorithm { profile, as_of } => write!(
                f,
                "profile {profile} accepts no JOSE signature algorithm on {as_of}"
            ),
            Self::Limits(message) => write!(f, "embedded limits table is invalid: {message}"),
            Self::RsaModulus { bits, min, max } => write!(
                f,
                "RSA modulus of {bits} bits is outside the accepted range {min}..={max}; sizes \
                 are computed for keys the profile accepts"
            ),
            Self::TooLarge => f.write_str(
                "the request's size overflows; the token and header sizes given are not realistic",
            ),
            Self::NotDetached(name) => write!(
                f,
                "{name} is not a detached-only signature algorithm; measure its tokens with \
                 check_token or jwt_len"
            ),
            Self::NoJwk(name) => write!(
                f,
                "{name} is for detached signatures only and has no JWK form, so there is no DPoP \
                 proof to estimate; measure it as a bearer token or a cookie instead"
            ),
        }
    }
}

impl std::error::Error for SizeError {}

fn jose(algorithm: &'static Algorithm) -> Result<JwkShape, SizeError> {
    match (algorithm.protocol, algorithm.kind, algorithm.jwk) {
        (Protocol::Jose, Kind::Signature, Some(shape)) => Ok(shape),
        _ => Err(SizeError::NotJose(algorithm.name)),
    }
}

/// Largest signature, in bytes, for a JOSE signature algorithm.
///
/// # Errors
///
/// [`SizeError::NotJose`] for algorithms without a JOSE identifier.
pub fn signature_bytes(
    algorithm: &'static Algorithm,
    rsa_modulus_bits: u32,
) -> Result<usize, SizeError> {
    jose(algorithm)?;
    Ok(algorithm.output.max_bytes(rsa_modulus_bits))
}

/// Length of a compact JWS/JWT signed with `algorithm` whose protected header
/// is `{"alg":"<algorithm>"` followed by `header_extra_bytes` bytes of other
/// members (for example `,"typ":"JWT","kid":"…"`) and `}`.
///
/// Exact for every algorithm except composites with an ECDSA component, whose
/// DER signature varies; those return the maximum.
///
/// # Errors
///
/// [`SizeError::NotJose`] for algorithms without a JOSE identifier.
pub fn jwt_len(
    algorithm: &'static Algorithm,
    payload_bytes: usize,
    header_extra_bytes: usize,
    rsa_modulus_bits: u32,
) -> Result<usize, SizeError> {
    Ok(jws_with_alg_len(
        algorithm,
        payload_bytes,
        header_extra_bytes,
        signature_bytes(algorithm, rsa_modulus_bits)?,
    ))
}

/// A compact JWS whose protected header is `{"alg":"<name>"` followed by
/// `header_extra_bytes` bytes and `}`.
const fn jws_with_alg_len(
    algorithm: &Algorithm,
    payload_bytes: usize,
    header_extra_bytes: usize,
    signature: usize,
) -> usize {
    let header = r#"{"alg":""}"#
        .len()
        .saturating_add(algorithm.name.len())
        .saturating_add(header_extra_bytes);
    compact_jws_len(header, payload_bytes, signature)
}

/// Length of the public key of `algorithm` as a JWK (RFC 7517) with no
/// optional members, plus `"alg"` when `include_alg` is true. RFC 9964 makes
/// `alg` mandatory for `AKP` keys, so it is always present for ML-DSA.
///
/// # Errors
///
/// [`SizeError::NotJose`] for algorithms without a JOSE identifier.
pub fn jwk_len(
    algorithm: &'static Algorithm,
    include_alg: bool,
    rsa_modulus_bits: u32,
) -> Result<usize, SizeError> {
    let shape = jose(algorithm)?;
    // `,"alg":"<name>"`
    let alg_member = r#","alg":"""#.len() + algorithm.name.len();
    let alg = if include_alg { alg_member } else { 0 };
    let public_key = base64url_len(algorithm.public_key.max_bytes(rsa_modulus_bits));
    // Each template is the JWK with every variable part left empty.
    let len = match shape {
        JwkShape::Akp => r#"{"kty":"AKP","pub":""}"#
            .len()
            .saturating_add(alg_member)
            .saturating_add(public_key),
        JwkShape::Ec {
            crv,
            coordinate_bytes,
        } => r#"{"kty":"EC","crv":"","x":"","y":""}"#
            .len()
            .saturating_add(crv.len())
            .saturating_add(base64url_len(coordinate_bytes).saturating_mul(2))
            .saturating_add(alg),
        JwkShape::Okp { crv, x_bytes } => r#"{"kty":"OKP","crv":"","x":""}"#
            .len()
            .saturating_add(crv.len())
            .saturating_add(base64url_len(x_bytes))
            .saturating_add(alg),
        JwkShape::Rsa => r#"{"kty":"RSA","n":"","e":"AQAB"}"#
            .len()
            .saturating_add(public_key)
            .saturating_add(alg),
    };
    Ok(len)
}

/// Estimated length of a DPoP proof JWT (RFC 9449 §4.2): protected header
/// `{"typ":"dpop+jwt","alg":…,"jwk":…}` embedding the client's public key,
/// a payload of `proof_payload_bytes`, and the signature.
///
/// # Errors
///
/// [`SizeError::NotJose`] for algorithms without a JOSE identifier.
pub fn dpop_proof_len(
    algorithm: &'static Algorithm,
    proof_payload_bytes: usize,
    rsa_modulus_bits: u32,
) -> Result<usize, SizeError> {
    let header = r#"{"typ":"dpop+jwt","alg":"","jwk":}"#
        .len()
        .saturating_add(algorithm.name.len())
        .saturating_add(jwk_len(algorithm, false, rsa_modulus_bits)?);
    Ok(compact_jws_len(
        header,
        proof_payload_bytes,
        signature_bytes(algorithm, rsa_modulus_bits)?,
    ))
}

/// Estimated length of a JWK Set `{"keys":[…]}` holding `key_count` keys of
/// `algorithm`, each with `alg` and `per_key_extra_bytes` of other members
/// (for example `,"kid":"…","use":"sig"`).
///
/// # Errors
///
/// [`SizeError::NotJose`] for algorithms without a JOSE identifier.
pub fn jwks_len(
    algorithm: &'static Algorithm,
    key_count: usize,
    per_key_extra_bytes: usize,
    rsa_modulus_bits: u32,
) -> Result<usize, SizeError> {
    let key = jwk_len(algorithm, true, rsa_modulus_bits)?.saturating_add(per_key_extra_bytes);
    Ok(r#"{"keys":[]}"#
        .len()
        .saturating_add(key_count.saturating_mul(key))
        .saturating_add(key_count.saturating_sub(1)))
}

/// Payload length of the DPoP proof used for estimates when the caller gives
/// none: `{"jti":<UUID>,"htm":"POST","htu":"https://api.example.com/v1/resource",
/// "iat":<10 digits>,"ath":<43 characters>}` (172 bytes).
pub const DEFAULT_DPOP_PROOF_PAYLOAD_BYTES: usize = 172;

// ---------------------------------------------------------------------------
// Limits table.

/// What part of a request a limit measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// One cookie: name, value and attributes.
    Cookie,
    /// One header line: name, `": "`, value and CRLF.
    HeaderField,
    /// All header lines of the request.
    RequestHeaders,
    /// The request line and all header lines.
    RequestLineAndHeaders,
    /// One HPACK dynamic-table entry: name + value + 32.
    HpackEntry,
}

/// What happens when a limit is exceeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Nothing fails, but something gets slower or less efficient.
    Info,
    /// The request or cookie is rejected or dropped.
    Error,
}

/// One documented default limit.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Limit {
    /// Stable identifier.
    pub id: String,
    /// The product or standard and the setting.
    pub component: String,
    /// What the limit measures.
    pub scope: Scope,
    /// The limit in bytes.
    pub bytes: usize,
    /// What the limit measures, in the vendor's terms.
    pub measures: String,
    /// What happens when it is exceeded.
    pub on_exceed: String,
    /// How bad exceeding it is.
    pub severity: Severity,
    /// Title of the documentation.
    pub source: String,
    /// URL of the documentation.
    pub url: String,
    /// The text relied on.
    pub quote: String,
    /// Caveats, such as unit interpretation.
    #[serde(default)]
    pub note: Option<String>,
    /// Date the value was confirmed against `url`.
    pub confirmed: CivilDate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    schema: i64,
    limit: Vec<Limit>,
}

const LIMITS_TOML: &str = include_str!("../data/limits.toml");

fn parse_limits(text: &str) -> Result<Vec<Limit>, String> {
    let file: LimitsFile = toml::from_str(text).map_err(|e| e.to_string())?;
    if file.schema != 1 {
        return Err(format!("unsupported limits schema {}", file.schema));
    }
    for limit in &file.limit {
        if !crate::profile::valid_https_url(&limit.url)
            || limit.bytes == 0
            || limit.quote.trim().is_empty()
        {
            return Err(format!(
                "limit {}: needs an https url, a quote and a non-zero size",
                limit.id
            ));
        }
    }
    Ok(file.limit)
}

/// The embedded table of default limits (`data/limits.toml`).
///
/// # Errors
///
/// [`SizeError::Limits`] if the embedded table does not parse, which this
/// crate's tests rule out.
pub fn limits() -> Result<&'static [Limit], SizeError> {
    static LIMITS: OnceLock<Result<Vec<Limit>, String>> = OnceLock::new();
    match LIMITS.get_or_init(|| parse_limits(LIMITS_TOML)) {
        Ok(limits) => Ok(limits),
        Err(message) => Err(SizeError::Limits(message.clone())),
    }
}

// ---------------------------------------------------------------------------
// Token checks.

/// How the token travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    /// `Authorization: Bearer <token>` (RFC 6750).
    Bearer,
    /// `Authorization: DPoP <token>` plus a `DPoP: <proof>` header (RFC 9449).
    Dpop,
    /// `Cookie: <name>=<token>`.
    Cookie {
        /// Length of the cookie name.
        name_bytes: usize,
        /// Length of the attributes the server sets (`; Path=/; Secure; …`),
        /// which count toward the browser's per-cookie limit.
        attribute_bytes: usize,
    },
}

/// A description of the token to check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TokenSpec {
    /// Length of the JSON payload (claims) in bytes.
    pub payload_bytes: usize,
    /// Bytes of protected-header members besides `alg`, including their
    /// leading commas (for example `,"typ":"JWT","kid":"…"`).
    pub header_extra_bytes: usize,
    /// How the token travels.
    pub transport: Transport,
    /// DPoP proof payload length, used with [`Transport::Dpop`].
    pub dpop_proof_payload_bytes: usize,
    /// Length of the request line (method, target, version), for limits that
    /// include it.
    pub request_line_bytes: usize,
    /// Total length of the request's other header lines.
    pub other_header_bytes: usize,
    /// RSA modulus assumed for RSA algorithms: the largest key the
    /// deployment uses, because the worst case is computed with it.
    /// [`check_token`] rejects values below the profile's minimum (or RFC
    /// 7518's 2048 bits) and above [`MAX_RSA_MODULUS_BITS`].
    pub rsa_modulus_bits: u32,
}

impl TokenSpec {
    /// A token of `payload_bytes` carried by `transport`, with no other header
    /// members, no other request headers, a 172-byte DPoP proof payload and
    /// 4096-bit RSA keys. Adjust the public fields to describe a real request.
    #[must_use]
    pub const fn new(payload_bytes: usize, transport: Transport) -> Self {
        Self {
            payload_bytes,
            header_extra_bytes: 0,
            transport,
            dpop_proof_payload_bytes: DEFAULT_DPOP_PROOF_PAYLOAD_BYTES,
            request_line_bytes: 0,
            other_header_bytes: 0,
            rsa_modulus_bits: DEFAULT_RSA_MODULUS_BITS,
        }
    }

    /// Sets [`TokenSpec::header_extra_bytes`].
    #[must_use]
    pub const fn with_header_extra_bytes(mut self, bytes: usize) -> Self {
        self.header_extra_bytes = bytes;
        self
    }

    /// Sets [`TokenSpec::request_line_bytes`] and
    /// [`TokenSpec::other_header_bytes`].
    #[must_use]
    pub const fn with_other_request_bytes(
        mut self,
        request_line: usize,
        other_headers: usize,
    ) -> Self {
        self.request_line_bytes = request_line;
        self.other_header_bytes = other_headers;
        self
    }

    /// Sets [`TokenSpec::rsa_modulus_bits`].
    #[must_use]
    pub const fn with_rsa_modulus_bits(mut self, bits: u32) -> Self {
        self.rsa_modulus_bits = bits;
        self
    }

    /// Sets [`TokenSpec::dpop_proof_payload_bytes`].
    #[must_use]
    pub const fn with_dpop_proof_payload_bytes(mut self, bytes: usize) -> Self {
        self.dpop_proof_payload_bytes = bytes;
        self
    }
}

/// Sizes for one algorithm the profile accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlgorithmSize {
    /// The algorithm.
    pub algorithm: &'static Algorithm,
    /// Compact JWT length.
    pub token_bytes: usize,
    /// DPoP proof length, for [`Transport::Dpop`].
    pub proof_bytes: Option<usize>,
    /// The header lines the token occupies: (name, value length).
    pub header_lines: Vec<(&'static str, usize)>,
}

impl AlgorithmSize {
    fn header_line_total(&self) -> usize {
        self.header_lines
            .iter()
            .map(|(name, value)| header_line_len(name, *value))
            .fold(0, usize::saturating_add)
    }
}

/// `Name: value\r\n`.
const fn header_line_len(name: &str, value: usize) -> usize {
    name.len()
        .saturating_add(2)
        .saturating_add(value)
        .saturating_add(2)
}

/// Where a check's limit comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckSource {
    /// A documented product or protocol default.
    Limit(&'static Limit),
    /// A rule of the profile itself.
    Profile {
        /// The rule, e.g. `tokens.max_token_bytes`.
        rule: &'static str,
        /// The basis entries the profile cites for it.
        basis: Vec<BasisEntry>,
    },
}

/// The outcome of checking one limit against the worst case.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Check {
    /// Where the limit comes from.
    pub source: CheckSource,
    /// Short description of what was checked.
    pub component: String,
    /// How bad exceeding it is.
    pub severity: Severity,
    /// The limit in bytes, if it is a size limit.
    pub limit_bytes: Option<usize>,
    /// The worst-case measured size in bytes.
    pub measured_bytes: usize,
    /// The algorithm that produces the worst case.
    pub algorithm: &'static Algorithm,
    /// Whether the worst case violates the limit or rule.
    pub exceeded: bool,
    /// What happens, in one sentence.
    pub explanation: String,
}

impl Check {
    /// By how many bytes the worst case exceeds the limit (0 if within).
    #[must_use]
    pub fn excess_bytes(&self) -> usize {
        self.limit_bytes
            .map_or(0, |limit| self.measured_bytes.saturating_sub(limit))
    }

    /// The URL to cite for this check, if any.
    #[must_use]
    pub fn url(&self) -> Option<&str> {
        match &self.source {
            CheckSource::Limit(limit) => Some(&limit.url),
            CheckSource::Profile { basis, .. } => basis.first().map(|b| b.url.as_str()),
        }
    }
}

/// The result of [`check_token`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TokenReport {
    /// The profile checked.
    pub profile: String,
    /// The date the profile was evaluated on.
    pub as_of: CivilDate,
    /// Sizes for every JOSE algorithm the profile accepts for verification on
    /// that date, largest first.
    pub sizes: Vec<AlgorithmSize>,
    /// Every limit that applies to the transport, with the worst case.
    pub checks: Vec<Check>,
}

impl TokenReport {
    /// The checks the worst case violates, most severe first.
    #[must_use]
    pub fn findings(&self) -> Vec<&Check> {
        let mut findings: Vec<&Check> = self.checks.iter().filter(|c| c.exceeded).collect();
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(b.excess_bytes().cmp(&a.excess_bytes()))
        });
        findings
    }

    /// The largest token under the profile.
    #[must_use]
    pub fn worst(&self) -> Option<&AlgorithmSize> {
        self.sizes.first()
    }
}

fn sizes_for(algorithm: &'static Algorithm, spec: &TokenSpec) -> Result<AlgorithmSize, SizeError> {
    let token = jwt_len(
        algorithm,
        spec.payload_bytes,
        spec.header_extra_bytes,
        spec.rsa_modulus_bits,
    )?;
    let proof = match spec.transport {
        Transport::Dpop => Some(dpop_proof_len(
            algorithm,
            spec.dpop_proof_payload_bytes,
            spec.rsa_modulus_bits,
        )?),
        Transport::Bearer | Transport::Cookie { .. } => None,
    };
    Ok(carried(algorithm, token, proof, spec.transport))
}

/// The header lines a token of `token` bytes (and a DPoP proof of `proof`
/// bytes, with [`Transport::Dpop`]) occupies.
fn carried(
    algorithm: &'static Algorithm,
    token: usize,
    proof: Option<usize>,
    transport: Transport,
) -> AlgorithmSize {
    let header_lines = match transport {
        Transport::Bearer => vec![("Authorization", "Bearer ".len().saturating_add(token))],
        Transport::Dpop => {
            let mut lines = vec![("Authorization", "DPoP ".len().saturating_add(token))];
            lines.extend(proof.map(|proof| ("DPoP", proof)));
            lines
        }
        Transport::Cookie { name_bytes, .. } => {
            vec![("Cookie", name_bytes.saturating_add(1).saturating_add(token))]
        }
    };
    AlgorithmSize {
        algorithm,
        token_bytes: token,
        proof_bytes: proof,
        header_lines,
    }
}

/// Whether any size of `size` saturated, which means the request overflows.
fn saturated(size: &AlgorithmSize, spec: &TokenSpec) -> bool {
    size.token_bytes == usize::MAX
        || size.proof_bytes == Some(usize::MAX)
        || size.header_line_total() == usize::MAX
        || [
            Scope::Cookie,
            Scope::RequestLineAndHeaders,
            Scope::HpackEntry,
        ]
        .into_iter()
        .any(|scope| measure(scope, size, spec) == Some(usize::MAX))
}

/// Checks every limit of the embedded table that applies to the transport
/// against the worst of `sizes`. `as_token` words the explanations for a
/// detached-only algorithm, which is never carried as a token.
fn limit_checks(
    sizes: &[AlgorithmSize],
    spec: &TokenSpec,
    as_token: bool,
) -> Result<Vec<Check>, SizeError> {
    let mut checks = Vec::new();
    for limit in limits()? {
        let worst = sizes
            .iter()
            .filter_map(|s| measure(limit.scope, s, spec).map(|m| (m, s.algorithm)))
            .max_by_key(|(m, _)| *m);
        let Some((measured, algorithm)) = worst else {
            continue;
        };
        let exceeded = measured > limit.bytes;
        let prefix = if as_token { "as a token, " } else { "" };
        let explanation = match (exceeded, as_token) {
            (true, false) => format!(
                "{measured} bytes with {} exceeds {} by {} bytes: {}",
                algorithm.name,
                limit.bytes,
                measured - limit.bytes,
                limit.on_exceed
            ),
            (true, true) => format!(
                "{prefix}{measured} bytes with {} would exceed {} by {} bytes: {}",
                algorithm.name,
                limit.bytes,
                measured - limit.bytes,
                limit.on_exceed
            ),
            (false, false) => format!(
                "{measured} bytes with {} is within {}",
                algorithm.name, limit.bytes
            ),
            (false, true) => format!(
                "{prefix}{measured} bytes with {} would be within {}",
                algorithm.name, limit.bytes
            ),
        };
        checks.push(Check {
            source: CheckSource::Limit(limit),
            component: limit.component.clone(),
            severity: limit.severity,
            limit_bytes: Some(limit.bytes),
            measured_bytes: measured,
            algorithm,
            exceeded,
            explanation,
        });
    }
    Ok(checks)
}

fn measure(scope: Scope, size: &AlgorithmSize, spec: &TokenSpec) -> Option<usize> {
    match scope {
        Scope::Cookie => match spec.transport {
            Transport::Cookie {
                name_bytes,
                attribute_bytes,
            } => Some(
                name_bytes
                    .saturating_add(1)
                    .saturating_add(size.token_bytes)
                    .saturating_add(attribute_bytes),
            ),
            _ => None,
        },
        Scope::HeaderField => size
            .header_lines
            .iter()
            .map(|(name, value)| header_line_len(name, *value))
            .max(),
        Scope::RequestHeaders => Some(
            size.header_line_total()
                .saturating_add(spec.other_header_bytes),
        ),
        Scope::RequestLineAndHeaders => Some(
            spec.request_line_bytes
                .saturating_add(size.header_line_total())
                .saturating_add(spec.other_header_bytes),
        ),
        // HTTP/2 header names are lowercase; ASCII lowercasing keeps the length.
        Scope::HpackEntry => size
            .header_lines
            .iter()
            .map(|(name, value)| name.len().saturating_add(*value).saturating_add(32))
            .max(),
    }
}

/// Computes the worst-case size of a token under `profile` on `as_of` and
/// checks it against every documented limit that applies to the transport,
/// and against the profile's own token rules.
///
/// The worst case is taken over every JOSE signature algorithm the profile
/// accepts for verification on that date, because a verifier must be able
/// to receive any of them. Detached-only signature algorithms (SLH-DSA) are
/// never part of it, whatever the profile permits for them: no token is
/// signed with them ([`check_detached`] reports what they would cost).
///
/// The profile's `tokens.max_token_bytes` rule is checked against the
/// largest JWT in the request: the access token, and with
/// [`Transport::Dpop`] also the DPoP proof, which is a JWT too.
///
/// # Errors
///
/// [`SizeError::NoJoseAlgorithm`] if the profile accepts no JOSE algorithm;
/// [`SizeError::RsaModulus`] if [`TokenSpec::rsa_modulus_bits`] is below the
/// profile's RSA minimum (or RFC 7518's 2048 bits) or above
/// [`MAX_RSA_MODULUS_BITS`]; [`SizeError::TooLarge`] if a size overflows;
/// [`SizeError::Limits`] if the embedded table is invalid.
pub fn check_token(
    profile: &Profile,
    spec: &TokenSpec,
    as_of: CivilDate,
) -> Result<TokenReport, SizeError> {
    let min_rsa = profile
        .signatures()
        .rsa_min_modulus_bits
        .as_ref()
        .map_or(RFC7518_MIN_RSA_MODULUS_BITS, |r| r.value);
    if !(min_rsa..=MAX_RSA_MODULUS_BITS).contains(&spec.rsa_modulus_bits) {
        return Err(SizeError::RsaModulus {
            bits: spec.rsa_modulus_bits,
            min: min_rsa,
            max: MAX_RSA_MODULUS_BITS,
        });
    }
    let mut sizes = profile
        .accepted_for_verification(as_of)
        .into_iter()
        .filter(|a| a.protocol == Protocol::Jose)
        .map(|a| sizes_for(a, spec))
        .collect::<Result<Vec<_>, _>>()?;
    if sizes.is_empty() {
        return Err(SizeError::NoJoseAlgorithm {
            profile: profile.name().to_owned(),
            as_of,
        });
    }
    sizes.sort_by(|a, b| {
        b.header_line_total()
            .cmp(&a.header_line_total())
            .then(b.token_bytes.cmp(&a.token_bytes))
    });
    if sizes.iter().any(|s| saturated(s, spec)) {
        return Err(SizeError::TooLarge);
    }

    let mut checks = limit_checks(&sizes, spec, false)?;

    let tokens = profile.tokens();
    let largest = sizes
        .iter()
        .max_by_key(|s| s.token_bytes)
        .map_or((0, sizes[0].algorithm), |s| (s.token_bytes, s.algorithm));
    // The rule bounds every JWT the request carries, so a DPoP proof counts.
    let largest_jwt = sizes
        .iter()
        .flat_map(|s| {
            [
                (s.token_bytes, "token"),
                (s.proof_bytes.unwrap_or(0), "DPoP proof"),
            ]
            .map(|(bytes, what)| (bytes, what, s.algorithm))
        })
        .max_by_key(|(bytes, _, _)| *bytes)
        .unwrap_or((largest.0, "token", largest.1));
    let max = tokens.max_token_bytes.value;
    checks.push(Check {
        source: CheckSource::Profile {
            rule: "tokens.max_token_bytes",
            basis: profile.resolve_basis(&tokens.max_token_bytes.basis),
        },
        component: format!("profile {}: maximum token size", profile.name()),
        severity: Severity::Error,
        limit_bytes: Some(max),
        measured_bytes: largest_jwt.0,
        algorithm: largest_jwt.2,
        exceeded: largest_jwt.0 > max,
        explanation: format!(
            "largest JWT is the {} at {} bytes ({}); the profile allows {}",
            largest_jwt.1, largest_jwt.0, largest_jwt.2.name, max
        ),
    });
    if let Transport::Cookie { .. } = spec.transport {
        let forbidden = tokens.cookie.value == CookiePolicy::OpaqueOnly;
        checks.push(Check {
            source: CheckSource::Profile {
                rule: "tokens.cookie",
                basis: profile.resolve_basis(&tokens.cookie.basis),
            },
            component: format!("profile {}: what a cookie may carry", profile.name()),
            severity: Severity::Error,
            limit_bytes: None,
            measured_bytes: largest.0,
            algorithm: largest.1,
            exceeded: forbidden,
            explanation: if forbidden {
                "this profile allows only an opaque session reference in cookies; keep the signed \
                 token server-side"
                    .to_owned()
            } else {
                "this profile allows a signed token in a cookie, subject to the size limits"
                    .to_owned()
            },
        });
    }

    Ok(TokenReport {
        profile: profile.name().to_owned(),
        as_of,
        sizes,
        checks,
    })
}

/// What a detached-only signature algorithm (SLH-DSA) would cost if it were
/// carried as a token, which it never is: no JWS `alg` value or JWK form is
/// registered for it. The token is hypothetical, a compact JWS with the
/// algorithm's FIPS 205 name as `alg`, so that its signature can be put
/// against the same header and cookie limits as the token algorithms.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DetachedReport {
    /// The algorithm.
    pub algorithm: &'static Algorithm,
    /// Signature size in bytes (FIPS 205, Table 2).
    pub signature_bytes: usize,
    /// Public key size in bytes (FIPS 205, Table 2).
    pub public_key_bytes: usize,
    /// The hypothetical token and the header lines it would occupy.
    pub as_token: AlgorithmSize,
    /// Every limit that applies to the transport, measured with the
    /// hypothetical token.
    pub checks: Vec<Check>,
}

impl DetachedReport {
    /// The limits the hypothetical token would exceed, most severe first.
    #[must_use]
    pub fn findings(&self) -> Vec<&Check> {
        let mut findings: Vec<&Check> = self.checks.iter().filter(|c| c.exceeded).collect();
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(b.excess_bytes().cmp(&a.excess_bytes()))
        });
        findings
    }
}

/// Puts a detached-only signature algorithm (SLH-DSA) against the limits of
/// the embedded table, as if its signature were carried in a token
/// described by `spec`. This never makes it a token algorithm: it explains
/// why it is not one. [`check_token`] never includes these algorithms.
///
/// # Errors
///
/// [`SizeError::NotDetached`] for an algorithm that is not detached-only
/// (use [`check_token`] or [`jwt_len`]); [`SizeError::NoJwk`] for
/// [`Transport::Dpop`], because a DPoP proof embeds a JWK, which these
/// algorithms do not have; [`SizeError::TooLarge`] if a size overflows;
/// [`SizeError::Limits`] if the embedded table is invalid.
pub fn check_detached(
    algorithm: &'static Algorithm,
    spec: &TokenSpec,
) -> Result<DetachedReport, SizeError> {
    if !algorithm.is_detached_only() {
        return Err(SizeError::NotDetached(algorithm.name));
    }
    if spec.transport == Transport::Dpop {
        return Err(SizeError::NoJwk(algorithm.name));
    }
    let signature_bytes = algorithm.output.max_bytes(0);
    let token = jws_with_alg_len(
        algorithm,
        spec.payload_bytes,
        spec.header_extra_bytes,
        signature_bytes,
    );
    let as_token = carried(algorithm, token, None, spec.transport);
    if saturated(&as_token, spec) {
        return Err(SizeError::TooLarge);
    }
    let checks = limit_checks(core::slice::from_ref(&as_token), spec, true)?;
    Ok(DetachedReport {
        algorithm,
        signature_bytes,
        public_key_bytes: algorithm.public_key.max_bytes(0),
        as_token,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_lengths() {
        for (n, expected) in [
            (0, 0),
            (1, 2),
            (2, 3),
            (3, 4),
            (4, 6),
            (64, 86),
            (2420, 3227),
            (3309, 4412),
            (4627, 6170),
        ] {
            assert_eq!(base64url_len(n), expected, "n = {n}");
        }
    }

    #[test]
    fn embedded_limits_parse() {
        let limits = limits().unwrap();
        assert!(limits.len() >= 14);
        let mut ids: Vec<&str> = limits.iter().map(|l| l.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), limits.len(), "limit ids must be unique");
    }
}
