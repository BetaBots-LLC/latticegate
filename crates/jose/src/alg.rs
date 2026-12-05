//! JWS algorithm identifiers.

use core::fmt;
use core::str::FromStr;

use crate::Error;

/// A JWS `alg` value this crate knows about.
///
/// The three ML-DSA algorithms are registered by RFC 9964, Section 8.1.4.
/// The classical names exist so that a migration [`Verifier`](crate::Verifier)
/// can describe, allow and meter the tokens a deployment already issues;
/// every one of them is quantum-vulnerable
/// ([`is_post_quantum`](Self::is_post_quantum) returns `false`), and none can
/// be used for signing with this crate.
///
/// `"none"` and the HMAC algorithms (`HS256` …) are deliberately absent:
/// [`from_name`](Self::from_name) returns `None` for them, and a token that
/// uses them is rejected with [`Error::AlgorithmNotAllowed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Algorithm {
    /// `ML-DSA-44` (RFC 9964): FIPS 204 security category 2.
    MlDsa44,
    /// `ML-DSA-65` (RFC 9964): FIPS 204 security category 3. A common
    /// general-purpose choice, and the default of the [`PQ_WEB`](crate::profile::PQ_WEB)
    /// profile.
    MlDsa65,
    /// `ML-DSA-87` (RFC 9964): FIPS 204 security category 5, the CNSA 2.0
    /// parameter set.
    MlDsa87,
    /// `ES256` (RFC 7518, Section 3.4): ECDSA with P-256 and SHA-256.
    /// Quantum-vulnerable.
    Es256,
    /// `ES384` (RFC 7518, Section 3.4). Quantum-vulnerable. No built-in
    /// verifier; bring one through [`ClassicalVerifier`](crate::classical::ClassicalVerifier).
    Es384,
    /// `ES512` (RFC 7518, Section 3.4). Quantum-vulnerable. No built-in
    /// verifier.
    Es512,
    /// `Ed25519` (RFC 9864, Section 2.2): the fully specified EdDSA
    /// identifier. Quantum-vulnerable.
    Ed25519,
    /// `EdDSA` (RFC 8037), deprecated by RFC 9864 in favour of `Ed25519`.
    /// Accepted only so that existing tokens can be verified during a
    /// migration; the built-in verifier accepts it with Ed25519 keys only.
    /// Quantum-vulnerable.
    EdDsa,
    /// `RS256` (RFC 7518, Section 3.3): RSASSA-PKCS1-v1_5 with SHA-256.
    /// Quantum-vulnerable.
    Rs256,
    /// `RS384` (RFC 7518, Section 3.3). Quantum-vulnerable. No built-in
    /// verifier.
    Rs384,
    /// `RS512` (RFC 7518, Section 3.3). Quantum-vulnerable. No built-in
    /// verifier.
    Rs512,
    /// `PS256` (RFC 7518, Section 3.5): RSASSA-PSS with SHA-256, MGF1 with
    /// SHA-256 and a 32-byte salt. Quantum-vulnerable.
    Ps256,
    /// `PS384` (RFC 7518, Section 3.5). Quantum-vulnerable. No built-in
    /// verifier.
    Ps384,
    /// `PS512` (RFC 7518, Section 3.5). Quantum-vulnerable. No built-in
    /// verifier.
    Ps512,
}

impl Algorithm {
    /// Every algorithm, post-quantum first.
    pub const ALL: [Self; 14] = [
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::Es256,
        Self::Es384,
        Self::Es512,
        Self::Ed25519,
        Self::EdDsa,
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
    ];

    /// The three ML-DSA algorithms of RFC 9964.
    pub const POST_QUANTUM: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The JWS `alg` name, exactly as registered.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::Ed25519 => "Ed25519",
            Self::EdDsa => "EdDSA",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
        }
    }

    /// Looks up a JWS `alg` name. Names are case-sensitive (RFC 7515,
    /// Section 4.1.1). Returns `None` for `"none"`, for HMAC algorithms and
    /// for anything else this crate does not know.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.name() == name)
    }

    /// `true` for the ML-DSA algorithms, `false` for every classical
    /// algorithm. Classical algorithms are quantum-vulnerable: NIST IR 8547
    /// deprecates them after 2030 and disallows them after 2035.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// The length in bytes of a signature, when it does not depend on the
    /// key: FIPS 204, Table 2 for ML-DSA; 2 × the field size for ECDSA
    /// (RFC 7518, Section 3.4); 64 for Ed25519. `None` for RSA, whose
    /// signatures are as long as the modulus (use
    /// [`rsa_signature_len`](crate::size::rsa_signature_len)).
    #[must_use]
    pub const fn signature_len(self) -> Option<usize> {
        match self {
            Self::MlDsa44 => Some(latticegate_mldsa::mldsa44::SIGNATURE_LEN),
            Self::MlDsa65 => Some(latticegate_mldsa::mldsa65::SIGNATURE_LEN),
            Self::MlDsa87 => Some(latticegate_mldsa::mldsa87::SIGNATURE_LEN),
            Self::Es256 => Some(64),
            Self::Es384 => Some(96),
            Self::Es512 => Some(132),
            Self::Ed25519 | Self::EdDsa => Some(64),
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                None
            }
        }
    }

    /// The length in bytes of an encoded public key (`pub`) for the ML-DSA
    /// algorithms (FIPS 204, Table 2); `None` for classical algorithms.
    #[must_use]
    pub const fn public_key_len(self) -> Option<usize> {
        match self {
            Self::MlDsa44 => Some(latticegate_mldsa::mldsa44::VERIFYING_KEY_LEN),
            Self::MlDsa65 => Some(latticegate_mldsa::mldsa65::VERIFYING_KEY_LEN),
            Self::MlDsa87 => Some(latticegate_mldsa::mldsa87::VERIFYING_KEY_LEN),
            _ => None,
        }
    }

    /// A small dense index, used for per-algorithm counters.
    pub(crate) const fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        Self::from_name(name).ok_or_else(|| Error::AlgorithmNotAllowed {
            algorithm: crate::error::sanitize(name),
        })
    }
}
