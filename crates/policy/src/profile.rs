//! Policy profiles: loading, validation and the built-in set.
//!
//! A profile is a TOML file (schema version 1) that states, as data, which
//! algorithms may be used for what and until when, with every rule pointing at
//! the published source that justifies it. See `docs/profiles.md` for the file
//! format and the meaning of each built-in profile.
//!
//! Loading validates the whole file. A [`Profile`] value therefore always
//! satisfies these invariants:
//!
//! - every algorithm name is in the [`crate::registry`] module, and of the
//!   right kind for the list it is in;
//! - no algorithm appears twice in a section, or as both allowed and
//!   transitional;
//! - quantum-vulnerable algorithms appear only in transitional groups, which
//!   always have a reachable date after which they are rejected: no later
//!   than 31 December of the fifteenth year after the profile's `revised`
//!   date, and never [`CivilDate::MAX`];
//! - in every transitional group `deprecated_after <= disallowed_after`;
//! - every rule cites at least one basis entry, no rule cites the same entry
//!   twice, every cited id exists, and every basis entry is cited by some
//!   rule; every basis URL is an `https://` URL with a host and no spaces;
//! - the name, title, description, audience and every transitional note are
//!   non-blank, and a custom profile cannot take a built-in profile's name;
//! - a profile that lists any RSA algorithm sets a minimum RSA modulus;
//! - the default signature algorithm is in the allowed list;
//! - pre-hash and composite algorithms are listed only if the profile permits
//!   them;
//! - detached-only signature algorithms (SLH-DSA, see
//!   [`Algorithm::is_detached_only`]) appear only in `[[signatures.detached]]`
//!   groups, never among the token signature algorithms (`allowed`,
//!   `transitional`, `default`), and those groups hold nothing else; every
//!   such group has a non-blank note and a basis, also when it denies.

use core::fmt;
use std::collections::BTreeSet;

use serde::Deserialize;

use crate::date::CivilDate;
use crate::registry::{self, Algorithm, Family, Kind, QuantumStatus};

/// The only profile schema version this crate understands.
pub const SCHEMA_VERSION: i64 = 1;

/// How settled a profile is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Its sources are final and this project does not expect to change it
    /// except when they change.
    Stable,
    /// Usable, but at least one source is a draft or has been announced to
    /// change.
    Provisional,
    /// Incomplete or dependent on features this project does not implement.
    Experimental,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stable => "stable",
            Self::Provisional => "provisional",
            Self::Experimental => "experimental",
        })
    }
}

/// What a browser cookie may carry under a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CookiePolicy {
    /// Only an opaque session reference; signed tokens stay server-side.
    OpaqueOnly,
    /// A signed token may be stored in a cookie (subject to size limits).
    SignedTokenAllowed,
}

impl fmt::Display for CookiePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OpaqueOnly => "opaque reference only",
            Self::SignedTokenAllowed => "signed token allowed",
        })
    }
}

/// A TLS protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
pub enum TlsVersion {
    /// TLS 1.2 (RFC 5246).
    #[serde(rename = "1.2")]
    Tls12,
    /// TLS 1.3 (RFC 8446).
    #[serde(rename = "1.3")]
    Tls13,
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        })
    }
}

/// Whether a transitional signature algorithm may still be used to sign, or
/// only to verify what was signed earlier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransitionalUse {
    /// Signing and verification.
    SignAndVerify,
    /// Verification only.
    VerifyOnly,
}

/// What a profile permits for a group of detached-only signature algorithms
/// (SLH-DSA): the `use` of a `[[signatures.detached]]` group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DetachedUse {
    /// Signing and verification of detached signatures.
    SignAndVerify,
    /// Verification of detached signatures made earlier, no new signatures.
    VerifyOnly,
    /// Neither: the profile denies the algorithms, for the reason its note
    /// and basis give (for example, that the source does not address them).
    #[serde(rename = "none")]
    Denied,
}

impl fmt::Display for DetachedUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SignAndVerify => "sign-and-verify",
            Self::VerifyOnly => "verify-only",
            Self::Denied => "none",
        })
    }
}

/// A rule for detached-only signature algorithms (SLH-DSA, FIPS 205): what
/// the profile permits for files, releases, firmware and documents. These
/// algorithms have no JOSE or COSE identifier, so a profile never lists
/// them among its token signature algorithms and no token is signed with
/// them; [`Profile::preferred_signatures`] and
/// [`Profile::accepted_for_verification`] never contain them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DetachedGroup {
    /// The algorithms the rule covers.
    pub algorithms: Vec<&'static Algorithm>,
    /// What the profile permits for them.
    pub usage: DetachedUse,
    /// Why, in one or two sentences; for a denial, why the source leads to
    /// it (for example "not addressed by the source").
    pub note: String,
    /// Ids of the basis entries that justify the rule.
    pub basis: Vec<String>,
}

/// One published source that justifies rules in a profile.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasisEntry {
    /// Short identifier that rules cite.
    pub id: String,
    /// Title and date of the source.
    pub source: String,
    /// URL of the primary source (https only).
    pub url: String,
    /// What the source says that the profile relies on.
    pub note: String,
}

/// A rule value with the basis entries that justify it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rule<T> {
    /// The value.
    pub value: T,
    /// Ids of the basis entries that justify it.
    pub basis: Vec<String>,
}

/// An algorithm a profile allows without a time limit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AllowedEntry {
    /// The algorithm.
    pub algorithm: &'static Algorithm,
    /// Ids of the basis entries that justify allowing it.
    pub basis: Vec<String>,
}

/// Quantum-vulnerable algorithms tolerated until a date.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransitionalGroup {
    /// The algorithms in this group.
    pub algorithms: Vec<&'static Algorithm>,
    /// After this date the algorithms are still accepted, with a warning.
    pub deprecated_after: CivilDate,
    /// After this date the algorithms are rejected.
    pub disallowed_after: CivilDate,
    /// For signatures: whether new signatures may still be made.
    pub usage: TransitionalUse,
    /// Why these algorithms are tolerated, in one or two sentences.
    pub note: String,
    /// Ids of the basis entries that justify the group and its dates.
    pub basis: Vec<String>,
}

/// The key-establishment section of a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyEstablishmentPolicy {
    /// Allowed algorithms in order of preference.
    pub allowed: Vec<AllowedEntry>,
    /// Quantum-vulnerable algorithms tolerated until a date.
    pub transitional: Vec<TransitionalGroup>,
    /// Basis for rejecting everything not listed (may be empty; the engine
    /// denies unlisted algorithms either way).
    pub unlisted_basis: Vec<String>,
}

/// The signature section of a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignaturePolicy {
    /// Allowed algorithms in order of preference.
    pub allowed: Vec<AllowedEntry>,
    /// The algorithm for new keys.
    pub default: Rule<&'static Algorithm>,
    /// Quantum-vulnerable algorithms tolerated until a date.
    pub transitional: Vec<TransitionalGroup>,
    /// Whether HashML-DSA (pre-hash) algorithms may be listed.
    pub prehash: Rule<bool>,
    /// Whether composite signature algorithms may be listed.
    pub composite: Rule<bool>,
    /// Minimum RSA modulus size in bits, if the profile sets one.
    pub rsa_min_modulus_bits: Option<Rule<u32>>,
    /// Rules for detached-only signature algorithms (SLH-DSA), which are
    /// never token signature algorithms. An algorithm in no group is denied.
    pub detached: Vec<DetachedGroup>,
    /// Basis for rejecting everything not listed (may be empty).
    pub unlisted_basis: Vec<String>,
}

/// The token section of a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TokenPolicy {
    /// Largest acceptable serialized token, in bytes.
    pub max_token_bytes: Rule<usize>,
    /// What a browser cookie may carry.
    pub cookie: Rule<CookiePolicy>,
    /// Longest acceptable token lifetime in seconds, if the profile sets one.
    pub max_lifetime_seconds: Option<Rule<u64>>,
}

/// The TLS section of a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TlsPolicy {
    /// Lowest acceptable protocol version.
    pub min_version: Rule<TlsVersion>,
}

/// A validated policy profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    name: String,
    title: String,
    description: String,
    audience: String,
    status: Status,
    revised: CivilDate,
    basis: Vec<BasisEntry>,
    key_establishment: KeyEstablishmentPolicy,
    signatures: SignaturePolicy,
    tokens: TokenPolicy,
    tls: TlsPolicy,
}

impl Profile {
    /// Machine name, e.g. `cnsa2-strict`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    /// One-line human title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }
    /// What the profile is for and, plainly, what it is not.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }
    /// Who the profile is written for.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }
    /// How settled the profile is.
    #[must_use]
    pub fn status(&self) -> Status {
        self.status
    }
    /// Date the profile's content was last reviewed against its sources.
    #[must_use]
    pub fn revised(&self) -> CivilDate {
        self.revised
    }
    /// The published sources the rules rely on.
    #[must_use]
    pub fn basis(&self) -> &[BasisEntry] {
        &self.basis
    }
    /// Looks up a basis entry by id.
    #[must_use]
    pub fn basis_entry(&self, id: &str) -> Option<&BasisEntry> {
        self.basis.iter().find(|b| b.id == id)
    }
    /// The key-establishment rules.
    #[must_use]
    pub fn key_establishment(&self) -> &KeyEstablishmentPolicy {
        &self.key_establishment
    }
    /// The signature rules.
    #[must_use]
    pub fn signatures(&self) -> &SignaturePolicy {
        &self.signatures
    }
    /// The token rules.
    #[must_use]
    pub fn tokens(&self) -> &TokenPolicy {
        &self.tokens
    }
    /// The TLS rules.
    #[must_use]
    pub fn tls(&self) -> &TlsPolicy {
        &self.tls
    }

    /// Resolves basis ids to entries (ids are validated at load time).
    pub(crate) fn resolve_basis(&self, ids: &[String]) -> Vec<BasisEntry> {
        ids.iter()
            .filter_map(|id| self.basis_entry(id).cloned())
            .collect()
    }

    /// Parses and fully validates a profile written in TOML.
    ///
    /// # Errors
    ///
    /// A [`ProfileError`] that names the offending rule, for any syntax
    /// error, unsupported schema version, or violated invariant listed in
    /// the [module documentation](self).
    pub fn from_toml_str(text: &str) -> Result<Self, ProfileError> {
        let table: toml::Table =
            toml::from_str(text).map_err(|e| ProfileError::Syntax(e.to_string()))?;
        match table.get("schema") {
            None => return Err(ProfileError::MissingSchema),
            Some(toml::Value::Integer(SCHEMA_VERSION)) => {}
            Some(other) => {
                let found = match other {
                    toml::Value::Integer(n) => n.to_string(),
                    toml::Value::String(s) => format!("{s:?} (a string)"),
                    value => format!("a {}", value.type_str()),
                };
                return Err(ProfileError::UnsupportedSchema { found });
            }
        }
        let raw: RawProfile =
            toml::from_str(text).map_err(|e| ProfileError::Structure(e.to_string()))?;
        let profile = validate(raw)?;
        // A built-in name identifies the built-in policy in reports and
        // comparisons; only the embedded text itself may carry it.
        if BUILTIN_NAMES.contains(&profile.name.as_str())
            && builtin_source(&profile.name) != Some(text)
        {
            return Err(ProfileError::ReservedName(profile.name));
        }
        Ok(profile)
    }

    /// Whether this profile is one of the built-in profiles, unmodified.
    /// Custom profiles cannot use a built-in name, so this is the same as
    /// asking whether the name is in [`BUILTIN_NAMES`].
    #[must_use]
    pub fn is_builtin(&self) -> bool {
        BUILTIN_NAMES.contains(&self.name.as_str())
    }

    /// The `[[signatures.detached]]` group that states this profile's rule
    /// for a detached-only signature algorithm (SLH-DSA), if there is one.
    /// An algorithm in no group is denied.
    #[must_use]
    pub fn detached_rule(&self, algorithm: &Algorithm) -> Option<&DetachedGroup> {
        self.signatures.detached.iter().find(|g| {
            g.algorithms
                .iter()
                .any(|a| core::ptr::eq(*a, algorithm) || a.name == algorithm.name)
        })
    }

    /// Every algorithm the profile mentions in a section, in file order:
    /// allowed first, then transitional groups. Detached-only signature
    /// algorithms (SLH-DSA) are not token signature algorithms and are not
    /// included; see [`Profile::detached_rule`].
    #[must_use]
    pub fn listed(&self, kind: Kind) -> Vec<&'static Algorithm> {
        let (allowed, transitional) = match kind {
            Kind::KeyEstablishment => (
                &self.key_establishment.allowed,
                &self.key_establishment.transitional,
            ),
            Kind::Signature => (&self.signatures.allowed, &self.signatures.transitional),
        };
        allowed
            .iter()
            .map(|entry| entry.algorithm)
            .chain(
                transitional
                    .iter()
                    .flat_map(|g| g.algorithms.iter().copied()),
            )
            .collect()
    }
}

/// Why a profile was rejected. Every variant names where the problem is.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileError {
    /// The file is not valid TOML.
    Syntax(String),
    /// The file has no `schema` key.
    MissingSchema,
    /// The `schema` value is not a version this crate understands.
    UnsupportedSchema {
        /// The value found.
        found: String,
    },
    /// A key is missing, unknown or of the wrong type (message from the
    /// TOML parser, including the location).
    Structure(String),
    /// The `name` is not lowercase ASCII letters, digits and hyphens.
    InvalidName(String),
    /// A custom profile uses the name of a built-in profile.
    ReservedName(String),
    /// The profile has no `[[basis]]` entries.
    NoBasis,
    /// A basis entry is malformed.
    InvalidBasis {
        /// The entry's id.
        id: String,
        /// What is wrong with it.
        problem: &'static str,
    },
    /// Two basis entries share an id.
    DuplicateBasisId(String),
    /// A basis entry is never cited.
    UnusedBasis(String),
    /// A rule cites no basis entry.
    MissingBasis {
        /// Where the rule is.
        rule: String,
    },
    /// A rule cites the same basis id more than once.
    DuplicateCitation {
        /// Where the rule is.
        rule: String,
        /// The id cited twice.
        id: String,
    },
    /// A rule cites a basis id that does not exist.
    UnknownBasisId {
        /// Where the rule is.
        rule: String,
        /// The id cited.
        id: String,
    },
    /// An algorithm name is not in the registry.
    UnknownAlgorithm {
        /// Where the name is.
        rule: String,
        /// The registry's error, with a suggestion if one exists.
        error: registry::UnknownAlgorithm,
    },
    /// An algorithm is in a list for the other kind.
    WrongKind {
        /// Where the name is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
        /// The kind the list expects.
        expected: Kind,
    },
    /// An algorithm appears twice in one section.
    DuplicateAlgorithm {
        /// Where the second occurrence is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
    },
    /// An algorithm is both allowed and transitional.
    AllowedAndTransitional {
        /// Where the transitional occurrence is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
    },
    /// A quantum-vulnerable algorithm is in an allowed list. It must go in a
    /// transitional group, which has a date after which it is rejected.
    VulnerableWithoutSunset {
        /// Where it is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
    },
    /// A transitional group contains an algorithm that is not
    /// quantum-vulnerable.
    TransitionalNotVulnerable {
        /// Where it is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
    },
    /// A transitional group's `disallowed_after` is too far in the future to
    /// be a transition: later than 31 December of the fifteenth year after
    /// the profile's `revised` date, or the largest representable date.
    SunsetTooFar {
        /// Where the group is.
        rule: String,
        /// The date given.
        disallowed_after: CivilDate,
        /// The latest date accepted.
        latest: CivilDate,
    },
    /// A profile lists an RSA algorithm but sets no
    /// `signatures.rsa_min_modulus_bits`.
    RsaMinimumMissing {
        /// The first RSA algorithm listed.
        algorithm: &'static str,
    },
    /// `disallowed_after` is earlier than `deprecated_after`.
    DatesOutOfOrder {
        /// Where the group is.
        rule: String,
        /// The deprecation date.
        deprecated_after: CivilDate,
        /// The disallow date.
        disallowed_after: CivilDate,
    },
    /// A list or text field that must not be empty (or blank) is empty.
    Empty {
        /// Which list or field.
        rule: String,
    },
    /// The default signature algorithm is not in the allowed list.
    DefaultNotAllowed(&'static str),
    /// A HashML-DSA algorithm is listed but `prehash` is false.
    PrehashNotPermitted {
        /// Where it is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
    },
    /// A composite algorithm is listed but `composite` is false.
    CompositeNotPermitted {
        /// Where it is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
    },
    /// A detached-only signature algorithm (SLH-DSA) is listed among the
    /// token signature algorithms (`allowed`, a transitional group or
    /// `default`). It belongs in a `[[signatures.detached]]` group.
    DetachedOnly {
        /// Where it is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
    },
    /// A `[[signatures.detached]]` group lists an algorithm that is not a
    /// detached-only signature algorithm.
    NotDetached {
        /// Where it is.
        rule: String,
        /// The algorithm.
        algorithm: &'static str,
    },
    /// A numeric value is out of its valid range.
    InvalidValue {
        /// Where it is.
        rule: String,
        /// What is wrong.
        problem: &'static str,
    },
    /// `builtin` was asked for a name that is not built in.
    UnknownBuiltin(String),
}

impl fmt::Display for ProfileError {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(message) => write!(f, "profile is not valid TOML: {message}"),
            Self::MissingSchema => f.write_str("profile has no `schema` key; add `schema = 1`"),
            Self::UnsupportedSchema { found } => write!(
                f,
                "unsupported profile schema version {found}; this version of latticegate-policy \
                 understands schema = {SCHEMA_VERSION} only"
            ),
            Self::Structure(message) => write!(f, "profile structure is invalid: {message}"),
            Self::InvalidName(name) => write!(
                f,
                "invalid profile name {name:?}: use lowercase ASCII letters, digits and hyphens"
            ),
            Self::NoBasis => f.write_str(
                "profile has no [[basis]] entries; every rule must cite a published source",
            ),
            Self::InvalidBasis { id, problem } => write!(f, "basis entry {id:?}: {problem}"),
            Self::ReservedName(name) => write!(
                f,
                "profile name {name:?} belongs to a built-in profile; give a custom profile its \
                 own name"
            ),
            Self::DuplicateBasisId(id) => write!(f, "basis id {id:?} is defined more than once"),
            Self::DuplicateCitation { rule, id } => {
                write!(f, "{rule}: cites basis id {id:?} more than once")
            }
            Self::SunsetTooFar {
                rule,
                disallowed_after,
                latest,
            } => write!(
                f,
                "{rule}: disallowed_after ({disallowed_after}) is later than {latest}; a \
                 transitional group must end within fifteen years of the profile's revised date"
            ),
            Self::RsaMinimumMissing { algorithm } => write!(
                f,
                "signatures: {algorithm} is an RSA algorithm, so signatures.rsa_min_modulus_bits \
                 must be set (with its basis)"
            ),
            Self::UnusedBasis(id) => write!(
                f,
                "basis entry {id:?} is not cited by any rule; remove it or cite it"
            ),
            Self::MissingBasis { rule } => {
                write!(
                    f,
                    "{rule}: rule has no basis; cite at least one [[basis]] id"
                )
            }
            Self::UnknownBasisId { rule, id } => {
                write!(f, "{rule}: cites basis id {id:?}, which is not defined")
            }
            Self::UnknownAlgorithm { rule, error } => write!(f, "{rule}: {error}"),
            Self::WrongKind {
                rule,
                algorithm,
                expected,
            } => write!(
                f,
                "{rule}: {algorithm} is not a {expected} algorithm and cannot be listed here"
            ),
            Self::DuplicateAlgorithm { rule, algorithm } => {
                write!(
                    f,
                    "{rule}: {algorithm} is listed more than once in this section"
                )
            }
            Self::AllowedAndTransitional { rule, algorithm } => write!(
                f,
                "{rule}: {algorithm} is both allowed and transitional; list it in one place"
            ),
            Self::VulnerableWithoutSunset { rule, algorithm } => write!(
                f,
                "{rule}: {algorithm} is quantum-vulnerable and may only appear in a transitional \
                 group with a disallowed_after date"
            ),
            Self::TransitionalNotVulnerable { rule, algorithm } => write!(
                f,
                "{rule}: {algorithm} is not quantum-vulnerable; transitional groups are for \
                 quantum-vulnerable algorithms only, list it as allowed"
            ),
            Self::DatesOutOfOrder {
                rule,
                deprecated_after,
                disallowed_after,
            } => write!(
                f,
                "{rule}: disallowed_after ({disallowed_after}) is earlier than deprecated_after \
                 ({deprecated_after})"
            ),
            Self::Empty { rule } => write!(f, "{rule}: must not be empty"),
            Self::DefaultNotAllowed(algorithm) => write!(
                f,
                "signatures.default: {algorithm} is not in signatures.allowed"
            ),
            Self::PrehashNotPermitted { rule, algorithm } => write!(
                f,
                "{rule}: {algorithm} is a pre-hash (HashML-DSA) algorithm but signatures.prehash \
                 is false"
            ),
            Self::CompositeNotPermitted { rule, algorithm } => write!(
                f,
                "{rule}: {algorithm} is a composite algorithm but signatures.composite is false"
            ),
            Self::DetachedOnly { rule, algorithm } => write!(
                f,
                "{rule}: {algorithm} is for detached signatures only (no JOSE or COSE identifier \
                 exists for it, so no token can carry it); state its rule in a \
                 [[signatures.detached]] group instead"
            ),
            Self::NotDetached { rule, algorithm } => write!(
                f,
                "{rule}: {algorithm} is not a detached-only signature algorithm; \
                 [[signatures.detached]] groups are for SLH-DSA, list {algorithm} in \
                 signatures.allowed or a transitional group"
            ),
            Self::InvalidValue { rule, problem } => write!(f, "{rule}: {problem}"),
            Self::UnknownBuiltin(name) => write!(
                f,
                "no built-in profile named {name:?}; built-in profiles are: {}",
                BUILTIN_NAMES.join(", ")
            ),
        }
    }
}

impl std::error::Error for ProfileError {}

// ---------------------------------------------------------------------------
// Raw (unvalidated) file structure.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule<T> {
    value: T,
    #[serde(default)]
    basis: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllowed {
    algorithm: String,
    #[serde(default)]
    basis: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeTransitional {
    algorithms: Vec<String>,
    deprecated_after: CivilDate,
    disallowed_after: CivilDate,
    note: String,
    #[serde(default)]
    basis: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSigTransitional {
    algorithms: Vec<String>,
    #[serde(rename = "use")]
    usage: TransitionalUse,
    deprecated_after: CivilDate,
    disallowed_after: CivilDate,
    note: String,
    #[serde(default)]
    basis: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDetached {
    algorithms: Vec<String>,
    #[serde(rename = "use")]
    usage: DetachedUse,
    note: String,
    #[serde(default)]
    basis: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeyEstablishment {
    allowed: Vec<RawAllowed>,
    #[serde(default)]
    transitional: Vec<RawKeTransitional>,
    #[serde(default)]
    unlisted_basis: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignatures {
    allowed: Vec<RawAllowed>,
    default: RawRule<String>,
    #[serde(default)]
    transitional: Vec<RawSigTransitional>,
    prehash: RawRule<bool>,
    composite: RawRule<bool>,
    rsa_min_modulus_bits: Option<RawRule<u32>>,
    #[serde(default)]
    detached: Vec<RawDetached>,
    #[serde(default)]
    unlisted_basis: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTokens {
    max_token_bytes: RawRule<usize>,
    cookie: RawRule<CookiePolicy>,
    max_lifetime_seconds: Option<RawRule<u64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTls {
    min_version: RawRule<TlsVersion>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    #[allow(dead_code)]
    schema: i64,
    name: String,
    title: String,
    description: String,
    audience: String,
    status: Status,
    revised: CivilDate,
    #[serde(default)]
    basis: Vec<BasisEntry>,
    key_establishment: RawKeyEstablishment,
    signatures: RawSignatures,
    tokens: RawTokens,
    tls: RawTls,
}

// ---------------------------------------------------------------------------
// Validation.

struct Validator<'a> {
    basis_ids: BTreeSet<&'a str>,
    cited: BTreeSet<String>,
}

impl Validator<'_> {
    fn cite(&mut self, rule: &str, ids: &[String]) -> Result<Vec<String>, ProfileError> {
        if ids.is_empty() {
            return Err(ProfileError::MissingBasis {
                rule: rule.to_owned(),
            });
        }
        self.cite_optional(rule, ids)
    }

    fn cite_optional(&mut self, rule: &str, ids: &[String]) -> Result<Vec<String>, ProfileError> {
        for (i, id) in ids.iter().enumerate() {
            if ids[..i].contains(id) {
                return Err(ProfileError::DuplicateCitation {
                    rule: rule.to_owned(),
                    id: id.clone(),
                });
            }
            if !self.basis_ids.contains(id.as_str()) {
                return Err(ProfileError::UnknownBasisId {
                    rule: rule.to_owned(),
                    id: id.clone(),
                });
            }
            self.cited.insert(id.clone());
        }
        Ok(ids.to_vec())
    }
}

fn lookup_kind(rule: &str, name: &str, kind: Kind) -> Result<&'static Algorithm, ProfileError> {
    let algorithm = registry::lookup(name).map_err(|error| ProfileError::UnknownAlgorithm {
        rule: rule.to_owned(),
        error,
    })?;
    if algorithm.kind != kind {
        return Err(ProfileError::WrongKind {
            rule: rule.to_owned(),
            algorithm: algorithm.name,
            expected: kind,
        });
    }
    Ok(algorithm)
}

/// Resolves a name in a key-establishment list or a token signature list
/// (`allowed`, transitional groups, `default`), where detached-only
/// signature algorithms do not belong.
fn resolve(rule: &str, name: &str, kind: Kind) -> Result<&'static Algorithm, ProfileError> {
    let algorithm = lookup_kind(rule, name, kind)?;
    if algorithm.is_detached_only() {
        return Err(ProfileError::DetachedOnly {
            rule: rule.to_owned(),
            algorithm: algorithm.name,
        });
    }
    Ok(algorithm)
}

/// Validates the `[[signatures.detached]]` groups: detached-only algorithms
/// only, each in one group, with a note and a basis.
fn validate_detached(
    v: &mut Validator<'_>,
    raw: &[RawDetached],
) -> Result<Vec<DetachedGroup>, ProfileError> {
    let mut seen = BTreeSet::new();
    let mut groups = Vec::with_capacity(raw.len());
    for (i, g) in raw.iter().enumerate() {
        let rule = format!("signatures.detached[{i}]");
        if g.note.trim().is_empty() {
            return Err(ProfileError::Empty {
                rule: format!("{rule}.note"),
            });
        }
        if g.algorithms.is_empty() {
            return Err(ProfileError::Empty {
                rule: format!("{rule}.algorithms"),
            });
        }
        let mut algorithms = Vec::with_capacity(g.algorithms.len());
        for name in &g.algorithms {
            let at = format!("{rule} ({name})");
            let algorithm = lookup_kind(&at, name, Kind::Signature)?;
            if !algorithm.is_detached_only() {
                return Err(ProfileError::NotDetached {
                    rule: at,
                    algorithm: algorithm.name,
                });
            }
            if !seen.insert(algorithm.name) {
                return Err(ProfileError::DuplicateAlgorithm {
                    rule: at,
                    algorithm: algorithm.name,
                });
            }
            algorithms.push(algorithm);
        }
        let basis = v.cite(&rule, &g.basis)?;
        groups.push(DetachedGroup {
            algorithms,
            usage: g.usage,
            note: g.note.clone(),
            basis,
        });
    }
    Ok(groups)
}

/// Shared checks for the allowed list and transitional groups of a section.
struct Section {
    seen_allowed: BTreeSet<&'static str>,
    seen_transitional: BTreeSet<&'static str>,
}

impl Section {
    fn new() -> Self {
        Self {
            seen_allowed: BTreeSet::new(),
            seen_transitional: BTreeSet::new(),
        }
    }

    fn add_allowed(
        &mut self,
        rule: &str,
        algorithm: &'static Algorithm,
    ) -> Result<(), ProfileError> {
        if algorithm.quantum == QuantumStatus::Vulnerable {
            return Err(ProfileError::VulnerableWithoutSunset {
                rule: rule.to_owned(),
                algorithm: algorithm.name,
            });
        }
        if !self.seen_allowed.insert(algorithm.name) {
            return Err(ProfileError::DuplicateAlgorithm {
                rule: rule.to_owned(),
                algorithm: algorithm.name,
            });
        }
        Ok(())
    }

    fn add_transitional(
        &mut self,
        rule: &str,
        algorithm: &'static Algorithm,
    ) -> Result<(), ProfileError> {
        // Checked first so that listing an allowed algorithm again in a
        // transitional group reports the conflict, not its quantum status.
        if self.seen_allowed.contains(algorithm.name) {
            return Err(ProfileError::AllowedAndTransitional {
                rule: rule.to_owned(),
                algorithm: algorithm.name,
            });
        }
        if algorithm.quantum != QuantumStatus::Vulnerable {
            return Err(ProfileError::TransitionalNotVulnerable {
                rule: rule.to_owned(),
                algorithm: algorithm.name,
            });
        }
        if !self.seen_transitional.insert(algorithm.name) {
            return Err(ProfileError::DuplicateAlgorithm {
                rule: rule.to_owned(),
                algorithm: algorithm.name,
            });
        }
        Ok(())
    }
}

/// How many calendar years after a profile's `revised` date a transitional
/// group may last. The longest transition in the cited sources is NIST IR
/// 8547's (final in 2026, disallowed after 2035); fifteen years leaves room
/// for that while ensuring no quantum-vulnerable algorithm is tolerated
/// indefinitely.
pub const MAX_TRANSITION_YEARS: u32 = 15;

/// The latest `disallowed_after` accepted in a profile revised on `revised`.
fn latest_sunset(revised: CivilDate) -> CivilDate {
    let year = revised.year().saturating_add(MAX_TRANSITION_YEARS);
    // CivilDate::MAX itself is never accepted: no date comes after it.
    CivilDate::new(year, 12, 31)
        .ok()
        .filter(|d| *d < CivilDate::MAX)
        .or_else(|| CivilDate::MAX.previous_day())
        .unwrap_or(CivilDate::MIN)
}

fn check_dates(
    rule: &str,
    revised: CivilDate,
    deprecated_after: CivilDate,
    disallowed_after: CivilDate,
) -> Result<(), ProfileError> {
    if disallowed_after < deprecated_after {
        return Err(ProfileError::DatesOutOfOrder {
            rule: rule.to_owned(),
            deprecated_after,
            disallowed_after,
        });
    }
    let latest = latest_sunset(revised);
    if disallowed_after > latest {
        return Err(ProfileError::SunsetTooFar {
            rule: rule.to_owned(),
            disallowed_after,
            latest,
        });
    }
    Ok(())
}

fn validate_allowed(
    v: &mut Validator<'_>,
    section: &mut Section,
    prefix: &str,
    raw: &[RawAllowed],
    kind: Kind,
) -> Result<Vec<AllowedEntry>, ProfileError> {
    if raw.is_empty() {
        return Err(ProfileError::Empty {
            rule: format!("{prefix}.allowed"),
        });
    }
    raw.iter()
        .enumerate()
        .map(|(i, entry)| {
            let rule = format!("{prefix}.allowed[{i}] ({})", entry.algorithm);
            let algorithm = resolve(&rule, &entry.algorithm, kind)?;
            section.add_allowed(&rule, algorithm)?;
            let basis = v.cite(&rule, &entry.basis)?;
            Ok(AllowedEntry { algorithm, basis })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn validate_group(
    v: &mut Validator<'_>,
    section: &mut Section,
    rule: &str,
    names: &[String],
    kind: Kind,
    deprecated_after: CivilDate,
    disallowed_after: CivilDate,
    usage: TransitionalUse,
    note: &str,
    basis: &[String],
    revised: CivilDate,
) -> Result<TransitionalGroup, ProfileError> {
    if note.trim().is_empty() {
        return Err(ProfileError::Empty {
            rule: format!("{rule}.note"),
        });
    }
    if names.is_empty() {
        return Err(ProfileError::Empty {
            rule: format!("{rule}.algorithms"),
        });
    }
    let mut algorithms = Vec::with_capacity(names.len());
    for name in names {
        let at = format!("{rule} ({name})");
        let algorithm = resolve(&at, name, kind)?;
        section.add_transitional(&at, algorithm)?;
        algorithms.push(algorithm);
    }
    check_dates(rule, revised, deprecated_after, disallowed_after)?;
    let basis = v.cite(rule, basis)?;
    Ok(TransitionalGroup {
        algorithms,
        deprecated_after,
        disallowed_after,
        usage,
        note: note.to_owned(),
        basis,
    })
}

fn validate_basis(entries: &[BasisEntry]) -> Result<(), ProfileError> {
    if entries.is_empty() {
        return Err(ProfileError::NoBasis);
    }
    let mut ids = BTreeSet::new();
    for entry in entries {
        let problem = if entry.id.trim().is_empty() {
            Some("id is empty")
        } else if entry.source.trim().is_empty() {
            Some("source is empty")
        } else if entry.note.trim().is_empty() {
            Some("note is empty: say what the source states that the profile relies on")
        } else if !valid_https_url(&entry.url) {
            Some("url must be an https:// URL of the primary source, with a host and no spaces")
        } else {
            None
        };
        if let Some(problem) = problem {
            return Err(ProfileError::InvalidBasis {
                id: entry.id.clone(),
                problem,
            });
        }
        if !ids.insert(entry.id.as_str()) {
            return Err(ProfileError::DuplicateBasisId(entry.id.clone()));
        }
    }
    Ok(())
}

/// An `https://` URL with a plausible host and no whitespace or control
/// characters. This is a shape check, not a full URL parser.
pub(crate) fn valid_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !url.chars().any(|c| c.is_whitespace() || c.is_control())
        && host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn rule<T: Clone>(
    v: &mut Validator<'_>,
    at: &str,
    raw: &RawRule<T>,
) -> Result<Rule<T>, ProfileError> {
    Ok(Rule {
        value: raw.value.clone(),
        basis: v.cite(at, &raw.basis)?,
    })
}

#[allow(clippy::too_many_lines)]
fn validate(raw: RawProfile) -> Result<Profile, ProfileError> {
    if !valid_name(&raw.name) {
        return Err(ProfileError::InvalidName(raw.name));
    }
    for (field, value) in [
        ("title", &raw.title),
        ("description", &raw.description),
        ("audience", &raw.audience),
    ] {
        if value.trim().is_empty() {
            return Err(ProfileError::Empty {
                rule: field.to_owned(),
            });
        }
    }
    validate_basis(&raw.basis)?;
    let mut v = Validator {
        basis_ids: raw.basis.iter().map(|b| b.id.as_str()).collect(),
        cited: BTreeSet::new(),
    };

    // Key establishment.
    let mut ke_section = Section::new();
    let ke_allowed = validate_allowed(
        &mut v,
        &mut ke_section,
        "key_establishment",
        &raw.key_establishment.allowed,
        Kind::KeyEstablishment,
    )?;
    let mut ke_transitional = Vec::new();
    for (i, g) in raw.key_establishment.transitional.iter().enumerate() {
        ke_transitional.push(validate_group(
            &mut v,
            &mut ke_section,
            &format!("key_establishment.transitional[{i}]"),
            &g.algorithms,
            Kind::KeyEstablishment,
            g.deprecated_after,
            g.disallowed_after,
            TransitionalUse::SignAndVerify,
            &g.note,
            &g.basis,
            raw.revised,
        )?);
    }
    let ke_unlisted = v.cite_optional(
        "key_establishment.unlisted_basis",
        &raw.key_establishment.unlisted_basis,
    )?;

    // Signatures.
    let s = &raw.signatures;
    let prehash = rule(&mut v, "signatures.prehash", &s.prehash)?;
    let composite = rule(&mut v, "signatures.composite", &s.composite)?;
    let mut sig_section = Section::new();
    let sig_allowed = validate_allowed(
        &mut v,
        &mut sig_section,
        "signatures",
        &s.allowed,
        Kind::Signature,
    )?;
    let mut sig_transitional = Vec::new();
    for (i, g) in s.transitional.iter().enumerate() {
        sig_transitional.push(validate_group(
            &mut v,
            &mut sig_section,
            &format!("signatures.transitional[{i}]"),
            &g.algorithms,
            Kind::Signature,
            g.deprecated_after,
            g.disallowed_after,
            g.usage,
            &g.note,
            &g.basis,
            raw.revised,
        )?);
    }
    for entry in &sig_allowed {
        let at = format!("signatures.allowed ({})", entry.algorithm.name);
        if entry.algorithm.prehash && !prehash.value {
            return Err(ProfileError::PrehashNotPermitted {
                rule: at,
                algorithm: entry.algorithm.name,
            });
        }
        if entry.algorithm.composite && !composite.value {
            return Err(ProfileError::CompositeNotPermitted {
                rule: at,
                algorithm: entry.algorithm.name,
            });
        }
    }
    let default_algorithm = resolve("signatures.default", &s.default.value, Kind::Signature)?;
    if !sig_allowed
        .iter()
        .any(|e| core::ptr::eq(e.algorithm, default_algorithm))
    {
        return Err(ProfileError::DefaultNotAllowed(default_algorithm.name));
    }
    let default = Rule {
        value: default_algorithm,
        basis: v.cite("signatures.default", &s.default.basis)?,
    };
    let rsa_min_modulus_bits = match &s.rsa_min_modulus_bits {
        None => None,
        Some(raw_rule) => {
            if raw_rule.value < 2048 {
                return Err(ProfileError::InvalidValue {
                    rule: "signatures.rsa_min_modulus_bits".to_owned(),
                    problem: "must be at least 2048 (RFC 7518 §3.3 requires 2048 bits or larger)",
                });
            }
            Some(rule(&mut v, "signatures.rsa_min_modulus_bits", raw_rule)?)
        }
    };
    if rsa_min_modulus_bits.is_none() {
        let rsa = sig_allowed
            .iter()
            .map(|e| e.algorithm)
            .chain(
                sig_transitional
                    .iter()
                    .flat_map(|g| g.algorithms.iter().copied()),
            )
            .find(|a| a.family == Family::Rsa);
        if let Some(algorithm) = rsa {
            return Err(ProfileError::RsaMinimumMissing {
                algorithm: algorithm.name,
            });
        }
    }
    let detached = validate_detached(&mut v, &s.detached)?;
    let sig_unlisted = v.cite_optional("signatures.unlisted_basis", &s.unlisted_basis)?;

    // Tokens.
    let t = &raw.tokens;
    if t.max_token_bytes.value == 0 {
        return Err(ProfileError::InvalidValue {
            rule: "tokens.max_token_bytes".to_owned(),
            problem: "must be greater than zero",
        });
    }
    let max_token_bytes = rule(&mut v, "tokens.max_token_bytes", &t.max_token_bytes)?;
    let cookie = rule(&mut v, "tokens.cookie", &t.cookie)?;
    let max_lifetime_seconds = match &t.max_lifetime_seconds {
        None => None,
        Some(raw_rule) => {
            if raw_rule.value == 0 {
                return Err(ProfileError::InvalidValue {
                    rule: "tokens.max_lifetime_seconds".to_owned(),
                    problem: "must be greater than zero",
                });
            }
            Some(rule(&mut v, "tokens.max_lifetime_seconds", raw_rule)?)
        }
    };

    // TLS.
    let min_version = rule(&mut v, "tls.min_version", &raw.tls.min_version)?;

    if let Some(unused) = raw.basis.iter().find(|b| !v.cited.contains(&b.id)) {
        return Err(ProfileError::UnusedBasis(unused.id.clone()));
    }

    Ok(Profile {
        name: raw.name,
        title: raw.title,
        description: raw.description,
        audience: raw.audience,
        status: raw.status,
        revised: raw.revised,
        basis: raw.basis,
        key_establishment: KeyEstablishmentPolicy {
            allowed: ke_allowed,
            transitional: ke_transitional,
            unlisted_basis: ke_unlisted,
        },
        signatures: SignaturePolicy {
            allowed: sig_allowed,
            default,
            transitional: sig_transitional,
            prehash,
            composite,
            rsa_min_modulus_bits,
            detached,
            unlisted_basis: sig_unlisted,
        },
        tokens: TokenPolicy {
            max_token_bytes,
            cookie,
            max_lifetime_seconds,
        },
        tls: TlsPolicy { min_version },
    })
}

// ---------------------------------------------------------------------------
// Built-in profiles.

/// Names of the built-in profiles, in the order the documentation presents
/// them.
pub const BUILTIN_NAMES: &[&str] = &[
    "cnsa2-strict",
    "cnsa2-transitional",
    "nist-default",
    "eu-hybrid",
    "pq-web",
    "compat",
];

const BUILTIN_SOURCES: &[(&str, &str)] = &[
    (
        "cnsa2-strict",
        include_str!("../profiles/cnsa2-strict.toml"),
    ),
    (
        "cnsa2-transitional",
        include_str!("../profiles/cnsa2-transitional.toml"),
    ),
    (
        "nist-default",
        include_str!("../profiles/nist-default.toml"),
    ),
    ("eu-hybrid", include_str!("../profiles/eu-hybrid.toml")),
    ("pq-web", include_str!("../profiles/pq-web.toml")),
    ("compat", include_str!("../profiles/compat.toml")),
];

/// The TOML text of a built-in profile, for printing or as a starting point
/// for a custom one.
#[must_use]
pub fn builtin_source(name: &str) -> Option<&'static str> {
    BUILTIN_SOURCES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
}

/// Loads a built-in profile by name.
///
/// # Errors
///
/// [`ProfileError::UnknownBuiltin`] for a name not in [`BUILTIN_NAMES`]. The
/// built-in files are validated by this crate's tests, so other errors
/// indicate a defect in this crate.
pub fn builtin(name: &str) -> Result<Profile, ProfileError> {
    let text = builtin_source(name).ok_or_else(|| ProfileError::UnknownBuiltin(name.to_owned()))?;
    Profile::from_toml_str(text)
}

/// Loads every built-in profile, in [`BUILTIN_NAMES`] order.
///
/// # Errors
///
/// The first [`ProfileError`] encountered (see [`builtin`]).
pub fn builtins() -> Result<Vec<Profile>, ProfileError> {
    BUILTIN_NAMES.iter().map(|name| builtin(name)).collect()
}
