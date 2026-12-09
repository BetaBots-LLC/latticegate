//! The decision engine: may this algorithm be used, for this purpose, on this
//! date, under this profile? And why?
//!
//! Every query takes an explicit `as_of` date. Nothing here reads the clock.
//! Decisions carry the basis entries that justify them, so a caller can show
//! the user a citation and not only a verdict.

use core::fmt;

use crate::date::CivilDate;
use crate::profile::{
    BasisEntry, CookiePolicy, DetachedUse, Profile, TlsVersion, TransitionalGroup, TransitionalUse,
};
use crate::registry::{self, Algorithm, Family, Kind, QuantumStatus, UnknownAlgorithm};

/// What an algorithm is to be used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    /// Verify a signature (a token, an assertion, a certificate).
    Verify,
    /// Make a new signature.
    Sign,
    /// Key establishment (TLS key exchange, KEM encapsulation).
    KeyEstablishment,
}

impl Role {
    /// The kind of algorithm this role needs.
    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Self::Verify | Self::Sign => Kind::Signature,
            Self::KeyEstablishment => Kind::KeyEstablishment,
        }
    }

    /// All roles.
    pub const ALL: [Self; 3] = [Self::Verify, Self::Sign, Self::KeyEstablishment];
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Verify => "verify",
            Self::Sign => "sign",
            Self::KeyEstablishment => "key establishment",
        })
    }
}

/// Why an algorithm is denied or deprecated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The profile does not list the algorithm for this purpose; profiles
    /// deny everything they do not list. Also the reason when a
    /// `[[signatures.detached]]` group denies an SLH-DSA parameter set
    /// (`use = "none"`); its basis and note say why.
    NotListed,
    /// A signature algorithm was asked about for key establishment, or the
    /// reverse.
    WrongKind,
    /// The algorithm is quantum-vulnerable and the profile does not tolerate
    /// it.
    QuantumVulnerable,
    /// The algorithm is in a transitional group whose deprecation date has
    /// passed: still accepted, with a warning.
    Deprecated,
    /// The algorithm is in a transitional group whose disallow date has
    /// passed.
    Disallowed,
    /// The transitional group allows verification only, not new signatures.
    VerifyOnly,
    /// HashML-DSA (pre-hash) is not permitted by the profile.
    PrehashNotPermitted,
    /// Composite signatures are not permitted by the profile.
    CompositeNotPermitted,
    /// An RSA key is smaller than the profile's minimum modulus.
    RsaModulusTooSmall,
    /// The TLS version is below the profile's minimum.
    TlsVersionTooLow,
    /// No key-establishment algorithm the profile permits on the date can be
    /// negotiated in this TLS version (the hybrid and ML-KEM groups are
    /// defined for TLS 1.3 only).
    NoKeyEstablishmentForVersion,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotListed => "not listed by this profile for this use",
            Self::WrongKind => "wrong kind of algorithm for this use",
            Self::QuantumVulnerable => "quantum-vulnerable and not tolerated by this profile",
            Self::Deprecated => "deprecated: tolerated during the transition, with a warning",
            Self::Disallowed => "the transition period for this algorithm has ended",
            Self::VerifyOnly => "tolerated for verifying existing signatures only, not for signing",
            Self::PrehashNotPermitted => "pre-hash (HashML-DSA) is not permitted by this profile",
            Self::CompositeNotPermitted => "composite signatures are not permitted by this profile",
            Self::RsaModulusTooSmall => "RSA modulus below this profile's minimum",
            Self::TlsVersionTooLow => "TLS version below this profile's minimum",
            Self::NoKeyEstablishmentForVersion => {
                "no key exchange this profile permits on this date is defined for this TLS version"
            }
        })
    }
}

/// The answer to a policy query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Permitted without reservation.
    Allowed {
        /// The sources that justify allowing it.
        basis: Vec<BasisEntry>,
    },
    /// Permitted for now, with a warning; rejected after `until`.
    AllowedDeprecated {
        /// The last day on which it is accepted.
        until: CivilDate,
        /// Why it is deprecated.
        reason: Reason,
        /// The sources that justify the deprecation and its dates.
        basis: Vec<BasisEntry>,
    },
    /// Not permitted.
    Denied {
        /// Why.
        reason: Reason,
        /// The sources that justify the denial; empty when the only reason is
        /// that the profile does not list the algorithm and the profile cites
        /// no source for its deny-by-default rule.
        basis: Vec<BasisEntry>,
    },
}

impl Decision {
    /// Allowed or allowed with a deprecation warning.
    #[must_use]
    pub const fn is_permitted(&self) -> bool {
        !matches!(self, Self::Denied { .. })
    }

    /// Denied.
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self, Self::Denied { .. })
    }

    /// The reason, for deprecated and denied decisions.
    #[must_use]
    pub const fn reason(&self) -> Option<Reason> {
        match self {
            Self::Allowed { .. } => None,
            Self::AllowedDeprecated { reason, .. } | Self::Denied { reason, .. } => Some(*reason),
        }
    }

    /// The basis entries behind the decision.
    #[must_use]
    pub fn basis(&self) -> &[BasisEntry] {
        match self {
            Self::Allowed { basis }
            | Self::AllowedDeprecated { basis, .. }
            | Self::Denied { basis, .. } => basis,
        }
    }

    /// A one-word label: `allowed`, `deprecated` or `denied`.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Allowed { .. } => "allowed",
            Self::AllowedDeprecated { .. } => "deprecated",
            Self::Denied { .. } => "denied",
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed { .. } => f.write_str("allowed")?,
            Self::AllowedDeprecated { until, reason, .. } => {
                write!(f, "allowed until {until} ({reason})")?;
            }
            Self::Denied { reason, .. } => write!(f, "denied ({reason})")?,
        }
        let mut sources = self.basis().iter().map(|b| b.source.as_str());
        if let Some(first) = sources.next() {
            write!(f, "; basis: {first}")?;
            for source in sources {
                write!(f, "; {source}")?;
            }
        }
        Ok(())
    }
}

fn group_decision(
    profile: &Profile,
    group: &TransitionalGroup,
    role: Role,
    as_of: CivilDate,
) -> Decision {
    let basis = profile.resolve_basis(&group.basis);
    if role == Role::Sign && group.usage == TransitionalUse::VerifyOnly {
        return Decision::Denied {
            reason: Reason::VerifyOnly,
            basis,
        };
    }
    if as_of > group.disallowed_after {
        Decision::Denied {
            reason: Reason::Disallowed,
            basis,
        }
    } else if as_of > group.deprecated_after {
        Decision::AllowedDeprecated {
            until: group.disallowed_after,
            reason: Reason::Deprecated,
            basis,
        }
    } else {
        Decision::Allowed { basis }
    }
}

impl Profile {
    /// Decides whether `algorithm` (a registry name or alias) may be used for
    /// `role` on `as_of`.
    ///
    /// # Errors
    ///
    /// [`UnknownAlgorithm`] if the name is not in the registry. Unknown names
    /// are never "allowed by default".
    pub fn decide(
        &self,
        algorithm: &str,
        role: Role,
        as_of: CivilDate,
    ) -> Result<Decision, UnknownAlgorithm> {
        Ok(self.decide_algorithm(registry::lookup(algorithm)?, role, as_of))
    }

    /// Decides for a registry entry; see [`Profile::decide`].
    #[must_use]
    pub fn decide_algorithm(
        &self,
        algorithm: &'static Algorithm,
        role: Role,
        as_of: CivilDate,
    ) -> Decision {
        if algorithm.kind != role.kind() {
            return Decision::Denied {
                reason: Reason::WrongKind,
                basis: Vec::new(),
            };
        }
        if algorithm.is_detached_only() {
            return self.decide_detached(algorithm, role);
        }
        let (allowed, transitional, unlisted_basis) = match role.kind() {
            Kind::KeyEstablishment => {
                let ke = self.key_establishment();
                (&ke.allowed, &ke.transitional, &ke.unlisted_basis)
            }
            Kind::Signature => {
                let s = self.signatures();
                (&s.allowed, &s.transitional, &s.unlisted_basis)
            }
        };
        if let Some(entry) = allowed
            .iter()
            .find(|e| core::ptr::eq(e.algorithm, algorithm))
        {
            return Decision::Allowed {
                basis: self.resolve_basis(&entry.basis),
            };
        }
        if let Some(group) = transitional
            .iter()
            .find(|g| g.algorithms.iter().any(|a| core::ptr::eq(*a, algorithm)))
        {
            return group_decision(self, group, role, as_of);
        }
        let signatures = self.signatures();
        if algorithm.prehash && !signatures.prehash.value {
            return Decision::Denied {
                reason: Reason::PrehashNotPermitted,
                basis: self.resolve_basis(&signatures.prehash.basis),
            };
        }
        if algorithm.composite && !signatures.composite.value {
            return Decision::Denied {
                reason: Reason::CompositeNotPermitted,
                basis: self.resolve_basis(&signatures.composite.basis),
            };
        }
        let reason = if algorithm.quantum == QuantumStatus::Vulnerable {
            Reason::QuantumVulnerable
        } else {
            Reason::NotListed
        };
        Decision::Denied {
            reason,
            basis: self.resolve_basis(unlisted_basis),
        }
    }

    /// The decision for a detached-only signature algorithm (SLH-DSA): the
    /// rule of its `[[signatures.detached]]` group, or denied when no group
    /// names it. These rules have no dates.
    fn decide_detached(&self, algorithm: &'static Algorithm, role: Role) -> Decision {
        let Some(group) = self.detached_rule(algorithm) else {
            return Decision::Denied {
                reason: Reason::NotListed,
                basis: self.resolve_basis(&self.signatures().unlisted_basis),
            };
        };
        let basis = self.resolve_basis(&group.basis);
        match (group.usage, role) {
            (DetachedUse::SignAndVerify, _) | (DetachedUse::VerifyOnly, Role::Verify) => {
                Decision::Allowed { basis }
            }
            (DetachedUse::VerifyOnly, _) => Decision::Denied {
                reason: Reason::VerifyOnly,
                basis,
            },
            (DetachedUse::Denied, _) => Decision::Denied {
                reason: Reason::NotListed,
                basis,
            },
        }
    }

    /// Detached-only signature algorithms (SLH-DSA) the profile permits for
    /// `role`, in file order: for signing files, releases, firmware and
    /// documents, never tokens. Empty for [`Role::KeyEstablishment`].
    #[must_use]
    pub fn detached_signatures(&self, role: Role) -> Vec<&'static Algorithm> {
        if role.kind() != Kind::Signature {
            return Vec::new();
        }
        self.signatures()
            .detached
            .iter()
            .flat_map(|g| g.algorithms.iter().copied())
            .filter(|a| self.decide_detached(a, role).is_permitted())
            .collect()
    }

    /// May `algorithm` be used to verify a signature on `as_of`?
    ///
    /// # Errors
    ///
    /// [`UnknownAlgorithm`] for a name not in the registry.
    pub fn may_verify(
        &self,
        algorithm: &str,
        as_of: CivilDate,
    ) -> Result<Decision, UnknownAlgorithm> {
        self.decide(algorithm, Role::Verify, as_of)
    }

    /// May `algorithm` be used to make a new signature on `as_of`?
    ///
    /// # Errors
    ///
    /// [`UnknownAlgorithm`] for a name not in the registry.
    pub fn may_sign(
        &self,
        algorithm: &str,
        as_of: CivilDate,
    ) -> Result<Decision, UnknownAlgorithm> {
        self.decide(algorithm, Role::Sign, as_of)
    }

    /// May `algorithm` be used for key establishment on `as_of`?
    ///
    /// # Errors
    ///
    /// [`UnknownAlgorithm`] for a name not in the registry.
    pub fn may_establish_keys(
        &self,
        algorithm: &str,
        as_of: CivilDate,
    ) -> Result<Decision, UnknownAlgorithm> {
        self.decide(algorithm, Role::KeyEstablishment, as_of)
    }

    /// Key-establishment algorithms usable on `as_of`, most preferred first:
    /// the allowed list in profile order, then transitional algorithms that
    /// are not yet deprecated, then deprecated ones.
    #[must_use]
    pub fn preferred_key_establishment(&self, as_of: CivilDate) -> Vec<&'static Algorithm> {
        self.preferred(Role::KeyEstablishment, as_of)
    }

    /// Signature algorithms usable for new signatures on `as_of`, most
    /// preferred first: the default, the rest of the allowed list, then
    /// transitional algorithms that may still sign.
    #[must_use]
    pub fn preferred_signatures(&self, as_of: CivilDate) -> Vec<&'static Algorithm> {
        let default = self.signatures().default.value;
        let mut list = vec![default];
        list.extend(
            self.preferred(Role::Sign, as_of)
                .into_iter()
                .filter(|a| !core::ptr::eq(*a, default)),
        );
        list
    }

    /// Signature algorithms a verifier should accept on `as_of`: exactly
    /// [`Profile::preferred_signatures`], in the same order, followed by the
    /// algorithms that may only verify (verify-only transitional groups),
    /// those not yet deprecated first.
    #[must_use]
    pub fn accepted_for_verification(&self, as_of: CivilDate) -> Vec<&'static Algorithm> {
        let mut list = self.preferred_signatures(as_of);
        let verify_only: Vec<&'static Algorithm> = self
            .preferred(Role::Verify, as_of)
            .into_iter()
            .filter(|a| !list.iter().any(|s| core::ptr::eq(*s, *a)))
            .collect();
        list.extend(verify_only);
        list
    }

    fn preferred(&self, role: Role, as_of: CivilDate) -> Vec<&'static Algorithm> {
        let listed = self.listed(role.kind());
        let mut allowed = Vec::new();
        let mut deprecated = Vec::new();
        for algorithm in listed {
            match self.decide_algorithm(algorithm, role, as_of) {
                Decision::Allowed { .. } => allowed.push(algorithm),
                Decision::AllowedDeprecated { .. } => deprecated.push(algorithm),
                Decision::Denied { .. } => {}
            }
        }
        allowed.extend(deprecated);
        allowed
    }

    /// The algorithm for new signing keys.
    #[must_use]
    pub fn default_signature(&self) -> &'static Algorithm {
        self.signatures().default.value
    }

    /// Checks an RSA key size against the profile's minimum.
    ///
    /// Loading guarantees that a profile listing any RSA algorithm sets
    /// `signatures.rsa_min_modulus_bits` (at least RFC 7518's 2048 bits). A
    /// profile that sets no minimum therefore lists no RSA algorithm, and
    /// every RSA key is denied with [`Reason::NotListed`].
    ///
    /// This does not say whether a particular RSA algorithm is allowed on a
    /// date; [`Profile::decide_with_rsa_modulus`] checks both at once.
    #[must_use]
    pub fn check_rsa_modulus(&self, bits: u32) -> Decision {
        match &self.signatures().rsa_min_modulus_bits {
            Some(rule) if bits < rule.value => Decision::Denied {
                reason: Reason::RsaModulusTooSmall,
                basis: self.resolve_basis(&rule.basis),
            },
            Some(rule) => Decision::Allowed {
                basis: self.resolve_basis(&rule.basis),
            },
            None => Decision::Denied {
                reason: Reason::NotListed,
                basis: self.resolve_basis(&self.signatures().unlisted_basis),
            },
        }
    }

    /// Like [`Profile::decide`], and for an RSA algorithm also checks the key's
    /// modulus against the profile's minimum, so a caller cannot forget the
    /// size check. For algorithms that are not RSA-based, `modulus_bits` is
    /// ignored.
    ///
    /// # Errors
    ///
    /// [`UnknownAlgorithm`] for a name not in the registry.
    pub fn decide_with_rsa_modulus(
        &self,
        algorithm: &str,
        role: Role,
        as_of: CivilDate,
        modulus_bits: u32,
    ) -> Result<Decision, UnknownAlgorithm> {
        let algorithm = registry::lookup(algorithm)?;
        let decision = self.decide_algorithm(algorithm, role, as_of);
        if algorithm.family == Family::Rsa && decision.is_permitted() {
            let size = self.check_rsa_modulus(modulus_bits);
            if size.is_denied() {
                return Ok(size);
            }
        }
        Ok(decision)
    }

    /// Checks a negotiated TLS version on `as_of`.
    ///
    /// A version below `tls.min_version` is denied. TLS 1.2 is also judged
    /// by the key exchange it could use: the hybrid and ML-KEM groups are
    /// defined for TLS 1.3 only, so TLS 1.2 can only use the classical
    /// elliptic-curve groups the profile tolerates. TLS 1.2 is therefore
    /// deprecated when all of those are deprecated, and denied
    /// ([`Reason::NoKeyEstablishmentForVersion`]) when none is permitted.
    #[must_use]
    pub fn check_tls_version(&self, version: TlsVersion, as_of: CivilDate) -> Decision {
        let rule = &self.tls().min_version;
        if version < rule.value {
            return Decision::Denied {
                reason: Reason::TlsVersionTooLow,
                basis: self.resolve_basis(&rule.basis),
            };
        }
        if version == TlsVersion::Tls13 {
            return Decision::Allowed {
                basis: self.resolve_basis(&rule.basis),
            };
        }
        let mut until: Option<CivilDate> = None;
        let mut basis: Vec<BasisEntry> = Vec::new();
        for algorithm in self
            .listed(Kind::KeyEstablishment)
            .into_iter()
            .filter(|a| a.defined_for_tls12())
        {
            let decision = self.decide_algorithm(algorithm, Role::KeyEstablishment, as_of);
            match &decision {
                Decision::Allowed { .. } => {
                    return Decision::Allowed {
                        basis: self.resolve_basis(&rule.basis),
                    };
                }
                Decision::AllowedDeprecated { until: last, .. } => {
                    until = Some(until.map_or(*last, |u| u.max(*last)));
                }
                Decision::Denied { .. } => {}
            }
            for entry in decision.basis() {
                if !basis.contains(entry) {
                    basis.push(entry.clone());
                }
            }
        }
        if let Some(until) = until {
            return Decision::AllowedDeprecated {
                until,
                reason: Reason::Deprecated,
                basis,
            };
        }
        if basis.is_empty() {
            basis = self.resolve_basis(&self.key_establishment().unlisted_basis);
        }
        Decision::Denied {
            reason: Reason::NoKeyEstablishmentForVersion,
            basis,
        }
    }

    /// When `algorithm` stops being accepted for `role` under this profile,
    /// whatever the date: `None` if the profile never permits it for that
    /// role.
    #[must_use]
    pub fn schedule(&self, algorithm: &'static Algorithm, role: Role) -> Option<Schedule> {
        if algorithm.kind != role.kind() {
            return None;
        }
        if algorithm.is_detached_only() {
            // Detached rules have no dates: permitted without a time limit,
            // or never.
            return self
                .decide_detached(algorithm, role)
                .is_permitted()
                .then_some(Schedule {
                    deprecated_after: None,
                    disallowed_after: None,
                });
        }
        let (allowed, transitional) = match role.kind() {
            Kind::KeyEstablishment => (
                &self.key_establishment().allowed,
                &self.key_establishment().transitional,
            ),
            Kind::Signature => (&self.signatures().allowed, &self.signatures().transitional),
        };
        if allowed
            .iter()
            .any(|e| core::ptr::eq(e.algorithm, algorithm))
        {
            return Some(Schedule {
                deprecated_after: None,
                disallowed_after: None,
            });
        }
        let group = transitional
            .iter()
            .find(|g| g.algorithms.iter().any(|a| core::ptr::eq(*a, algorithm)))?;
        if role == Role::Sign && group.usage == TransitionalUse::VerifyOnly {
            return None;
        }
        Some(Schedule {
            deprecated_after: Some(group.deprecated_after),
            disallowed_after: Some(group.disallowed_after),
        })
    }
}

/// When an algorithm stops being accepted for one role under one profile.
/// `None` means "no such date": the profile allows the algorithm without a
/// time limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Schedule {
    /// After this day it is accepted only with a warning.
    pub deprecated_after: Option<CivilDate>,
    /// After this day it is rejected.
    pub disallowed_after: Option<CivilDate>,
}

/// Whether date `a` comes strictly before `b`, where `None` means never.
fn sooner(a: Option<CivilDate>, b: Option<CivilDate>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a < b,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// RFC 7518 §3.3: "A key of size 2048 bits or larger MUST be used".
const RFC7518_RSA_MIN_BITS: u32 = 2048;

/// One (algorithm, role) pair whose decision differs between two profiles.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Change {
    /// The algorithm.
    pub algorithm: &'static Algorithm,
    /// The use.
    pub role: Role,
    /// Decision under the current profile.
    pub before: Decision,
    /// Decision under the target profile.
    pub after: Decision,
}

/// One (algorithm, role) pair that both profiles permit on the compared date,
/// but whose deadline the target profile sets earlier.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScheduleChange {
    /// The algorithm.
    pub algorithm: &'static Algorithm,
    /// The use.
    pub role: Role,
    /// Its schedule under the current profile.
    pub before: Schedule,
    /// Its schedule under the target profile.
    pub after: Schedule,
    /// Decision under the target profile on the compared date, with the
    /// basis for its dates.
    pub after_decision: Decision,
}

/// What moving from one profile to another would change, on a given date and
/// on every later date.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrationReport {
    /// Name of the current profile.
    pub from: String,
    /// Name of the target profile.
    pub to: String,
    /// The date compared.
    pub as_of: CivilDate,
    /// Permitted before, denied after. These break something now.
    pub newly_denied: Vec<Change>,
    /// Allowed before, deprecated after. These start warning now.
    pub newly_deprecated: Vec<Change>,
    /// Denied before, permitted after.
    pub newly_permitted: Vec<Change>,
    /// Permitted by both today, but the target rejects it sooner: its
    /// `disallowed_after` is earlier, or the current profile has none. These
    /// break something on a later date.
    pub sunset_earlier: Vec<ScheduleChange>,
    /// Permitted by both today with the same or a later rejection date, but
    /// the target starts warning sooner (and not yet on the compared date).
    pub deprecation_earlier: Vec<ScheduleChange>,
    /// The minimum TLS version rises: (before, after).
    pub tls_min_raised: Option<(TlsVersion, TlsVersion)>,
    /// Signed tokens were allowed in cookies before and are not after.
    pub cookie_tightened: bool,
    /// The maximum token size shrinks: (before, after).
    pub max_token_reduced: Option<(usize, usize)>,
    /// The maximum token lifetime in seconds is introduced or shortened:
    /// (before, after); `None` before means no limit.
    pub max_lifetime_reduced: Option<(Option<u64>, u64)>,
    /// The minimum RSA modulus rises: (before, after); `None` before means
    /// no minimum beyond RFC 7518's 2048 bits.
    pub rsa_min_raised: Option<(Option<u32>, u32)>,
}

impl MigrationReport {
    /// Whether the move would reject anything the current profile accepts,
    /// on the compared date or on any later date.
    #[must_use]
    pub fn breaks_anything(&self) -> bool {
        !self.newly_denied.is_empty()
            || !self.sunset_earlier.is_empty()
            || self.tls_min_raised.is_some()
            || self.cookie_tightened
            || self.max_token_reduced.is_some()
            || self.max_lifetime_reduced.is_some()
            || self.rsa_min_raised.is_some()
    }
}

/// Compares two profiles on `as_of`: what would moving from `from` to `to`
/// newly deny, newly deprecate or newly permit, and which deadlines would
/// move earlier? Every registry algorithm is checked in every role that fits
/// its kind, so the report also covers dates after `as_of`.
#[must_use]
pub fn compare(from: &Profile, to: &Profile, as_of: CivilDate) -> MigrationReport {
    let mut newly_denied = Vec::new();
    let mut newly_deprecated = Vec::new();
    let mut newly_permitted = Vec::new();
    let mut sunset_earlier = Vec::new();
    let mut deprecation_earlier = Vec::new();
    for algorithm in registry::all() {
        for role in Role::ALL.into_iter().filter(|r| r.kind() == algorithm.kind) {
            let before = from.decide_algorithm(algorithm, role, as_of);
            let after = to.decide_algorithm(algorithm, role, as_of);
            let change = |before: Decision, after: Decision| Change {
                algorithm,
                role,
                before,
                after,
            };
            if before.is_permitted() && after.is_denied() {
                newly_denied.push(change(before, after));
                continue;
            }
            if before.is_denied() {
                if after.is_permitted() {
                    newly_permitted.push(change(before, after));
                }
                continue;
            }
            // Permitted by both on `as_of`: compare the deadlines.
            if let (Some(old), Some(new)) =
                (from.schedule(algorithm, role), to.schedule(algorithm, role))
            {
                let schedule_change = |after_decision: Decision| ScheduleChange {
                    algorithm,
                    role,
                    before: old,
                    after: new,
                    after_decision,
                };
                if sooner(new.disallowed_after, old.disallowed_after) {
                    sunset_earlier.push(schedule_change(after.clone()));
                } else if sooner(new.deprecated_after, old.deprecated_after)
                    && new.deprecated_after.is_some_and(|d| as_of <= d)
                {
                    deprecation_earlier.push(schedule_change(after.clone()));
                }
            }
            if matches!(
                (&before, &after),
                (Decision::Allowed { .. }, Decision::AllowedDeprecated { .. })
            ) {
                newly_deprecated.push(change(before, after));
            }
        }
    }
    let (tls_from, tls_to) = (from.tls().min_version.value, to.tls().min_version.value);
    let (max_from, max_to) = (
        from.tokens().max_token_bytes.value,
        to.tokens().max_token_bytes.value,
    );
    let lifetime_from = from.tokens().max_lifetime_seconds.as_ref().map(|r| r.value);
    let lifetime_to = to.tokens().max_lifetime_seconds.as_ref().map(|r| r.value);
    let rsa_from = from
        .signatures()
        .rsa_min_modulus_bits
        .as_ref()
        .map(|r| r.value);
    let rsa_to = to
        .signatures()
        .rsa_min_modulus_bits
        .as_ref()
        .map(|r| r.value);
    MigrationReport {
        from: from.name().to_owned(),
        to: to.name().to_owned(),
        as_of,
        newly_denied,
        newly_deprecated,
        newly_permitted,
        sunset_earlier,
        deprecation_earlier,
        tls_min_raised: (tls_to > tls_from).then_some((tls_from, tls_to)),
        cookie_tightened: from.tokens().cookie.value == CookiePolicy::SignedTokenAllowed
            && to.tokens().cookie.value == CookiePolicy::OpaqueOnly,
        max_token_reduced: (max_to < max_from).then_some((max_from, max_to)),
        max_lifetime_reduced: match lifetime_to {
            Some(after) if lifetime_from.is_none_or(|before| after < before) => {
                Some((lifetime_from, after))
            }
            _ => None,
        },
        rsa_min_raised: match rsa_to {
            Some(after) if after > rsa_from.unwrap_or(RFC7518_RSA_MIN_BITS) => {
                Some((rsa_from, after))
            }
            _ => None,
        },
    }
}
