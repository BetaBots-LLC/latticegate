//! Post-quantum migration policy profiles for latticegate.
//!
//! This crate turns published guidance on post-quantum migration (NSA CNSA
//! 2.0, NIST IR 8547, OMB M-26-15, BSI TR-02102-1, ANSSI, the EU roadmap)
//! into named, versioned, machine-checkable **profiles** that application
//! teams adopt instead of hand-picking algorithms. It contains no
//! cryptography. It has four parts:
//!
//! - [`registry`]: every algorithm identifier the toolkit may meet, with its
//!   kind, family, quantum status, NIST category, sizes and defining
//!   standard. Unknown names are an error everywhere.
//! - [`profile`]: the profile file format (TOML, schema 1), its validation,
//!   and six built-in profiles.
//! - [`engine`]: decisions — may this algorithm verify, sign, or establish
//!   keys on this date? — with the reason and the cited source, plus a
//!   comparison of two profiles for migration planning.
//! - [`size`]: exact JWT sizes, DPoP and JWK Set estimates, and checks of the
//!   worst case under a profile against documented server and proxy limits.
//!
//! SLH-DSA (FIPS 205, the six SHAKE parameter sets) is in the registry as a
//! signature algorithm for detached signatures only: files, releases,
//! firmware and documents. No JOSE or COSE identifier is registered for it,
//! so it is never a token algorithm and never in a token budget. Every
//! built-in profile states, with its source, what it permits for each set:
//!
//! ```
//! use latticegate_policy::{builtin, CivilDate, Role};
//!
//! let today = CivilDate::parse("2026-12-08")?;
//! let nist = builtin("nist-default")?;
//! let decision = nist.may_sign("SLH-DSA-SHAKE-128s", today)?;
//! assert!(decision.basis().iter().any(|b| b.id == "fips205"));
//! // Detached signatures only: no token is signed with it.
//! let detached = nist.detached_signatures(Role::Sign);
//! assert!(detached.iter().any(|a| a.name == "SLH-DSA-SHAKE-128s"));
//! let for_tokens = nist.preferred_signatures(today);
//! assert!(!for_tokens.iter().any(|a| a.is_detached_only()));
//!
//! // CNSA 2.0 does not include SLH-DSA.
//! let cnsa = builtin("cnsa2-strict")?;
//! assert!(cnsa.may_verify("SLH-DSA-SHAKE-256s", today)?.is_denied());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ```
//! use latticegate_policy::{builtin, CivilDate, Role};
//!
//! let profile = builtin("nist-default")?;
//! let today = CivilDate::parse("2026-12-04")?;
//! assert!(profile.decide("ML-DSA-65", Role::Sign, today)?.is_permitted());
//!
//! // Classical signatures are tolerated with a warning after 2030 ...
//! let in_2031 = CivilDate::parse("2031-01-01")?;
//! let decision = profile.decide("ES256", Role::Verify, in_2031)?;
//! assert_eq!(decision.label(), "deprecated");
//! // ... and the decision says why, with a citation.
//! assert!(decision.basis().iter().any(|b| b.source.contains("IR 8547")));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # What the profiles are, and are not
//!
//! The profiles encode **this project's reading** of published guidance, with
//! a citation for every rule. Adopting one does not make a product compliant
//! with, approved under, or certified against any of those documents. NSA
//! states that its guidance may not be used for advertising or product
//! endorsement, and only NSA and NIAP decide what is CNSA 2.0 compliant for
//! national security systems. Dates are data: when an authority changes a
//! deadline, the profile file changes, not the code.

pub mod date;
pub mod engine;
pub mod profile;
pub mod registry;
pub mod size;
pub mod table;

pub use date::{CivilDate, DateError};
pub use engine::{
    Change, Decision, MigrationReport, Reason, Role, Schedule, ScheduleChange, compare,
};
pub use profile::{
    BUILTIN_NAMES, BasisEntry, CookiePolicy, DetachedGroup, DetachedUse, Profile, ProfileError,
    Status, TlsVersion, builtin, builtin_source, builtins,
};
pub use registry::{Algorithm, Kind, QuantumStatus, UnknownAlgorithm, lookup};
pub use size::{
    Check, DetachedReport, Severity, TokenReport, TokenSpec, Transport, check_detached, check_token,
};
