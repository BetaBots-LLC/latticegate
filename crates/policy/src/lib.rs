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
    BUILTIN_NAMES, BasisEntry, CookiePolicy, Profile, ProfileError, Status, TlsVersion, builtin,
    builtin_source, builtins,
};
pub use registry::{Algorithm, Kind, QuantumStatus, UnknownAlgorithm, lookup};
pub use size::{Check, Severity, TokenReport, TokenSpec, Transport, check_token};
