//! Named lists of allowed algorithms, for
//! [`VerifierBuilder::allow`](crate::VerifierBuilder::allow).
//!
//! The names follow the policy profiles of this project (`docs/profiles.md`
//! in the latticegate repository, revision of 2026-12-04): these constants are the post-quantum token
//! signature algorithms of the `pq-web` and `cnsa2-strict` profiles. The
//! profiles are this project's reading of published guidance; adopting one
//! does not make a product compliant with any of the documents it cites.
//!
//! Only the algorithm lists are copied. The profiles also set a maximum
//! token size of 8000 bytes, while a [`Verifier`](crate::Verifier) accepts
//! up to [`jws::DEFAULT_MAX_TOKEN_LEN`](crate::jws::DEFAULT_MAX_TOKEN_LEN)
//! (16 KiB) unless you call
//! [`max_token_len(8000)`](crate::VerifierBuilder::max_token_len).
//!
//! Classical algorithms are never part of a named list here: to accept them
//! during a migration, allow them by name and set the phase explicitly (see
//! [`MigrationPhase`](crate::MigrationPhase)).

use crate::Algorithm;

/// `pq-web`: ML-DSA-65 (the default for new keys) and ML-DSA-44. For web
/// and API products with no regulator prescribing algorithms.
pub const PQ_WEB: &[Algorithm] = &[Algorithm::MlDsa65, Algorithm::MlDsa44];

/// `cnsa2-strict`: ML-DSA-87 only, the CNSA 2.0 signature parameter set.
/// Supporting CNSA 2.0 algorithms is a statement about algorithms, not an
/// approval.
pub const CNSA2: &[Algorithm] = &[Algorithm::MlDsa87];

/// All three ML-DSA parameter sets of RFC 9964.
pub const ML_DSA_ALL: &[Algorithm] = &[Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];
