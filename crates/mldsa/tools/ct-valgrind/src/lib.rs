//! Shared pieces of the ML-DSA Valgrind taint checks (see `run.sh`).
//!
//! Secrets are marked undefined with `latticegate_ct_grind::poison`;
//! Valgrind memcheck then reports every conditional branch and every memory
//! address computed from them. The library's deliberate disclosures go
//! through `latticegate_ct`'s declassify functions, which (with the
//! `valgrind` feature) mark exactly those values defined again.

use latticegate_ct_grind::poison;
use latticegate_mldsa::{RandomError, SecureRandom};

/// A deterministic random source whose every output byte is marked secret:
/// ξ for key generation, rnd for signing and for the pairwise consistency
/// test.
pub struct PoisonRandom(pub u64);

impl SecureRandom for PoisonRandom {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        for byte in destination.iter_mut() {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = self.0.to_be_bytes()[0];
        }
        poison(destination);
        Ok(())
    }
}

/// Number of messages each check signs per key: enough attempts that both
/// rejection tests of FIPS 204, Algorithm 7 (lines 23 and 28) fire and their
/// declassified outcomes are branched on.
pub const SIGNATURES_PER_KEY: u8 = 24;
