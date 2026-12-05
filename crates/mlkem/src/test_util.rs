//! Helpers shared by the unit tests.

use crate::field::{Fe, Q};
use crate::poly::Poly;

/// A small deterministic generator of test inputs (SplitMix64). Not a
/// cryptographic generator; used only to vary test inputs reproducibly.
pub(crate) struct TestRng(pub(crate) u64);

impl TestRng {
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A polynomial with uniformly distributed coefficients.
    pub(crate) fn poly(&mut self) -> Poly {
        let mut p = Poly::ZERO;
        for c in &mut p.0 {
            *c = Fe::reduce(u32::try_from(self.next_u64() % u64::from(Q)).expect("small"));
        }
        p
    }
}
