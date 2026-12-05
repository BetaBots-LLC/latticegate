//! Reproducible test inputs.
//!
//! Every case draws its inputs from its own SHAKE256 stream,
//!
//! ```text
//! SHAKE256("latticegate-interop/v1" ‖ 0x00 ‖ suite ‖ 0x00 ‖ LE64(case))
//! ```
//!
//! so that one failing case can be re-run on its own from the suite name and
//! the case index printed with the failure, without replaying the cases
//! before it. SHAKE256 comes from RustCrypto `sha3`, not from
//! `latticegate-keccak`, so the inputs do not depend on the code under test.

use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// Domain separator of the input streams. Changing it changes every input.
const DOMAIN: &[u8] = b"latticegate-interop/v1";

/// The input stream of one case.
pub struct CaseRng {
    reader: sha3::Shake256Reader,
}

impl CaseRng {
    /// The stream of case `case` of suite `suite`.
    #[must_use]
    pub fn new(suite: &str, case: u64) -> Self {
        let mut shake = Shake256::default();
        shake.update(DOMAIN);
        shake.update(&[0]);
        shake.update(suite.as_bytes());
        shake.update(&[0]);
        shake.update(&case.to_le_bytes());
        Self {
            reader: shake.finalize_xof(),
        }
    }

    /// Fills `out` with the next bytes of the stream.
    pub fn fill(&mut self, out: &mut [u8]) {
        self.reader.read(out);
    }

    /// The next `N` bytes.
    #[must_use]
    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }

    /// The next `len` bytes.
    #[must_use]
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }

    /// The next 64-bit word.
    #[must_use]
    pub fn word(&mut self) -> u64 {
        u64::from_le_bytes(self.array())
    }

    /// A value in `0..bound` (`bound > 0`). The modulo bias (at most
    /// `bound / 2^64`) is irrelevant for choosing test inputs.
    #[must_use]
    pub fn below(&mut self, bound: usize) -> usize {
        assert!(bound > 0, "below(0)");
        let bound = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.word() % bound).unwrap_or(0)
    }

    /// A secret-sized input (seed, message `m`, `rnd`) for case `case`:
    /// all-zero for case 0, all-0xff for case 1, stream bytes otherwise.
    #[must_use]
    pub fn edge_or_random<const N: usize>(&mut self, case: u64) -> [u8; N] {
        match case {
            0 => [0u8; N],
            1 => [0xffu8; N],
            _ => self.array(),
        }
    }

    /// A message: lengths 0, 1, around the SHAKE256 rate (136 bytes),
    /// several kilobytes, or short random lengths; sometimes constant bytes.
    #[must_use]
    pub fn message(&mut self) -> Vec<u8> {
        let len = match self.below(10) {
            0 => 0,
            1 => 1,
            2 => 135 + self.below(4),
            3 => 4096 + self.below(4096),
            4 => self.below(8193),
            _ => self.below(300),
        };
        let mut message = self.bytes(len);
        match self.below(8) {
            0 => message.fill(0),
            1 => message.fill(0xff),
            _ => {}
        }
        message
    }

    /// A non-empty context string: 1, 254 or 255 bytes, or a random length
    /// in `1..=255`.
    #[must_use]
    pub fn context(&mut self) -> Vec<u8> {
        let len = match self.below(5) {
            0 => 1,
            1 => 254,
            2 => 255,
            _ => 1 + self.below(255),
        };
        let mut context = self.bytes(len);
        if self.below(6) == 0 {
            context.fill(0xff);
        }
        context
    }
}

/// The multiplier applied to every default iteration count, from the
/// environment variable `LATTICEGATE_INTEROP_SCALE` (a positive integer;
/// default 1). Unparsable or zero values fall back to 1.
#[must_use]
pub fn scale() -> u64 {
    std::env::var("LATTICEGATE_INTEROP_SCALE")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|&value| value > 0)
        .unwrap_or(1)
}

/// Which cases of a suite to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cases {
    /// Cases `0..n`.
    Count(u64),
    /// Exactly one case, for reproducing a failure.
    Single(u64),
}

impl Cases {
    /// The case indices.
    pub fn indices(&self) -> std::ops::Range<u64> {
        match *self {
            Self::Count(n) => 0..n,
            Self::Single(i) => i..i.saturating_add(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_are_reproducible_and_separated() {
        let a: [u8; 32] = CaseRng::new("suite", 7).array();
        let b: [u8; 32] = CaseRng::new("suite", 7).array();
        let c: [u8; 32] = CaseRng::new("suite", 8).array();
        let d: [u8; 32] = CaseRng::new("suitf", 7).array();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn context_lengths_stay_in_range() {
        let mut rng = CaseRng::new("ctx", 0);
        for _ in 0..2000 {
            let len = rng.context().len();
            assert!((1..=255).contains(&len));
            assert!(rng.message().len() <= 8192);
        }
    }
}
