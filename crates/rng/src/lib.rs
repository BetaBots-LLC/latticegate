//! A minimal, fallible source of cryptographically secure random bytes.
//!
//! FIPS 203 and FIPS 204 require the seeds of key generation, the message of
//! ML-KEM encapsulation, and the per-signature randomness of hedged ML-DSA
//! signing to come from an approved random bit generator, and require the
//! operation to fail if the generator fails. This crate defines the one
//! small trait the latticegate primitives use to ask for those bytes, and an
//! implementation backed by the operating system.
//!
//! The trait is defined here, rather than taken from the `rand` ecosystem, so
//! that the public API of the primitives does not change whenever those
//! crates publish a breaking release.
//!
//! # Choosing a source
//!
//! Use [`SystemRandom`]. It keeps no generator state of its own: every call
//! goes to the interface the operating system provides for random bytes.
//! Some of those interfaces run their generator inside the process (the
//! per-process generators of Windows and of Apple's systems, a browser's
//! `crypto.getRandomValues`); keeping that state safe across `fork` and
//! virtual-machine snapshots is then the system's work, which an
//! application's own user-space generator would have to do itself.
//!
//! Implement [`SecureRandom`] yourself only to connect a hardware generator
//! or a validated DRBG. Deterministic test inputs do not belong behind this
//! trait: the primitives expose explicit derandomised entry points for known-
//! answer tests.

#![no_std]

use core::fmt;

/// The random source failed to produce the requested bytes.
///
/// Carries no detail on purpose: callers must treat any failure as fatal for
/// the operation in progress and must not fall back to weaker randomness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the random source failed")
    }
}

impl core::error::Error for RandomError {}

/// A source of cryptographically secure random bytes.
///
/// Implementations must either fill the whole buffer with bytes suitable for
/// generating long-term secret keys, or return an error. They must never
/// return success after filling only part of the buffer, and must never
/// substitute predictable data when the underlying source is unavailable.
pub trait SecureRandom {
    /// Fills `destination` entirely with random bytes.
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] if the source cannot supply the bytes. The
    /// contents of `destination` are unspecified in that case and must not be
    /// used.
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError>;
}

impl<R: SecureRandom + ?Sized> SecureRandom for &mut R {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        (**self).fill(destination)
    }
}

/// The operating system's random number generator.
///
/// Every call goes to the system interface (`getrandom(2)`,
/// `CCRandomGenerateBytes`, `ProcessPrng`, `crypto.getRandomValues`, …, as
/// selected by the [`getrandom`](https://docs.rs/getrandom) crate for the
/// target). This crate caches nothing; some of those interfaces keep their
/// generator's state in the process.
#[cfg(feature = "getrandom")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom;

#[cfg(feature = "getrandom")]
impl SecureRandom for SystemRandom {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(destination).map_err(|_| RandomError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Failing;

    impl SecureRandom for Failing {
        fn fill(&mut self, _destination: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }

    fn draw(mut source: impl SecureRandom) -> Result<[u8; 32], RandomError> {
        let mut out = [0u8; 32];
        source.fill(&mut out)?;
        Ok(out)
    }

    #[test]
    fn failure_is_propagated_through_references() {
        let mut failing = Failing;
        assert_eq!(draw(&mut failing), Err(RandomError));
    }

    #[cfg(feature = "getrandom")]
    #[test]
    fn system_random_fills_the_buffer() {
        // Two 32-byte draws that are equal, or a draw that is all zero, has
        // probability 2^-256: a failure here means the source is broken.
        let a = draw(SystemRandom).expect("operating system RNG");
        let b = draw(SystemRandom).expect("operating system RNG");
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
