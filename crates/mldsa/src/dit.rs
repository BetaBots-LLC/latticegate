//! Data-independent timing around operations on secret data (the optional
//! `dit` feature; decision record 0007).
//!
//! Every public operation of this crate that reads or produces secret data
//! starts by taking a [`Guard`] and holds it until it returns. With the `dit`
//! feature the guard is that of `latticegate-dit`: on an AArch64 processor
//! with `FEAT_DIT` it sets the `DIT` bit of the processor state, so that the
//! architecture's promise of data-independent instruction timing holds for
//! the duration of the operation, and puts the previous state back when it
//! is dropped. Without the feature the guard is an empty value and compiles
//! to nothing.
//!
//! The inline assembly that reads and writes the bit lives in
//! `latticegate-dit`. This crate stays free of `unsafe`.
//!
//! Operations on public data only (verification, parsing and encoding a
//! verifying key, hashing a message to its representative) take no guard.

#[cfg(feature = "dit")]
pub(crate) use latticegate_dit::Guard;

/// Stands in for the guard when the `dit` feature is off: it holds nothing
/// and does nothing.
#[cfg(not(feature = "dit"))]
pub(crate) struct Guard;

#[cfg(not(feature = "dit"))]
impl Guard {
    /// Does nothing; see the module documentation.
    #[inline(always)]
    pub(crate) fn enable() -> Self {
        Self
    }
}
