//! Overwriting the dead stack frames of secret computations.
//!
//! Zeroization ([`zeroize`]) reaches the variables the code names. It cannot
//! reach copies the compiler makes on its own: a value moved into a by-value
//! argument, a register spilled to the stack, or the sponge state that
//! `latticegate_keccak::Shake256::finalize` takes by value. In SLH-DSA that
//! last copy matters: PRF hashes PK.seed ‖ ADRS ‖ SK.seed and PRF_msg hashes
//! SK.prf ‖ opt_rand ‖ M, and an input shorter than the 136-byte SHAKE256
//! rate is still in plain text in the sponge when it is finalised. When the
//! computation returns, those copies lie in dead frames below the caller's
//! stack pointer, where the next unrelated call may or may not overwrite
//! them.
//!
//! ML-DSA hashes its secrets a few times per operation and scrubs after each
//! hash. SLH-DSA calls PRF hundreds of thousands of times per signature, so
//! this crate scrubs once per operation instead: every public operation on
//! secret data (key generation, key import and export, signing) does its
//! work in a never-inlined frame, and an [`OnDrop`] guard in the public
//! function writes zeros over [`OPERATION_WORDS`] of stack below its own
//! frame after that work has returned. The area covers the frames any of
//! these operations uses below that frame, with a margin, as measured by
//! `tools/stack-residue` (see the constant).
//!
//! Limits, stated plainly: Rust does not specify stack layout, so this is a
//! measured mitigation and not a guarantee. It does not reach copies in
//! frames that are still live (the caller's own frame), registers, or
//! memory outside the stack, and while an operation runs, its own secrets
//! sit in its live frames. `tools/stack-residue` checks the result as
//! `latticegate-mldsa`'s tool does: none of the values it searches for
//! survives any operation, at opt-levels 0, 1, 2, 3, s and z on
//! aarch64-apple-darwin and 0 and 3 on x86_64 Linux, and without the scrub
//! it finds them after every key operation and signature.
//!
//! Not covered: copies the caller makes (a `SigningKey` that is moved leaves
//! its old place unwiped); registers, the heap, swap and core dumps; other
//! targets and compiler versions; the values the tool does not search for
//! (it samples each kind of secret, SK.seed, SK.prf and addrnd lane by lane,
//! WOTS+ secret values of the top layer and layer 0, one unpublished chain
//! value and two unrevealed FORS secret values, rather than all of them; its
//! README lists what it leaves out); builds with the `dit` feature; and
//! verification, which has no scrub (it handles the public key, the
//! signature and the message, which the caller holds).

#[cfg(not(latticegate_slhdsa_measure_frames))]
use zeroize::Zeroize;

/// Stack overwritten after an operation on secret data, in 8-byte words
/// (32 KiB). `tools/stack-residue`, built for measurement (see
/// `MARKER`), measures 5 to 14 KiB of frames below the function that holds
/// the guard, for key generation, import, export and signing of every
/// parameter set at opt-levels 3, 2 (with debug assertions) and 0
/// (aarch64-apple-darwin, Rust 1.96; the per-level figures are in
/// CONFORMANCE.md), and fails if any exceeds 24 KiB, a quarter of the area
/// kept as a margin for other targets. Signing needs more stack in total,
/// but that is the signature buffer, which lives in the guard's own frame,
/// and the copies of the finished (public) signature above it.
///
/// Every key operation and signature therefore needs these 32 KiB of stack
/// below its own frames (README, "Memory footprint"). Zeroing them takes a
/// few microseconds, against the milliseconds to seconds of the operations
/// it follows.
#[cfg(not(latticegate_slhdsa_measure_frames))]
pub(crate) const OPERATION_WORDS: usize = 4096;

/// In a measurement build, the scrub writes only [`MARKER`] (64 words, so
/// that a call made right after it, such as the `memcpy` that returns a
/// signature, cannot overwrite all of it), and `tools/stack-residue` sees
/// how deep the frames below the guard went.
#[cfg(latticegate_slhdsa_measure_frames)]
pub(crate) const OPERATION_WORDS: usize = 64;

/// Measurement builds only (`RUSTFLAGS="--cfg
/// latticegate_slhdsa_measure_frames"`, which `tools/stack-residue`
/// documents): instead of zeroing the area below the guard, the scrub
/// writes this word over its words, and nothing else, so that the tool
/// can find the guard's frame and measure the frames below it. Such a
/// build leaves secrets in dead stack and must never be used otherwise.
#[cfg(latticegate_slhdsa_measure_frames)]
const MARKER: u64 = 0x534c_4844_5341_4d4b; // "SLHDSAMK"

/// Writes zeros over `WORDS · 8` bytes of the stack directly below the
/// caller's frame, with volatile stores that the compiler may not remove.
///
/// It must not be inlined: its frame is the area it clears.
#[cfg(not(latticegate_slhdsa_measure_frames))]
#[inline(never)]
pub(crate) fn below<const WORDS: usize>() {
    let mut area = [0u64; WORDS];
    area.zeroize();
    core::hint::black_box(&area);
}

/// The measurement version of [`below`]: writes [`MARKER`] instead of zeros.
#[cfg(latticegate_slhdsa_measure_frames)]
#[inline(never)]
pub(crate) fn below<const WORDS: usize>() {
    let mut area = [0u64; WORDS];
    area.fill(MARKER);
    // A mutable reference: the array cannot be replaced by a constant.
    core::hint::black_box(&mut area);
}

/// Calls [`below`] when dropped.
///
/// The public functions hold one of these guards and return the result of
/// a never-inlined worker as their final expression: when the guard drops,
/// after the worker has returned, the scrub overwrites the worker's dead
/// frames, including the copy of a key object that Rust makes when the
/// worker returns it by value.
pub(crate) struct OnDrop<const WORDS: usize>;

impl<const WORDS: usize> Drop for OnDrop<WORDS> {
    #[inline(always)]
    fn drop(&mut self) {
        below::<WORDS>();
    }
}

#[cfg(test)]
mod tests {
    /// The scrub runs and returns.
    #[test]
    fn scrub_returns() {
        super::below::<{ super::OPERATION_WORDS }>();
        super::below::<1>();
    }
}
