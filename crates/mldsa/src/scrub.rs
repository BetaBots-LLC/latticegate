//! Overwriting the dead stack frames of secret computations.
//!
//! Zeroization ([`zeroize`]) reaches the variables the code names. It cannot
//! reach copies the compiler makes on its own: a value moved into a by-value
//! argument, a register spilled to the stack, or the sponge state that
//! `latticegate_keccak::Shake256::finalize` takes by value. For the
//! short-input hashes of ML-DSA that last copy holds the secret input in
//! plain text, because the input (ξ, ρ′, K ‖ rnd ‖ μ, ρ″ ‖ κ) is shorter than
//! the sponge rate and has not been permuted yet (review finding SC-3). When
//! the computation returns, those copies lie in dead frames just below the
//! caller's stack pointer, where the next unrelated call may or may not
//! overwrite them.
//!
//! The functions that hash secret inputs therefore run in a frame of their
//! own (`#[inline(never)]`), and their caller then calls [`below`], which
//! writes zeros over a fixed amount of stack below its own frame, covering
//! the dead frames of that computation. The amounts are chosen with the
//! measurement tool `tools/stack-residue` (see its README), which also
//! checks that no copy of a secret survives; a computation whose frames grow
//! beyond the scrubbed area would make that tool fail.
//!
//! Limits, stated plainly: Rust does not specify stack layout, so this is a
//! measured mitigation and not a guarantee. It does not reach copies in
//! frames that are still live (the caller's own frame), registers, or
//! memory outside the stack. The root fix for the sponge copies belongs in
//! `latticegate-keccak` (a `finalize` that permutes in place and wipes the
//! source), which this crate may not modify.

use zeroize::Zeroize;

/// Stack overwritten after a hash of a secret input, in 8-byte words
/// (4 KiB): the frame of the never-inlined hashing function, of
/// `Shake256::finalize` and of the Keccak permutation below it. With this
/// size `tools/stack-residue` finds no copy of ξ, ρ′, K ‖ rnd or ρ″ at
/// opt-levels 0, 1, 2, 3, s and z (aarch64-apple-darwin, Rust 1.96).
pub(crate) const HASH_WORDS: usize = 512;

/// Writes zeros over `WORDS · 8` bytes of the stack directly below the
/// caller's frame, with volatile stores that the compiler may not remove.
///
/// It must not be inlined: its frame is the area it clears. The scrub
/// needs `WORDS · 8` bytes of stack below the caller. For the key
/// constructors that is no more than the constructor itself used in an
/// optimised build (see `KEY_SCRUB_WORDS` in `src/api.rs`); the 4 KiB
/// [`HASH_WORDS`] scrub can reach somewhat below what a hash used, which is
/// a few KiB of extra stack at most.
#[inline(never)]
pub(crate) fn below<const WORDS: usize>() {
    let mut area = [0u64; WORDS];
    area.zeroize();
    core::hint::black_box(&area);
}

/// Calls [`below`] when dropped.
///
/// The key constructors return a key object of 37–97 KB by value. Rust
/// builds it in a local of the function that fills it and copies it to the
/// caller when that function returns, and nothing wipes the local (review
/// finding SC-2). The public constructors therefore hold one of these
/// guards and return the result of a never-inlined builder as their final
/// expression: the builder writes its result straight into the caller's
/// slot, and when the guard drops, after the builder has returned, the
/// scrub overwrites the builder's dead frame, including that local.
pub(crate) struct OnDrop<const WORDS: usize>;

impl<const WORDS: usize> Drop for OnDrop<WORDS> {
    #[inline(always)]
    fn drop(&mut self) {
        below::<WORDS>();
    }
}

#[cfg(test)]
mod tests {
    /// The scrub runs and returns (its effect on dead stack is checked by
    /// `tools/stack-residue`, which needs `unsafe` to read it).
    #[test]
    fn scrub_returns() {
        super::below::<{ super::HASH_WORDS }>();
        super::below::<1>();
    }
}
