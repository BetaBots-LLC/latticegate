//! Best-effort clearing of dead stack after building a signing key.
//!
//! `latticegate-mldsa` returns key objects by value, and boxing one leaves
//! the by-value copy in a stack frame that has already returned. Safe Rust
//! cannot reach that copy directly, but it can overwrite the stack below the
//! current frame by calling a function with a large zeroed local. This is a
//! mitigation, not a guarantee: Rust does not specify stack layout, the area
//! is sized from the key objects rather than measured, and registers and
//! copies the caller makes are not covered.

use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};

use crate::Algorithm;

/// Bytes overwritten for a key of parameter set `K`: two key objects (the
/// copy returned by `latticegate-mldsa` and the one moved into the box)
/// plus 16 KiB for the frames that built them. Sized per parameter set so
/// that loading an ML-DSA-44 key does not need ML-DSA-87's stack.
const fn scrub_bytes<K>() -> usize {
    2 * size_of::<K>() + 16 * 1024
}

/// Runs `build` in its own (never inlined) frame and then overwrites the
/// stack that frame used.
pub(crate) fn build_then_scrub<T>(algorithm: Algorithm, build: impl FnOnce() -> T) -> T {
    let value = in_own_frame(build);
    match algorithm {
        Algorithm::MlDsa44 => scrub::<{ scrub_bytes::<mldsa44::SigningKey>() }>(),
        Algorithm::MlDsa65 => scrub::<{ scrub_bytes::<mldsa65::SigningKey>() }>(),
        _ => scrub::<{ scrub_bytes::<mldsa87::SigningKey>() }>(),
    }
    value
}

#[inline(never)]
fn in_own_frame<T>(build: impl FnOnce() -> T) -> T {
    build()
}

#[inline(never)]
fn scrub<const BYTES: usize>() {
    let mut area = [0u8; BYTES];
    zeroize::Zeroize::zeroize(&mut area[..]);
    core::hint::black_box(&area);
}
