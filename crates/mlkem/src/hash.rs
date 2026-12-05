//! The cryptographic functions of FIPS 203, Section 4.1, instantiated with
//! the FIPS 202 functions of `latticegate-keccak` (requirement KEM-R15).
//!
//! | FIPS 203 | Instantiation | Here |
//! |---|---|---|
//! | `PRF_η(s, b)` | `SHAKE256(s‖b, 8·64·η)` | [`prf`] |
//! | `H(s)` | `SHA3-256(s)` | [`hash_h`] |
//! | `J(s)` | `SHAKE256(s, 8·32)` | [`hash_j`] |
//! | `G(c)` | `SHA3-512(c)` | [`hash_g`] |
//! | `XOF` | SHAKE128, incremental | used by [`crate::sample::sample_ntt`] |
//!
//! Inputs that the standard writes as a concatenation are absorbed piece by
//! piece, which is the same computation (FIPS 203, equation (4.6)) and avoids
//! assembling secret concatenations in temporary buffers. The Keccak states
//! are cleared by `latticegate-keccak` when they are dropped.
//!
//! Secret outputs are written into buffers the caller owns (and holds in
//! `zeroize::Zeroizing`) instead of being returned by value, so that no copy
//! of them is left behind in this module's stack frames (requirement
//! KEM-R11).
//!
//! The `finalize` methods of `latticegate-keccak` take the hasher by value.
//! The moved-from hasher is not dropped, so its state — which, for the short
//! inputs here (`d‖k`, `σ‖N`, `m‖H(ek)`), holds the absorbed secret in
//! plaintext — would stay in this module's frame. Each function therefore
//! puts a fresh hasher back into the moved-from variable; its `Drop`
//! (`latticegate-keccak` zeroizes sponges on drop) then wipes that storage
//! in place. Copies that `finalize` itself makes inside `latticegate-keccak`
//! are outside this crate's control (see the crate README).

use core::hint::black_box;

use latticegate_keccak::{Sha3_256, Sha3_512, Shake256};
use zeroize::Zeroize;

/// `PRF_η(s, b) := SHAKE256(s‖b, 8·64·η)` (FIPS 203, equation (4.3)).
///
/// `out` must be `64·η` bytes long; its length is how `η` enters, exactly as
/// the standard notes ("η is only used to specify the desired output
/// length").
pub(crate) fn prf(s: &[u8; 32], b: u8, out: &mut [u8]) {
    let mut xof = Shake256::new();
    xof.absorb(s);
    xof.absorb(&[b]);
    xof.finalize().squeeze(out);
    // Re-initialised so that it is dropped, and zeroized, in place: the
    // moved-from state holds s‖b in plaintext.
    xof = Shake256::new();
    let _ = black_box(&mut xof);
}

/// `H(s) := SHA3-256(s)` (FIPS 203, equation (4.4)).
pub(crate) fn hash_h(s: &[u8]) -> [u8; 32] {
    Sha3_256::digest(s)
}

/// `J(z‖c) := SHAKE256(z‖c, 8·32)` (FIPS 203, equation (4.4)), the
/// implicit-rejection key `K_bar` of Algorithm 18, line 7, written to `out`.
pub(crate) fn hash_j(z: &[u8; 32], c: &[u8], out: &mut [u8; 32]) {
    let mut xof = Shake256::new();
    xof.absorb(z);
    xof.absorb(c);
    xof.finalize().squeeze(out);
    // Re-initialised so that it is dropped, and zeroized, in place: the
    // moved-from state is derived from z.
    xof = Shake256::new();
    let _ = black_box(&mut xof);
}

/// `G(a‖b) := SHA3-512(a‖b)` (FIPS 203, equation (4.5)), written as its two
/// 32-byte halves: `(first, second) ← G(a‖b)` where `G(a‖b) = first‖second`.
pub(crate) fn hash_g(a: &[u8], b: &[u8], first: &mut [u8; 32], second: &mut [u8; 32]) {
    let mut hasher = Sha3_512::new();
    hasher.update(a);
    hasher.update(b);
    // A plain local receives the digest directly; wrapping the call in
    // `Zeroizing::new` would first place it in an unnamed temporary that is
    // moved from and never wiped.
    let mut digest = hasher.finalize();
    // Re-initialised so that it is dropped, and zeroized, in place: the
    // moved-from state holds a‖b in plaintext.
    hasher = Sha3_512::new();
    let _ = black_box(&mut hasher);
    let (first_half, second_half) = digest.split_at(32);
    first.copy_from_slice(first_half);
    second.copy_from_slice(second_half);
    digest.zeroize();
}
