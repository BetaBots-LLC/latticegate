//! The hash-based steps of ML-DSA: H = SHAKE256 (FIPS 204, Section 3.7),
//! the message representative μ, the private seed ρ″ and the commitment
//! hash c̃.

use core::fmt;

use latticegate_keccak::Shake256;

use crate::Error;
use crate::PreHash;
use crate::params::{Params, SEED_BYTES, TR_BYTES};

/// H(str, ℓ) = SHAKE256(str, 8ℓ) (FIPS 204, Section 3.7; DSA-R14), where
/// `str` is the concatenation of `parts` and ℓ = `out.len()`. (G =
/// SHAKE128 is used only by RejNTTPoly, in `sample`.)
pub(crate) fn h(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::new();
    for part in parts {
        xof.absorb(part);
    }
    xof.finalize().squeeze(out);
}

/// [`h`] on a secret input (ξ in key generation): the hash runs in a frame
/// of its own, and the dead stack it used, including the plain-text sponge
/// copy that `Shake256::finalize` leaves, is overwritten before returning
/// (see [`crate::scrub`]; FIPS 204, Section 3.6.3; DSA-R10).
pub(crate) fn h_secret(parts: &[&[u8]], out: &mut [u8]) {
    h_in_own_frame(parts, out);
    crate::scrub::below::<{ crate::scrub::HASH_WORDS }>();
}

/// [`h`], never inlined, so that its frame is below the caller's.
#[inline(never)]
fn h_in_own_frame(parts: &[&[u8]], out: &mut [u8]) {
    h(parts, out);
}

/// The one-byte encoding of `|ctx|`, or [`Error::ContextTooLong`] when the
/// context exceeds 255 bytes (FIPS 204, Algorithms 2–5, line 1; DSA-R15).
pub(crate) fn context_length(context: &[u8]) -> Result<u8, Error> {
    u8::try_from(context.len()).map_err(|_| Error::ContextTooLong)
}

/// Streaming computation of the message representative μ of pure ML-DSA.
///
/// μ = H(tr ‖ M′, 64) (FIPS 204, Algorithm 7, line 6, and Algorithm 8,
/// line 7) with M′ = IntegerToBytes(0, 1) ‖ IntegerToBytes(|ctx|, 1) ‖ ctx
/// ‖ M (Algorithm 2, line 10). Obtain one from
/// `VerifyingKey::mu_hasher`, feed the message in any number of
/// [`update`](Self::update) calls, and pass the result of
/// [`finalize`](Self::finalize) to `sign_mu` or `verify_mu`. Splitting the
/// message differently never changes μ.
///
/// FIPS 204 lets μ be computed outside the module that signs (Algorithm 7,
/// line 6: "may optionally be computed in a different cryptographic
/// module"); the NIST FAQ of 2025-03-19 on FIPS 204, Section 6 confirms
/// this external-μ interface.
#[derive(Clone)]
pub struct MuHasher {
    xof: Shake256,
}

impl MuHasher {
    /// Starts μ for pure ML-DSA: absorbs tr, the domain separator 0, |ctx|
    /// and ctx.
    pub(crate) fn pure(tr: &[u8; TR_BYTES], context: &[u8]) -> Result<Self, Error> {
        let length = context_length(context)?;
        let mut xof = Shake256::new();
        xof.absorb(tr);
        xof.absorb(&[0, length]);
        xof.absorb(context);
        Ok(Self { xof })
    }

    /// Starts μ = H(tr ‖ M′, 64) for a caller-formatted M′ (the internal
    /// interface of FIPS 204, Algorithms 7 and 8).
    #[cfg_attr(not(feature = "hazmat"), allow(dead_code))]
    pub(crate) fn internal(tr: &[u8; TR_BYTES]) -> Self {
        let mut xof = Shake256::new();
        xof.absorb(tr);
        Self { xof }
    }

    /// Appends `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        self.xof.absorb(data);
    }

    /// Returns the 64-byte message representative μ.
    #[must_use]
    pub fn finalize(self) -> [u8; 64] {
        let mut mu = [0u8; TR_BYTES];
        self.xof.finalize().squeeze(&mut mu);
        mu
    }
}

impl fmt::Debug for MuHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MuHasher { .. }")
    }
}

/// μ for HashML-DSA: H(tr ‖ M′, 64) with M′ = IntegerToBytes(1, 1) ‖
/// IntegerToBytes(|ctx|, 1) ‖ ctx ‖ OID ‖ PH_M (FIPS 204, Algorithm 4,
/// line 23, and Algorithm 5, line 18; DSA-R19).
///
/// Errors: [`Error::ContextTooLong`] (checked first, as in line 1), then
/// [`Error::InvalidLength`] if `digest` is not the output length of
/// `prehash`.
pub(crate) fn mu_prehashed(
    tr: &[u8; TR_BYTES],
    context: &[u8],
    prehash: PreHash,
    digest: &[u8],
) -> Result<[u8; TR_BYTES], Error> {
    let length = context_length(context)?;
    if digest.len() != prehash.digest_len() {
        return Err(Error::InvalidLength);
    }
    let mut mu = [0u8; TR_BYTES];
    h(
        &[tr, &[1, length], context, &prehash.oid_der(), digest],
        &mut mu,
    );
    Ok(mu)
}

/// ρ″ ← H(K ‖ rnd ‖ μ, 64) (FIPS 204, Algorithm 7, line 7), written to
/// `out` (a buffer of the caller's that is zeroized with the rest of the
/// signing state, rather than a value returned by copy).
///
/// The three inputs are fixed-size arrays, so the hashed string is always
/// exactly 32 + 32 + 64 = 128 bytes: no length arithmetic exists that could
/// truncate it (the ρ″ = H(K) class of bug that Bernstein, "Exploiting
/// ML-DSA bugs" (2026), shows to be exploitable from two signatures). The
/// 128 bytes are less than the SHAKE256 rate, so the sponge holds K ‖ rnd in
/// plain text until it is finalised: the dead stack of the hash is
/// overwritten before returning (see [`crate::scrub`]).
pub(crate) fn rho_double_prime(
    key: &[u8; SEED_BYTES],
    rnd: &[u8; SEED_BYTES],
    mu: &[u8; TR_BYTES],
    out: &mut [u8; 64],
) {
    rho_double_prime_in_own_frame(key, rnd, mu, out);
    crate::scrub::below::<{ crate::scrub::HASH_WORDS }>();
}

/// The hash of [`rho_double_prime`], never inlined.
#[inline(never)]
fn rho_double_prime_in_own_frame(
    key: &[u8; SEED_BYTES],
    rnd: &[u8; SEED_BYTES],
    mu: &[u8; TR_BYTES],
    out: &mut [u8; 64],
) {
    let mut xof = Shake256::new();
    xof.absorb(key);
    xof.absorb(rnd);
    xof.absorb(mu);
    xof.finalize().squeeze(out);
}

/// c̃ ← H(μ ‖ w1Encode(w1), λ/4) (FIPS 204, Algorithm 7, line 15, and
/// Algorithm 8, line 12). `w1_encoded` yields the w1Encode output one
/// polynomial at a time; `out` has length λ/4.
pub(crate) fn commitment_hash<P: Params>(
    mu: &[u8; TR_BYTES],
    mut w1_encoded: impl FnMut(&mut Shake256),
    out: &mut [u8],
) {
    debug_assert_eq!(out.len(), P::CTILDE_LEN);
    let mut xof = Shake256::new();
    xof.absorb(mu);
    w1_encoded(&mut xof);
    xof.finalize().squeeze(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rho_pp(key: &[u8; 32], rnd: &[u8; 32], mu: &[u8; 64]) -> [u8; 64] {
        let mut out = [0u8; 64];
        rho_double_prime(key, rnd, mu, &mut out);
        out
    }

    /// Every byte of each of the three inputs reaches ρ″.
    #[test]
    fn rho_double_prime_depends_on_every_input_byte() {
        let key = [1u8; 32];
        let rnd = [2u8; 32];
        let mu = [3u8; 64];
        let base = rho_pp(&key, &rnd, &mu);
        for i in 0..32 {
            let mut k = key;
            k[i] ^= 1;
            assert_ne!(rho_pp(&k, &rnd, &mu), base);
            let mut r = rnd;
            r[i] ^= 1;
            assert_ne!(rho_pp(&key, &r, &mu), base);
        }
        for i in 0..64 {
            let mut m = mu;
            m[i] ^= 1;
            assert_ne!(rho_pp(&key, &rnd, &m), base);
        }
        let mut concatenated = [0u8; 128];
        concatenated[..32].copy_from_slice(&key);
        concatenated[32..64].copy_from_slice(&rnd);
        concatenated[64..].copy_from_slice(&mu);
        let mut expected = [0u8; 64];
        h(&[&concatenated], &mut expected);
        assert_eq!(base, expected);
        // The variant for secret inputs computes the same function.
        let mut secret = [0u8; 64];
        h_secret(&[&concatenated], &mut secret);
        assert_eq!(secret, expected);
    }

    #[test]
    fn context_length_limit() {
        assert_eq!(context_length(&[0u8; 255]), Ok(255));
        assert_eq!(context_length(&[0u8; 256]), Err(Error::ContextTooLong));
        assert!(MuHasher::pure(&[0; 64], &[0u8; 256]).is_err());
    }
}
