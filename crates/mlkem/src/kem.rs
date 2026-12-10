//! ML-KEM's internal algorithms (FIPS 203, Section 6) and the input checks of
//! Section 7, generic over the parameter set.
//!
//! Secret intermediates (`m'`, `K'`, `r'`, the re-encryption `c'`, the
//! comparison flag) are held in `zeroize::Zeroizing` buffers or wiped scratch
//! storage and destroyed before returning (requirement KEM-R11); only the
//! designated output, the shared secret, survives.
//!
//! # Where values are built
//!
//! Every function here writes its result into storage the caller provides
//! (`&mut self` for key objects, `&mut [u8; 32]` for shared secrets) instead
//! of returning it by value. A value returned by value is built in a local
//! and then copied out; the local is not dropped, so it is never zeroized,
//! and a copy of the secret stays behind in dead stack. Building in place
//! leaves no such copy in this crate's frames and also keeps peak stack use
//! low (a decoded ML-KEM-1024 decapsulation key with its cached matrix is
//! about 12 KiB). The public wrappers in `lib.rs` build into one working
//! value and hand it to the caller with `core::mem::replace`, whose leftover
//! empty value is dropped, wiping the working storage (`hand_over`,
//! `build_in_place`). `residue-probe/` checks the result on the binary.
//!
//! The public modules [`crate::mlkem512`], [`crate::mlkem768`] and
//! [`crate::mlkem1024`] are thin, non-generic wrappers around these
//! functions, instantiated by the macro in `lib.rs`.

use latticegate_ct::{declassify_bytes, eq_bytes};
use latticegate_rng::SecureRandom;
use zeroize::{Zeroize, Zeroizing};

use crate::ct_util::{conditional_assign_if_equal, declassify_bytes_in_place, declassify_choice};
use crate::encode::{byte_decode_12, byte_encode_12};
use crate::hash::{hash_g, hash_h, hash_j};
use crate::kpke::{expand_a, key_relation, kpke_decrypt, kpke_encrypt, kpke_keygen};
use crate::poly::Poly;
use crate::{Error, SEED_LEN};

/// The largest ciphertext of any parameter set (ML-KEM-1024), used to size
/// the re-encryption buffer of decapsulation.
const MAX_CIPHERTEXT_LEN: usize = 1568;

/// The largest encapsulation key of any parameter set (ML-KEM-1024).
const MAX_ENCAPSULATION_KEY_LEN: usize = 1568;

/// A checked encapsulation key in decoded form.
///
/// Invariant: outside the functions of this module that fill it, a value
/// holds a key that passed the checks of FIPS 203 Section 7.2
/// ([`EncapsulationKeyInner::decode_checked`]) or came from key generation,
/// whose output passes them by construction. Encapsulation therefore never
/// sees an unchecked key (requirements KEM-R10, KEM-R20). [`Self::EMPTY`] is
/// only ever a starting point that is overwritten before it is handed out.
///
/// All fields are public data.
#[derive(Clone)]
pub(crate) struct EncapsulationKeyInner<const K: usize> {
    /// `t̂ = ByteDecode_12(ek[0 : 384k])`.
    pub(crate) t_hat: [Poly; K],
    /// `ρ = ek[384k : 384k + 32]`.
    pub(crate) rho: [u8; 32],
    /// The matrix `Â[i, j] = SampleNTT(ρ‖j‖i)`, cached as FIPS 203
    /// Section 3.3 (exception 2) permits (requirement KEM-R13).
    pub(crate) a_hat: [[Poly; K]; K],
    /// `H(ek)`, needed by Algorithms 17 and 18.
    pub(crate) h: [u8; 32],
}

impl<const K: usize> EncapsulationKeyInner<K> {
    /// `384·k + 32` (FIPS 203, Table 3).
    pub(crate) const LEN: usize = 384 * K + 32;

    /// An all-zero value, overwritten before use; it lets the key be built in
    /// its final location.
    pub(crate) const EMPTY: Self = Self {
        t_hat: [const { Poly::ZERO }; K],
        rho: [0; 32],
        a_hat: [const { [const { Poly::ZERO }; K] }; K],
        h: [0; 32],
    };

    /// Recomputes `h = H(ek)` from `t̂` and `ρ`.
    pub(crate) fn update_hash(&mut self) {
        let mut ek = [0u8; MAX_ENCAPSULATION_KEY_LEN];
        let ek = &mut ek[..Self::LEN];
        self.encode(ek);
        self.h = hash_h(ek);
    }

    /// Writes `ek = ByteEncode_12(t̂)‖ρ` (Algorithm 13, line 19).
    pub(crate) fn encode(&self, out: &mut [u8]) {
        assert_eq!(out.len(), Self::LEN, "encapsulation key length");
        let (t_bytes, rho) = out.split_at_mut(384 * K);
        for (t_i, chunk) in self.t_hat.iter().zip(t_bytes.chunks_exact_mut(384)) {
            byte_encode_12(t_i, chunk);
        }
        rho.copy_from_slice(&self.rho);
    }

    /// The encapsulation-key check of FIPS 203, Section 7.2, followed by the
    /// decoding of Algorithm 14 lines 2–8, into `self`.
    ///
    /// 1. *Type check:* `ek` is `384k + 32` bytes long.
    /// 2. *Modulus check:* `ByteEncode_12(ByteDecode_12(ek[0 : 384k])) =
    ///    ek[0 : 384k]`, i.e. every encoded coefficient is below `q`
    ///    (requirement KEM-R20).
    ///
    /// On an error `self` holds a partly decoded key and must be discarded
    /// (the callers drop it). Public data, variable time: the key and the
    /// outcome of the checks are public.
    pub(crate) fn decode_checked(&mut self, ek: &[u8]) -> Result<(), Error> {
        if ek.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let (t_bytes, rho_bytes) = ek.split_at(384 * K);
        for (t_i, chunk) in self.t_hat.iter_mut().zip(t_bytes.chunks_exact(384)) {
            // The returned "all coefficients reduced" Choice is not needed:
            // the input is public, and the modulus check is done literally as
            // equation (7.1) states it, by re-encoding and comparing.
            let _ = byte_decode_12(chunk, t_i);
            let mut test = [0u8; 384];
            byte_encode_12(t_i, &mut test);
            if test[..] != *chunk {
                return Err(Error::InvalidEncapsulationKey);
            }
        }
        self.rho.copy_from_slice(rho_bytes);
        expand_a::<K>(&self.rho, &mut self.a_hat);
        self.h = hash_h(ek);
        Ok(())
    }

    /// Whether `ek` is exactly this key's encoding `ByteEncode_12(t̂)‖ρ`.
    /// Public data, variable time.
    pub(crate) fn encodes_as(&self, ek: &[u8]) -> bool {
        if ek.len() != Self::LEN {
            return false;
        }
        let (t_bytes, rho_bytes) = ek.split_at(384 * K);
        let mut encoded = [0u8; 384];
        self.t_hat
            .iter()
            .zip(t_bytes.chunks_exact(384))
            .all(|(t_i, chunk)| {
                byte_encode_12(t_i, &mut encoded);
                encoded[..] == *chunk
            })
            && self.rho[..] == *rho_bytes
    }
}

/// A decapsulation key in decoded form.
///
/// Holds `ŝ` and `z` (secret), the checked encapsulation key (public), and —
/// when the key was created from a seed — the seed `d‖z` (secret; FIPS 203
/// Section 3.3, exception 1: it "shall be treated with the same safeguards as
/// a decapsulation key"). All secret fields are zeroized on drop.
///
/// Built in place: start from [`Self::EMPTY`] in the final location and call
/// [`Self::generate`], [`Self::expand_seed`] or [`Self::decode_checked`].
pub(crate) struct DecapsulationKeyInner<const K: usize> {
    /// `ŝ = ByteDecode_12(dk_PKE)`; every coefficient in `[0, q)`.
    pub(crate) s_hat: [Poly; K],
    /// The implicit-rejection value `z` (Algorithm 16, line 3).
    pub(crate) z: [u8; 32],
    /// The checked encapsulation key; its `h` field is `H(ek)`.
    pub(crate) ek: EncapsulationKeyInner<K>,
    /// `d‖z` if known, otherwise zero.
    seed: [u8; SEED_LEN],
    /// Whether `seed` holds the seed the key was generated from.
    has_seed: bool,
}

impl<const K: usize> Drop for DecapsulationKeyInner<K> {
    fn drop(&mut self) {
        self.s_hat.zeroize();
        self.z.zeroize();
        self.seed.zeroize();
    }
}

impl<const K: usize> DecapsulationKeyInner<K> {
    /// `768·k + 96` (FIPS 203, Table 3).
    pub(crate) const LEN: usize = 768 * K + 96;

    /// An all-zero value, overwritten before it is handed out.
    pub(crate) const EMPTY: Self = Self {
        s_hat: [const { Poly::ZERO }; K],
        z: [0; 32],
        ek: EncapsulationKeyInner::EMPTY,
        seed: [0; SEED_LEN],
        has_seed: false,
    };

    /// FIPS 203, Algorithm 19 (ML-KEM.KeyGen), into `self`, followed by the
    /// pairwise-consistency test of FIPS 140-3 IG 10.3.A.
    ///
    /// Lines 1–5 draw `d` and `z` from `rng` (or return `⊥`, here
    /// [`Error::RandomSource`], requirement KEM-R22); line 6 runs
    /// Algorithm 16 ([`Self::expand_seed`]). The test message `m` is drawn
    /// third, after `d` and `z`. On an error `self` must be discarded (the
    /// callers drop it, which zeroizes it).
    pub(crate) fn generate<
        const ETA1: usize,
        const DU: usize,
        const DV: usize,
        R: SecureRandom + ?Sized,
    >(
        &mut self,
        rng: &mut R,
    ) -> Result<(), Error> {
        // Lines 1–5: d and z, 32 random bytes each, or ⊥.
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        let (d, z) = seed.split_at_mut(32);
        rng.fill(d)?;
        rng.fill(z)?;
        // The pairwise-consistency test's fresh random message.
        let mut m = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *m)?;
        // Line 6: (ek, dk) ← ML-KEM.KeyGen_internal(d, z).
        self.expand_seed::<ETA1>(&seed);
        pairwise_consistency_test::<K, ETA1, DU, DV>(self, &m)
    }

    /// FIPS 203, Algorithm 16 (ML-KEM.KeyGen_internal), into `self`, keeping
    /// the seed.
    ///
    /// The key is held decoded: `dk = dk_PKE‖ek‖H(ek)‖z` of line 3 is
    /// produced on demand by [`Self::encode`].
    pub(crate) fn expand_seed<const ETA1: usize>(&mut self, seed: &[u8; SEED_LEN]) {
        self.seed.copy_from_slice(seed);
        let (d, z) = self.seed.split_at(32);
        let d: &[u8; 32] = d.try_into().expect("32 bytes");
        // Line 1: (ek_PKE, dk_PKE) ← K-PKE.KeyGen(d); ŝ and ek in place.
        kpke_keygen::<K, ETA1>(d, &mut self.s_hat, &mut self.ek);
        self.z.copy_from_slice(z);
        self.has_seed = true;
    }

    /// Whether the key was created from a seed (public metadata).
    pub(crate) const fn has_seed(&self) -> bool {
        self.has_seed
    }

    /// The seed `d‖z`; all zero unless [`Self::has_seed`].
    pub(crate) const fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// Writes the expanded decapsulation key `dk_PKE‖ek‖H(ek)‖z`
    /// (Algorithm 16, line 3).
    pub(crate) fn encode(&self, out: &mut [u8]) {
        assert_eq!(out.len(), Self::LEN, "decapsulation key length");
        let (dk_pke, rest) = out.split_at_mut(384 * K);
        let (ek, rest) = rest.split_at_mut(384 * K + 32);
        let (h, z) = rest.split_at_mut(32);
        for (s_i, chunk) in self.s_hat.iter().zip(dk_pke.chunks_exact_mut(384)) {
            byte_encode_12(s_i, chunk);
        }
        self.ek.encode(ek);
        h.copy_from_slice(&self.ek.h);
        z.copy_from_slice(&self.z);
    }

    /// Imports an expanded decapsulation key into `self`, with the
    /// decapsulation-key checks of FIPS 203, Section 7.3 (requirement
    /// KEM-R21):
    ///
    /// 2. *Decapsulation key type check:* `dk` is `768k + 96` bytes long.
    /// 3. *Hash check:* `H(dk[384k : 768k + 32]) = dk[768k + 32 : 768k + 64]`.
    ///
    /// Three additional checks, beyond Section 7.3, reject inputs that
    /// ML-KEM.KeyGen can never produce:
    ///
    /// * the embedded encapsulation key passes the Section 7.2 checks (the
    ///   [`EncapsulationKeyInner`] type invariant, which
    ///   `encapsulation_key()` hands out);
    /// * every coefficient of `ŝ` is encoded below `q` (the [`crate::field`]
    ///   invariant; ByteDecode_12 alone would silently reduce it);
    /// * `ŝ` belongs to the embedded encapsulation key: `s = NTT^{-1}(ŝ)`
    ///   and `e = NTT^{-1}(t̂ − Â ∘ ŝ)` have every coefficient in
    ///   `[−η1, η1]`, as K-PKE.KeyGen makes them
    ///   ([`crate::kpke::key_relation`]).
    ///
    /// These checks make the import stricter than Section 7.3: such a key
    /// passes the standard's checks, and Algorithm 18 would have a defined
    /// output for it, but it is refused here. The last two run on the
    /// secret `ŝ` to completion and are disclosed as one bit.
    ///
    /// Order: every check on public data (length, Section 7.2, the hash
    /// check) returns early, before anything that depends on `ŝ` runs; a key
    /// whose `ek` was changed without recomputing `H(ek)` is refused there,
    /// whatever `ŝ` is. The disclosed bit depends on `e`, which is secret,
    /// once `t̂` is not the one the key was made with: see the DECLASSIFY
    /// comment below and [`Self::decode_checked_expecting`].
    ///
    /// On an error `self` must be discarded (the callers drop it, which
    /// zeroizes it).
    pub(crate) fn decode_checked<const ETA1: usize>(&mut self, dk: &[u8]) -> Result<(), Error> {
        let all_reduced = self.decode_parts(dk)?;
        let (s_within, e_within) = key_relation::<K, ETA1>(&self.s_hat, &self.ek);
        // DECLASSIFY: one bit, "ŝ is encoded below q, and s = NTT⁻¹(ŝ) and
        // e = NTT⁻¹(t̂ − Â ∘ ŝ) are within [−η1, η1]", returned to the caller
        // as the result of the import. It is accumulated over every
        // coefficient of ŝ, s and e first: which check or coefficient failed
        // is not revealed. For a key produced by ML-KEM.KeyGen the bit is
        // always 1, so it says nothing about the key. That rests on an
        // assumption: the bytes were not chosen adaptively by someone who
        // sees this bit. Whoever can write t̂ and H(ek) of a stored key
        // without reading ŝ learns, per import, whether e + δ stays in range
        // for a δ of their choice (2.3 to 2.6 imports per coefficient of e
        // on average, then ŝ by linear algebra). The callers document this,
        // and
        // `decode_checked_expecting` closes it when the caller knows the
        // encapsulation key; storage of an expanded key needs integrity
        // protection (ADR 0021).
        if !declassify_choice(all_reduced & s_within & e_within) {
            return Err(Error::InvalidDecapsulationKey);
        }
        Ok(())
    }

    /// [`Self::decode_checked`] for a key that must belong to `expected`:
    /// first, on public data only, the length and whether the embedded
    /// encapsulation key is byte for byte `expected`'s encoding; a key whose
    /// embedded key differs is refused with
    /// [`Error::EncapsulationKeyMismatch`] before anything that depends on
    /// `ŝ` runs, so that refusal says nothing about the secret part. Then
    /// every check of [`Self::decode_checked`].
    ///
    /// With `t̂` and `ρ` fixed, only `ŝ` and `z` remain for someone who
    /// alters a stored key. A change of `ŝ` is refused whatever `ŝ` was: in
    /// one NTT pair always (at least 122 coefficients of `s` leave the
    /// range), and in general unless a nonzero `x` exists with `x` and
    /// `Â·x` both in `[−2η1, 2η1]`, which for a uniform `Â` has probability
    /// at most `((4η1+1)²/q)^(256k)`, a property of `ρ` and not of the
    /// secret. `z` has no check.
    pub(crate) fn decode_checked_expecting<const ETA1: usize>(
        &mut self,
        dk: &[u8],
        expected: &EncapsulationKeyInner<K>,
    ) -> Result<(), Error> {
        if dk.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let ek = &dk[384 * K..768 * K + 32];
        // DECLASSIFY: ek is the public encapsulation key inside the expanded
        // key (FIPS 203, Algorithm 16 line 3); comparing it with the
        // caller's expected key may branch on it.
        declassify_bytes(ek);
        if !expected.encodes_as(ek) {
            return Err(Error::EncapsulationKeyMismatch);
        }
        self.decode_checked::<ETA1>(dk)
    }

    /// [`Self::decode_checked`] without the relation check of `ŝ` and the
    /// encapsulation key: for the tests that run Algorithm 18 with the
    /// malformed keys of the ACVP vectors, which the import refuses.
    #[cfg(test)]
    pub(crate) fn decode_without_relation_check(&mut self, dk: &[u8]) -> Result<(), Error> {
        let all_reduced = self.decode_parts(dk)?;
        // DECLASSIFY (test builds only): the range-check bit, as in
        // `decode_checked`.
        if !declassify_choice(all_reduced) {
            return Err(Error::InvalidDecapsulationKey);
        }
        Ok(())
    }

    /// The decoding of [`Self::decode_checked`] and its checks on public
    /// data (length, Section 7.2 on the embedded key, the hash check), with
    /// an early return for those; returns whether every coefficient of `ŝ`
    /// was encoded below `q`, undisclosed.
    fn decode_parts(&mut self, dk: &[u8]) -> Result<latticegate_ct::Choice, Error> {
        if dk.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let (dk_pke, rest) = dk.split_at(384 * K);
        let (ek, rest) = rest.split_at(384 * K + 32);
        let (h, z) = rest.split_at(32);

        // DECLASSIFY: ek and h = H(ek) are the public encapsulation key and
        // its hash (FIPS 203, Algorithm 16 lines 2–3); the checks below may
        // branch on them.
        declassify_bytes(ek);
        declassify_bytes(h);
        self.ek
            .decode_checked(ek)
            .map_err(|_| Error::InvalidDecapsulationKey)?;
        // The hash check, comparing H(ek) (computed by `decode_checked`) with
        // the stored value. Public data, so an ordinary comparison is fine.
        if self.ek.h[..] != *h {
            return Err(Error::InvalidDecapsulationKey);
        }

        let mut all_reduced = latticegate_ct::Choice::TRUE;
        for (s_i, chunk) in self.s_hat.iter_mut().zip(dk_pke.chunks_exact(384)) {
            all_reduced = all_reduced & byte_decode_12(chunk, s_i);
        }
        self.z.copy_from_slice(z);
        self.seed = [0; SEED_LEN];
        self.has_seed = false;
        Ok(all_reduced)
    }
}

/// FIPS 203, Algorithm 17 (ML-KEM.Encaps_internal): writes the ciphertext
/// `c` (`32·(DU·K + DV)` bytes) and the shared secret `K` to `shared_key`.
///
/// Derandomized: the caller supplies `m`. Reached from the public API only
/// through Algorithm 20 (which draws `m` from the caller's random source) and
/// through the test-only `hazmat` feature (requirement KEM-R06).
pub(crate) fn encaps_internal<
    const K: usize,
    const ETA1: usize,
    const DU: usize,
    const DV: usize,
>(
    ek: &EncapsulationKeyInner<K>,
    m: &[u8; 32],
    c: &mut [u8],
    shared_key: &mut [u8; 32],
) {
    // Line 1: (K, r) ← G(m‖H(ek)); K goes straight to the output.
    let mut r = Zeroizing::new([0u8; 32]);
    hash_g(m, &ek.h, shared_key, &mut r);
    // Line 2: c ← K-PKE.Encrypt(ek, m, r).
    kpke_encrypt::<K, ETA1, DU, DV>(ek, m, &r, c);
    // DECLASSIFY: c is the public output of ML-KEM.Encaps, sent to the
    // decapsulating party (FIPS 203, Section 3.1).
    declassify_bytes_in_place(c);
}

/// FIPS 203, Algorithm 18 (ML-KEM.Decaps_internal), with implicit rejection
/// in constant time; the shared secret is written to `shared_key`.
///
/// `c` must have passed the ciphertext type check (its length is fixed by the
/// callers' types). The flow follows the algorithm line by line, with lines
/// 9–11 done without a branch: `K_bar = J(z‖c)` is always computed (straight
/// into the output), the comparison of `c` with the re-encryption `c'` reads
/// every byte of both, and the output is overwritten with `K'` under a mask
/// derived from that comparison
/// ([`crate::ct_util::conditional_assign_if_equal`]). The "implicit reject"
/// flag exists only inside that helper, in scratch storage it wipes before
/// returning; it is never returned, logged or turned into an error
/// (requirement KEM-R16).
pub(crate) fn decaps_internal<
    const K: usize,
    const ETA1: usize,
    const DU: usize,
    const DV: usize,
>(
    dk: &DecapsulationKeyInner<K>,
    c: &[u8],
    shared_key: &mut [u8; 32],
) {
    assert_eq!(c.len(), 32 * (DU * K + DV), "ciphertext length");
    // Lines 1–4: dk_PKE, ek_PKE, h and z are the fields of `dk`.
    // Line 5: m' ← K-PKE.Decrypt(dk_PKE, c).
    let mut m_prime = Zeroizing::new([0u8; 32]);
    kpke_decrypt::<K, DU, DV>(&dk.s_hat, c, &mut m_prime);
    // Line 6: (K', r') ← G(m'‖h).
    let mut k_prime = Zeroizing::new([0u8; 32]);
    let mut r_prime = Zeroizing::new([0u8; 32]);
    hash_g(&*m_prime, &dk.ek.h, &mut k_prime, &mut r_prime);
    // Line 7: K_bar ← J(z‖c), written to the output.
    hash_j(&dk.z, c, shared_key);
    // Line 8: c' ← K-PKE.Encrypt(ek_PKE, m', r').
    let mut c_prime = Zeroizing::new([0u8; MAX_CIPHERTEXT_LEN]);
    let c_prime = &mut c_prime[..c.len()];
    kpke_encrypt::<K, ETA1, DU, DV>(&dk.ek, &m_prime, &r_prime, c_prime);
    // Lines 9–12: if c ≠ c' the output keeps K_bar, otherwise it becomes K';
    // a masked overwrite after a comparison of every byte.
    conditional_assign_if_equal(c, c_prime, shared_key, &*k_prime);
}

/// The pairwise-consistency test of FIPS 140-3 IG 10.3.A (Additional
/// Comment 1) and of FIPS 203 Section 7.1 ("Key pair check", item 4):
/// encapsulate to `ek` with the fresh random `m`, decapsulate with `dk`, and
/// reject unless the two shared secrets are equal.
pub(crate) fn pairwise_consistency_test<
    const K: usize,
    const ETA1: usize,
    const DU: usize,
    const DV: usize,
>(
    dk: &DecapsulationKeyInner<K>,
    m: &[u8; 32],
) -> Result<(), Error> {
    let mut c = [0u8; MAX_CIPHERTEXT_LEN];
    let c = &mut c[..32 * (DU * K + DV)];
    let mut encapsulated = Zeroizing::new([0u8; 32]);
    let mut decapsulated = Zeroizing::new([0u8; 32]);
    encaps_internal::<K, ETA1, DU, DV>(&dk.ek, m, c, &mut encapsulated);
    decaps_internal::<K, ETA1, DU, DV>(dk, c, &mut decapsulated);
    // DECLASSIFY: the pass/fail outcome of the pairwise-consistency self-test
    // is a health-test result that FIPS 140-3 IG 10.3.A requires the module
    // to act on. For a correctly generated key it is always "pass" (the
    // decapsulation failure rate is at most 2^-138.8, FIPS 203 Table 1), so
    // it carries no information about the key; "fail" indicates a fault.
    if declassify_choice(eq_bytes(&*encapsulated, &*decapsulated)) {
        Ok(())
    } else {
        Err(Error::PairwiseConsistency)
    }
}
