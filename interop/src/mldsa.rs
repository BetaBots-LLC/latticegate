//! Differential tests of latticegate-mldsa against the Rust-callable ML-DSA
//! oracles: RustCrypto `ml-dsa`, Cryspen `libcrux-ml-dsa`, `fips204` and
//! AWS-LC through `aws-lc-rs`.
//!
//! Each case `i` of suite `mldsaNN` draws its inputs from
//! [`CaseRng::new("mldsaNN", i)`](crate::stream::CaseRng) and compares:
//!
//! * key generation from the 32-byte seed ξ (FIPS 204 Algorithm 6): the
//!   public key and the expanded private key, byte for byte;
//! * deterministic signatures (Algorithm 2 with rnd = 0^32) with an empty
//!   and with a 1–255-byte context, messages of 0 bytes to 8 KiB;
//! * hedged signatures with an injected rnd, and Sign_internal on a raw M′;
//! * verification in both directions: every oracle verifies latticegate's
//!   signatures, and latticegate verifies signatures each oracle produced
//!   through its own signing path;
//! * verification verdicts on mutated signatures (random bits, c̃, z), on
//!   malformed hint encodings (Algorithm 21), on non-canonical hint
//!   encodings that leave the decoded hint vector unchanged (Algorithm 21,
//!   line 9, the only check that rejects them), and on mutated public keys;
//! * contexts longer than 255 bytes (Algorithms 2–5, line 1): signing must
//!   fail, and verification must reject a signature that a verifier which
//!   truncated the context length to one byte would accept;
//! * HashML-DSA (Algorithms 4 and 5), with the pre-hash OIDs and digests
//!   computed by this harness rather than taken from latticegate, and
//!   external μ where an oracle has them.

use std::convert::Infallible;

use latticegate_mldsa::{PreHash, RandomError, SecureRandom};
use shake::{ExtendableOutput, Update, XofReader};

use crate::mlkem::{AWS_LC, repro, repro_bytes_only};
use crate::report::Report;
use crate::stream::{CaseRng, Cases};

/// RustCrypto `ml-dsa`.
pub const RUSTCRYPTO: &str = "RustCrypto ml-dsa 0.1.3";
/// Cryspen `libcrux-ml-dsa` (portable code; no SIMD feature enabled).
pub const LIBCRUX: &str = "libcrux-ml-dsa 0.0.12";
/// integritychain `fips204`.
pub const FIPS204: &str = "fips204 0.5.2";
/// What FIPS 204 requires of every implementation, checked on latticegate.
pub const HARNESS_SPEC: &str = "FIPS 204 expectation (checked by the harness)";

/// Operation names (rows of the matrix).
pub mod op {
    /// Algorithm 6 from ξ: public key.
    pub const KEYGEN_PK: &str = "keygen(seed): public key";
    /// Algorithm 6 from ξ: expanded private key.
    pub const KEYGEN_SK: &str = "keygen(seed): expanded private key";
    /// Algorithm 2 with rnd = 0^32 and an empty context.
    pub const SIGN_DET_EMPTY: &str = "sign deterministic, empty context";
    /// Algorithm 2 with rnd = 0^32 and a non-empty context.
    pub const SIGN_DET_CTX: &str = "sign deterministic, 1-255 byte context";
    /// Algorithm 2 with an injected rnd.
    pub const SIGN_HEDGED: &str = "sign hedged with injected rnd";
    /// Algorithm 7 on a raw M′.
    pub const SIGN_INTERNAL: &str = "Sign_internal(M', rnd)";
    /// The oracle verifies latticegate's signatures.
    pub const VERIFY_OURS: &str = "verifies latticegate signatures";
    /// latticegate verifies the oracle's signatures.
    pub const VERIFY_THEIRS: &str = "latticegate verifies its signatures";
    /// Verdicts on mutated signatures: bit errors, c̃, z. Every verifier
    /// rejects almost all of these through the c̃ comparison alone.
    pub const VERDICT_SIG: &str = "verify verdict, mutated signature";
    /// Verdicts on malformed hint encodings (Algorithm 21, lines 4 and
    /// 13-15, and repeated indices that also change h).
    pub const VERDICT_SIG_HINT: &str = "verify verdict, malformed hint encoding";
    /// Verdicts on non-canonical hint encodings that decode to the same h
    /// (Algorithm 21, line 9): a duplicated or a swapped index.
    pub const VERDICT_SIG_NONCANONICAL: &str =
        "verify verdict, non-canonical hint encoding (same h)";
    /// Contexts of 256 bytes or more: signing fails, verification rejects.
    pub const LONG_CONTEXT: &str = "context longer than 255 bytes: sign fails, verify rejects";
    /// Verdicts on mutated public keys.
    pub const VERDICT_PK: &str = "verify verdict, mutated public key";
    /// HashML-DSA signing with an injected rnd.
    pub const PREHASH_SIGN: &str = "HashML-DSA sign with injected rnd";
    /// HashML-DSA verification in both directions.
    pub const PREHASH_VERIFY: &str = "HashML-DSA verify, both directions";
    /// Signing an external μ with an injected rnd.
    pub const MU_SIGN: &str = "external mu: sign with injected rnd";
    /// Verifying against an external μ.
    pub const MU_VERIFY: &str = "external mu: verify";
    /// A mutated signature is rejected.
    pub const MUTATED_REJECTED: &str = "latticegate rejects mutated signatures and keys";
    /// The pre-hash OID and digest length of latticegate equal the harness's.
    pub const PREHASH_TABLE: &str = "HashML-DSA OID and digest length";
}

/// The harness's own table of HashML-DSA pre-hash functions: the DER
/// encoding of each object identifier and the digest of `message`, computed
/// with RustCrypto `sha2`, `sha3` and `shake` at the output length FIPS 204, Section
/// 5.4.1 uses (SHAKE128: 256 bits, SHAKE256: 512 bits). The last arcs under
/// 2.16.840.1.101.3.4.2 are those of RFC 5754, Section 2 (SHA-224/256/384/
/// 512), RFC 8702, Section 2 (SHAKE128/256) and the NIST Computer Security
/// Objects Register (SHA-512/224, SHA-512/256, SHA3-224..512); a unit test
/// compares them with `fips204::pre_hash`. Only the choice of function comes
/// from latticegate's `PreHash` variant; `None` for a variant this harness
/// does not know.
#[must_use]
pub fn harness_prehash(prehash: PreHash, message: &[u8]) -> Option<([u8; 11], Vec<u8>)> {
    use sha2::Digest as _;
    fn xof<X: Default + Update + ExtendableOutput>(message: &[u8], len: usize) -> Vec<u8> {
        let mut x = X::default();
        x.update(message);
        let mut out = vec![0u8; len];
        x.finalize_xof().read(&mut out);
        out
    }
    let (arc, digest): (u8, Vec<u8>) = match prehash {
        PreHash::Sha2_256 => (1, sha2::Sha256::digest(message).to_vec()),
        PreHash::Sha2_384 => (2, sha2::Sha384::digest(message).to_vec()),
        PreHash::Sha2_512 => (3, sha2::Sha512::digest(message).to_vec()),
        PreHash::Sha2_224 => (4, sha2::Sha224::digest(message).to_vec()),
        PreHash::Sha2_512_224 => (5, sha2::Sha512_224::digest(message).to_vec()),
        PreHash::Sha2_512_256 => (6, sha2::Sha512_256::digest(message).to_vec()),
        PreHash::Sha3_224 => (7, sha3::Sha3_224::digest(message).to_vec()),
        PreHash::Sha3_256 => (8, sha3::Sha3_256::digest(message).to_vec()),
        PreHash::Sha3_384 => (9, sha3::Sha3_384::digest(message).to_vec()),
        PreHash::Sha3_512 => (10, sha3::Sha3_512::digest(message).to_vec()),
        PreHash::Shake128 => (11, xof::<shake::Shake128>(message, 32)),
        PreHash::Shake256 => (12, xof::<shake::Shake256>(message, 64)),
        _ => return None,
    };
    Some((
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc,
        ],
        digest,
    ))
}

fn hx(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes)
}

/// A latticegate random source that hands out fixed bytes, then fails.
pub struct FixedRandom {
    bytes: Vec<u8>,
    position: usize,
}

impl FixedRandom {
    /// A source that returns `bytes` once.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            position: 0,
        }
    }
}

impl SecureRandom for FixedRandom {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        let end = self.position + destination.len();
        let source = self.bytes.get(self.position..end).ok_or(RandomError)?;
        destination.copy_from_slice(source);
        self.position = end;
        Ok(())
    }
}

/// rand_core 0.10 source of fixed bytes, for RustCrypto `ml-dsa`.
struct Fixed010([u8; 32]);

impl rand_core_010::TryRng for Fixed010 {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3],
        ]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut word = [0u8; 8];
        word.copy_from_slice(&self.0[..8]);
        Ok(u64::from_le_bytes(word))
    }
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        for (out, byte) in destination.iter_mut().zip(self.0.iter().cycle()) {
            *out = *byte;
        }
        Ok(())
    }
}

impl rand_core_010::TryCryptoRng for Fixed010 {}

/// rand_core 0.6 source of fixed bytes, for `fips204`'s internal entry
/// points.
struct Fixed06([u8; 32]);

impl rand_core_06::RngCore for Fixed06 {
    fn next_u32(&mut self) -> u32 {
        u32::from_le_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
    }
    fn next_u64(&mut self) -> u64 {
        let mut word = [0u8; 8];
        word.copy_from_slice(&self.0[..8]);
        u64::from_le_bytes(word)
    }
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        for (out, byte) in destination.iter_mut().zip(self.0.iter().cycle()) {
            *out = *byte;
        }
    }
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(destination);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for Fixed06 {}

/// SHAKE128 with a 32-byte output (RustCrypto `shake`), the HashML-DSA
/// pre-hash that libcrux computes itself.
fn shake128_32(message: &[u8]) -> [u8; 32] {
    let mut shake = shake::Shake128::default();
    shake.update(message);
    let mut out = [0u8; 32];
    shake.finalize_xof().read(&mut out);
    out
}

/// Byte layout of an ML-DSA signature: `c̃ ‖ z ‖ h`.
#[derive(Clone, Copy)]
struct Layout {
    lambda_bytes: usize,
    omega: usize,
    k: usize,
    len: usize,
}

impl Layout {
    fn hint_start(self) -> usize {
        self.len - (self.omega + self.k)
    }
}

/// Whether signature mutation `class` (of the private `mutate_signature`) targets the hint
/// encoding (classes 3-6) rather than plain bit errors, c̃ or z.
#[must_use]
pub fn is_hint_class(class: u64) -> bool {
    (3..=6).contains(&(class % 8))
}

/// Mutates a signature; the result always differs from the input. The
/// classes cover the decoding rules of FIPS 204 Algorithm 21 (HintBitUnpack)
/// as well as plain bit errors. Classes 3-6 target the hint encoding; the
/// others almost always break the c̃ comparison, which every verifier makes,
/// so they say little about decoding.
fn mutate_signature(signature: &mut [u8], layout: Layout, class: u64, rng: &mut CaseRng) {
    let original = signature.to_vec();
    let h = layout.hint_start();
    let counts = h + layout.omega;
    match class % 8 {
        // Any single bit.
        0 => {
            let bit = rng.below(layout.len * 8);
            signature[bit / 8] ^= 1 << (bit % 8);
        }
        // One bit of c̃.
        1 => {
            let bit = rng.below(layout.lambda_bytes * 8);
            signature[bit / 8] ^= 1 << (bit % 8);
        }
        // A z byte set to 0x00 or 0xff (possibly out of range).
        2 => {
            let position = layout.lambda_bytes + rng.below(h - layout.lambda_bytes);
            signature[position] = if rng.below(2) == 0 { 0x00 } else { 0xff };
        }
        // A cumulative hint count above ω (Algorithm 21, line 4).
        3 => {
            let j = rng.below(layout.k);
            signature[counts + j] =
                u8::try_from(layout.omega + 1 + rng.below(4)).unwrap_or(u8::MAX);
        }
        // Decreasing cumulative counts (Algorithm 21, line 4).
        4 => {
            let j = 1 + rng.below(layout.k - 1);
            let previous = signature[counts + j - 1];
            signature[counts + j] =
                previous.wrapping_sub(1 + u8::try_from(rng.below(3)).unwrap_or(0));
        }
        // A non-zero padding index after the last count (lines 13-15).
        5 => {
            let used = usize::from(signature[layout.len - 1]).min(layout.omega);
            if used < layout.omega {
                let position = h + used + rng.below(layout.omega - used);
                signature[position] = 1 + u8::try_from(rng.below(255)).unwrap_or(0);
            } else {
                signature[h] ^= 1;
            }
        }
        // An index overwritten by its predecessor (line 9; this also drops a
        // hint bit, so h changes: see `noncanonical_hint` for the encodings
        // that keep h).
        6 => {
            let first = usize::from(signature[counts]).min(layout.omega);
            if first >= 2 {
                let i = rng.below(first - 1);
                signature[h + i + 1] = signature[h + i];
            } else {
                let position = h + rng.below(layout.omega);
                signature[position] ^= 0x80;
            }
        }
        // Random hint area.
        _ => rng.fill(&mut signature[h..]),
    }
    if signature == original.as_slice() {
        signature[0] ^= 1;
    }
}

/// Re-encodes the hint part of a valid signature non-canonically while the
/// decoded hint vector h stays the same, so that c̃ still matches and only
/// FIPS 204 Algorithm 21, line 9 (`if y[Index − 1] ≥ y[Index] then return
/// ⊥`) rejects the result. `kind` 0 duplicates one index of a polynomial
/// (shifting the later indices and raising the cumulative counts by one);
/// kind 1 swaps two adjacent indices of a polynomial. Returns `false`, and
/// leaves the signature unchanged, when the signature has no room for the
/// chosen kind (no index to duplicate or ω already used; no polynomial with
/// two indices).
pub fn noncanonical_hint(
    signature: &mut [u8],
    omega: usize,
    k: usize,
    kind: u64,
    rng: &mut CaseRng,
) -> bool {
    let h = signature.len() - (omega + k);
    let counts = h + omega;
    let mut bounds = Vec::with_capacity(k);
    let mut previous = 0;
    for j in 0..k {
        let end = usize::from(signature[counts + j]);
        if end < previous || end > omega {
            return false;
        }
        bounds.push((previous, end));
        previous = end;
    }
    let total = previous;
    if kind % 2 == 0 {
        let candidates: Vec<usize> = (0..k).filter(|&j| bounds[j].1 > bounds[j].0).collect();
        if total >= omega || candidates.is_empty() {
            return false;
        }
        let j = candidates[rng.below(candidates.len())];
        let (start, end) = bounds[j];
        let i = start + rng.below(end - start);
        signature.copy_within(h + i + 1..h + total, h + i + 2);
        signature[h + i + 1] = signature[h + i];
        for count in &mut signature[counts + j..counts + k] {
            *count = count.saturating_add(1);
        }
    } else {
        let candidates: Vec<usize> = (0..k).filter(|&j| bounds[j].1 >= bounds[j].0 + 2).collect();
        if candidates.is_empty() {
            return false;
        }
        let j = candidates[rng.below(candidates.len())];
        let (start, end) = bounds[j];
        let i = start + rng.below(end - start - 1);
        signature.swap(h + i, h + i + 1);
    }
    true
}

/// The hint vector h as a set of (polynomial, index) pairs, decoded leniently
/// (without the checks of Algorithm 21); `None` if the counts are out of
/// range. For tests of [`noncanonical_hint`].
#[must_use]
pub fn hint_set(
    signature: &[u8],
    omega: usize,
    k: usize,
) -> Option<std::collections::BTreeSet<(usize, u8)>> {
    let h = signature.len() - (omega + k);
    let mut set = std::collections::BTreeSet::new();
    let mut start = 0;
    for j in 0..k {
        let end = usize::from(signature[h + omega + j]);
        if end < start || end > omega {
            return None;
        }
        for &index in &signature[h + start..h + end] {
            set.insert((j, index));
        }
        start = end;
    }
    Some(set)
}

macro_rules! mldsa_suite {
    (
        $(#[$attr:meta])*
        $run:ident,
        suite: $suite:literal,
        name: $name:literal,
        ours: $ours:ident,
        rustcrypto: $rc:ident,
        libcrux: $lc:ident,
        libcrux_sig: $lc_sig:ident,
        libcrux_vk: $lc_vk:ident,
        fips204: $fips:ident,
        aws_verify: $aws_v:ident,
        aws_sign: $aws_s:ident,
        layout: ($lambda:literal, $omega:literal, $k:literal) $(,)?
    ) => {
        $(#[$attr])*
        #[allow(deprecated, clippy::too_many_lines)]
        pub fn $run(report: &mut Report, cases: &Cases) {
            use aws_lc_rs::encoding::AsRawBytes as _;
            use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, UnparsedPublicKey};
            use fips204::$fips as f;
            use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
            use latticegate_mldsa::$ours as ours;
            use libcrux_ml_dsa::$lc as lc;
            use ml_dsa::Keypair as _;
            use ml_dsa::common::array::Array;

            type RcSk = ml_dsa::SigningKey<ml_dsa::$rc>;
            type RcVk = ml_dsa::VerifyingKey<ml_dsa::$rc>;
            type RcSig = ml_dsa::Signature<ml_dsa::$rc>;
            const SUITE: &str = $suite;
            const PS: &str = $name;
            const SIG_LEN: usize = ours::SIGNATURE_LEN;
            const PK_LEN: usize = ours::VERIFYING_KEY_LEN;
            let layout = Layout { lambda_bytes: $lambda / 4, omega: $omega, k: $k, len: SIG_LEN };

            let rc_verify = |pk: &[u8], message: &[u8], context: &[u8], signature: &[u8]| -> bool {
                let Ok(pk) = Array::try_from(pk) else { return false };
                let Ok(encoded) = Array::try_from(signature) else { return false };
                let vk = RcVk::decode(&pk);
                RcSig::decode(&encoded).is_some_and(|s| vk.verify_with_context(message, context, &s))
            };
            let lc_verify = |pk: &[u8; PK_LEN], message: &[u8], context: &[u8], signature: &[u8; SIG_LEN]| -> bool {
                lc::verify(&lc::$lc_vk::new(*pk), message, context, &lc::$lc_sig::new(*signature)).is_ok()
            };
            let f_verify = |pk: &[u8; PK_LEN], message: &[u8], context: &[u8], signature: &[u8; SIG_LEN]| -> bool {
                f::PublicKey::try_from_bytes(*pk).is_ok_and(|k| k.verify(message, signature, context))
            };
            let aws_verify = |pk: &[u8], message: &[u8], signature: &[u8]| -> bool {
                UnparsedPublicKey::new(&aws_lc_rs::signature::$aws_v, pk).verify(message, signature).is_ok()
            };
            let ours_verify = |pk: &[u8], message: &[u8], context: &[u8], signature: &[u8]| -> bool {
                ours::VerifyingKey::from_bytes(pk).is_ok_and(|k| k.verify(message, context, signature).is_ok())
            };

            for case in cases.indices() {
                let mut rng = CaseRng::new(SUITE, case);
                let at = |detail: &str| repro(SUITE, case, detail);

                // ---------------------------------------------------- KeyGen
                let xi: [u8; 32] = rng.edge_or_random(case);
                let key = ours::SigningKey::from_seed(&xi);
                let vk = key.verifying_key();
                let pk = vk.to_bytes();
                let sk: Vec<u8> = key.to_expanded_bytes().to_vec();
                let by_seed = || at(&format!("xi {}", hx(xi)));

                let rc_sk = RcSk::from_seed(&Array::from(xi));
                let rc_pk = rc_sk.verifying_key().encode();
                report.check(RUSTCRYPTO, op::KEYGEN_PK, PS, rc_pk.as_slice() == pk, by_seed);
                let rc_esk = rc_sk.expanded_key();
                report.check(RUSTCRYPTO, op::KEYGEN_SK, PS, rc_esk.to_expanded().as_slice() == sk.as_slice(), by_seed);

                let lc_kp = lc::generate_key_pair(xi);
                report.check(LIBCRUX, op::KEYGEN_PK, PS, lc_kp.verification_key.as_slice()[..] == pk[..], by_seed);
                report.check(LIBCRUX, op::KEYGEN_SK, PS, lc_kp.signing_key.as_slice()[..] == sk[..], by_seed);

                let (f_pk, f_sk) = f::KG::keygen_from_seed(&xi);
                report.check(FIPS204, op::KEYGEN_PK, PS, f_pk.clone().into_bytes() == pk, by_seed);
                report.check(FIPS204, op::KEYGEN_SK, PS, f_sk.clone().into_bytes()[..] == sk[..], by_seed);

                let aws_kp = PqdsaKeyPair::from_seed(&aws_lc_rs::signature::$aws_s, &xi);
                let aws_pk_ok = aws_kp.as_ref().is_ok_and(|kp| kp.public_key().as_ref() == pk);
                report.check(AWS_LC, op::KEYGEN_PK, PS, aws_pk_ok, by_seed);
                let aws_sk_ok = aws_kp
                    .as_ref()
                    .ok()
                    .and_then(|kp| kp.private_key().as_raw_bytes().ok())
                    .is_some_and(|raw| raw.as_ref() == sk.as_slice());
                report.check(AWS_LC, op::KEYGEN_SK, PS, aws_sk_ok, by_seed);

                // ------------------------------------------------- Signing
                let message = rng.message();
                let context = rng.context();
                let rnd: [u8; 32] = rng.array();
                let input = || {
                    at(&format!(
                        "xi {} msg {} ctx {} rnd {}",
                        hx(xi),
                        hx(&message),
                        hx(&context),
                        hx(rnd)
                    ))
                };

                let det_empty = key.sign_deterministic(&message, b"").unwrap_or([0; SIG_LEN]);
                let det_ctx = key.sign_deterministic(&message, &context).unwrap_or([0; SIG_LEN]);
                let hedged = key.sign(&mut FixedRandom::new(&rnd), &message, &context).unwrap_or([0; SIG_LEN]);

                for (operation, ctx, rnd_used, expected) in [
                    (op::SIGN_DET_EMPTY, &b""[..], [0u8; 32], &det_empty),
                    (op::SIGN_DET_CTX, &context[..], [0u8; 32], &det_ctx),
                    (op::SIGN_HEDGED, &context[..], rnd, &hedged),
                ] {
                    let rc_sig = if rnd_used == [0u8; 32] {
                        rc_esk.sign_deterministic(&message, ctx).map(|s| s.encode())
                    } else {
                        rc_esk.sign_randomized(&message, ctx, &mut Fixed010(rnd_used)).map(|s| s.encode())
                    };
                    report.check(RUSTCRYPTO, operation, PS, rc_sig.is_ok_and(|s| s.as_slice() == expected), input);
                    let lc_sig = lc::sign(&lc_kp.signing_key, &message, ctx, rnd_used);
                    report.check(LIBCRUX, operation, PS, lc_sig.is_ok_and(|s| s.as_slice() == expected), input);
                    let f_sig = f_sk.try_sign_with_seed(&rnd_used, &message, ctx);
                    report.check(FIPS204, operation, PS, f_sig.is_ok_and(|s| &s == expected), input);
                }

                let m_prime = rng.message();
                let internal = key.sign_internal(&m_prime, &rnd);
                let with_m_prime = || at(&format!("xi {} M' {} rnd {}", hx(xi), hx(&m_prime), hx(rnd)));
                let rc_internal = rc_esk.sign_internal(&[&m_prime], &Array::from(rnd)).encode();
                report.check(RUSTCRYPTO, op::SIGN_INTERNAL, PS, rc_internal.as_slice() == internal, with_m_prime);
                let lc_internal = lc::sign_internal(&lc_kp.signing_key, &m_prime, rnd);
                report.check(LIBCRUX, op::SIGN_INTERNAL, PS, lc_internal.is_ok_and(|s| *s.as_slice() == internal), with_m_prime);
                let f_internal = f_sk.sign_internal(&mut Fixed06(rnd), &m_prime, true);
                report.check(FIPS204, op::SIGN_INTERNAL, PS, f_internal.is_ok_and(|s| s == internal), with_m_prime);

                // ------------------------------- They verify our signatures
                for (ctx, signature) in [(&b""[..], &det_empty), (&context[..], &det_ctx), (&context[..], &hedged)] {
                    report.check(RUSTCRYPTO, op::VERIFY_OURS, PS, rc_verify(&pk, &message, ctx, signature), input);
                    report.check(LIBCRUX, op::VERIFY_OURS, PS, lc_verify(&pk, &message, ctx, signature), input);
                    report.check(FIPS204, op::VERIFY_OURS, PS, f_verify(&pk, &message, ctx, signature), input);
                    if ctx.is_empty() {
                        report.check(AWS_LC, op::VERIFY_OURS, PS, aws_verify(&pk, &message, signature), input);
                    }
                }

                // ---------------------- We verify signatures they produced
                let rnd2: [u8; 32] = rng.array();
                let theirs = |s: &[u8]| at(&format!("xi {} msg {} ctx {} their signature {}", hx(xi), hx(&message), hx(&context), hx(s)));
                if let Ok(s) = rc_esk.sign_randomized(&message, &context, &mut Fixed010(rnd2)) {
                    let s = s.encode();
                    report.check(RUSTCRYPTO, op::VERIFY_THEIRS, PS, ours_verify(&pk, &message, &context, &s), || theirs(&s));
                }
                if let Ok(s) = lc::sign(&lc_kp.signing_key, &message, &context, rnd2) {
                    report.check(LIBCRUX, op::VERIFY_THEIRS, PS, ours_verify(&pk, &message, &context, s.as_slice()), || theirs(s.as_slice()));
                }
                if let Ok(s) = f_sk.try_sign_with_seed(&rnd2, &message, &context) {
                    report.check(FIPS204, op::VERIFY_THEIRS, PS, ours_verify(&pk, &message, &context, &s), || theirs(&s));
                }
                if let Ok(kp) = &aws_kp {
                    let mut s = vec![0u8; SIG_LEN];
                    let signed = kp.sign(&message, &mut s).is_ok();
                    report.check(AWS_LC, op::VERIFY_THEIRS, PS, signed && ours_verify(&pk, &message, b"", &s), || {
                        repro_bytes_only(SUITE, case, &format!("xi {} msg {} AWS-LC signature (empty context) {}", hx(xi), hx(&message), hx(&s)))
                    });
                }

                // -------------------------------------- Mutated signatures
                for j in 0..3u64 {
                    let mut bad = det_empty;
                    mutate_signature(&mut bad, layout, case * 3 + j, &mut rng);
                    let ours_ok = ours_verify(&pk, &message, b"", &bad);
                    let describe = || at(&format!("xi {} msg {} mutated signature (empty context) {}: latticegate {}", hx(xi), hx(&message), hx(bad), if ours_ok { "accepts" } else { "rejects" }));
                    let row = if is_hint_class(case * 3 + j) { op::VERDICT_SIG_HINT } else { op::VERDICT_SIG };
                    report.check(HARNESS_SPEC, op::MUTATED_REJECTED, PS, !ours_ok, describe);
                    report.check(RUSTCRYPTO, row, PS, rc_verify(&pk, &message, b"", &bad) == ours_ok, describe);
                    report.check(LIBCRUX, row, PS, lc_verify(&pk, &message, b"", &bad) == ours_ok, describe);
                    report.check(FIPS204, row, PS, f_verify(&pk, &message, b"", &bad) == ours_ok, describe);
                    report.check(AWS_LC, row, PS, aws_verify(&pk, &message, &bad) == ours_ok, describe);
                }

                // ---------------- Non-canonical hint encodings with the same h
                // Only Algorithm 21, line 9 rejects these: c̃ still matches.
                for kind in 0..2u64 {
                    let mut bad = det_empty;
                    if !noncanonical_hint(&mut bad, $omega, $k, kind, &mut rng) {
                        continue;
                    }
                    let ours_ok = ours_verify(&pk, &message, b"", &bad);
                    let what = if kind == 0 { "duplicated" } else { "swapped" };
                    let describe = || at(&format!("xi {} msg {} signature with a {what} hint index (same h) {}: latticegate {}", hx(xi), hx(&message), hx(bad), if ours_ok { "accepts" } else { "rejects" }));
                    report.check(HARNESS_SPEC, op::VERDICT_SIG_NONCANONICAL, PS, !ours_ok, describe);
                    report.check(RUSTCRYPTO, op::VERDICT_SIG_NONCANONICAL, PS, rc_verify(&pk, &message, b"", &bad) == ours_ok, describe);
                    report.check(LIBCRUX, op::VERDICT_SIG_NONCANONICAL, PS, lc_verify(&pk, &message, b"", &bad) == ours_ok, describe);
                    report.check(FIPS204, op::VERDICT_SIG_NONCANONICAL, PS, f_verify(&pk, &message, b"", &bad) == ours_ok, describe);
                    report.check(AWS_LC, op::VERDICT_SIG_NONCANONICAL, PS, aws_verify(&pk, &message, &bad) == ours_ok, describe);
                }

                // -------------------------------------- Mutated public key
                let mut bad_pk = pk;
                let bit = rng.below(PK_LEN * 8);
                bad_pk[bit / 8] ^= 1 << (bit % 8);
                let ours_ok = ours_verify(&bad_pk, &message, b"", &det_empty);
                let describe = || at(&format!("xi {} msg {} mutated public key {}: latticegate {}", hx(xi), hx(&message), hx(bad_pk), if ours_ok { "accepts" } else { "rejects" }));
                report.check(HARNESS_SPEC, op::MUTATED_REJECTED, PS, !ours_ok, describe);
                report.check(RUSTCRYPTO, op::VERDICT_PK, PS, rc_verify(&bad_pk, &message, b"", &det_empty) == ours_ok, describe);
                report.check(LIBCRUX, op::VERDICT_PK, PS, lc_verify(&bad_pk, &message, b"", &det_empty) == ours_ok, describe);
                report.check(FIPS204, op::VERDICT_PK, PS, f_verify(&bad_pk, &message, b"", &det_empty) == ours_ok, describe);
                report.check(AWS_LC, op::VERDICT_PK, PS, aws_verify(&bad_pk, &message, &det_empty) == ours_ok, describe);

                // ------------------------------------------------ HashML-DSA
                // The OID and the digest come from the harness's own table
                // (`harness_prehash`), never from latticegate, so that a wrong
                // OID or digest length in latticegate cannot be signed the
                // same way on both sides. Every function is compared with
                // every set (and SHAKE128, libcrux's only one, with all three)
                // through latticegate's `hazmat` `*_prehashed_unchecked`:
                // its default API refuses a function weaker than the set
                // (FIPS 204, Section 5.4), which the oracles accept.
                let prehash = PreHash::ALL[usize::try_from(case % 12).unwrap_or(0)];
                match harness_prehash(prehash, &message) {
                    Some((oid, digest)) => {
                        let ph_input = || at(&format!("xi {} {prehash:?} msg {} digest {} ctx {} rnd {}", hx(xi), hx(&message), hx(&digest), hx(&context), hx(rnd)));
                        report.check(HARNESS_SPEC, op::PREHASH_TABLE, PS, prehash.oid_der() == oid && prehash.digest_len() == digest.len(), || {
                            format!("latticegate {prehash:?}: OID {} digest length {}; harness: OID {} digest length {}", hx(prehash.oid_der()), prehash.digest_len(), hx(oid), digest.len())
                        });
                        let ours_ph = key.sign_prehashed_unchecked(&mut FixedRandom::new(&rnd), prehash, &digest, &context).unwrap_or([0; SIG_LEN]);
                        let f_ph = f_sk.try_hash_sign_with_seed(&rnd, &digest, &context, &oid);
                        report.check(FIPS204, op::PREHASH_SIGN, PS, f_ph.as_ref().is_ok_and(|s| *s == ours_ph), ph_input);
                        report.check(FIPS204, op::PREHASH_VERIFY, PS, f_pk.hash_verify(&digest, &ours_ph, &context, &oid), ph_input);
                        if let Ok(s) = &f_ph {
                            report.check(FIPS204, op::PREHASH_VERIFY, PS, vk.verify_prehashed_unchecked(prehash, &digest, &context, s).is_ok(), ph_input);
                        }
                    }
                    None => report.check(HARNESS_SPEC, op::PREHASH_TABLE, PS, false, || {
                        at(&format!("latticegate has a pre-hash function this harness does not know: {prehash:?}"))
                    }),
                }
                let shake_digest = shake128_32(&message);
                let ours_shake = key
                    .sign_prehashed_unchecked(&mut FixedRandom::new(&rnd), PreHash::Shake128, &shake_digest, &context)
                    .unwrap_or([0; SIG_LEN]);
                let lc_shake = lc::sign_pre_hashed_shake128(&lc_kp.signing_key, &message, &context, rnd);
                report.check(LIBCRUX, op::PREHASH_SIGN, PS, lc_shake.as_ref().is_ok_and(|s| *s.as_slice() == ours_shake), input);
                report.check(
                    LIBCRUX,
                    op::PREHASH_VERIFY,
                    PS,
                    lc::verify_pre_hashed_shake128(&lc::$lc_vk::new(pk), &message, &context, &lc::$lc_sig::new(ours_shake)).is_ok(),
                    input,
                );
                if let Ok(s) = &lc_shake {
                    report.check(LIBCRUX, op::PREHASH_VERIFY, PS, vk.verify_prehashed_unchecked(PreHash::Shake128, &shake_digest, &context, s.as_slice()).is_ok(), input);
                }

                // -------------------------- Contexts longer than 255 bytes
                // FIPS 204, Algorithms 2-5, line 1: |ctx| > 255 is an error.
                // The second check targets a verifier that truncates |ctx| to
                // one byte: for a context of L bytes it would build
                // M' = 0 ‖ (L mod 256) ‖ ctx ‖ M, which is also the M' of the
                // pure signature of ctx[w..] ‖ M under the context ctx[..w],
                // w = L mod 256. Such a signature (made by fips204) must not
                // verify for (M, ctx).
                let long_len = 256 + rng.below(300);
                let long_ctx = rng.bytes(long_len);
                let wrap = long_len % 256;
                let long_input = || at(&format!("xi {} msg {} context of {long_len} bytes {}", hx(xi), hx(&message), hx(&long_ctx)));
                let ours_refuses = key.sign_deterministic(&message, &long_ctx).is_err();
                report.check(HARNESS_SPEC, op::LONG_CONTEXT, PS, ours_refuses, || format!("latticegate signs; {}", long_input()));
                report.check(RUSTCRYPTO, op::LONG_CONTEXT, PS, rc_esk.sign_deterministic(&message, &long_ctx).is_err() == ours_refuses, long_input);
                report.check(LIBCRUX, op::LONG_CONTEXT, PS, lc::sign(&lc_kp.signing_key, &message, &long_ctx, [0; 32]).is_err() == ours_refuses, long_input);
                report.check(FIPS204, op::LONG_CONTEXT, PS, f_sk.try_sign_with_seed(&[0; 32], &message, &long_ctx).is_err() == ours_refuses, long_input);
                let ours_ph_refuses = key.sign_prehashed_unchecked(&mut FixedRandom::new(&rnd), PreHash::Shake128, &shake_digest, &long_ctx).is_err();
                report.check(HARNESS_SPEC, op::LONG_CONTEXT, PS, ours_ph_refuses, || format!("latticegate signs (HashML-DSA); {}", long_input()));
                report.check(FIPS204, op::LONG_CONTEXT, PS, f_sk.try_hash_sign_with_seed(&rnd, &shake_digest, &long_ctx, &PreHash::Shake128.oid_der()).is_err() == ours_ph_refuses, long_input);
                report.check(LIBCRUX, op::LONG_CONTEXT, PS, lc::sign_pre_hashed_shake128(&lc_kp.signing_key, &message, &long_ctx, rnd).is_err() == ours_ph_refuses, long_input);
                report.check(HARNESS_SPEC, op::LONG_CONTEXT, PS, vk.mu_hasher(&long_ctx).is_err(), || format!("latticegate computes mu; {}", long_input()));
                let mut spliced = long_ctx[wrap..].to_vec();
                spliced.extend_from_slice(&message);
                match f_sk.try_sign_with_seed(&rnd, &spliced, &long_ctx[..wrap]) {
                    Ok(trap) => {
                        let ours_ok = ours_verify(&pk, &message, &long_ctx, &trap);
                        let describe = || format!("signature {} of ctx[{wrap}..] || msg under ctx[..{wrap}]: latticegate {}; {}", hx(trap), if ours_ok { "accepts" } else { "rejects" }, long_input());
                        report.check(HARNESS_SPEC, op::LONG_CONTEXT, PS, !ours_ok, describe);
                        report.check(RUSTCRYPTO, op::LONG_CONTEXT, PS, rc_verify(&pk, &message, &long_ctx, &trap) == ours_ok, describe);
                        report.check(LIBCRUX, op::LONG_CONTEXT, PS, lc_verify(&pk, &message, &long_ctx, &trap) == ours_ok, describe);
                        report.check(FIPS204, op::LONG_CONTEXT, PS, f_verify(&pk, &message, &long_ctx, &trap) == ours_ok, describe);
                    }
                    Err(_) => report.check(FIPS204, op::LONG_CONTEXT, PS, false, || format!("fips204 could not sign ctx[{wrap}..] || msg under ctx[..{wrap}]; {}", long_input())),
                }

                // ----------------------------------------------- External μ
                let mu = match vk.mu_hasher(&context) {
                    Ok(mut hasher) => {
                        hasher.update(&message);
                        hasher.finalize()
                    }
                    Err(_) => [0; 64],
                };
                let ours_mu = key.sign_mu_internal(&mu, &rnd);
                let mu_input = || at(&format!("xi {} mu {} rnd {}", hx(xi), hx(mu), hx(rnd)));
                report.check(HARNESS_SPEC, op::MU_SIGN, PS, ours_mu == hedged, || {
                    format!("sign_mu_internal(mu(msg, ctx), rnd) differs from sign(msg, ctx) with the same rnd; {}", mu_input())
                });
                let rc_mu = rc_esk.sign_mu_randomized(&Array::from(mu), &mut Fixed010(rnd)).map(|s| s.encode());
                report.check(RUSTCRYPTO, op::MU_SIGN, PS, rc_mu.is_ok_and(|s| s.as_slice() == ours_mu), mu_input);
                let rc_mu_ok = Array::try_from(&ours_mu[..])
                    .ok()
                    .and_then(|e| RcSig::decode(&e))
                    .is_some_and(|s| rc_sk.verifying_key().verify_mu(&Array::from(mu), &s));
                report.check(RUSTCRYPTO, op::MU_VERIFY, PS, rc_mu_ok, mu_input);
                let f_mu = f_sk.sign_mu(&mut Fixed06(rnd), &mu, true);
                report.check(FIPS204, op::MU_SIGN, PS, f_mu.is_ok_and(|s| s == ours_mu), mu_input);
                report.check(FIPS204, op::MU_VERIFY, PS, f_pk.verify_mu(&mu, &ours_mu), mu_input);
            }

            report.unsupported(AWS_LC, op::SIGN_DET_EMPTY, PS, "aws-lc-rs signs only hedged, with its own randomness; rnd cannot be injected");
            report.unsupported(AWS_LC, op::SIGN_DET_CTX, PS, "aws-lc-rs signs only hedged, with its own randomness, and takes no context string");
            report.unsupported(AWS_LC, op::SIGN_HEDGED, PS, "aws-lc-rs takes no injected rnd");
            report.unsupported(AWS_LC, op::SIGN_INTERNAL, PS, "aws-lc-rs exposes no internal (M') interface");
            report.unsupported(AWS_LC, op::LONG_CONTEXT, PS, "aws-lc-rs takes no context string");
            report.unsupported(AWS_LC, op::PREHASH_SIGN, PS, "aws-lc-rs exposes no HashML-DSA");
            report.unsupported(AWS_LC, op::PREHASH_VERIFY, PS, "aws-lc-rs exposes no HashML-DSA");
            report.unsupported(AWS_LC, op::MU_SIGN, PS, "aws-lc-rs exposes no external-mu interface");
            report.unsupported(AWS_LC, op::MU_VERIFY, PS, "aws-lc-rs exposes no external-mu interface");
            report.unsupported(RUSTCRYPTO, op::PREHASH_SIGN, PS, "RustCrypto ml-dsa 0.1.3 has no HashML-DSA");
            report.unsupported(RUSTCRYPTO, op::PREHASH_VERIFY, PS, "RustCrypto ml-dsa 0.1.3 has no HashML-DSA");
            report.unsupported(LIBCRUX, op::MU_SIGN, PS, "libcrux-ml-dsa 0.0.12 has no external-mu interface");
            report.unsupported(LIBCRUX, op::MU_VERIFY, PS, "libcrux-ml-dsa 0.0.12 has no external-mu interface");
            report.note(LIBCRUX, op::PREHASH_SIGN, PS, "libcrux offers HashML-DSA with SHAKE128 only (it computes PH(M) and builds the OID itself); fips204 covers all 12 pre-hash functions with the OID and digest from the harness's own table");
        }
    };
}

mldsa_suite! {
    /// ML-DSA-44 against every Rust-callable oracle.
    run_mldsa44,
    suite: "mldsa44",
    name: "ML-DSA-44",
    ours: mldsa44,
    rustcrypto: MlDsa44,
    libcrux: ml_dsa_44,
    libcrux_sig: MLDSA44Signature,
    libcrux_vk: MLDSA44VerificationKey,
    fips204: ml_dsa_44,
    aws_verify: ML_DSA_44,
    aws_sign: ML_DSA_44_SIGNING,
    layout: (128, 80, 4),
}

mldsa_suite! {
    /// ML-DSA-65 against every Rust-callable oracle.
    run_mldsa65,
    suite: "mldsa65",
    name: "ML-DSA-65",
    ours: mldsa65,
    rustcrypto: MlDsa65,
    libcrux: ml_dsa_65,
    libcrux_sig: MLDSA65Signature,
    libcrux_vk: MLDSA65VerificationKey,
    fips204: ml_dsa_65,
    aws_verify: ML_DSA_65,
    aws_sign: ML_DSA_65_SIGNING,
    layout: (192, 55, 6),
}

mldsa_suite! {
    /// ML-DSA-87 against every Rust-callable oracle.
    run_mldsa87,
    suite: "mldsa87",
    name: "ML-DSA-87",
    ours: mldsa87,
    rustcrypto: MlDsa87,
    libcrux: ml_dsa_87,
    libcrux_sig: MLDSA87Signature,
    libcrux_vk: MLDSA87VerificationKey,
    fips204: ml_dsa_87,
    aws_verify: ML_DSA_87,
    aws_sign: ML_DSA_87_SIGNING,
    layout: (256, 75, 8),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutations_always_change_the_signature() {
        let layout = Layout {
            lambda_bytes: 32,
            omega: 80,
            k: 4,
            len: 2420,
        };
        let mut rng = CaseRng::new("mutation-test", 0);
        for class in 0..800 {
            let original: Vec<u8> = rng.bytes(2420);
            let mut mutated = original.clone();
            mutate_signature(&mut mutated, layout, class, &mut rng);
            assert_ne!(mutated, original, "class {class}");
        }
    }

    /// Both kinds of non-canonical re-encoding keep the decoded hint vector
    /// and break exactly the strictly-increasing rule of Algorithm 21, line 9
    /// (so that a verifier without that check would accept them).
    #[test]
    fn noncanonical_hints_keep_h_and_break_only_the_ordering_rule() {
        use latticegate_mldsa::mldsa44;
        let (omega, k) = (80, 4);
        let mut applied = [0u32; 2];
        for seed in 0u8..40 {
            let key = mldsa44::SigningKey::from_seed(&[seed; 32]);
            let signature = key.sign_deterministic(&[seed], b"").expect("sign");
            let original = hint_set(&signature, omega, k).expect("valid signature");
            for kind in 0..2u64 {
                let mut mutated = signature;
                let mut rng = CaseRng::new("noncanonical-test", u64::from(seed) * 2 + kind);
                if !noncanonical_hint(&mut mutated, omega, k, kind, &mut rng) {
                    assert_eq!(mutated, signature);
                    continue;
                }
                applied[usize::try_from(kind).expect("kind")] += 1;
                assert_ne!(mutated, signature, "seed {seed} kind {kind}");
                assert_eq!(
                    hint_set(&mutated, omega, k).as_ref(),
                    Some(&original),
                    "seed {seed} kind {kind}"
                );
                // Unused index slots stay zero (lines 13-15 still pass).
                let h = mutated.len() - (omega + k);
                let total = usize::from(mutated[mutated.len() - 1]);
                assert!(mutated[h + total..h + omega].iter().all(|&b| b == 0));
                assert!(key.verifying_key().verify(&[seed], b"", &mutated).is_err());
            }
        }
        assert!(applied.iter().all(|&n| n > 30), "{applied:?}");
    }

    /// The harness's pre-hash OIDs equal a third, independent spelling of
    /// them: the constants of the `fips204` crate.
    #[test]
    fn harness_prehash_oids_match_fips204() {
        use fips204::pre_hash as p;
        let theirs = [
            (PreHash::Sha2_224, p::SHA2_224, 28),
            (PreHash::Sha2_256, p::SHA2_256, 32),
            (PreHash::Sha2_384, p::SHA2_384, 48),
            (PreHash::Sha2_512, p::SHA2_512, 64),
            (PreHash::Sha2_512_224, p::SHA2_512_224, 28),
            (PreHash::Sha2_512_256, p::SHA2_512_256, 32),
            (PreHash::Sha3_224, p::SHA3_224, 28),
            (PreHash::Sha3_256, p::SHA3_256, 32),
            (PreHash::Sha3_384, p::SHA3_384, 48),
            (PreHash::Sha3_512, p::SHA3_512, 64),
            (PreHash::Shake128, p::SHAKE_128, 32),
            (PreHash::Shake256, p::SHAKE_256, 64),
        ];
        assert_eq!(theirs.len(), PreHash::ALL.len());
        for (prehash, oid, len) in theirs {
            let (ours, digest) = harness_prehash(prehash, b"abc").expect("known");
            assert_eq!(ours[..], oid[..], "{prehash:?}");
            assert_eq!(digest.len(), len, "{prehash:?}");
        }
        // FIPS 180-4 / FIPS 202 example values for "abc", to show the table
        // maps each name to the right function.
        let (_, sha224) = harness_prehash(PreHash::Sha2_224, b"abc").expect("known");
        assert_eq!(
            hex::encode(sha224),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        let (_, sha3_256) = harness_prehash(PreHash::Sha3_256, b"abc").expect("known");
        assert_eq!(
            hex::encode(sha3_256),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn fixed_random_hands_out_its_bytes_once() {
        let mut source = FixedRandom::new(&[1, 2, 3]);
        let mut out = [0u8; 2];
        assert!(source.fill(&mut out).is_ok());
        assert_eq!(out, [1, 2]);
        assert!(source.fill(&mut out).is_err());
    }
}
