//! Differential test of latticegate-mldsa against two other ML-DSA
//! implementations: `fips204` 0.5.0 (integritychain) and `libcrux-ml-dsa`
//! 0.0.12 (Cryspen, formally verified portable code).
//!
//! For every parameter set, ITERATIONS deterministic pseudo-random cases are
//! generated with SplitMix64. Each case compares, byte for byte:
//!   * KeyGen_internal(ξ): pk and expanded sk, against both oracles;
//!   * hedged ML-DSA.Sign with random rnd, message and context;
//!   * deterministic ML-DSA.Sign (rnd = 0^32);
//!   * HashML-DSA.Sign over every PreHash (rotating), against fips204,
//!     and HashML-DSA-SHAKE128 against libcrux, through the hazmat
//!     `*_unchecked` variants, which accept every pairing; the default
//!     API must give the same bytes for an adequate pairing and refuse the
//!     others;
//!   * Sign_internal on a raw M′ and external μ, against both oracles;
//!   * verification outcomes of the valid signature and of mutated
//!     signatures (bit flips, hint-area garbage, z-area garbage, c̃ flips)
//!     across all three implementations.
//! Any divergence panics with the exact input (seed, message, context, rnd).
//!
//! The number of cases per parameter set is ITERATIONS, or the value of the
//! environment variable MLDSA_XCHECK_ITERATIONS (for longer scheduled runs).
//! Written during the independent specification review (finding SPEC-2) and
//! kept here so that it can run in CI.

#![allow(clippy::all, deprecated)]

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use latticegate_mldsa::{Error, PreHash, RandomError, SecureRandom};

const ITERATIONS: usize = 3000;

fn iterations() -> usize {
    std::env::var("MLDSA_XCHECK_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(ITERATIONS)
}

struct SplitMix(u64);
impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next() as u8;
        }
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.fill(&mut a);
        a
    }
    fn vec(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }
    /// Message lengths, biased towards boundaries.
    fn message(&mut self) -> Vec<u8> {
        let len = match self.below(8) {
            0 => 0,
            1 => 1,
            2 => 135 + self.below(3), // around the SHAKE256 rate after the 66-byte prefix
            3 => 4096 + self.below(64),
            _ => self.below(300),
        };
        let mut m = self.vec(len);
        match self.below(6) {
            0 => m.fill(0),
            1 => m.fill(0xff),
            _ => {}
        }
        m
    }
    /// Context lengths 0, 1, 254, 255 and random.
    fn context(&mut self) -> Vec<u8> {
        let len = match self.below(6) {
            0 => 0,
            1 => 1,
            2 => 254,
            3 => 255,
            _ => self.below(256),
        };
        let mut c = self.vec(len);
        if self.below(5) == 0 {
            c.fill(0xff);
        }
        c
    }
    fn rnd(&mut self) -> [u8; 32] {
        match self.below(8) {
            0 => [0; 32],
            1 => [0xff; 32],
            _ => self.array(),
        }
    }
}

/// latticegate random source returning fixed bytes, then failing.
struct Fixed(Vec<u8>, usize);
impl SecureRandom for Fixed {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let end = self.1 + out.len();
        if end > self.0.len() {
            return Err(RandomError);
        }
        out.copy_from_slice(&self.0[self.1..end]);
        self.1 = end;
        Ok(())
    }
}

/// rand_core 0.6 source for the fips204 ACVP hooks.
struct R6([u8; 32]);
impl rand_core::RngCore for R6 {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0)
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        out.copy_from_slice(&self.0);
        Ok(())
    }
}
impl rand_core::CryptoRng for R6 {}

fn digest_for(prehash: PreHash, rng: &mut SplitMix) -> Vec<u8> {
    // The digest content is arbitrary bytes of the right length: HashML-DSA
    // signs PH(M) as given (FIPS 204, Algorithm 4, line 23).
    rng.vec(prehash.digest_len())
}

#[derive(Default, Debug)]
struct Stats {
    cases: usize,
    keygen: usize,
    sign_hedged: usize,
    sign_det: usize,
    sign_prehash: usize,
    sign_prehash_libcrux: usize,
    sign_internal: usize,
    sign_mu: usize,
    verify_valid: usize,
    verify_mutated: usize,
    mutated_accepted: usize,
    libcrux_sign_errors: usize,
    ctx255: usize,
    ctx0: usize,
    msg0: usize,
}

macro_rules! xcheck {
    ($test:ident, $lg:ident, $fips:ident, $lc:ident, $sk:ident, $vk:ident, $sigty:ident, $seed:expr) => {
        #[test]
        fn $test() {
            use latticegate_mldsa::$lg::{LAMBDA, SIGNATURE_LEN, SigningKey, VerifyingKey};
            use libcrux_ml_dsa::$lc as lc;
            let mut rng = SplitMix($seed);
            let mut st = Stats::default();
            let iterations = iterations();
            for iter in 0..iterations {
                let xi: [u8; 32] = match iter {
                    0 => [0; 32],
                    1 => [0xff; 32],
                    _ => rng.array(),
                };
                let id = format!("{} iter {iter} xi {}", stringify!($lg), hex::encode(xi));

                // ---- KeyGen ----
                let key = SigningKey::from_seed(&xi);
                let vk = key.verifying_key();
                let pk = vk.to_bytes();
                let sk = key.to_expanded_bytes();
                let (fpk, fsk) = fips204::$fips::KG::keygen_from_seed(&xi);
                let fpk_bytes = fpk.clone().into_bytes();
                let fsk_bytes = fsk.clone().into_bytes();
                assert_eq!(hex::encode(pk), hex::encode(fpk_bytes), "{id}: pk vs fips204");
                assert_eq!(hex::encode(&sk[..]), hex::encode(fsk_bytes), "{id}: sk vs fips204");
                let kp = lc::generate_key_pair(xi);
                assert_eq!(&pk[..], kp.verification_key.as_slice(), "{id}: pk vs libcrux");
                assert_eq!(&sk[..], kp.signing_key.as_slice(), "{id}: sk vs libcrux");
                // Expanded import gives the same key.
                let imported = SigningKey::from_expanded_bytes(&sk[..]).expect("import");
                assert_eq!(imported.verifying_key(), vk, "{id}: expanded import");
                st.keygen += 1;

                // ---- hedged ML-DSA.Sign ----
                let msg = rng.message();
                let ctx = rng.context();
                let rnd = rng.rnd();
                st.ctx255 += usize::from(ctx.len() == 255);
                st.ctx0 += usize::from(ctx.is_empty());
                st.msg0 += usize::from(msg.is_empty());
                let cid = format!(
                    "{id} msg {} ctx {} rnd {}",
                    hex::encode(&msg),
                    hex::encode(&ctx),
                    hex::encode(rnd)
                );
                let sig = key
                    .sign(&mut Fixed(rnd.to_vec(), 0), &msg, &ctx)
                    .expect("sign");
                let fsig = fsk.try_sign_with_seed(&rnd, &msg, &ctx).expect("fips204 sign");
                assert_eq!(hex::encode(sig), hex::encode(fsig), "{cid}: hedged sig vs fips204");
                match lc::sign(&kp.signing_key, &msg, &ctx, rnd) {
                    Ok(lsig) => assert_eq!(&sig[..], lsig.as_slice(), "{cid}: hedged sig vs libcrux"),
                    Err(_) => st.libcrux_sign_errors += 1,
                }
                // imported key signs identically
                assert_eq!(
                    imported.sign(&mut Fixed(rnd.to_vec(), 0), &msg, &ctx).unwrap(),
                    sig,
                    "{cid}: imported key"
                );
                st.sign_hedged += 1;

                // ---- deterministic ----
                let dsig = key.sign_deterministic(&msg, &ctx).expect("det");
                let fdsig = fsk.try_sign_with_seed(&[0u8; 32], &msg, &ctx).unwrap();
                assert_eq!(hex::encode(dsig), hex::encode(fdsig), "{cid}: det sig vs fips204");
                st.sign_det += 1;

                // ---- verification of valid signatures, three ways ----
                assert!(vk.verify(&msg, &ctx, &sig).is_ok(), "{cid}");
                assert!(fpk.verify(&msg, &fsig, &ctx), "{cid}");
                let lvk = lc::$vk::new(pk);
                let lsig_obj = lc::$sigty::new(sig);
                assert!(lc::verify(&lvk, &msg, &ctx, &lsig_obj).is_ok(), "{cid}");
                st.verify_valid += 1;

                // ---- mutated signatures: outcome must agree ----
                let omega_k_start = SIGNATURE_LEN - (latticegate_hint_len(SIGNATURE_LEN));
                for m in 0..6 {
                    let mut bad = sig;
                    match m {
                        0 => {
                            let p = rng.below(SIGNATURE_LEN);
                            bad[p] ^= 1 << rng.below(8);
                        }
                        1 => {
                            // c̃ flip
                            let p = rng.below(32);
                            bad[p] ^= 0x80;
                        }
                        2 => {
                            // random hint area
                            let mut h = vec![0u8; SIGNATURE_LEN - omega_k_start];
                            rng.fill(&mut h);
                            bad[omega_k_start..].copy_from_slice(&h);
                        }
                        3 => {
                            // hint area all zero (valid empty hint)
                            bad[omega_k_start..].fill(0);
                        }
                        4 => {
                            // one z byte set to 0xff / 0x00
                            let p = rng.below(omega_k_start - 64) + 64;
                            bad[p] = if rng.below(2) == 0 { 0 } else { 0xff };
                        }
                        _ => {
                            // swap two hint index bytes
                            let a = omega_k_start + rng.below(4);
                            let b = a + 1;
                            bad.swap(a, b);
                        }
                    }
                    let a = vk.verify(&msg, &ctx, &bad).is_ok();
                    let b = fpk.verify(&msg, &bad, &ctx);
                    let c = lc::verify(&lvk, &msg, &ctx, &lc::$sigty::new(bad)).is_ok();
                    assert!(
                        a == b && b == c,
                        "{cid}: mutation {m} verify disagreement: latticegate {a} fips204 {b} libcrux {c}; sig {}",
                        hex::encode(bad)
                    );
                    st.mutated_accepted += usize::from(a && bad != sig);
                    st.verify_mutated += 1;
                }

                // ---- HashML-DSA over a rotating pre-hash ----
                // Every function with every set, through the hazmat variants
                // without the strength check; the default API gives the
                // same bytes where the function is adequate for the set and
                // refuses the others (FIPS 204, Section 5.4).
                let prehash = PreHash::ALL[iter % PreHash::ALL.len()];
                let digest = digest_for(prehash, &mut rng);
                let psig = key
                    .sign_prehashed_unchecked(&mut Fixed(rnd.to_vec(), 0), prehash, &digest, &ctx)
                    .expect("prehash sign");
                let checked = key.sign_prehashed(&mut Fixed(rnd.to_vec(), 0), prehash, &digest, &ctx);
                if prehash.is_adequate_for(LAMBDA) {
                    assert_eq!(checked, Ok(psig), "{cid}: default HashML-DSA {prehash:?}");
                } else {
                    assert_eq!(checked, Err(Error::PreHashTooWeak), "{cid}: default HashML-DSA {prehash:?}");
                }
                let fpsig = fsk
                    .try_hash_sign_with_seed(&rnd, &digest, &ctx, &prehash.oid_der())
                    .expect("fips204 hash sign");
                assert_eq!(
                    hex::encode(psig),
                    hex::encode(fpsig),
                    "{cid}: HashML-DSA {prehash:?} digest {}",
                    hex::encode(&digest)
                );
                assert!(fpk.hash_verify(&digest, &psig, &ctx, &prehash.oid_der()));
                assert!(vk.verify_prehashed_unchecked(prehash, &digest, &ctx, &fpsig).is_ok());
                st.sign_prehash += 1;
                // libcrux: SHAKE128 pre-hash computes PH(M) itself.
                if iter % 4 == 0 {
                    let mut d = [0u8; 32];
                    shake128(&msg, &mut d);
                    let s1 = key
                        .sign_prehashed_unchecked(&mut Fixed(rnd.to_vec(), 0), PreHash::Shake128, &d, &ctx)
                        .unwrap();
                    match lc::sign_pre_hashed_shake128(&kp.signing_key, &msg, &ctx, rnd) {
                        Ok(s2) => assert_eq!(&s1[..], s2.as_slice(), "{cid}: HashML-DSA-SHAKE128 vs libcrux"),
                        Err(_) => st.libcrux_sign_errors += 1,
                    }
                    assert!(lc::verify_pre_hashed_shake128(&lvk, &msg, &ctx, &lc::$sigty::new(s1)).is_ok());
                    st.sign_prehash_libcrux += 1;
                }

                // ---- Sign_internal on raw M′, and external μ ----
                let m_prime = rng.message();
                let isig = key.sign_internal(&m_prime, &rnd);
                let fisig = fsk.sign_internal(&mut R6(rnd), &m_prime, true).unwrap();
                assert_eq!(hex::encode(isig), hex::encode(fisig), "{cid}: internal M' {}", hex::encode(&m_prime));
                match lc::sign_internal(&kp.signing_key, &m_prime, rnd) {
                    Ok(s) => assert_eq!(&isig[..], s.as_slice(), "{cid}: internal vs libcrux"),
                    Err(_) => st.libcrux_sign_errors += 1,
                }
                assert!(lc::verify_internal(&lvk, &m_prime, &lc::$sigty::new(isig)).is_ok());
                assert!(vk.verify_internal(&m_prime, &isig).is_ok());
                st.sign_internal += 1;

                let mu: [u8; 64] = match iter % 5 {
                    0 => [0; 64],
                    1 => [0xff; 64],
                    _ => rng.array(),
                };
                let musig = key.sign_mu_internal(&mu, &rnd);
                let fmusig = fsk.sign_mu(&mut R6(rnd), &mu, true).unwrap();
                assert_eq!(hex::encode(musig), hex::encode(fmusig), "{cid}: mu {}", hex::encode(mu));
                assert_eq!(
                    key.sign_mu(&mut Fixed(rnd.to_vec(), 0), &mu).unwrap(),
                    musig,
                    "{cid}: public sign_mu"
                );
                assert!(vk.verify_mu(&mu, &musig).is_ok());
                assert!(fpk.verify_mu(&mu, &musig));
                st.sign_mu += 1;

                // Cross-key: a signature never verifies under an unrelated key.
                let other = VerifyingKey::from_bytes(&rng.vec(pk.len())).unwrap();
                assert!(other.verify(&msg, &ctx, &sig).is_err());

                st.cases += 1;
            }
            println!("{}: {st:?}", stringify!($lg));
            assert_eq!(st.cases, iterations);
            assert_eq!(st.mutated_accepted, 0, "a mutated signature verified");
        }
    };
}

fn shake128(input: &[u8], out: &mut [u8]) {
    use latticegate_keccak_shim::shake128_digest;
    shake128_digest(input, out);
}

/// ω + k for a signature length.
fn latticegate_hint_len(sig_len: usize) -> usize {
    match sig_len {
        2420 => 80 + 4,
        3309 => 55 + 6,
        4627 => 75 + 8,
        _ => unreachable!(),
    }
}

mod latticegate_keccak_shim {
    /// SHAKE128 via fips204's dependency would need another crate; use the
    /// HashML-DSA path's own definition instead: libcrux and fips204 are
    /// independent oracles for the signature, and the digest only needs to
    /// be the SHAKE128 output that libcrux computes internally. We obtain it
    /// from libcrux-sha3, which libcrux-ml-dsa itself uses.
    pub fn shake128_digest(input: &[u8], out: &mut [u8]) {
        let mut o = [0u8; 32];
        libcrux_sha3::shake128_ema(&mut o, input);
        out.copy_from_slice(&o);
    }
}

xcheck!(
    xcheck_mldsa44,
    mldsa44,
    ml_dsa_44,
    ml_dsa_44,
    MLDSA44SigningKey,
    MLDSA44VerificationKey,
    MLDSA44Signature,
    0x4444
);
xcheck!(
    xcheck_mldsa65,
    mldsa65,
    ml_dsa_65,
    ml_dsa_65,
    MLDSA65SigningKey,
    MLDSA65VerificationKey,
    MLDSA65Signature,
    0x6565
);
xcheck!(
    xcheck_mldsa87,
    mldsa87,
    ml_dsa_87,
    ml_dsa_87,
    MLDSA87SigningKey,
    MLDSA87VerificationKey,
    MLDSA87Signature,
    0x8787
);
