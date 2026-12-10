//! Robustness and misuse tests (added from the independent review of the
//! crate, robustness lens).
//!
//! Randomised and exhaustive robustness tests of every public parsing,
//! verification and signing entry point, including the `hazmat` ones (the
//! self dev-dependency enables that feature for integration tests). They run
//! under the workspace `test` profile, which keeps overflow checks and debug
//! assertions on, so any arithmetic overflow, out-of-bounds index or
//! `debug_assert!` failure on adversarial input fails the test.
//!
//! All randomness comes from a fixed-seed SplitMix64 generator, so every run
//! is reproducible. Iteration counts can be scaled with the environment
//! variable `MLDSA_FUZZ_SCALE` (default 1).
//!
//! Tests whose name starts with `misuse_` pin down documented misuse hazards
//! (review findings ROB-2 and ROB-5), so that a change in that behaviour is
//! noticed together with the documentation that describes it: the README
//! section "Caller responsibilities", and the documentation of `sign_mu`.

#![allow(missing_docs, clippy::print_stdout, unreachable_pub)]

use latticegate_mldsa::{Error, PreHash, RandomError, SecureRandom};

/// SplitMix64: a small deterministic generator for test inputs only.
struct Gen(u64);

impl Gen {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(n).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.byte();
        }
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }
}

impl SecureRandom for Gen {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        Gen::fill(self, destination);
        Ok(())
    }
}

/// Always returns zero bytes. Used only to show that the public, non-hazmat
/// API can be made deterministic by any caller.
struct ZeroRandom;

impl SecureRandom for ZeroRandom {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        destination.fill(0);
        Ok(())
    }
}

/// Succeeds for the first `budget` bytes, then fails.
struct BudgetRandom {
    budget: usize,
    drawn: usize,
}

impl SecureRandom for BudgetRandom {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        if self.drawn + destination.len() > self.budget {
            return Err(RandomError);
        }
        self.drawn += destination.len();
        destination.fill(0x5a);
        Ok(())
    }
}

fn scale() -> usize {
    std::env::var("MLDSA_FUZZ_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
}

macro_rules! fuzz_tests {
    ($tests:ident, $module:ident, $omega:literal, $k:literal, $ctilde:literal) => {
        mod $tests {
            use super::*;
            use latticegate_mldsa::$module::{
                LAMBDA, SIGNATURE_LEN, SIGNING_KEY_LEN, SigningKey, VERIFYING_KEY_LEN, VerifyingKey,
            };

            const OMEGA: usize = $omega;
            const K: usize = $k;
            const CTILDE: usize = $ctilde;
            const HINT_START: usize = SIGNATURE_LEN - OMEGA - K;

            fn key(byte: u8) -> SigningKey {
                SigningKey::from_seed(&[byte; 32])
            }

            /// Arbitrary bytes of every length from 0 to well beyond the
            /// expected size, into every public decoder and verifier.
            #[test]
            fn arbitrary_bytes_of_every_length_never_panic() {
                let mut g = Gen(0x0001_0000 + VERIFYING_KEY_LEN as u64);
                let vk = key(7).verifying_key();
                let mu = [0x11u8; 64];

                // Public keys: every string of the right length is accepted
                // (FIPS 204 defines no other check), every other is rejected.
                for len in 0..=VERIFYING_KEY_LEN + 64 {
                    let bytes = g.bytes(len);
                    let result = VerifyingKey::from_bytes(&bytes);
                    if len == VERIFYING_KEY_LEN {
                        let parsed = result.expect("full-length public key");
                        assert_eq!(&parsed.to_bytes()[..], &bytes[..]);
                    } else {
                        assert_eq!(result.err(), Some(Error::InvalidLength), "len {len}");
                    }
                }

                // Expanded private keys.
                for len in 0..=SIGNING_KEY_LEN + 64 {
                    let bytes = g.bytes(len);
                    let expected = if len == SIGNING_KEY_LEN {
                        Error::InvalidKey
                    } else {
                        Error::InvalidLength
                    };
                    assert_eq!(
                        SigningKey::from_expanded_bytes(&bytes).err(),
                        Some(expected),
                        "len {len}"
                    );
                }

                // Signatures through every verifier, every length.
                for len in 0..=SIGNATURE_LEN + 64 {
                    let sig = g.bytes(len);
                    assert_eq!(vk.verify(b"m", b"", &sig), Err(Error::Verification));
                    assert_eq!(vk.verify_mu(&mu, &sig), Err(Error::Verification));
                    assert_eq!(vk.verify_internal(b"m", &sig), Err(Error::Verification));
                    let ph = PreHash::ALL[len % PreHash::ALL.len()];
                    let digest = vec![0u8; ph.digest_len()];
                    assert_eq!(
                        vk.verify_prehashed_unchecked(ph, &digest, b"", &sig),
                        Err(Error::Verification)
                    );
                    // The default API: the same verdict, or the refusal of
                    // a function weaker than the set.
                    assert_eq!(
                        vk.verify_prehashed(ph, &digest, b"", &sig),
                        Err(if ph.is_adequate_for(LAMBDA) {
                            Error::Verification
                        } else {
                            Error::PreHashTooWeak
                        })
                    );
                }
            }

            /// Random full-length signatures: uniformly random bytes, and
            /// random bytes with a structurally valid hint area, so that the
            /// decoder and the norm and hash checks are reached.
            #[test]
            fn random_full_length_signatures_are_rejected() {
                let mut g = Gen(0x0002_0000 + SIGNATURE_LEN as u64);
                let vk = key(9).verifying_key();
                let iterations = 20_000 * scale();
                let mut reached_full_check = 0usize;
                for i in 0..iterations {
                    let mut sig = g.bytes(SIGNATURE_LEN);
                    if i % 2 == 0 {
                        // Valid-looking hint encoding: non-decreasing counts
                        // ≤ ω, strictly increasing indices, zero padding.
                        let hint = &mut sig[HINT_START..];
                        hint.fill(0);
                        let total = g.below(OMEGA + 1);
                        let mut cuts: Vec<usize> = (0..K - 1).map(|_| g.below(total + 1)).collect();
                        cuts.sort_unstable();
                        cuts.push(total);
                        let mut start = 0usize;
                        for (poly, &end) in cuts.iter().enumerate() {
                            let mut idx: Vec<u8> = (0..end - start).map(|_| g.byte()).collect();
                            idx.sort_unstable();
                            idx.dedup();
                            for (j, v) in idx.iter().enumerate() {
                                hint[start + j] = *v;
                            }
                            let new_end = start + idx.len();
                            hint[OMEGA + poly] = u8::try_from(new_end).unwrap();
                            start = new_end;
                        }
                        reached_full_check += 1;
                    }
                    assert_eq!(
                        vk.verify(&i.to_le_bytes(), b"", &sig),
                        Err(Error::Verification),
                        "iteration {i}"
                    );
                }
                assert!(reached_full_check > 0);
            }

            /// Every single-bit flip of a valid signature is rejected (the
            /// existing suite flips whole bytes only, with masks 0xff, 0x01).
            #[test]
            fn every_single_bit_flip_of_a_signature_is_rejected() {
                let sk = key(1);
                let vk = sk.verifying_key();
                let sig = sk.sign_deterministic(b"bit flips", b"ctx").unwrap();
                assert_eq!(vk.verify(b"bit flips", b"ctx", &sig), Ok(()));
                for bit in 0..8 * SIGNATURE_LEN {
                    let mut m = sig;
                    m[bit / 8] ^= 1 << (bit % 8);
                    assert_eq!(
                        vk.verify(b"bit flips", b"ctx", &m),
                        Err(Error::Verification),
                        "bit {bit}"
                    );
                }
            }

            /// Random multi-byte mutations of valid signatures, and
            /// structured mutations of the hint area that keep it
            /// well-formed but encode a different hint (strong
            /// unforgeability: no second valid encoding may exist).
            #[test]
            fn random_mutations_of_valid_signatures_are_rejected() {
                let mut g = Gen(0x0003_0000 + SIGNATURE_LEN as u64);
                let sk = key(3);
                let vk = sk.verifying_key();
                let iterations = 20_000 * scale();
                let mut sig = sk.sign(&mut g, b"base", b"").unwrap();
                for i in 0..iterations {
                    if i % 500 == 0 {
                        sig = sk.sign(&mut g, &i.to_le_bytes(), b"").unwrap();
                    }
                    let msg = (i - i % 500).to_le_bytes();
                    assert_eq!(vk.verify(&msg, b"", &sig), Ok(()));
                    let mut m = sig;
                    match i % 3 {
                        0 => {
                            for _ in 0..=g.below(8) {
                                let p = g.below(SIGNATURE_LEN);
                                m[p] ^= g.byte() | 1;
                            }
                        }
                        1 => {
                            // Hint area only: move one index, or one count.
                            let p = HINT_START + g.below(OMEGA + K);
                            let delta = 1 + g.below(3);
                            m[p] = if g.below(2) == 0 {
                                m[p].wrapping_add(u8::try_from(delta).unwrap())
                            } else {
                                m[p].wrapping_sub(u8::try_from(delta).unwrap())
                            };
                        }
                        _ => {
                            // z area only, ±1 on one packed byte, and c̃.
                            let p = CTILDE + g.below(HINT_START - CTILDE);
                            m[p] = m[p].wrapping_add(1);
                            if g.below(4) == 0 {
                                let c = g.below(CTILDE);
                                m[c] ^= 0x80;
                            }
                        }
                    }
                    if m == sig {
                        continue;
                    }
                    assert_eq!(
                        vk.verify(&msg, b"", &m),
                        Err(Error::Verification),
                        "iter {i}"
                    );
                }
            }

            /// Every single-bit flip of a valid expanded private key. FIPS
            /// 204 gives no way to check K (bytes 32..64), so a flip there
            /// is accepted; every other flip must be rejected with
            /// `InvalidKey`, never a panic.
            #[test]
            fn every_single_bit_flip_of_an_expanded_key() {
                let sk = key(5);
                let expanded = sk.to_expanded_bytes();
                let mut accepted_in_k = 0usize;
                for bit in 0..8 * SIGNING_KEY_LEN {
                    let mut m = *expanded;
                    m[bit / 8] ^= 1 << (bit % 8);
                    let result = SigningKey::from_expanded_bytes(&m);
                    if (32..64).contains(&(bit / 8)) {
                        let imported = result.expect("K cannot be validated");
                        // The imported key signs with a different K but the
                        // same public key; its signatures verify.
                        assert_eq!(imported.verifying_key(), sk.verifying_key());
                        accepted_in_k += 1;
                    } else {
                        assert_eq!(result.err(), Some(Error::InvalidKey), "bit {bit}");
                    }
                }
                assert_eq!(accepted_in_k, 256);
            }

            /// Every single-bit flip of a public key still parses (FIPS 204
            /// defines no public-key check) but no longer verifies a
            /// signature made for the original key.
            #[test]
            fn every_single_bit_flip_of_a_public_key() {
                let sk = key(6);
                let pk = sk.verifying_key().to_bytes();
                let sig = sk.sign_deterministic(b"pk flips", b"").unwrap();
                for bit in 0..8 * VERIFYING_KEY_LEN {
                    let mut m = pk;
                    m[bit / 8] ^= 1 << (bit % 8);
                    let vk = VerifyingKey::from_bytes(&m).expect("any full-length pk parses");
                    assert_eq!(vk.verify(b"pk flips", b"", &sig), Err(Error::Verification));
                }
            }

            /// Context lengths 0..=300 and pre-hash digest lengths 0..=80
            /// through every signing and verification entry point; the
            /// error precedence of FIPS 204 (context first) is respected.
            #[test]
            fn context_and_digest_lengths() {
                let mut g = Gen(0x0004_0000 + SIGNATURE_LEN as u64);
                let sk = key(4);
                let vk = sk.verifying_key();
                for len in [0usize, 1, 254, 255, 256, 257, 300, 65_536] {
                    let ctx = g.bytes(len);
                    let sign = sk.sign(&mut g, b"m", &ctx);
                    if len <= 255 {
                        let sig = sign.unwrap();
                        assert_eq!(vk.verify(b"m", &ctx, &sig), Ok(()));
                    } else {
                        assert_eq!(sign.err(), Some(Error::ContextTooLong));
                        assert_eq!(
                            sk.sign_deterministic(b"m", &ctx).err(),
                            Some(Error::ContextTooLong)
                        );
                        assert_eq!(vk.mu_hasher(&ctx).err(), Some(Error::ContextTooLong));
                        let sig = sk.sign(&mut g, b"m", b"").unwrap();
                        assert_eq!(vk.verify(b"m", &ctx, &sig), Err(Error::Verification));
                    }
                }
                // Every function with every digest length, through the
                // hazmat variants without the strength check (the stream
                // of `g` is the one the default API drew from before it
                // refused weak functions); the default API is checked
                // beside them with a source that always fails, which
                // draws nothing from `g`.
                for ph in PreHash::ALL {
                    let adequate = ph.is_adequate_for(LAMBDA);
                    for dlen in 0..=80usize {
                        let digest = g.bytes(dlen);
                        let r = sk.sign_prehashed_unchecked(&mut g, ph, &digest, b"c");
                        let checked = sk
                            .sign_prehashed(
                                &mut BudgetRandom {
                                    budget: 0,
                                    drawn: 0,
                                },
                                ph,
                                &digest,
                                b"c",
                            )
                            .err();
                        if !adequate {
                            assert_eq!(checked, Some(Error::PreHashTooWeak), "{ph:?} {dlen}");
                        }
                        if dlen == ph.digest_len() {
                            let sig = r.unwrap();
                            if adequate {
                                assert_eq!(checked, Some(Error::Random), "{ph:?} {dlen}");
                            }
                            assert_eq!(
                                vk.verify_prehashed_unchecked(ph, &digest, b"c", &sig),
                                Ok(())
                            );
                            // Domain separation: not valid as pure ML-DSA,
                            // nor under another pre-hash of the same length.
                            assert!(vk.verify(&digest, b"c", &sig).is_err());
                            for other in PreHash::ALL {
                                if other != ph && other.digest_len() == dlen {
                                    assert!(
                                        vk.verify_prehashed_unchecked(other, &digest, b"c", &sig)
                                            .is_err()
                                    );
                                }
                            }
                        } else {
                            assert_eq!(r.err(), Some(Error::InvalidLength), "{ph:?} {dlen}");
                            if adequate {
                                assert_eq!(checked, Some(Error::InvalidLength), "{ph:?} {dlen}");
                            }
                            let sig = sk.sign(&mut g, b"x", b"").unwrap();
                            assert_eq!(
                                vk.verify_prehashed_unchecked(ph, &digest, b"c", &sig),
                                Err(Error::Verification)
                            );
                        }
                        // Over-long context is reported before a bad digest,
                        // and before the strength.
                        assert_eq!(
                            sk.sign_prehashed_unchecked(&mut g, ph, &digest, &[0u8; 256])
                                .err(),
                            Some(Error::ContextTooLong)
                        );
                        assert_eq!(
                            sk.sign_prehashed(&mut g, ph, &digest, &[0u8; 256]).err(),
                            Some(Error::ContextTooLong)
                        );
                    }
                }
            }

            /// The hazmat entry points on arbitrary inputs: any M′ length,
            /// any μ, any rnd. Each output must verify through the matching
            /// verifier and no input may panic.
            #[test]
            fn hazmat_entry_points_on_arbitrary_inputs() {
                let mut g = Gen(0x0005_0000 + SIGNATURE_LEN as u64);
                let sk = key(8);
                let vk = sk.verifying_key();
                let iterations = 300 * scale();
                for i in 0..iterations {
                    let m_len = g.below(600);
                    let m_prime = g.bytes(m_len);
                    let mut rnd = [0u8; 32];
                    g.fill(&mut rnd);
                    let sig = sk.sign_internal(&m_prime, &rnd);
                    assert_eq!(vk.verify_internal(&m_prime, &sig), Ok(()), "iter {i}");
                    let mut mu = [0u8; 64];
                    g.fill(&mut mu);
                    let sig = sk.sign_mu_internal(&mu, &rnd);
                    assert_eq!(vk.verify_mu(&mu, &sig), Ok(()), "iter {i}");
                    let mut wrong = mu;
                    wrong[g.below(64)] ^= 1 << g.below(8);
                    assert_eq!(vk.verify_mu(&wrong, &sig), Err(Error::Verification));
                }
            }

            /// Random seeds, including the all-0x00 and all-0xff seeds, give
            /// keys whose expanded encoding round-trips through the strict
            /// importer and whose signatures verify.
            #[test]
            fn random_seeds_round_trip() {
                let mut g = Gen(0x0006_0000 + SIGNATURE_LEN as u64);
                let iterations = 200 * scale();
                for i in 0..iterations {
                    let mut seed = [0u8; 32];
                    match i {
                        0 => {}
                        1 => seed = [0xff; 32],
                        _ => g.fill(&mut seed),
                    }
                    let sk = SigningKey::from_seed(&seed);
                    let again = SigningKey::from_expanded_bytes(&sk.to_expanded_bytes()[..])
                        .expect("a generated key imports");
                    assert_eq!(again.verifying_key(), sk.verifying_key());
                    assert!(again.to_seed().is_none());
                    let sig = again.sign(&mut g, b"rt", b"").unwrap();
                    assert_eq!(sk.verifying_key().verify(b"rt", b"", &sig), Ok(()));
                }
            }

            /// A random source that runs dry at every possible point: the
            /// operation fails with `Error::Random` and never panics or
            /// silently uses predictable data.
            #[test]
            fn random_source_failing_at_every_point() {
                for budget in 0..=80 {
                    let mut rng = BudgetRandom { budget, drawn: 0 };
                    let r = SigningKey::generate(&mut rng);
                    if budget < 64 {
                        // 32 bytes of ξ, then 32 bytes of rnd for the PCT.
                        assert_eq!(r.err(), Some(Error::Random), "budget {budget}");
                    } else {
                        assert!(r.is_ok());
                        assert_eq!(rng.drawn, 64);
                    }
                }
                let sk = key(2);
                for budget in 0..32 {
                    let mut rng = BudgetRandom { budget, drawn: 0 };
                    assert_eq!(sk.sign(&mut rng, b"m", b"").err(), Some(Error::Random));
                }
            }

            /// MISUSE (documented hazard, ROB-2): the public, non-hazmat
            /// `sign` becomes the deterministic variant of FIPS 204 when the
            /// caller passes a constant `SecureRandom`, which any caller can
            /// implement. `hazmat` gates the derandomised entry points, not
            /// the quality of the caller's random source; the README and
            /// CONFORMANCE.md (DSA-R05, DSA-R08, DSA-R18) say so.
            #[test]
            fn misuse_constant_rng_gives_deterministic_signing_without_hazmat() {
                let sk = key(10);
                let a = sk.sign(&mut ZeroRandom, b"msg", b"").unwrap();
                let b = sk.sign(&mut ZeroRandom, b"msg", b"").unwrap();
                assert_eq!(a, b);
                assert_eq!(a, sk.sign_deterministic(b"msg", b"").unwrap());
                // And key generation from a constant source is accepted.
                let k1 = SigningKey::generate(&mut ZeroRandom).unwrap();
                assert_eq!(
                    k1.verifying_key(),
                    SigningKey::from_seed(&[0; 32]).verifying_key()
                );
            }

            /// MISUSE (documented hazard, ROB-5): μ is a bare `[u8; 64]`
            /// with no binding to the key it was computed for, as the
            /// external-μ interface requires. A μ computed from key A's
            /// `mu_hasher` is signed by key B without complaint; the result
            /// verifies for no message under B. `sign_mu` documents this.
            #[test]
            fn misuse_mu_is_not_bound_to_the_signing_key() {
                let mut g = Gen(0x0007_0000);
                let a = key(11);
                let b = key(12);
                let mut hasher = a.verifying_key().mu_hasher(b"").unwrap();
                hasher.update(b"payload");
                let mu_for_a = hasher.finalize();
                let sig = b.sign_mu(&mut g, &mu_for_a).unwrap();
                assert!(b.verifying_key().verify(b"payload", b"", &sig).is_err());
                assert_eq!(b.verifying_key().verify_mu(&mu_for_a, &sig), Ok(()));
            }
        }
    };
}

fuzz_tests!(mldsa44_fuzz, mldsa44, 80, 4, 32);
fuzz_tests!(mldsa65_fuzz, mldsa65, 55, 6, 48);
fuzz_tests!(mldsa87_fuzz, mldsa87, 75, 8, 64);

/// Signatures and keys of one parameter set given to another: the lengths
/// differ for every pair, so each is rejected by length.
#[test]
fn parameter_sets_cannot_be_confused_by_length() {
    use latticegate_mldsa::{mldsa44, mldsa65, mldsa87};
    let lens = [
        (
            mldsa44::VERIFYING_KEY_LEN,
            mldsa44::SIGNING_KEY_LEN,
            mldsa44::SIGNATURE_LEN,
        ),
        (
            mldsa65::VERIFYING_KEY_LEN,
            mldsa65::SIGNING_KEY_LEN,
            mldsa65::SIGNATURE_LEN,
        ),
        (
            mldsa87::VERIFYING_KEY_LEN,
            mldsa87::SIGNING_KEY_LEN,
            mldsa87::SIGNATURE_LEN,
        ),
    ];
    let mut all: Vec<usize> = lens.iter().flat_map(|&(a, b, c)| [a, b, c]).collect();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), 9, "two encodings share a length");
    let sk44 = mldsa44::SigningKey::from_seed(&[1; 32]);
    let sig44 = sk44.sign_deterministic(b"m", b"").unwrap();
    let vk65 = mldsa65::SigningKey::from_seed(&[1; 32]).verifying_key();
    assert_eq!(vk65.verify(b"m", b"", &sig44), Err(Error::Verification));
    assert_eq!(
        mldsa87::VerifyingKey::from_bytes(&sk44.verifying_key().to_bytes()).err(),
        Some(Error::InvalidLength)
    );
}
