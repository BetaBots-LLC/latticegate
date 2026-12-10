//! Randomised and adversarially structured inputs to every public parsing
//! and decapsulation entry point, and to the `hazmat` entry point, for all
//! three parameter sets (first written for the independent robustness
//! review).
//!
//! Every accept/reject decision is compared with an independent reference
//! written from FIPS 203 Sections 7.2 and 7.3 (plus the three documented
//! extra checks of `from_expanded_bytes`, the relation check computed by
//! `common/relation.rs`), and every decapsulation of a ciphertext
//! that is not the honest one is compared with `J(z‖c)` computed here with
//! the Keccak crate directly. Any panic or arithmetic overflow (the workspace
//! test profile keeps overflow checks on) fails the test.
//!
//! Deterministic: a SplitMix64 generator with fixed seeds.

#![allow(missing_docs, clippy::cast_possible_truncation)]

mod common;

use common::implicit_rejection_key;
use common::relation::{key_from_short, relation};
use latticegate_mlkem::{Error, SEED_LEN, mlkem512, mlkem768, mlkem1024};

const Q: u32 = 3329;

/// SplitMix64 (Steele, Lea, Flood 2014), deterministic.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }
}

/// Packs 12-bit values little-endian (FIPS 203 Algorithm 5 with d = 12).
fn pack12(values: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 3 / 2);
    for pair in values.chunks_exact(2) {
        let (a, b) = (pair[0], pair[1]);
        out.push((a & 0xff) as u8);
        out.push(((a >> 8) | ((b & 0x0f) << 4)) as u8);
        out.push((b >> 4) as u8);
    }
    out
}

/// Reference for "every 12-bit value is below q" (equation (7.1)).
fn all_reduced(bytes: &[u8]) -> bool {
    bytes.chunks_exact(3).all(|c| {
        let d1 = u32::from(c[0]) | ((u32::from(c[1]) & 15) << 8);
        let d2 = (u32::from(c[1]) >> 4) | (u32::from(c[2]) << 4);
        d1 < Q && d2 < Q
    })
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    latticegate_keccak::Sha3_256::digest(data)
}

/// Structured 12-bit encodings of `count` coefficients: valid, valid at the
/// boundaries, one unreduced coefficient, or raw random bytes.
fn structured_t(rng: &mut Rng, count: usize) -> Vec<u8> {
    let boundary = [0, 1, Q - 2, Q - 1];
    let unreduced = [Q, Q + 1, 4094, 4095, 3840, 3584];
    match rng.below(7) {
        0 => {
            let v: Vec<u32> = (0..count).map(|_| rng.below(u64::from(Q)) as u32).collect();
            pack12(&v)
        }
        1 => {
            let v: Vec<u32> = (0..count)
                .map(|_| boundary[rng.below(4) as usize])
                .collect();
            pack12(&v)
        }
        2 => pack12(&vec![Q - 1; count]),
        3 => pack12(&vec![0; count]),
        4 | 5 => {
            let mut v: Vec<u32> = (0..count).map(|_| rng.below(u64::from(Q)) as u32).collect();
            let at = rng.below(count as u64) as usize;
            v[at] = unreduced[rng.below(unreduced.len() as u64) as usize];
            pack12(&v)
        }
        _ => rng.bytes(count * 3 / 2),
    }
}

/// A short polynomial, coefficients in `[−η, η]`: uniform, all `+η`, all
/// `−η`, alternating `±η`, or zero.
fn short_poly(rng: &mut Rng, eta: i64) -> [i64; 256] {
    let width = u64::try_from(2 * eta + 1).expect("small");
    match rng.below(5) {
        0 => core::array::from_fn(|_| i64::try_from(rng.below(width)).expect("small") - eta),
        1 => [eta; 256],
        2 => [-eta; 256],
        3 => core::array::from_fn(|i| if i % 2 == 0 { eta } else { -eta }),
        _ => [0; 256],
    }
}

/// An encapsulation key and `ŝ` that satisfy the relation the import
/// checks, built from short `s` and `e` chosen here (often at the extremes
/// of the range, which no generated key has) and a random `ρ`.
fn consistent_key(rng: &mut Rng, k: usize, eta: i64) -> (Vec<u8>, Vec<u8>) {
    let mut rho = [0u8; 32];
    rng.fill(&mut rho);
    let s: Vec<[i64; 256]> = (0..k).map(|_| short_poly(rng, eta)).collect();
    let e: Vec<[i64; 256]> = (0..k).map(|_| short_poly(rng, eta)).collect();
    key_from_short(&rho, &s, &e)
}

macro_rules! fuzz_parameter_set {
    ($module:ident, $test_mod:ident, $k:literal, $eta1:literal, $seed:literal) => {
        mod $test_mod {
            use super::*;
            use $module::{
                CIPHERTEXT_LEN, DECAPSULATION_KEY_LEN, DecapsulationKey, ENCAPSULATION_KEY_LEN,
                EncapsulationKey,
            };

            const K: usize = $k;
            const ETA1: i64 = $eta1;
            const T_LEN: usize = 384 * K;

            /// Calls every slice entry point with one buffer and checks the
            /// length-only decisions.
            fn every_entry_point(dk: &DecapsulationKey, buf: &[u8]) {
                let ek = EncapsulationKey::from_bytes(buf);
                if buf.len() != ENCAPSULATION_KEY_LEN {
                    assert_eq!(ek.err(), Some(Error::InvalidLength), "ek len {}", buf.len());
                } else {
                    assert_eq!(ek.is_ok(), all_reduced(&buf[..T_LEN]));
                }
                let imported = DecapsulationKey::from_expanded_bytes(buf);
                if buf.len() != DECAPSULATION_KEY_LEN {
                    assert_eq!(imported.err(), Some(Error::InvalidLength));
                }
                let seeded = DecapsulationKey::from_seed_slice(buf);
                assert_eq!(seeded.is_ok(), buf.len() == SEED_LEN);
                let secret = dk.decapsulate_slice(buf);
                if buf.len() == CIPHERTEXT_LEN {
                    let expanded = dk.to_expanded_bytes();
                    assert_eq!(
                        *secret.expect("right length").as_bytes(),
                        implicit_rejection_key(&*expanded, buf)
                    );
                } else {
                    assert_eq!(secret.err(), Some(Error::InvalidLength));
                }
            }

            /// Every length from 0 to well beyond the largest encoding, with
            /// all-zero, all-0xff and random contents; then 100 000 random
            /// lengths and contents.
            #[test]
            fn arbitrary_lengths_and_bytes() {
                let mut rng = Rng($seed);
                let dk = DecapsulationKey::from_seed(&[0x11; SEED_LEN]);
                for len in (0..=DECAPSULATION_KEY_LEN + 64).chain([8192, 65_536]) {
                    every_entry_point(&dk, &vec![0u8; len]);
                    every_entry_point(&dk, &vec![0xffu8; len]);
                    every_entry_point(&dk, &rng.bytes(len));
                }
                for _ in 0..100_000 {
                    let len = match rng.below(5) {
                        0 => ENCAPSULATION_KEY_LEN,
                        1 => CIPHERTEXT_LEN,
                        2 => SEED_LEN,
                        3 => DECAPSULATION_KEY_LEN,
                        _ => rng.below(2 * DECAPSULATION_KEY_LEN as u64) as usize,
                    };
                    let delta = rng.below(3) as usize;
                    let len = (len + delta).saturating_sub(1);
                    let buf = rng.bytes(len);
                    every_entry_point(&dk, &buf);
                }
            }

            /// Structured encapsulation keys: the accept/reject decision
            /// equals the reference modulus check, an accepted key re-encodes
            /// to the input, and the hazmat encapsulation never panics.
            #[test]
            fn structured_encapsulation_keys() {
                let mut rng = Rng($seed + 1);
                let mut accepted = 0;
                for _ in 0..3_000 {
                    let mut ek = structured_t(&mut rng, 256 * K);
                    ek.extend_from_slice(&rng.bytes(32));
                    let result = EncapsulationKey::from_bytes(&ek);
                    let expected = all_reduced(&ek[..T_LEN]);
                    assert_eq!(result.is_ok(), expected);
                    match result {
                        Ok(key) => {
                            accepted += 1;
                            assert_eq!(key.to_bytes()[..], ek[..]);
                            let mut m = [0u8; 32];
                            rng.fill(&mut m);
                            let (c, _k) = key.encapsulate_deterministic(&m);
                            assert_eq!(c.len(), CIPHERTEXT_LEN);
                        }
                        Err(e) => assert_eq!(e, Error::InvalidEncapsulationKey),
                    }
                }
                assert!(accepted > 500, "too few valid keys generated: {accepted}");
            }

            /// Structured expanded decapsulation keys, including `ŝ` that is
            /// not small, `ŝ` inconsistent with `t̂`, and keys built to
            /// satisfy the relation from short `s` and `e` at the extremes
            /// of their range. Accept exactly when the embedded key is
            /// reduced, the hash matches, `ŝ` is reduced and the reference
            /// relation check holds; then decapsulation of random
            /// ciphertexts is `J(z‖c)`.
            #[test]
            fn structured_decapsulation_keys() {
                let mut rng = Rng($seed + 2);
                let mut accepted = 0;
                let mut refused_by_relation_only = 0;
                for i in 0..1_500 {
                    let (s, ek) = if rng.below(3) == 0 {
                        let (ek, s) = consistent_key(&mut rng, K, ETA1);
                        (s, ek)
                    } else {
                        let s = structured_t(&mut rng, 256 * K);
                        let mut ek = structured_t(&mut rng, 256 * K);
                        ek.extend_from_slice(&rng.bytes(32));
                        (s, ek)
                    };
                    let mut h = sha3_256(&ek);
                    let hash_ok = rng.below(8) != 0;
                    if !hash_ok {
                        h[rng.below(32) as usize] ^= 1 << rng.below(8);
                    }
                    let z = rng.bytes(32);
                    let dk_bytes = [&s[..], &ek[..], &h[..], &z[..]].concat();
                    assert_eq!(dk_bytes.len(), DECAPSULATION_KEY_LEN);
                    let checks = hash_ok && all_reduced(&ek[..T_LEN]) && all_reduced(&s);
                    let related = relation(&dk_bytes, K, ETA1) == (true, true);
                    let expected = checks && related;
                    if checks && !related {
                        refused_by_relation_only += 1;
                    }
                    let result = DecapsulationKey::from_expanded_bytes(&dk_bytes);
                    assert_eq!(result.is_ok(), expected, "case {i}");
                    match result {
                        Ok(dk) => {
                            accepted += 1;
                            assert!(dk.to_seed().is_none());
                            assert_eq!(dk.to_expanded_bytes()[..], dk_bytes[..]);
                            assert_eq!(dk.encapsulation_key().to_bytes()[..], ek[..]);
                            for _ in 0..4 {
                                let c = rng.bytes(CIPHERTEXT_LEN);
                                let got = dk.decapsulate_slice(&c).expect("length");
                                assert_eq!(*got.as_bytes(), implicit_rejection_key(&dk_bytes, &c));
                            }
                            let ones = [0xffu8; CIPHERTEXT_LEN];
                            let got = dk.decapsulate(&ones);
                            assert_eq!(*got.as_bytes(), implicit_rejection_key(&dk_bytes, &ones));
                            // A key that satisfies the relation decapsulates
                            // an honest encapsulation to its own key.
                            let mut m = [0u8; 32];
                            rng.fill(&mut m);
                            let (c, k) = dk.encapsulation_key().encapsulate_deterministic(&m);
                            assert_eq!(dk.decapsulate(&c).as_bytes(), k.as_bytes(), "case {i}");
                        }
                        Err(e) => assert_eq!(e, Error::InvalidDecapsulationKey),
                    }
                }
                assert!(accepted > 100, "too few valid keys generated: {accepted}");
                assert!(
                    refused_by_relation_only > 100,
                    "too few keys refused by the relation check alone: {refused_by_relation_only}"
                );
            }

            /// Random, all-zero, all-0xff and lightly mutated ciphertexts
            /// against honest keys: never a panic, always `J(z‖c)` unless
            /// the ciphertext is the honest one.
            #[test]
            fn random_and_mutated_ciphertexts() {
                let mut rng = Rng($seed + 3);
                for key_index in 0..8u8 {
                    let dk = DecapsulationKey::from_seed(&[key_index; SEED_LEN]);
                    let expanded = dk.to_expanded_bytes();
                    let mut m = [0u8; 32];
                    rng.fill(&mut m);
                    let (honest_c, honest_k) = dk.encapsulation_key().encapsulate_deterministic(&m);
                    for _ in 0..2_500 {
                        let mut c = [0u8; CIPHERTEXT_LEN];
                        match rng.below(4) {
                            0 => rng.fill(&mut c),
                            1 => c = [0xff; CIPHERTEXT_LEN],
                            _ => {
                                c = honest_c;
                                for _ in 0..=rng.below(8) {
                                    c[rng.below(CIPHERTEXT_LEN as u64) as usize] ^=
                                        1 << rng.below(8);
                                }
                            }
                        }
                        let got = dk.decapsulate(&c);
                        if c == honest_c {
                            assert_eq!(got.as_bytes(), honest_k.as_bytes());
                        } else {
                            assert_eq!(*got.as_bytes(), implicit_rejection_key(&*expanded, &c));
                        }
                    }
                }
            }

            /// Every single-bit flip of a valid encapsulation key, expanded
            /// decapsulation key and ciphertext.
            #[test]
            fn every_single_bit_flip() {
                let dk = DecapsulationKey::from_seed(&[0x77; SEED_LEN]);
                let ek = dk.encapsulation_key().to_bytes();
                let expanded = dk.to_expanded_bytes();
                let (c, k) = dk
                    .encapsulation_key()
                    .encapsulate_deterministic(&[0x33; 32]);
                assert_eq!(dk.decapsulate(&c).as_bytes(), k.as_bytes());

                for bit in 0..8 * ENCAPSULATION_KEY_LEN {
                    let mut bad = ek;
                    bad[bit / 8] ^= 1 << (bit % 8);
                    let result = EncapsulationKey::from_bytes(&bad);
                    assert_eq!(result.is_ok(), all_reduced(&bad[..T_LEN]), "ek bit {bit}");
                }

                let ek_start = T_LEN;
                let h_start = 2 * T_LEN + 32;
                let z_start = h_start + 32;
                for bit in 0..8 * DECAPSULATION_KEY_LEN {
                    let mut bad = *expanded;
                    let byte = bit / 8;
                    bad[byte] ^= 1 << (bit % 8);
                    let result = DecapsulationKey::from_expanded_bytes(&bad);
                    // ŝ: one coefficient changes (or leaves [0, q)), which
                    // the relation check always refuses (a change within
                    // one NTT slot moves at least 122 coefficients of s
                    // out of range); embedded ek or H(ek): the hash check fails;
                    // z: no check.
                    let expected = byte >= z_start;
                    if byte < ek_start && all_reduced(&bad[..T_LEN]) {
                        assert!(!relation(&bad, K, ETA1).0, "dk bit {bit}: s");
                    }
                    assert_eq!(result.is_ok(), expected, "dk bit {bit}");
                }

                for bit in 0..8 * CIPHERTEXT_LEN {
                    let mut bad = c;
                    bad[bit / 8] ^= 1 << (bit % 8);
                    assert_eq!(
                        *dk.decapsulate(&bad).as_bytes(),
                        implicit_rejection_key(&*expanded, &bad),
                        "ciphertext bit {bit}"
                    );
                }
            }
        }
    };
}

fuzz_parameter_set!(mlkem512, ml_kem_512, 2, 3, 0x5120);
fuzz_parameter_set!(mlkem768, ml_kem_768, 3, 2, 0x7680);
fuzz_parameter_set!(mlkem1024, ml_kem_1024, 4, 2, 0x1024);

/// Debug output of every public type, including the alternate form, reveals
/// no key or secret bytes.
#[test]
fn debug_output_of_every_public_type_is_redacted() {
    let seed = [0xab; SEED_LEN];
    let dk = mlkem768::DecapsulationKey::from_seed(&seed);
    let (c, k) = dk
        .encapsulation_key()
        .encapsulate_deterministic(&[0xcd; 32]);
    let k_hex: String = k.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    for text in [
        format!("{dk:?}"),
        format!("{dk:#?}"),
        format!("{k:?}"),
        format!("{k:#?}"),
        format!("{:?}", dk.decapsulate(&c)),
    ] {
        assert!(!text.contains("ab, ab") && !text.contains("abab"), "{text}");
        assert!(!text.contains(&k_hex[..16]), "{text}");
        assert!(!text.contains("171"), "{text}"); // 0xab in decimal
    }
    // The error type carries no data at all.
    assert_eq!(size_of::<Error>(), 1);
    let _ = (mlkem512::CIPHERTEXT_LEN, mlkem1024::CIPHERTEXT_LEN);
}
