//! The relation check of the expanded-key import: the import accepts an
//! expanded key only if `s = NTT⁻¹(ŝ)` and `e = NTT⁻¹(t̂ − Â ∘ ŝ)` have every
//! coefficient in `[−η1, η1]`, which every key from ML-KEM.KeyGen satisfies
//! (FIPS 203, Algorithm 13, lines 9–18). Each verdict here is also computed
//! by the independent reference in `common/relation.rs`.
//!
//! What it catches and what it cannot (the README, "Expanded-key import",
//! has the arithmetic):
//!
//! * every generated key imports (no false refusal);
//! * a secret vector taken from another key is refused: its `s` is small,
//!   but `e` is then `e₁ + Â·(s₁ − s₂)`, which is not;
//! * a change of one coefficient of `ŝ`, by ±1 or by any other amount, is
//!   refused: it moves at least 122 coefficients of `s` out of range,
//!   always;
//! * a secret that differs from the key's own by ±1 in one coefficient of
//!   `s` (a nearby secret that is still small) is refused because its `e`
//!   is not small; the check cannot refuse a second small solution of
//!   `t̂ = Â ∘ ŝ + ê`, which exists only with negligible probability, and
//!   it accepts any small `s` and `e`, also ones at the extremes of the
//!   range that KeyGen practically never produces;
//! * one coefficient of `s` or `e` at `±(η1 + 1)` is refused, at `±η1`
//!   accepted (both ends of the range);
//! * its limit: once `t̂` is altered and `H(ek)` recomputed, the answer
//!   depends on `e`; `from_expanded_bytes_expecting` refuses such a key on
//!   public data first.

#![allow(missing_docs)]

mod common;

use common::relation::{
    byte_decode_12, byte_encode_12, from_centred, inverse_ntt, key_from_short, ntt, relation,
    secret_and_error,
};
use common::{ALL, Ops};
use latticegate_mlkem::Error;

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

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

/// The key pair of `seed` as `(ek, expanded dk)`.
fn key(ops: &Ops, seed: &[u8; 64]) -> (Vec<u8>, Vec<u8>) {
    (ops.keygen)(seed).expect("64-byte seed")
}

/// The import's verdict, as `Ok(())` or the error.
fn import(ops: &Ops, dk: &[u8]) -> Result<(), Error> {
    (ops.import_dk)(dk).map(|_| ())
}

/// 2000 keys from random seeds per parameter set, exported in the expanded
/// encoding and imported again: every one is accepted and re-encodes to the
/// same bytes (no false refusal; the ACVP keyGen vectors are checked the
/// same way in `tests/acvp.rs`). The reference agrees on every 25th.
#[test]
fn every_generated_key_imports() {
    let mut rng = Rng(0x0070);
    for ops in &ALL {
        for i in 0..2000 {
            let mut seed = [0u8; 64];
            rng.fill(&mut seed);
            let (ek, dk) = key(ops, &seed);
            assert_eq!(
                (ops.import_dk)(&dk),
                Ok((ek, dk.clone())),
                "{} seed {}",
                ops.name,
                hex::encode(seed)
            );
            if i % 25 == 0 {
                assert_eq!(relation(&dk, ops.k, ops.eta1), (true, true), "{}", ops.name);
            }
        }
    }
}

/// `ŝ` (all of it, or one polynomial) taken from another valid key. The
/// hash check of Section 7.3 covers only the encapsulation key, so it
/// passes; `s` is small (it is another key's), `e` is not.
#[test]
fn a_secret_vector_from_another_key_is_refused() {
    for ops in &ALL {
        let s_len = 384 * ops.k;
        for pair in 0..20u8 {
            let (_, first) = key(ops, &[pair; 64]);
            let (_, second) = key(ops, &[pair.wrapping_add(100); 64]);
            let mut swapped = first.clone();
            swapped[..s_len].copy_from_slice(&second[..s_len]);
            assert_eq!(
                relation(&swapped, ops.k, ops.eta1),
                (true, false),
                "{}",
                ops.name
            );
            assert_eq!(
                import(ops, &swapped),
                Err(Error::InvalidDecapsulationKey),
                "{} pair {pair}",
                ops.name
            );
            for i in 0..ops.k {
                let mut one = first.clone();
                one[384 * i..384 * (i + 1)].copy_from_slice(&second[384 * i..384 * (i + 1)]);
                assert_eq!(
                    relation(&one, ops.k, ops.eta1),
                    (true, false),
                    "{}",
                    ops.name
                );
                assert_eq!(
                    import(ops, &one),
                    Err(Error::InvalidDecapsulationKey),
                    "{} pair {pair} polynomial {i}",
                    ops.name
                );
            }
        }
    }
}

/// Every coefficient of `ŝ` of one key per parameter set, changed by +1,
/// −1 and `(q − 1)/2` (staying below `q`, so that only the relation check
/// can refuse): refused every time, and by the `s` half of the check.
#[test]
fn every_change_of_one_coefficient_of_s_hat_is_refused() {
    for ops in &ALL {
        let (_, dk) = key(ops, &[0x33; 64]);
        let mut s_hat = byte_decode_12(&dk[..384 * ops.k]);
        let mut refused = 0;
        for i in 0..ops.k {
            for position in 0..256 {
                for delta in [1, 3328, 1664] {
                    let original = s_hat[i][position];
                    s_hat[i][position] = (original + delta) % 3329;
                    let mut changed = dk.clone();
                    changed[..384 * ops.k].copy_from_slice(&byte_encode_12(&s_hat));
                    s_hat[i][position] = original;
                    assert!(!relation(&changed, ops.k, ops.eta1).0, "{}", ops.name);
                    assert_eq!(
                        import(ops, &changed),
                        Err(Error::InvalidDecapsulationKey),
                        "{} ŝ[{i}][{position}] + {delta}",
                        ops.name
                    );
                    refused += 1;
                }
            }
        }
        assert_eq!(refused, 3 * 256 * ops.k, "{}", ops.name);
    }
}

/// A secret one step away from the key's own in the coefficient domain:
/// `s[i][j] ± 1` where that stays within `[−η1, η1]`, re-encoded as
/// `ŝ' = NTT(s')`. Such an `s'` is small, so only `e' = e ∓ Â·X^j` can give
/// it away, and it does: `X^j` is invertible, so `Â·X^j` is as random as
/// `Â`, and `e'` is small with probability `((2η1 + 1)/q)^{256k}`.
#[test]
fn a_nearby_secret_that_is_still_small_is_refused() {
    for ops in &ALL {
        let (_, dk) = key(ops, &[0x44; 64]);
        let (s, _) = secret_and_error(&dk, ops.k);
        let mut tried = 0;
        for i in 0..ops.k {
            for j in (0..256).step_by(7) {
                for step in [1, -1] {
                    let moved = s[i][j] + step;
                    if moved.abs() > ops.eta1 {
                        continue;
                    }
                    let mut nearby = s.clone();
                    nearby[i][j] = moved;
                    let s_hat: Vec<[i64; 256]> =
                        nearby.iter().map(|p| ntt(&from_centred(p))).collect();
                    let mut changed = dk.clone();
                    changed[..384 * ops.k].copy_from_slice(&byte_encode_12(&s_hat));
                    assert_eq!(
                        inverse_ntt(&s_hat[i]).map(common::relation::centred)[j],
                        moved
                    );
                    assert_eq!(relation(&changed, ops.k, ops.eta1), (true, false));
                    assert_eq!(
                        import(ops, &changed),
                        Err(Error::InvalidDecapsulationKey),
                        "{} s[{i}][{j}] {step:+}",
                        ops.name
                    );
                    tried += 1;
                }
            }
        }
        assert!(tried > 50 * ops.k, "{}: {tried}", ops.name);
    }
}

/// Keys built from `s` and `e` with every coefficient at `+η1`, at `−η1`
/// or alternating, under a random `ρ`: the relation holds, and the import
/// accepts them, although KeyGen practically never makes such a key. (Their
/// decryption-failure rate is far above FIPS 203 Table 1's; the README
/// gives the numbers.) An honest encapsulation to such a key decapsulates.
#[test]
fn small_secrets_at_the_extremes_of_the_range_are_accepted() {
    let mut rng = Rng(0x0071);
    for ops in &ALL {
        let eta = ops.eta1;
        let alternating: [i64; 256] = core::array::from_fn(|i| if i % 2 == 0 { eta } else { -eta });
        for (s_poly, e_poly) in [
            ([eta; 256], [eta; 256]),
            ([-eta; 256], [eta; 256]),
            (alternating, [-eta; 256]),
            (alternating, alternating),
        ] {
            let mut rho = [0u8; 32];
            rng.fill(&mut rho);
            let s = vec![s_poly; ops.k];
            let e = vec![e_poly; ops.k];
            let (ek, s_hat) = key_from_short(&rho, &s, &e);
            let h = latticegate_keccak::Sha3_256::digest(&ek);
            let mut z = [0u8; 32];
            rng.fill(&mut z);
            let dk = [&s_hat[..], &ek[..], &h[..], &z[..]].concat();
            assert_eq!(relation(&dk, ops.k, ops.eta1), (true, true), "{}", ops.name);
            assert_eq!(
                (ops.import_dk)(&dk),
                Ok((ek.clone(), dk.clone())),
                "{}",
                ops.name
            );
            let mut m = [0u8; 32];
            rng.fill(&mut m);
            let (c, k) = (ops.encaps)(&ek, &m).expect("valid ek");
            assert_eq!((ops.decaps_expanded)(&dk, &c), Ok(k), "{}", ops.name);
        }
    }
}

/// Keys built from short vectors with exactly one coefficient of `s`, and
/// separately of `e`, at `±(η1 + 1)`, one step outside the range, and the
/// same keys with that coefficient at `±η1`, just inside: the first are
/// refused, by the half of the check that the reference names, the second
/// accepted. This pins both ends of the range for every parameter set, so
/// that a range widened by one, or a larger `η1` at the call, fails here.
#[test]
fn one_coefficient_one_step_outside_the_range_is_refused() {
    for ops in &ALL {
        let (ek, dk) = key(ops, &[0x66; 64]);
        let (s, e) = secret_and_error(&dk, ops.k);
        let rho: [u8; 32] = ek[384 * ops.k..].try_into().expect("ρ");
        let z = &dk[dk.len() - 32..];
        let eta = ops.eta1;
        let mut refused = 0;
        for in_s in [true, false] {
            for (i, j) in [(0, 0), (ops.k - 1, 255), (ops.k / 2, 77)] {
                for value in [eta + 1, -(eta + 1), eta, -eta] {
                    let (mut s2, mut e2) = (s.clone(), e.clone());
                    if in_s {
                        s2[i][j] = value;
                    } else {
                        e2[i][j] = value;
                    }
                    let (ek2, s_hat2) = key_from_short(&rho, &s2, &e2);
                    let h2 = latticegate_keccak::Sha3_256::digest(&ek2);
                    let dk2 = [&s_hat2[..], &ek2[..], &h2[..], z].concat();
                    let inside = value.abs() <= eta;
                    let expected_relation = if in_s { (inside, true) } else { (true, inside) };
                    assert_eq!(
                        relation(&dk2, ops.k, eta),
                        expected_relation,
                        "{} reference",
                        ops.name
                    );
                    let what = format!(
                        "{} {}[{i}][{j}] = {value}",
                        ops.name,
                        if in_s { "s" } else { "e" }
                    );
                    if inside {
                        assert_eq!(import(ops, &dk2), Ok(()), "{what}");
                    } else {
                        assert_eq!(
                            import(ops, &dk2),
                            Err(Error::InvalidDecapsulationKey),
                            "{what}"
                        );
                        refused += 1;
                    }
                }
            }
        }
        assert_eq!(refused, 12, "{}", ops.name);
    }
}

/// The documented limit of the check, pinned. With `ŝ` unchanged, adding
/// `c·X^j` to polynomial `i` of `t` and recomputing `H(ek)` gives
/// `e' = e + c·X^j`, so the import accepts exactly when `e[i][j] + c` is
/// within `[−η1, η1]`: its answer is a function of the secret `e`. That is
/// why a stored expanded key needs integrity protection (README,
/// "Expanded-key import"; ADR 0021). Without recomputing `H(ek)` the hash
/// check refuses every such change, whatever `e` is, before the relation
/// check runs; and `from_expanded_bytes_expecting` with the key's own
/// encapsulation key refuses every one of them, also with `H(ek)`
/// recomputed, with `EncapsulationKeyMismatch`, an answer that does not
/// depend on the secret.
#[test]
fn an_altered_public_part_is_answered_by_e_unless_the_encapsulation_key_is_expected() {
    for ops in &ALL {
        let k = ops.k;
        let (ek, dk) = key(ops, &[0x55; 64]);
        let (_, e) = secret_and_error(&dk, k);
        let t_hat = byte_decode_12(&dk[384 * k..768 * k]);
        let eta = ops.eta1;
        for (i, j) in [(0, 0), (k - 1, 255), (1, 100)] {
            let mut accepted = 0;
            for c in -(2 * eta + 1)..=(2 * eta + 1) {
                if c == 0 {
                    continue;
                }
                let mut monomial = [0i64; 256];
                monomial[j] = c;
                let shift = ntt(&from_centred(&monomial));
                let mut altered = t_hat.clone();
                for (x, y) in altered[i].iter_mut().zip(shift) {
                    *x = (*x + y) % 3329;
                }
                let mut ek2 = byte_encode_12(&altered);
                ek2.extend_from_slice(&ek[384 * k..]);
                let h2 = latticegate_keccak::Sha3_256::digest(&ek2);
                let s_hat = &dk[..384 * k];
                let tail = &dk[768 * k..];
                let (old_h, z) = (&tail[32..64], &tail[64..]);
                let rehashed = [s_hat, &ek2[..], &h2[..], z].concat();
                let stale = [s_hat, &ek2[..], old_h, z].concat();
                let within = (e[i][j] + c).abs() <= eta;
                let what = format!("{} t[{i}] + {c}·X^{j}, e[{i}][{j}] = {}", ops.name, e[i][j]);
                assert_eq!(relation(&rehashed, k, eta), (true, within), "{what}");
                assert_eq!(import(ops, &rehashed).is_ok(), within, "{what}");
                accepted += usize::from(within);
                assert_eq!(
                    import(ops, &stale),
                    Err(Error::InvalidDecapsulationKey),
                    "{what}, H(ek) stale"
                );
                assert_eq!(
                    (ops.import_dk_expecting)(&ek, &rehashed).map(|_| ()),
                    Err(Error::EncapsulationKeyMismatch),
                    "{what}, expecting the key's own ek"
                );
            }
            // Exactly the 2η1 non-zero shifts that keep e[i][j] in range.
            assert_eq!(
                accepted,
                usize::try_from(2 * eta).expect("small"),
                "{}",
                ops.name
            );
        }
    }
}

/// `from_expanded_bytes_expecting`: a generated key imports with its own
/// encapsulation key; with another key's it is refused before the secret
/// part is looked at; the length is checked first, and the other checks
/// still run after the comparison.
#[test]
fn the_expecting_import_compares_the_public_key_first() {
    for ops in &ALL {
        for pair in 0..20u8 {
            let (ek, dk) = key(ops, &[pair; 64]);
            let (other_ek, _) = key(ops, &[pair.wrapping_add(100); 64]);
            assert_eq!(
                (ops.import_dk_expecting)(&ek, &dk),
                Ok((ek.clone(), dk.clone())),
                "{} pair {pair}",
                ops.name
            );
            assert_eq!(
                (ops.import_dk_expecting)(&other_ek, &dk).map(|_| ()),
                Err(Error::EncapsulationKeyMismatch),
                "{} pair {pair}",
                ops.name
            );
            assert_eq!(
                (ops.import_dk_expecting)(&ek, &dk[1..]).map(|_| ()),
                Err(Error::InvalidLength),
                "{}",
                ops.name
            );
            // ŝ of the other key: the public key matches, the relation
            // check refuses.
            let (_, other_dk) = key(ops, &[pair.wrapping_add(100); 64]);
            let mut swapped = dk.clone();
            swapped[..384 * ops.k].copy_from_slice(&other_dk[..384 * ops.k]);
            assert_eq!(
                (ops.import_dk_expecting)(&ek, &swapped).map(|_| ()),
                Err(Error::InvalidDecapsulationKey),
                "{} pair {pair}",
                ops.name
            );
        }
    }
}
