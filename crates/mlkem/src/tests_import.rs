//! Algorithm 18 with expanded keys that the import refuses, and the import's
//! relation check from the inside.
//!
//! The import (`decode_checked`) refuses an expanded key whose `ŝ` does not
//! belong to its encapsulation key. Two sets of known answers use such keys:
//! the 36 "m' mismatch" keys of the NIST ACVP `FIPS203-tr1` vectors and the
//! boundary keys of `tests/boundaries.rs`. They still pin what Algorithm 18
//! computes, so these tests decode the keys with every check but the
//! relation check (`decode_without_relation_check`, test builds only) and
//! run the internal decapsulation that the public API runs, against the
//! same expected values. No vector is dropped or changed.

use std::string::String;
use std::vec::Vec;

use latticegate_keccak::{Sha3_256, Shake128};

use crate::ct_util::declassify_choice;
use crate::hash::hash_j;
use crate::kem::{DecapsulationKeyInner, EncapsulationKeyInner, decaps_internal, encaps_internal};
use crate::kpke::key_relation;
use crate::{Error, SEED_LEN};

fn load(relative: &str) -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("cannot parse {relative}: {e}"))
}

fn field(case: &serde_json::Value, name: &str) -> Vec<u8> {
    hex::decode(
        case[name]
            .as_str()
            .unwrap_or_else(|| panic!("missing {name}")),
    )
    .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// One "m' mismatch" case: the import refuses the key because `e` is out
/// of range (and `s` is not), and Algorithm 18 with the key, decoded
/// without that check, gives the vector's `k`, which is `J(z‖c)`.
fn mismatch_case<const K: usize, const ETA1: usize, const DU: usize, const DV: usize>(
    case: &serde_json::Value,
    id: &str,
) {
    let dk = field(case, "dk");
    let c = field(case, "c");
    let k = field(case, "k");

    let mut key = DecapsulationKeyInner::<K>::EMPTY;
    assert_eq!(
        key.decode_checked::<ETA1>(&dk),
        Err(Error::InvalidDecapsulationKey),
        "{id}"
    );

    let mut key = DecapsulationKeyInner::<K>::EMPTY;
    key.decode_without_relation_check(&dk)
        .unwrap_or_else(|e| panic!("{id}: passes the Section 7.3 checks, {e:?}"));
    let (s_within, e_within) = key_relation::<K, ETA1>(&key.s_hat, &key.ek);
    // DECLASSIFY (test code): the two verdicts are what is being checked.
    assert!(declassify_choice(s_within), "{id}: s is within [−η1, η1]");
    assert!(!declassify_choice(e_within), "{id}: e is not");

    let mut out = [0u8; 32];
    decaps_internal::<K, ETA1, DU, DV>(&key, &c, &mut out);
    assert_eq!(out[..], k[..], "{id}: k");
    let mut rejection = [0u8; 32];
    hash_j(&key.z, &c, &mut rejection);
    assert_eq!(out, rejection, "{id}: implicit rejection");
}

/// The 36 "m' mismatch" cases of `FIPS203-tr1`, by `tcId`, through
/// Algorithm 18: the decapsulation known answers that the import's refusal
/// would otherwise leave unchecked (`tests/acvp.rs` pins the refusals).
#[test]
fn acvp_tr1_mismatch_keys_decapsulate_as_the_vectors_say() {
    let set = load("acvp/ML-KEM-encapDecap-FIPS203-tr1/internalProjection.json");
    let mut seen: Vec<(String, u64)> = Vec::new();
    for group in set["testGroups"].as_array().expect("testGroups") {
        if group["function"] != "decapsulation" || group["keyFormat"] != "expanded" {
            continue;
        }
        let parameter_set = group["parameterSet"].as_str().expect("parameterSet");
        for case in group["tests"].as_array().expect("tests") {
            let reason = case["reason"].as_str().expect("reason");
            if !reason.starts_with("m' mismatch") {
                continue;
            }
            let tc_id = case["tcId"].as_u64().expect("tcId");
            let id = std::format!("{parameter_set} tcId {tc_id}");
            match parameter_set {
                "ML-KEM-512" => mismatch_case::<2, 3, 10, 4>(case, &id),
                "ML-KEM-768" => mismatch_case::<3, 2, 10, 4>(case, &id),
                "ML-KEM-1024" => mismatch_case::<4, 2, 11, 5>(case, &id),
                other => panic!("unexpected parameter set {other}"),
            }
            seen.push((String::from(parameter_set), tc_id));
        }
    }
    let ids: Vec<u64> = seen.iter().map(|(_, id)| *id).collect();
    assert_eq!(
        ids,
        [
            16, 20, 22, 23, 24, 28, 29, 30, 35, 37, 39, 41, // ML-KEM-512
            60, 62, 65, 69, 70, 71, 74, 75, 79, 82, 83, 84, // ML-KEM-768
            100, 101, 102, 103, 105, 106, 107, 109, 110, 112, 115, 121, // ML-KEM-1024
        ]
    );
}

/// Packs the 12-bit value `v` into every coefficient slot of `out`.
fn fill_coeffs(out: &mut [u8], v: u16) {
    let [low, high] = v.to_le_bytes();
    for chunk in out.chunks_exact_mut(3) {
        chunk[0] = low;
        chunk[1] = high | (low << 4);
        chunk[2] = (v >> 4).to_le_bytes()[0];
    }
}

/// The boundary digest of `tests/boundaries.rs` (see its module
/// documentation for the inputs and the provenance of the expected values),
/// computed with the internal functions the public API calls, so that the
/// boundary decapsulation keys that the import refuses still run through
/// Algorithm 18.
fn boundary_digest<const K: usize, const ETA1: usize, const DU: usize, const DV: usize>() -> String
{
    let ek_len = 384 * K + 32;
    let dk_len = 768 * K + 96;
    let ct_len = 32 * (DU * K + DV);
    let mut o = Shake128::new();
    let mut cases = 0;
    for v in [0u16, 1, 1664, 1665, 3327, 3328] {
        for rho in [[0u8; 32], [0xffu8; 32]] {
            for m in [[0u8; 32], [0xffu8; 32]] {
                let mut ek = std::vec![0u8; ek_len];
                fill_coeffs(&mut ek[..384 * K], v);
                ek[384 * K..].copy_from_slice(&rho);
                let mut key = EncapsulationKeyInner::<K>::EMPTY;
                key.decode_checked(&ek).expect("all coefficients < q");
                let mut c = std::vec![0u8; ct_len];
                let mut k = [0u8; 32];
                encaps_internal::<K, ETA1, DU, DV>(&key, &m, &mut c, &mut k);
                o.absorb(&c);
                o.absorb(&k);
                cases += 1;
            }
        }
    }
    for sv in [0u16, 1, 1664, 1665, 3328] {
        for ev in [0u16, 3328] {
            let mut dk = std::vec![0u8; dk_len];
            fill_coeffs(&mut dk[..384 * K], sv);
            fill_coeffs(&mut dk[384 * K..768 * K], ev);
            dk[768 * K..768 * K + 32].copy_from_slice(&[0xa5; 32]);
            let h = Sha3_256::digest(&dk[384 * K..768 * K + 32]);
            dk[768 * K + 32..768 * K + 64].copy_from_slice(&h);
            dk[dk_len - 32..].copy_from_slice(&[0x3c; 32]);
            let mut key = DecapsulationKeyInner::<K>::EMPTY;
            key.decode_without_relation_check(&dk)
                .expect("passes the FIPS 203 Section 7.3 checks");
            for cb in [0x00u8, 0xff, 0x55, 0xaa] {
                let c = std::vec![cb; ct_len];
                let mut out = [0u8; 32];
                decaps_internal::<K, ETA1, DU, DV>(&key, &c, &mut out);
                o.absorb(&out);
                cases += 1;
            }
        }
    }
    for seed in [[0u8; SEED_LEN], [0xffu8; SEED_LEN]] {
        let mut key = DecapsulationKeyInner::<K>::EMPTY;
        key.expand_seed::<ETA1>(&seed);
        let mut ek = std::vec![0u8; ek_len];
        key.ek.encode(&mut ek);
        let mut dk = std::vec![0u8; dk_len];
        key.encode(&mut dk);
        o.absorb(&ek);
        o.absorb(&dk);
        cases += 1;
    }
    assert_eq!(cases, 24 + 40 + 2);
    let mut digest = [0u8; 32];
    o.finalize().squeeze(&mut digest);
    hex::encode(digest)
}

/// Expected values: libcrux-ml-kem 0.0.12 and fips203 0.5.0 (identical),
/// unchanged from when `tests/boundaries.rs` computed them through the
/// public API.
#[test]
fn boundary_digests_agree_with_two_independent_implementations() {
    assert_eq!(
        boundary_digest::<2, 3, 10, 4>(),
        "19dcb8a5085deeab241216358fa6bb4369e1fde10adc51219fe4ab523dcbb46e",
        "ML-KEM-512"
    );
    assert_eq!(
        boundary_digest::<3, 2, 10, 4>(),
        "5f2a586fb4983912902e47b666a89963c9610f5e8a91634b7b5d3be99950e187",
        "ML-KEM-768"
    );
    assert_eq!(
        boundary_digest::<4, 2, 11, 5>(),
        "ddccc93744be882ed89ca45e56639b9a949eae011cbf5676498b1867f36fa4f7",
        "ML-KEM-1024"
    );
}

/// A change of `ŝ` confined to one NTT slot (the pair `ŝ[i][2ℓ]`,
/// `ŝ[i][2ℓ+1]` of one polynomial) adds to `s[i]` the polynomial
/// `128⁻¹·(a + b·X)·Σ_{j<128} γ_ℓ^{−j}·X^{2j}`, whose 128 even (if `a ≠ 0`)
/// or odd (if `b ≠ 0`) coefficients are distinct and pairwise not
/// negatives of each other: they cannot all lie in `[−2η1, 2η1]`. So the
/// relation check refuses every such change, whatever the amount. Checked
/// here for every coefficient of `ŝ` of one key per parameter set, with
/// changes of +1, −1 and (q − 1)/2, through the internal check (the public
/// import is checked against an independent reference in `tests/`).
fn one_slot_changes<const K: usize, const ETA1: usize>() {
    let mut key = DecapsulationKeyInner::<K>::EMPTY;
    key.expand_seed::<ETA1>(&[0x5a; SEED_LEN]);
    let (s_within, e_within) = key_relation::<K, ETA1>(&key.s_hat, &key.ek);
    // DECLASSIFY (test code, here and below): the verdicts are what is
    // being checked.
    assert!(declassify_choice(s_within & e_within), "the key itself");
    let mut refused = 0;
    for i in 0..K {
        for position in 0..256 {
            for delta in [1u32, 3328, 1664] {
                let original = key.s_hat[i].0[position];
                key.s_hat[i].0[position] = original + crate::field::Fe::reduce_once(delta);
                let (s_within, _) = key_relation::<K, ETA1>(&key.s_hat, &key.ek);
                assert!(!declassify_choice(s_within), "ŝ[{i}][{position}] + {delta}");
                key.s_hat[i].0[position] = original;
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 3 * 256 * K);
}

#[test]
fn every_change_of_one_coefficient_of_s_hat_moves_s_out_of_range() {
    one_slot_changes::<2, 3>();
    one_slot_changes::<3, 2>();
    one_slot_changes::<4, 2>();
}
