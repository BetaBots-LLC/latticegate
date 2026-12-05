//! C2SP CCTV ML-KEM vectors (`vectors/cctv/ML-KEM/`, commit pinned in
//! `vectors/PINS.txt`).
//!
//! # Which files apply to the final FIPS 203
//!
//! The CCTV ML-KEM directory was generated against FIPS 203 ipd (the August
//! 2023 draft) with the matrix-index order that the final standard restored.
//! FIPS 203 Appendix C.2 lists the only other change that alters inputs and
//! outputs: K-PKE.KeyGen line 1 became `(ρ, σ) ← G(d‖k)`, where the draft had
//! `G(d)`. Consequently:
//!
//! | File | Inputs → outputs it pins | Valid for final FIPS 203? |
//! |---|---|---|
//! | `modulus/*.txt` | invalid `ek` → rejection | **Yes**: no key generation involved; the modulus check is unchanged (Section 7.2) |
//! | `strcmp/*.txt` | expanded `dk`, `c` → `K` | **Yes**: decapsulation only, unchanged |
//! | `unluckysample/*.txt` | `d`,`z` → `ek`,`dk` | **No** for this one step (draft `G(d)`); proved below |
//! | | `ek`,`m` → `c`,`K` and `dk`,`c` → `K` | **Yes**: encapsulation and decapsulation, unchanged |
//! | `intermediate/*.txt` | `d` → `(ρ, σ)` | **No** (draft `G(d)`); proved below |
//! | | `(ρ, σ)` onwards, `ek`,`m` → `c`,`K`, `dk`,`c` → `K` | **Yes**; every intermediate value is checked by the unit test `tests_cctv::cctv_intermediate_values` |
//! | README accumulated hashes | `d`,`z`,`m`,`ct` streams → hash | **No**: every iteration starts from `d` under the draft `G(d)`. Replaced by the final-standard accumulated run in `tests/accumulated.rs` |
//!
//! For every file where key generation from `d` is excluded, the test below
//! *proves* the reason rather than asserting it: it shows that the `ρ` inside
//! the file's `ek` equals the first half of `SHA3-512(d)` (the draft) and
//! differs from that of `SHA3-512(d‖k)` (the final standard), and that every
//! other input/output pair in the file passes. The unit test
//! `tests_cctv::cctv_unlucky_rho_needs_more_than_575_xof_bytes` shows that
//! the `ρ` of each unlucky `ek` still drives SampleNTT past 575 XOF bytes, so
//! encapsulating to that `ek` still exercises the rare long path.

#![allow(missing_docs, clippy::print_stdout)]

mod common;

use common::{
    ALL, Ops, array32, by_name, cctv_field, implicit_rejection_key, parse_cctv, read, unhex,
};
use latticegate_keccak::Sha3_512;
use latticegate_mlkem::Error;

/// FIPS 203 Section 7.2, modulus check: every line is an encapsulation key
/// of the right length with exactly one coefficient in `[q, 4096)`.
#[test]
fn cctv_modulus_keys_are_rejected() {
    let expected = [
        ("ML-KEM-512", 775),
        ("ML-KEM-768", 780),
        ("ML-KEM-1024", 1040),
    ];
    for (name, count) in expected {
        let ops = by_name(name);
        let file = format!("cctv/ML-KEM/modulus/{name}.txt");
        let mut ran = 0;
        for line in read(&file).lines().filter(|l| !l.is_empty()) {
            let ek = unhex(line);
            assert_eq!(ek.len(), ops.ek_len, "{file} line {ran}");
            assert_eq!(
                (ops.import_ek)(&ek),
                Err(Error::InvalidEncapsulationKey),
                "{file} line {ran}"
            );
            // An unchecked key can never reach encapsulation.
            assert_eq!(
                (ops.encaps)(&ek, &[0u8; 32]).map(|_| ()),
                Err(Error::InvalidEncapsulationKey)
            );
            ran += 1;
        }
        println!("{file}: {ran} invalid keys rejected");
        assert_eq!(ran, count, "{file}");
    }
}

/// Decapsulation of a ciphertext whose re-encryption agrees with it up to a
/// zero byte: an early-terminating comparison would accept it. The correct
/// result is the implicit-rejection key, checked against both the file and
/// an independent computation of `J(z‖c)`.
#[test]
fn cctv_strcmp_ciphertexts_are_implicitly_rejected() {
    let mut ran = 0;
    for ops in &ALL {
        let file = format!("cctv/ML-KEM/strcmp/{}.txt", ops.name);
        let lines = parse_cctv(&file);
        assert_eq!(lines.len(), 3, "{file}");
        let dk = unhex(cctv_field(&lines, "dk"));
        let c = unhex(cctv_field(&lines, "c"));
        let k = unhex(cctv_field(&lines, "K"));
        assert_eq!(c[0], 0, "{file}: the ciphertext starts with a zero byte");
        let got = (ops.decaps_expanded)(&dk, &c).expect("valid inputs");
        assert_eq!(got.to_vec(), k, "{file}");
        assert_eq!(got, implicit_rejection_key(&dk, &c), "{file}");
        ran += 1;
    }
    assert_eq!(ran, 3);
}

/// `ρ` (the last 32 bytes of `ek`) is the first half of `G(d)` from the
/// draft, not of `G(d‖k)` from the final standard. Panics otherwise.
fn assert_generated_with_draft_key_derivation(ops: &Ops, file: &str, d: &[u8], ek: &[u8]) {
    let rho = &ek[ek.len() - 32..];
    let draft = Sha3_512::digest(d);
    let mut hasher = Sha3_512::new();
    hasher.update(d);
    hasher.update(&[u8::try_from(ops.k).expect("small")]);
    let final_standard = hasher.finalize();
    assert_eq!(&draft[..32], rho, "{file}: ρ = G(d) (FIPS 203 ipd)");
    assert_ne!(
        &final_standard[..32],
        rho,
        "{file}: ρ ≠ G(d‖k) (final FIPS 203)"
    );
}

/// Runs the parts of an unlucky-sample or intermediate-values file that the
/// final standard did not change. Returns the number of checks made.
fn check_draft_era_file(ops: &Ops, file: &str) -> usize {
    let lines = parse_cctv(file);
    let d = unhex(cctv_field(&lines, "d"));
    let z = unhex(cctv_field(&lines, "z"));
    let ek = unhex(cctv_field(&lines, "ek"));
    let dk = unhex(cctv_field(&lines, "dk"));
    let m = array32(&unhex(cctv_field(&lines, "m")));
    let k = unhex(cctv_field(&lines, "K"));
    let c = unhex(cctv_field(&lines, "c"));

    // Excluded step, with proof: key generation from d.
    assert_generated_with_draft_key_derivation(ops, file, &d, &ek);
    let seed = [d, z].concat();
    let (final_ek, _) = (ops.keygen)(&seed).expect("valid seed");
    assert_ne!(
        final_ek, ek,
        "{file}: final-standard key generation must differ"
    );

    // Encapsulation to the file's ek (Algorithm 17).
    assert_eq!((ops.import_ek)(&ek).expect("valid ek"), ek, "{file}");
    let (got_c, got_k) = (ops.encaps)(&ek, &m).expect("valid ek");
    assert_eq!(got_c, c, "{file}: c");
    assert_eq!(got_k.to_vec(), k, "{file}: K");

    // Decapsulation with the file's expanded dk (Algorithm 18).
    let (dk_ek, re_encoded) = (ops.import_dk)(&dk).expect("valid dk");
    assert_eq!(dk_ek, ek, "{file}: ek embedded in dk");
    assert_eq!(re_encoded, dk, "{file}: dk round trip");
    let got = (ops.decaps_expanded)(&dk, &c).expect("valid inputs");
    assert_eq!(got.to_vec(), k, "{file}: decapsulated K");
    // A one-byte change is implicitly rejected.
    let mut modified = c.clone();
    modified[0] ^= 1;
    let rejected = (ops.decaps_expanded)(&dk, &modified).expect("valid inputs");
    assert_eq!(rejected, implicit_rejection_key(&dk, &modified), "{file}");
    7
}

#[test]
fn cctv_unlucky_sample_vectors() {
    let mut checks = 0;
    for ops in &ALL {
        let file = format!("cctv/ML-KEM/unluckysample/{}.txt", ops.name);
        assert_eq!(parse_cctv(&file).len(), 7, "{file}");
        checks += check_draft_era_file(ops, &file);
    }
    assert_eq!(checks, 21);
}

#[test]
fn cctv_intermediate_files_through_the_public_api() {
    let mut checks = 0;
    for ops in &ALL {
        let file = format!("cctv/ML-KEM/intermediate/{}.txt", ops.name);
        assert_eq!(parse_cctv(&file).len(), 39, "{file}");
        checks += check_draft_era_file(ops, &file);
    }
    assert_eq!(checks, 21);
}
