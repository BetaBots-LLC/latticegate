//! C2SP CCTV intermediate values (`vectors/cctv/ML-KEM/intermediate/`) and
//! the SampleNTT property of the CCTV "unlucky" vectors.
//!
//! These tests need the internal steps of K-PKE, so they live beside the code
//! rather than under `tests/`.
//!
//! # Which CCTV values apply to the final standard
//!
//! The CCTV ML-KEM directory targets FIPS 203 ipd (August 2023) with the
//! matrix-index fix that the final standard adopted. FIPS 203 Appendix C.2
//! lists exactly one other input/output change between ipd and the final
//! standard: line 1 of K-PKE.KeyGen became `(ρ, σ) ← G(d‖k)` instead of
//! `G(d)`. Every value computed from `(ρ, σ)` onwards, and all of
//! encapsulation and decapsulation, is therefore unaffected. The test below
//! *proves* this for each file rather than assuming it: it checks that the
//! file's `(ρ, σ)` equals `G(d)` (the draft) and differs from `G(d‖k)` (the
//! final standard), and then checks every later intermediate value against
//! this implementation starting from the file's `(ρ, σ)`.

use crate::encode::{byte_encode_12, compress_and_encode, decode_and_decompress, decode_message};
use crate::field::compress;
use crate::hash::{hash_g, hash_h, hash_j};
use crate::kem::{DecapsulationKeyInner, EncapsulationKeyInner, decaps_internal, encaps_internal};
use crate::kpke::{
    ETA2, expand_a, index_byte, kpke_decrypt, kpke_encrypt, kpke_keygen_from_seeds, sample_vector,
};
use crate::poly::{Poly, inverse_ntt, multiply_ntts_accumulate, ntt};
use crate::sample::sample_ntt;
use std::string::String;
use std::vec::Vec;

fn vector_path(relative: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/cctv/ML-KEM")
        .join(relative)
}

/// One line of a CCTV text file: `name = value` or `name = value = value`.
/// A line may give a polynomial both as decimal coefficients and as hex
/// (`v = {600, 669, …} = 58d2…`), or carry an alias
/// (`dkPKE = NTT(s) = 2d17…`).
type Line = (String, Vec<String>);

/// The lines of a CCTV text file, in order.
fn parse(relative: &str) -> Vec<Line> {
    let path = vector_path(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut parts = line.split(" = ").map(|part| String::from(part.trim()));
            let name = parts.next().expect("name");
            (name, parts.collect())
        })
        .collect()
}

/// The values of the `occurrence`-th line called `name` (0-based).
fn values<'a>(lines: &'a [Line], name: &str, occurrence: usize) -> &'a [String] {
    &lines
        .iter()
        .filter(|(n, _)| n == name)
        .nth(occurrence)
        .unwrap_or_else(|| panic!("missing {name} #{occurrence}"))
        .1
}

/// The hex value (always the last one) of a line.
fn bytes(lines: &[Line], name: &str, occurrence: usize) -> Vec<u8> {
    let last = values(lines, name, occurrence).last().expect("value");
    hex::decode(last).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn array32(lines: &[Line], name: &str) -> [u8; 32] {
    bytes(lines, name, 0).try_into().expect("32 bytes")
}

/// The decimal-coefficient value (`{…}`) of a line.
fn decimals(lines: &[Line], name: &str) -> Vec<u32> {
    values(lines, name, 0)
        .iter()
        .find(|v| v.starts_with('{'))
        .unwrap_or_else(|| panic!("{name} has no decimal form"))
        .trim_matches(|c| c == '{' || c == '}')
        .split(',')
        .map(|v| v.trim().parse().expect("decimal"))
        .collect()
}

fn coefficients(p: &Poly) -> Vec<u32> {
    p.0.iter().map(|c| c.value()).collect()
}

fn encode_vector(polys: &[Poly]) -> Vec<u8> {
    let mut out = std::vec![0u8; 384 * polys.len()];
    for (p, chunk) in polys.iter().zip(out.chunks_exact_mut(384)) {
        byte_encode_12(p, chunk);
    }
    out
}

/// Runs every intermediate value of one CCTV file through the corresponding
/// step of this implementation. Returns the number of values compared.
fn check_intermediate_file<const K: usize, const ETA1: usize, const DU: usize, const DV: usize>(
    file: &str,
) -> usize {
    let v = parse(file);
    let mut compared = 0;
    let mut check = |name: &str, got: Vec<u8>, expected: Vec<u8>| {
        assert_eq!(hex::encode(got), hex::encode(expected), "{file}: {name}");
        compared += 1;
    };

    // --- The one step that differs: ρ‖σ = G(d) in the draft, G(d‖k) now.
    let d = array32(&v, "d");
    let rho = array32(&v, "ρ");
    let sigma = array32(&v, "σ");
    let (mut draft_rho, mut draft_sigma) = ([0u8; 32], [0u8; 32]);
    hash_g(&d, &[], &mut draft_rho, &mut draft_sigma);
    assert_eq!(
        (draft_rho, draft_sigma),
        (rho, sigma),
        "{file}: (ρ, σ) = G(d) (FIPS 203 ipd)"
    );
    let (mut final_rho, mut final_sigma) = ([0u8; 32], [0u8; 32]);
    hash_g(&d, &[index_byte(K)], &mut final_rho, &mut final_sigma);
    assert_ne!(
        final_rho, rho,
        "{file}: the final standard's G(d‖k) must differ"
    );

    // --- K-PKE.KeyGen from (ρ, σ).
    let mut a_hat = [const { [const { Poly::ZERO }; K] }; K];
    expand_a::<K>(&rho, &mut a_hat);
    let a_rows: Vec<Poly> = a_hat.iter().flat_map(|row| row.iter().cloned()).collect();
    check("A", encode_vector(&a_rows), bytes(&v, "A", 0));
    assert_eq!(
        coefficients(&a_hat[0][0]),
        decimals(&v, "A[0, 0]"),
        "{file}: A[0, 0]"
    );

    let mut s = [const { Poly::ZERO }; K];
    let mut e = [const { Poly::ZERO }; K];
    let mut n = 0;
    sample_vector::<K, ETA1>(&sigma, &mut n, &mut s);
    sample_vector::<K, ETA1>(&sigma, &mut n, &mut e);
    check("s", encode_vector(&s), bytes(&v, "s", 0));
    assert_eq!(coefficients(&s[0]), decimals(&v, "s[0]"), "{file}: s[0]");
    check("e", encode_vector(&e), bytes(&v, "e", 0));
    for p in s.iter_mut().chain(e.iter_mut()) {
        ntt(p);
    }
    assert_eq!(
        coefficients(&s[0]),
        decimals(&v, "NTT(s[0])"),
        "{file}: NTT(s[0])"
    );
    check("NTT(s)", encode_vector(&s), bytes(&v, "dkPKE", 0));
    check("NTT(e)", encode_vector(&e), bytes(&v, "NTT(e)", 0));

    let mut s_hat = [const { Poly::ZERO }; K];
    let mut ek_inner = EncapsulationKeyInner::<K>::EMPTY;
    kpke_keygen_from_seeds::<K, ETA1>(&rho, &sigma, &mut s_hat, &mut ek_inner);
    check("t", encode_vector(&ek_inner.t_hat), bytes(&v, "t", 0));
    let mut ek = std::vec![0u8; 384 * K + 32];
    ek_inner.encode(&mut ek);
    check("ek", ek.clone(), bytes(&v, "ek", 0));
    // The file's second line labelled "dkPKE" holds ek_PKE (its value is
    // byte-for-byte the ek line, ending in ρ): Algorithm 16 line 2,
    // ek ← ek_PKE. dk_PKE itself was checked above as "dkPKE = NTT(s)".
    check("ekPKE", ek.clone(), bytes(&v, "dkPKE", 1));
    check(
        "dkPKE (from keygen)",
        encode_vector(&s_hat),
        bytes(&v, "dkPKE", 0),
    );
    check("H(ek)", hash_h(&ek).to_vec(), bytes(&v, "H(ek)", 0));
    check("cached H(ek)", ek_inner.h.to_vec(), bytes(&v, "H(ek)", 0));
    let z = array32(&v, "z");
    let mut dk = encode_vector(&s_hat);
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&ek_inner.h);
    dk.extend_from_slice(&z);
    check("dk", dk.clone(), bytes(&v, "dk", 0));

    // The expanded dk of the file passes the Section 7.3 checks and the
    // relation check of the import.
    let mut dk_inner = DecapsulationKeyInner::<K>::EMPTY;
    dk_inner
        .decode_checked::<ETA1>(&dk)
        .expect("dk passes the checks");

    // --- ML-KEM.Encaps_internal and K-PKE.Encrypt.
    let m = array32(&v, "m");
    let (mut shared_key, mut r) = ([0u8; 32], [0u8; 32]);
    hash_g(&m, &ek_inner.h, &mut shared_key, &mut r);
    check("K", shared_key.to_vec(), bytes(&v, "K", 0));
    check("r", r.to_vec(), bytes(&v, "r", 0));

    let mut mu = Poly::ZERO;
    decode_message(&m, &mut mu);
    check(
        "μ",
        encode_vector(core::slice::from_ref(&mu)),
        bytes(&v, "μ", 0),
    );
    let a_transposed: Vec<Poly> = (0..K)
        .flat_map(|i| (0..K).map(move |j| (i, j)))
        .map(|(i, j)| a_hat[j][i].clone())
        .collect();
    check("A^T", encode_vector(&a_transposed), bytes(&v, "A^T", 0));

    let mut y = [const { Poly::ZERO }; K];
    let mut e1 = [const { Poly::ZERO }; K];
    let mut e2 = [Poly::ZERO];
    let mut n = 0;
    sample_vector::<K, ETA1>(&r, &mut n, &mut y);
    sample_vector::<K, ETA2>(&r, &mut n, &mut e1);
    sample_vector::<1, ETA2>(&r, &mut n, &mut e2);
    check("r (vector y)", encode_vector(&y), bytes(&v, "r", 1));
    check("e1", encode_vector(&e1), bytes(&v, "e1", 0));
    check("e2", encode_vector(&e2), bytes(&v, "e2", 0));
    for p in &mut y {
        ntt(p);
    }
    check("NTT(r)", encode_vector(&y), bytes(&v, "NTT(r)", 0));

    let mut u = [const { Poly::ZERO }; K];
    for (i, u_i) in u.iter_mut().enumerate() {
        for (j, y_j) in y.iter().enumerate() {
            multiply_ntts_accumulate(u_i, &a_hat[j][i], y_j);
        }
        inverse_ntt(u_i);
        u_i.add_assign(&e1[i]);
    }
    check("u", encode_vector(&u), bytes(&v, "u", 0));
    assert_eq!(coefficients(&u[0]), decimals(&v, "u[0]"), "{file}: u[0]");
    let compressed: Vec<u32> = u[0].0.iter().map(|&x| compress::<DU>(x)).collect();
    assert_eq!(
        compressed,
        decimals(&v, "compress(u[0])"),
        "{file}: compress(u[0])"
    );
    let mut c1 = std::vec![0u8; 32 * DU * K];
    for (u_i, chunk) in u.iter().zip(c1.chunks_exact_mut(32 * DU)) {
        compress_and_encode::<DU>(u_i, chunk);
    }
    check("c1", c1.clone(), bytes(&v, "c1", 0));

    let mut v_poly = Poly::ZERO;
    for (t_j, y_j) in ek_inner.t_hat.iter().zip(y.iter()) {
        multiply_ntts_accumulate(&mut v_poly, t_j, y_j);
    }
    inverse_ntt(&mut v_poly);
    v_poly.add_assign(&e2[0]);
    v_poly.add_assign(&mu);
    assert_eq!(coefficients(&v_poly), decimals(&v, "v"), "{file}: v");
    let compressed: Vec<u32> = v_poly.0.iter().map(|&x| compress::<DV>(x)).collect();
    assert_eq!(
        compressed,
        decimals(&v, "compress(v)"),
        "{file}: compress(v)"
    );
    let mut c2 = std::vec![0u8; 32 * DV];
    compress_and_encode::<DV>(&v_poly, &mut c2);
    check("c2", c2.clone(), bytes(&v, "c2", 0));

    let expected_c = bytes(&v, "c", 0);
    let mut c = std::vec![0u8; 32 * (DU * K + DV)];
    kpke_encrypt::<K, ETA1, DU, DV>(&ek_inner, &m, &r, &mut c);
    check("c (K-PKE.Encrypt)", c.clone(), expected_c.clone());
    check("c1‖c2", [c1, c2].concat(), expected_c.clone());
    let mut c_encaps = std::vec![0u8; c.len()];
    let mut shared = [0u8; 32];
    encaps_internal::<K, ETA1, DU, DV>(&ek_inner, &m, &mut c_encaps, &mut shared);
    check("c (Encaps_internal)", c_encaps, expected_c.clone());
    check("K (Encaps_internal)", shared.to_vec(), bytes(&v, "K", 0));

    // --- K-PKE.Decrypt and ML-KEM.Decaps_internal.
    let (c1, c2) = c.split_at(32 * DU * K);
    let mut u_d = [const { Poly::ZERO }; K];
    for (u_i, chunk) in u_d.iter_mut().zip(c1.chunks_exact(32 * DU)) {
        decode_and_decompress::<DU>(chunk, u_i);
    }
    check("uᵈ", encode_vector(&u_d), bytes(&v, "uᵈ", 0));
    for p in &mut u_d {
        ntt(p);
    }
    check("NTT(uᵈ)", encode_vector(&u_d), bytes(&v, "NTT(uᵈ)", 0));
    let mut v_d = Poly::ZERO;
    decode_and_decompress::<DV>(c2, &mut v_d);
    check(
        "vᵈ",
        encode_vector(core::slice::from_ref(&v_d)),
        bytes(&v, "vᵈ", 0),
    );
    let mut w = Poly::ZERO;
    for (s_j, u_j) in s_hat.iter().zip(u_d.iter()) {
        multiply_ntts_accumulate(&mut w, s_j, u_j);
    }
    inverse_ntt(&mut w);
    w.reverse_sub_assign(&v_d);
    check(
        "w",
        encode_vector(core::slice::from_ref(&w)),
        bytes(&v, "w", 0),
    );
    let mut m_prime = [0u8; 32];
    kpke_decrypt::<K, DU, DV>(&s_hat, &c, &mut m_prime);
    check("m' (K-PKE.Decrypt)", m_prime.to_vec(), m.to_vec());
    let mut k_bar = [0u8; 32];
    hash_j(&z, &c, &mut k_bar);
    check("KBar", k_bar.to_vec(), bytes(&v, "KBar", 0));
    let mut decapsulated = [0u8; 32];
    decaps_internal::<K, ETA1, DU, DV>(&dk_inner, &c, &mut decapsulated);
    check(
        "K (Decaps_internal)",
        decapsulated.to_vec(),
        bytes(&v, "K", 0),
    );

    compared
}

/// Every intermediate value of the three CCTV files, from `(ρ, σ)` onwards.
#[test]
fn cctv_intermediate_values() {
    // 34 byte-string comparisons per file (the decimal arrays are compared
    // in addition, with their own assertions).
    assert_eq!(
        check_intermediate_file::<2, 3, 10, 4>("intermediate/ML-KEM-512.txt"),
        34
    );
    assert_eq!(
        check_intermediate_file::<3, 2, 10, 4>("intermediate/ML-KEM-768.txt"),
        34
    );
    assert_eq!(
        check_intermediate_file::<4, 2, 11, 5>("intermediate/ML-KEM-1024.txt"),
        34
    );
}

/// The CCTV "unlucky" vectors were brute-forced on `d` under the draft's
/// `G(d)`, so `d` no longer leads to the same `ρ`. But the files also give
/// the resulting encapsulation key, which contains `ρ` itself: expanding `Â`
/// from that `ρ` is what needs many XOF bytes. This checks that the property
/// the vectors exist for still holds for the `ρ` in each file's `ek` (more
/// than 575 bytes of SHAKE128 output for some entry of `Â`), so that running
/// the files' `ek` through encapsulation (in `tests/cctv.rs`) still
/// exercises the long path of SampleNTT.
#[test]
fn cctv_unlucky_rho_needs_more_than_575_xof_bytes() {
    let mut files = 0;
    for (file, k) in [
        ("unluckysample/ML-KEM-512.txt", 2usize),
        ("unluckysample/ML-KEM-768.txt", 3),
        ("unluckysample/ML-KEM-1024.txt", 4),
    ] {
        let v = parse(file);
        let ek = bytes(&v, "ek", 0);
        assert_eq!(ek.len(), 384 * k + 32);
        let rho = &ek[384 * k..];
        let mut most = 0;
        let mut b = [0u8; 34];
        b[..32].copy_from_slice(rho);
        for i in 0..k {
            for j in 0..k {
                b[32] = index_byte(j);
                b[33] = index_byte(i);
                let mut a_hat = Poly::ZERO;
                most = most.max(sample_ntt(&b, &mut a_hat));
            }
        }
        assert!(most > 575, "{file}: SampleNTT read only {most} bytes");
        files += 1;
    }
    assert_eq!(files, 3);
}
