//! An independent reference for the relation check of the expanded-key
//! import, written from the text of FIPS 203 with plain integer arithmetic
//! (no code of the crate under test; SHAKE128 from `latticegate-keccak`, as
//! `implicit_rejection_key` uses SHAKE256 from it).
//!
//! An expanded key `dk_PKE‖ek‖H(ek)‖z` holds `ŝ` and `ek = t̂‖ρ`. Algorithm 13
//! makes `t̂ = Â ∘ ŝ + ê` (line 18) from `s` and `e` sampled with
//! SamplePolyCBD_η1 (lines 9 and 13), whose coefficients lie in `[−η1, η1]`
//! (Algorithm 8, line 5). [`relation`] recomputes `s = NTT⁻¹(ŝ)` and
//! `e = NTT⁻¹(t̂ − Â ∘ ŝ)` and reports whether each stays in that range.

const Q: i64 = 3329;

/// A polynomial or NTT representation, coefficients in `[0, q)`.
pub type Poly = [i64; 256];

/// `BitRev_7(i)` (FIPS 203, Section 4.3).
fn bit_rev7(i: usize) -> usize {
    (0..7).fold(0, |reversed, bit| {
        reversed | (((i >> bit) & 1) << (6 - bit))
    })
}

fn pow_mod(base: i64, exponent: usize) -> i64 {
    (0..exponent).fold(1, |acc, _| acc * base % Q)
}

/// `ζ^{BitRev_7(i)} mod q`, `ζ = 17`.
fn zeta(i: usize) -> i64 {
    pow_mod(17, bit_rev7(i))
}

/// FIPS 203, Algorithm 9 (NTT).
pub fn ntt(f: &Poly) -> Poly {
    let mut f = *f;
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        for start in (0..256).step_by(2 * len) {
            let z = zeta(i);
            i += 1;
            for j in start..start + len {
                let t = z * f[j + len] % Q;
                f[j + len] = (f[j] - t).rem_euclid(Q);
                f[j] = (f[j] + t) % Q;
            }
        }
        len /= 2;
    }
    f
}

/// FIPS 203, Algorithm 10 (NTT⁻¹).
pub fn inverse_ntt(f: &Poly) -> Poly {
    let mut f = *f;
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        for start in (0..256).step_by(2 * len) {
            let z = zeta(i);
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = (t + f[j + len]) % Q;
                f[j + len] = (z * (f[j + len] - t)).rem_euclid(Q);
            }
        }
        len *= 2;
    }
    f.map(|c| c * 3303 % Q)
}

/// FIPS 203, Algorithms 11 and 12: `f̂ ×_{T_q} ĝ`.
pub fn multiply_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0; 256];
    for i in 0..128 {
        let gamma = pow_mod(17, 2 * bit_rev7(i) + 1);
        let (a0, a1, b0, b1) = (f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]);
        h[2 * i] = (a0 * b0 + a1 * b1 % Q * gamma) % Q;
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
    }
    h
}

/// FIPS 203, Algorithm 7 (SampleNTT) of `ρ‖j‖i`.
pub fn sample_ntt(rho: &[u8], j: u8, i: u8) -> Poly {
    let mut xof = latticegate_keccak::Shake128::new();
    xof.absorb(rho);
    xof.absorb(&[j, i]);
    let mut reader = xof.finalize();
    let mut out = [0; 256];
    let mut filled = 0;
    while filled < 256 {
        let mut c = [0u8; 3];
        reader.squeeze(&mut c);
        let d1 = i64::from(c[0]) + 256 * (i64::from(c[1]) % 16);
        let d2 = i64::from(c[1]) / 16 + 16 * i64::from(c[2]);
        if d1 < Q {
            out[filled] = d1;
            filled += 1;
        }
        if d2 < Q && filled < 256 {
            out[filled] = d2;
            filled += 1;
        }
    }
    out
}

/// FIPS 203, Algorithm 6 with `d = 12`, of `k` consecutive polynomials:
/// each 12-bit value reduced modulo `q`.
pub fn byte_decode_12(bytes: &[u8]) -> Vec<Poly> {
    bytes
        .chunks_exact(384)
        .map(|chunk| {
            let mut f = [0; 256];
            for (pair, c) in chunk.chunks_exact(3).enumerate() {
                let d1 = i64::from(c[0]) | ((i64::from(c[1]) & 15) << 8);
                let d2 = (i64::from(c[1]) >> 4) | (i64::from(c[2]) << 4);
                f[2 * pair] = d1 % Q;
                f[2 * pair + 1] = d2 % Q;
            }
            f
        })
        .collect()
}

/// FIPS 203, Algorithm 5 with `d = 12`, of consecutive polynomials.
pub fn byte_encode_12(polys: &[Poly]) -> Vec<u8> {
    let mut out = Vec::with_capacity(384 * polys.len());
    for f in polys {
        for pair in f.chunks_exact(2) {
            let (a, b) = (pair[0], pair[1]);
            out.push(a.to_le_bytes()[0]);
            out.push(((a >> 8) | ((b & 0x0f) << 4)).to_le_bytes()[0]);
            out.push((b >> 4).to_le_bytes()[0]);
        }
    }
    out
}

/// `x` as an integer in `(−q/2, q/2]`.
pub fn centred(x: i64) -> i64 {
    if x > Q / 2 { x - Q } else { x }
}

/// A short polynomial as an element of `Z_q^256`.
pub fn from_centred(f: &[i64; 256]) -> Poly {
    f.map(|c| c.rem_euclid(Q))
}

/// The matrix `Â[i][j] = SampleNTT(ρ‖j‖i)` (Algorithm 13, lines 3–7).
pub fn matrix(rho: &[u8], k: usize) -> Vec<Vec<Poly>> {
    (0..k)
        .map(|i| {
            (0..k)
                .map(|j| sample_ntt(rho, u8::try_from(j).unwrap(), u8::try_from(i).unwrap()))
                .collect()
        })
        .collect()
}

/// `s` and `e` of an expanded key of rank `k`, as centred integers:
/// `(NTT⁻¹(ŝ), NTT⁻¹(t̂ − Â ∘ ŝ))`.
pub fn secret_and_error(dk: &[u8], k: usize) -> (Vec<[i64; 256]>, Vec<[i64; 256]>) {
    let s_hat = byte_decode_12(&dk[..384 * k]);
    let t_hat = byte_decode_12(&dk[384 * k..768 * k]);
    let rho = &dk[768 * k..768 * k + 32];
    let a = matrix(rho, k);
    let s = s_hat.iter().map(|p| inverse_ntt(p).map(centred)).collect();
    let e = (0..k)
        .map(|i| {
            let mut acc = t_hat[i];
            for (a_ij, s_j) in a[i].iter().zip(&s_hat) {
                let product = multiply_ntts(a_ij, s_j);
                for (x, y) in acc.iter_mut().zip(product) {
                    *x = (*x - y).rem_euclid(Q);
                }
            }
            inverse_ntt(&acc).map(centred)
        })
        .collect();
    (s, e)
}

/// Whether `s` and `e` of the expanded key `dk` (rank `k`) have every
/// coefficient in `[−η1, η1]`: `(s within, e within)`.
pub fn relation(dk: &[u8], k: usize, eta1: i64) -> (bool, bool) {
    let (s, e) = secret_and_error(dk, k);
    let within = |v: &[[i64; 256]]| v.iter().flatten().all(|c| c.abs() <= eta1);
    (within(&s), within(&e))
}

/// The encryption key `t̂‖ρ` and decryption key `ŝ` (both encoded) for the
/// short `s` and `e` given as centred integers: Algorithm 13, lines 16–20,
/// with `s` and `e` chosen by the caller instead of sampled.
pub fn key_from_short(rho: &[u8; 32], s: &[[i64; 256]], e: &[[i64; 256]]) -> (Vec<u8>, Vec<u8>) {
    let k = s.len();
    let a = matrix(rho, k);
    let s_hat: Vec<Poly> = s.iter().map(|p| ntt(&from_centred(p))).collect();
    let t_hat: Vec<Poly> = (0..k)
        .map(|i| {
            let mut acc = ntt(&from_centred(&e[i]));
            for (a_ij, s_j) in a[i].iter().zip(&s_hat) {
                let product = multiply_ntts(a_ij, s_j);
                for (x, y) in acc.iter_mut().zip(product) {
                    *x = (*x + y) % Q;
                }
            }
            acc
        })
        .collect();
    let mut ek = byte_encode_12(&t_hat);
    ek.extend_from_slice(rho);
    (ek, byte_encode_12(&s_hat))
}
