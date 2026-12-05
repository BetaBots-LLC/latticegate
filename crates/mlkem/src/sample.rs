//! The sampling algorithms of FIPS 203, Section 4.2.2.

use latticegate_keccak::Shake128;

use crate::field::{Fe, Q};
use crate::poly::{N, Poly};

/// FIPS 203, Algorithm 7 (SampleNTT): rejection-samples `a_hat ∈ T_q` from
/// the XOF stream of the 34-byte input `B = ρ‖j‖i`.
///
/// **Public data, variable time.** `B` is derived from the public seed `ρ`
/// of the encapsulation key, and the matrix `Â` it produces "does not
/// require any special protections" (FIPS 203, Section 3.3). The rejection
/// branches and the number of XOF bytes read therefore may, and do, depend
/// on the data.
///
/// **Unbounded loop.** As FIPS 203 Appendix B recommends (requirement
/// KEM-R24), the loop has no iteration limit: it reads until 256
/// coefficients have been accepted.
///
/// The XOF is squeezed one 168-byte SHAKE128 block at a time and the block is
/// consumed three bytes per iteration of Algorithm 7's loop. Because
/// successive squeezes return successive parts of one output stream
/// (Algorithm 2 and equation (4.6)), this is the same sequence of 3-byte
/// arrays `C` as squeezing three bytes per iteration.
///
/// Returns the number of XOF bytes the algorithm consumed (three per loop
/// iteration), which the tests use to show that the CCTV "unlucky" vectors
/// still need more than 575 bytes.
pub(crate) fn sample_ntt(b: &[u8; 34], a_hat: &mut Poly) -> usize {
    let mut ctx = Shake128::new();
    ctx.absorb(b);
    let mut ctx = ctx.finalize();
    let mut block = [0u8; Shake128::RATE];
    let mut consumed = 0;
    let mut j = 0;
    'squeeze: while j < N {
        ctx.squeeze(&mut block);
        for c in block.chunks_exact(3) {
            consumed += 3;
            let d1 = u32::from(c[0]) + 256 * (u32::from(c[1]) & 15);
            let d2 = (u32::from(c[1]) >> 4) + 16 * u32::from(c[2]);
            if d1 < Q {
                a_hat.0[j] = Fe::reduce_once(d1);
                j += 1;
            }
            if d2 < Q && j < N {
                a_hat.0[j] = Fe::reduce_once(d2);
                j += 1;
            }
            if j == N {
                break 'squeeze;
            }
        }
    }
    consumed
}

/// FIPS 203, Algorithm 8 (SamplePolyCBD_η): samples `f` from the centred
/// binomial distribution `D_η(R_q)` using the `64·η` bytes of `b`.
///
/// **Secret data, constant time.** `b` is PRF output keyed by a secret seed.
/// Bits are read at public positions, summed, and `x - y mod q` is formed as
/// `x + q - y` in `[q - η, q + η]` followed by the constant-time
/// [`Fe::reduce_once`]; there is no branch or table lookup on the bits.
pub(crate) fn sample_poly_cbd<const ETA: usize>(b: &[u8], f: &mut Poly) {
    assert_eq!(b.len(), 64 * ETA, "SamplePolyCBD input length");
    let bit = |index: usize| u32::from(b[index >> 3] >> (index & 7)) & 1;
    for (i, coefficient) in f.0.iter_mut().enumerate() {
        let mut x = 0;
        let mut y = 0;
        for j in 0..ETA {
            x += bit(2 * i * ETA + j);
            y += bit(2 * i * ETA + ETA + j);
        }
        *coefficient = Fe::reduce_once(x + Q - y);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TestRng;

    fn check_cbd<const ETA: usize>() {
        let mut rng = TestRng(20 + u64::try_from(ETA).expect("small"));
        let mut histogram = [0usize; 7];
        for _ in 0..200 {
            let mut b = std::vec![0u8; 64 * ETA];
            for byte in &mut b {
                *byte = rng.next_u64().to_le_bytes()[0];
            }
            let mut f = Poly::ZERO;
            sample_poly_cbd::<ETA>(&b, &mut f);
            for (i, c) in f.0.iter().enumerate() {
                // Algorithm 8, lines 3–5, written with an explicit bit array.
                let bits: std::vec::Vec<i64> = (0..8 * 64 * ETA)
                    .map(|k| i64::from((b[k / 8] >> (k % 8)) & 1))
                    .collect();
                let x: i64 = (0..ETA).map(|j| bits[2 * i * ETA + j]).sum();
                let y: i64 = (0..ETA).map(|j| bits[2 * i * ETA + ETA + j]).sum();
                let expected = (x - y).rem_euclid(i64::from(Q));
                assert_eq!(i64::from(c.value()), expected);
                let centred = if c.value() > Q / 2 {
                    i64::from(c.value()) - i64::from(Q)
                } else {
                    i64::from(c.value())
                };
                assert!(centred.abs() <= i64::try_from(ETA).expect("small"));
                histogram[usize::try_from(centred + 3).expect("in range")] += 1;
            }
        }
        // Every value in [-η, η] occurs.
        for (offset, count) in histogram.iter().enumerate() {
            let value = i64::try_from(offset).expect("small") - 3;
            if value.abs() <= i64::try_from(ETA).expect("small") {
                assert!(*count > 0, "value {value} never sampled");
            }
        }
    }

    #[test]
    fn cbd_matches_definition() {
        check_cbd::<2>();
        check_cbd::<3>();
    }

    #[test]
    fn sample_ntt_outputs_reduced_coefficients_and_consumes_whole_triples() {
        let mut rng = TestRng(30);
        for _ in 0..50 {
            let mut b = [0u8; 34];
            for byte in &mut b {
                *byte = rng.next_u64().to_le_bytes()[0];
            }
            let mut a_hat = Poly::ZERO;
            let consumed = sample_ntt(&b, &mut a_hat);
            assert_eq!(consumed % 3, 0);
            assert!(consumed >= 384); // at least 256 accepted values need 128 triples
            // Recompute with a literal 3-bytes-per-iteration loop.
            let mut xof = Shake128::new();
            xof.absorb(&b);
            let mut reader = xof.finalize();
            let mut expected = std::vec::Vec::new();
            let mut read = 0;
            while expected.len() < N {
                let mut c = [0u8; 3];
                reader.squeeze(&mut c);
                read += 3;
                let d1 = u32::from(c[0]) + 256 * (u32::from(c[1]) % 16);
                let d2 = u32::from(c[1]) / 16 + 16 * u32::from(c[2]);
                if d1 < Q {
                    expected.push(d1);
                }
                if d2 < Q && expected.len() < N {
                    expected.push(d2);
                }
            }
            let got: std::vec::Vec<u32> = a_hat.0.iter().map(|c| c.value()).collect();
            assert_eq!(got, expected);
            assert_eq!(consumed, read);
        }
    }
}
