//! The Keccak-p[1600, 24] permutation (FIPS 202, Section 3).
//!
//! The state is held as 25 lanes of 64 bits, `a[x + 5 * y]` being lane
//! `(x, y)` of the specification. The permutation contains no branch, table
//! lookup, or memory access that depends on the state contents, so its
//! running time is independent of the data being hashed.

/// Round constants `RC[i]` for the ι step (FIPS 202, Algorithm 5 and 6).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation offsets of the ρ step, listed in the order in which the combined
/// ρ/π walk below visits the lanes (FIPS 202, Algorithm 2, Table 2).
const RHO_OFFSETS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Destination lane indices of the π step for the same walk
/// (FIPS 202, Algorithm 3).
const PI_LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Applies Keccak-p[1600, 24] to `a` in place (FIPS 202, Algorithm 7).
pub(crate) fn keccak_f1600(a: &mut [u64; 25]) {
    for round_constant in ROUND_CONSTANTS {
        // θ (Algorithm 1): add to every lane the parity of two nearby columns.
        let mut parity = [0u64; 5];
        for x in 0..5 {
            parity[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }

        // ρ and π (Algorithms 2 and 3): rotate each lane and move it to its
        // new position, following the single 24-cycle of π starting at (1, 0).
        let mut carried = a[1];
        for (&lane, &offset) in PI_LANES.iter().zip(RHO_OFFSETS.iter()) {
            let displaced = a[lane];
            a[lane] = carried.rotate_left(offset);
            carried = displaced;
        }

        // χ (Algorithm 4): the only non-linear step, applied to each row.
        for y in 0..5 {
            let row = [
                a[5 * y],
                a[5 * y + 1],
                a[5 * y + 2],
                a[5 * y + 3],
                a[5 * y + 4],
            ];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }

        // ι (Algorithm 6): break the symmetry between rounds.
        a[0] ^= round_constant;
    }
}

#[cfg(test)]
mod tests {
    use super::keccak_f1600;

    /// First and last lanes of Keccak-f[1600] applied once and twice to the
    /// all-zero state, from the Keccak team's reference test vectors
    /// (KeccakF-1600-IntermediateValues.txt).
    #[test]
    fn permutation_of_zero_state() {
        let mut state = [0u64; 25];
        keccak_f1600(&mut state);
        assert_eq!(state[0], 0xf125_8f79_40e1_dde7);
        assert_eq!(state[1], 0x84d5_ccf9_33c0_478a);
        assert_eq!(state[24], 0xeaf1_ff7b_5cec_a249);

        keccak_f1600(&mut state);
        assert_eq!(state[0], 0x2d5c_954d_f96e_cb3c);
        assert_eq!(state[1], 0x6a33_2cd0_7057_b56d);
        assert_eq!(state[24], 0x20d0_6cd2_6a8f_bf5c);
    }
}
