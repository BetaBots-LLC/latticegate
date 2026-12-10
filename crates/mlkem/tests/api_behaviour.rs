//! Behaviour of the public API at its edges: what happens with plausible
//! caller mistakes, how the randomized algorithms relate to the internal
//! ones, and the optional key-pair check of FIPS 203 Section 7.1.

#![allow(missing_docs)]

mod common;

use common::implicit_rejection_key;
use latticegate_mlkem::{
    Error, RandomError, SEED_LEN, SecureRandom, mlkem512, mlkem768, mlkem1024,
};

/// Hands out a fixed byte string, in order, and records how many calls were
/// made.
struct Scripted {
    bytes: Vec<u8>,
    position: usize,
    calls: usize,
}

impl Scripted {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            position: 0,
            calls: 0,
        }
    }
}

impl SecureRandom for Scripted {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        let end = self.position + destination.len();
        destination.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        self.calls += 1;
        Ok(())
    }
}

struct Failing;

impl SecureRandom for Failing {
    fn fill(&mut self, _destination: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

/// For ML-KEM-1024 the encapsulation key and the ciphertext have the same
/// length, so passing the public key where the ciphertext belongs compiles
/// (both are `[u8; 1568]`). Decapsulation then does what it does for every
/// ciphertext that does not re-encrypt to itself: it returns `J(z‖c)`
/// (implicit rejection), with no error. The documentation of `decapsulate`
/// warns about this.
#[test]
fn mlkem1024_encapsulation_key_given_as_ciphertext_is_implicitly_rejected() {
    assert_eq!(mlkem1024::ENCAPSULATION_KEY_LEN, mlkem1024::CIPHERTEXT_LEN);
    let dk = mlkem1024::DecapsulationKey::from_seed(&[1; SEED_LEN]);
    let ek_bytes: [u8; mlkem1024::ENCAPSULATION_KEY_LEN] = dk.encapsulation_key().to_bytes();
    let expanded = dk.to_expanded_bytes();
    let expected = implicit_rejection_key(&*expanded, &ek_bytes);
    assert_eq!(*dk.decapsulate(&ek_bytes).as_bytes(), expected);
    assert_eq!(
        *dk.decapsulate_slice(&ek_bytes)
            .expect("right length")
            .as_bytes(),
        expected
    );
}

macro_rules! randomized_equals_internal {
    ($test:ident, $module:ident) => {
        /// Algorithm 19 is Algorithm 16 on the random source's `d‖z` (then a
        /// third draw for the pairwise-consistency message), and
        /// Algorithm 20 is Algorithm 17 on the random source's `m`. A source
        /// that returns fixed bytes therefore makes both deterministic: the
        /// `hazmat` gate is not the only way to derandomize, and the quality
        /// of the random source is the caller's responsibility.
        #[test]
        fn $test() {
            use $module::{DecapsulationKey, EncapsulationKey};
            let seed: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(7)).collect();
            let pct_message = vec![0x5a; 32];
            let mut source = Scripted::new([seed.clone(), pct_message].concat());
            let generated = DecapsulationKey::generate(&mut source).expect("generate");
            assert_eq!(source.calls, 3, "d, z, then the test message");
            let expected = DecapsulationKey::from_seed(&seed.clone().try_into().expect("64"));
            assert_eq!(
                generated.to_expanded_bytes()[..],
                expected.to_expanded_bytes()[..]
            );
            assert_eq!(&generated.to_seed().expect("seeded")[..], &seed[..]);

            let ek: EncapsulationKey = generated.encapsulation_key();
            let m = [0xc3u8; 32];
            let mut source = Scripted::new(m.to_vec());
            let (c, k) = ek.encapsulate(&mut source).expect("encapsulate");
            assert_eq!(source.calls, 1);
            let (c_internal, k_internal) = ek.encapsulate_deterministic(&m);
            assert_eq!(c, c_internal);
            assert_eq!(k.as_bytes(), k_internal.as_bytes());
        }
    };
}

randomized_equals_internal!(
    randomized_algorithms_are_the_internal_ones_on_drawn_randomness_512,
    mlkem512
);
randomized_equals_internal!(
    randomized_algorithms_are_the_internal_ones_on_drawn_randomness_768,
    mlkem768
);
randomized_equals_internal!(
    randomized_algorithms_are_the_internal_ones_on_drawn_randomness_1024,
    mlkem1024
);

/// `from_seed` accepts every 64-byte string (it cannot tell where a seed came
/// from; its documentation restricts it to seeds from `to_seed`), keeps the
/// seed, and produces a consistent key pair.
#[test]
fn from_seed_is_total_and_keeps_the_seed() {
    let mut rng = Scripted::new(vec![0x42; 32 * 2]);
    for seed in [[0u8; SEED_LEN], [0xff; SEED_LEN]] {
        let dk = mlkem1024::DecapsulationKey::from_seed(&seed);
        assert_eq!(*dk.to_seed().expect("seeded"), seed);
        assert_eq!(dk.check_key_pair(&mut rng), Ok(()));
    }
}

/// Adds `delta` modulo `q` to coefficient 0 of `ŝ[0]` in an expanded key
/// (the low 12 bits of its first three bytes, FIPS 203 Algorithm 5).
fn shift_first_coefficient(expanded: &mut [u8], delta: u16) {
    let value = u16::from(expanded[0]) | (u16::from(expanded[1] & 0x0f) << 8);
    let shifted = (value + delta) % 3329;
    expanded[0] = shifted.to_le_bytes()[0];
    expanded[1] = (expanded[1] & 0xf0) | shifted.to_le_bytes()[1];
}

macro_rules! key_pair_check {
    ($test:ident, $module:ident) => {
        /// FIPS 203 Section 7.3 does not check that `ŝ` belongs to `t̂`; the
        /// import does (the relation check). An expanded key whose `ŝ` was
        /// corrupted but stays below `q` passes the standard's checks and
        /// is refused, every time, with the error of a failed input check.
        /// The optional key-pair check of Section 7.1 (`check_key_pair`,
        /// item 4, the pairwise-consistency test) passes for the key read
        /// back unchanged.
        #[test]
        fn $test() {
            use $module::DecapsulationKey;
            let dk = DecapsulationKey::from_seed(&[2; SEED_LEN]);
            let mut rng = Scripted::new(vec![0x17; 32 * 4]);
            assert_eq!(dk.check_key_pair(&mut rng), Ok(()));

            // An expanded key read back unchanged passes as well.
            let stored = dk.to_expanded_bytes();
            let imported = DecapsulationKey::from_expanded_bytes(&*stored).expect("valid");
            assert_eq!(imported.check_key_pair(&mut rng), Ok(()));
            let (c, k) = dk.encapsulation_key().encapsulate_deterministic(&[3; 32]);
            assert_eq!(imported.decapsulate(&c).as_bytes(), k.as_bytes());

            // ŝ[0][0] += 1665 (mod q), or += 1: still reduced, and H(ek) is
            // unaffected, so the checks of Section 7.3 pass; the relation
            // check does not (a change of one coefficient of ŝ moves at
            // least 122 coefficients of s out of [−η1, η1]).
            for delta in [1665, 1, 3328] {
                let mut corrupted = *stored;
                shift_first_coefficient(&mut corrupted, delta);
                assert_eq!(
                    DecapsulationKey::from_expanded_bytes(&corrupted).map(|_| ()),
                    Err(Error::InvalidDecapsulationKey),
                    "delta {delta}"
                );
            }

            // The check draws its message from the caller's source and
            // reports a failing source.
            assert_eq!(dk.check_key_pair(&mut Failing), Err(Error::RandomSource));
        }
    };
}

key_pair_check!(a_corrupted_expanded_key_is_refused_on_import_512, mlkem512);
key_pair_check!(a_corrupted_expanded_key_is_refused_on_import_768, mlkem768);
key_pair_check!(
    a_corrupted_expanded_key_is_refused_on_import_1024,
    mlkem1024
);
