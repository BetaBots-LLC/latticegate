//! With the `dit` feature, operations on secret data run with the AArch64
//! `DIT` bit set and leave the processor state as they found it.
//!
//! The random source is the one place where a test can look at the processor
//! state from inside an operation: key generation and hedged signing both
//! call it. Whether the bit can be set at all depends on the processor
//! (`latticegate_dit::is_supported`); the guard's own tests hold the controls
//! that make sure it is exercised where it must be.
#![cfg(feature = "dit")]
#![allow(missing_docs)]

use latticegate_dit::{is_enabled, is_supported};
use latticegate_slhdsa::{
    PreHash, RandomError, SecureRandom, SystemRandom, shake128f, shake192f, shake256f,
};

/// The system random source, noting the state of the bit on every call.
struct Watching {
    calls: usize,
    always_enabled: bool,
}

impl Watching {
    fn new() -> Self {
        Self {
            calls: 0,
            always_enabled: true,
        }
    }
}

impl SecureRandom for Watching {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), RandomError> {
        self.calls += 1;
        self.always_enabled &= is_enabled();
        SystemRandom.fill(destination)
    }
}

macro_rules! parameter_set {
    ($test:ident, $module:ident) => {
        #[test]
        fn $test() {
            let before = is_enabled();
            let inside = is_supported() || before;

            let mut rng = Watching::new();
            let key = $module::SigningKey::generate(&mut rng).expect("key generation");
            assert_eq!(
                rng.calls, 3,
                "key generation draws SK.seed, SK.prf, PK.seed"
            );
            assert_eq!(rng.always_enabled, inside, "generate");
            assert_eq!(is_enabled(), before, "generate restores the state");
            let verifying_key = key.verifying_key();

            let mut rng = Watching::new();
            let signature = key.sign(&mut rng, b"message", b"context").expect("signing");
            assert_eq!(rng.calls, 1, "hedged signing draws addrnd");
            assert_eq!(rng.always_enabled, inside, "sign");
            assert_eq!(is_enabled(), before, "sign restores the state");
            verifying_key
                .verify(b"message", b"context", &signature)
                .expect("the signature verifies");

            let mut rng = Watching::new();
            let digest = [0x5a_u8; 64];
            let signature = key
                .sign_prehashed(&mut rng, PreHash::Sha2_512, &digest, b"")
                .expect("signing a digest");
            assert_eq!(rng.calls, 1);
            assert_eq!(rng.always_enabled, inside, "sign_prehashed");
            assert_eq!(is_enabled(), before, "sign_prehashed restores the state");
            verifying_key
                .verify_prehashed(PreHash::Sha2_512, &digest, b"", &signature)
                .expect("the signature verifies");

            // No hook inside these; they must at least leave the state alone
            // and still compute the right answer.
            let seed = key.to_seed();
            let again = $module::SigningKey::from_seed(&seed);
            assert_eq!(is_enabled(), before, "from_seed restores the state");
            assert_eq!(again.verifying_key(), verifying_key);
            let expanded = again.to_expanded_bytes();
            let imported = $module::SigningKey::from_expanded_bytes(&expanded[..])
                .expect("a valid private key");
            assert_eq!(is_enabled(), before, "import and export restore the state");
            assert_eq!(imported.verifying_key(), verifying_key);
        }
    };
}

// The fast sets: the guard is the same code for every parameter set.
parameter_set!(shake128f_runs_secret_operations_under_dit, shake128f);
parameter_set!(shake192f_runs_secret_operations_under_dit, shake192f);
parameter_set!(shake256f_runs_secret_operations_under_dit, shake256f);

/// A caller that already holds a guard keeps data-independent timing after
/// the operation returns: the inner guards must not switch it off.
#[test]
fn an_outer_guard_survives_the_operations() {
    let before = is_enabled();
    {
        let _dit = latticegate_dit::Guard::enable();
        let inside = is_enabled();
        let key = shake128f::SigningKey::generate(&mut SystemRandom).expect("key generation");
        let _ = key
            .sign(&mut SystemRandom, b"message", b"")
            .expect("signing");
        assert_eq!(is_enabled(), inside);
    }
    assert_eq!(is_enabled(), before);
}
