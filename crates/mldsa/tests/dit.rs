//! With the `dit` feature, operations on secret data run with the AArch64
//! `DIT` bit set and leave the processor state as they found it.
//!
//! The random source is the one place where a test can look at the processor
//! state from inside an operation: key generation and hedged signing both
//! call it. Whether the bit can be set at all depends on the processor
//! (`latticegate_dit::is_supported`); the guard's own tests hold the controls
//! that make sure it is exercised where it must be.
#![cfg(feature = "dit")]

use latticegate_dit::{is_enabled, is_supported};
use latticegate_mldsa::{
    PreHash, RandomError, SecureRandom, SystemRandom, mldsa44, mldsa65, mldsa87,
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
            assert!(rng.calls > 0, "key generation draws randomness");
            assert_eq!(rng.always_enabled, inside, "generate");
            assert_eq!(is_enabled(), before, "generate restores the state");
            let verifying_key = key.verifying_key();

            let mut rng = Watching::new();
            let signature = key.sign(&mut rng, b"message", b"context").expect("signing");
            assert!(rng.calls > 0, "hedged signing draws randomness");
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
            assert!(rng.calls > 0);
            assert_eq!(rng.always_enabled, inside, "sign_prehashed");
            assert_eq!(is_enabled(), before, "sign_prehashed restores the state");
            verifying_key
                .verify_prehashed(PreHash::Sha2_512, &digest, b"", &signature)
                .expect("the signature verifies");

            let mut rng = Watching::new();
            let mut hasher = verifying_key
                .mu_hasher(b"")
                .expect("an empty context is valid");
            hasher.update(b"streamed");
            let mu = hasher.finalize();
            let signature = key
                .sign_mu(&mut rng, &mu)
                .expect("signing a representative");
            assert!(rng.calls > 0);
            assert_eq!(rng.always_enabled, inside, "sign_mu");
            assert_eq!(is_enabled(), before, "sign_mu restores the state");
            verifying_key
                .verify_mu(&mu, &signature)
                .expect("the signature verifies");

            // No hook inside these; they must at least leave the state alone
            // and still compute the right answer.
            let seed = key.to_seed().expect("a generated key keeps its seed");
            let again = $module::SigningKey::from_seed(&seed);
            assert_eq!(is_enabled(), before, "from_seed restores the state");
            assert_eq!(again.verifying_key(), verifying_key);
            let expanded = again.to_expanded_bytes();
            let imported = $module::SigningKey::from_expanded_bytes(&expanded[..])
                .expect("a valid expanded key");
            assert_eq!(is_enabled(), before, "import and export restore the state");
            assert_eq!(imported.verifying_key(), verifying_key);
        }
    };
}

parameter_set!(mldsa44_runs_secret_operations_under_dit, mldsa44);
parameter_set!(mldsa65_runs_secret_operations_under_dit, mldsa65);
parameter_set!(mldsa87_runs_secret_operations_under_dit, mldsa87);

/// A caller that already holds a guard keeps data-independent timing after
/// the operation returns: the inner guards must not switch it off.
#[test]
fn an_outer_guard_survives_the_operations() {
    let before = is_enabled();
    {
        let _dit = latticegate_dit::Guard::enable();
        let inside = is_enabled();
        let key = mldsa65::SigningKey::generate(&mut SystemRandom).expect("key generation");
        let _ = key
            .sign(&mut SystemRandom, b"message", b"")
            .expect("signing");
        assert_eq!(is_enabled(), inside);
    }
    assert_eq!(is_enabled(), before);
}
