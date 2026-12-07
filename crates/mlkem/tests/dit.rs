//! With the `dit` feature, operations on secret data run with the AArch64
//! `DIT` bit set and leave the processor state as they found it.
//!
//! The random source is the one place where a test can look at the processor
//! state from inside an operation: key generation, encapsulation and the
//! key-pair check all call it. Whether the bit can be set at all depends on
//! the processor (`latticegate_dit::is_supported`); the guard's own tests
//! hold the controls that make sure it is exercised where it must be.
#![cfg(feature = "dit")]

use latticegate_dit::{is_enabled, is_supported};
use latticegate_mlkem::{RandomError, SecureRandom, SystemRandom, mlkem512, mlkem768, mlkem1024};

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
            let key = $module::DecapsulationKey::generate(&mut rng).expect("key generation");
            assert!(rng.calls > 0, "key generation draws randomness");
            assert_eq!(rng.always_enabled, inside, "generate");
            assert_eq!(is_enabled(), before, "generate restores the state");

            let mut rng = Watching::new();
            key.check_key_pair(&mut rng).expect("consistent key pair");
            assert!(rng.calls > 0);
            assert_eq!(rng.always_enabled, inside, "check_key_pair");
            assert_eq!(is_enabled(), before, "check_key_pair restores the state");

            let mut rng = Watching::new();
            let (ciphertext, sent) = key
                .encapsulation_key()
                .encapsulate(&mut rng)
                .expect("encapsulation");
            assert!(rng.calls > 0);
            assert_eq!(rng.always_enabled, inside, "encapsulate");
            assert_eq!(is_enabled(), before, "encapsulate restores the state");

            // No hook inside these; they must at least leave the state alone
            // and still compute the right answer.
            let received = key.decapsulate(&ciphertext);
            assert_eq!(is_enabled(), before, "decapsulate restores the state");
            assert!(sent.ct_eq(&received).declassify());
            assert_eq!(is_enabled(), before, "ct_eq restores the state");

            let seed = key.to_seed().expect("a generated key keeps its seed");
            let again = $module::DecapsulationKey::from_seed(&seed);
            assert_eq!(is_enabled(), before, "from_seed restores the state");
            let expanded = again.to_expanded_bytes();
            let imported = $module::DecapsulationKey::from_expanded_bytes(&expanded[..])
                .expect("a valid expanded key");
            assert_eq!(is_enabled(), before, "import and export restore the state");
            assert!(
                sent.ct_eq(&imported.decapsulate(&ciphertext)).declassify(),
                "the same key under every encoding"
            );
        }
    };
}

parameter_set!(mlkem512_runs_secret_operations_under_dit, mlkem512);
parameter_set!(mlkem768_runs_secret_operations_under_dit, mlkem768);
parameter_set!(mlkem1024_runs_secret_operations_under_dit, mlkem1024);

/// A caller that already holds a guard keeps data-independent timing after
/// the operation returns: the inner guards must not switch it off.
#[test]
fn an_outer_guard_survives_the_operations() {
    let before = is_enabled();
    {
        let _dit = latticegate_dit::Guard::enable();
        let inside = is_enabled();
        let key = mlkem768::DecapsulationKey::generate(&mut SystemRandom).expect("key generation");
        let (ciphertext, _) = key
            .encapsulation_key()
            .encapsulate(&mut SystemRandom)
            .expect("encapsulation");
        let _ = key.decapsulate(&ciphertext);
        assert_eq!(is_enabled(), inside);
    }
    assert_eq!(is_enabled(), before);
}
