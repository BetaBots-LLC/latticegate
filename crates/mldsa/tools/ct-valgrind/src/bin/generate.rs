//! `generate` with a secret random source (ξ and the rnd of the pairwise
//! consistency test), then `sign` and `sign_prehashed`, for every parameter
//! set.

use latticegate_ct_grind::running_on_valgrind;
use latticegate_mldsa::{PreHash, mldsa44, mldsa65, mldsa87};
use latticegate_mldsa_ct_valgrind::PoisonRandom;

macro_rules! check {
    ($module:ident, $tag:literal) => {{
        let mut rng = PoisonRandom($tag);
        let key = Box::new($module::SigningKey::generate(&mut rng).unwrap());
        let verifying_key = key.verifying_key();
        let signature = key.sign(&mut rng, b"message", b"context").unwrap();
        assert!(
            verifying_key
                .verify(b"message", b"context", &signature)
                .is_ok()
        );
        let digest = [0x5a; 64];
        let signature = key
            .sign_prehashed(&mut rng, PreHash::Sha2_512, &digest, b"")
            .unwrap();
        assert!(
            verifying_key
                .verify_prehashed(PreHash::Sha2_512, &digest, b"", &signature)
                .is_ok()
        );
        eprintln!("{} ok", stringify!($module));
    }};
}

fn main() {
    assert!(running_on_valgrind(), "run under valgrind (see run.sh)");
    check!(mldsa44, 3);
    check!(mldsa65, 5);
    check!(mldsa87, 7);
}
