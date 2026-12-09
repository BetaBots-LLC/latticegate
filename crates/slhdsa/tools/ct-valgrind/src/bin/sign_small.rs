//! One signature with an "s" parameter set under Valgrind: SLH-DSA-SHAKE-128s,
//! key derivation from a secret seed, then hedged signing with a secret
//! addrnd. The "s" sets sign with their own monomorphisation of the signing
//! code (XMSS trees of height 9, FORS trees of height 12), which the other
//! binaries only run for the "f" sets. It adds about 5 minutes to the four
//! optimisation levels (see README.md), so `run-in-container.sh` runs it
//! only when `SLHDSA_VALGRIND_SMALL_SIGNING=1`, and CI only on its
//! schedule.

use latticegate_ct_grind::{poison, running_on_valgrind};
use latticegate_slhdsa::shake128s;
use latticegate_slhdsa_ct_valgrind::PoisonRandom;

fn main() {
    assert!(running_on_valgrind(), "run under valgrind (see run.sh)");
    let mut seed = [0u8; shake128s::SEED_LEN];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::try_from(i).unwrap().wrapping_mul(29).wrapping_add(3);
    }
    poison(&seed);
    let key = Box::new(shake128s::SigningKey::from_seed(&seed));
    let verifying_key = key.verifying_key();
    let mut rng = PoisonRandom(21);
    let signature = key.sign(&mut rng, b"message", b"ctx").unwrap();
    assert!(verifying_key.verify(b"message", b"ctx", &signature).is_ok());
    eprintln!("shake128s signature ok");
}
