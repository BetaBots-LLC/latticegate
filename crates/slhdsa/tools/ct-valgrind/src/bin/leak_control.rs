//! Positive control: branches on a secret byte on purpose. Valgrind must
//! report it at every optimisation level; if it does not, the harness is
//! not checking anything.

use std::hint::black_box;

use latticegate_ct_grind::{poison, running_on_valgrind};

/// Loads the secret from memory in a frame of its own and branches on it.
#[inline(never)]
fn leaky_is_large(secret: &[u8; 1]) -> u32 {
    if black_box(secret[0]) > 0x40 { 1 } else { 2 }
}

fn main() {
    assert!(running_on_valgrind(), "run under valgrind (see run.sh)");
    // The value is unknown to the compiler, so it is read back from memory.
    let secret = [black_box(0x5a_u8)];
    poison(&secret);
    let result = leaky_is_large(&secret);
    eprintln!("leak_control finished with {result} (Valgrind should have reported it)");
}
