//! Negative control: this program branches on a secret on purpose.
//! The taint check is only trustworthy if Valgrind reports an error here.

use std::hint::black_box;

use latticegate_ct_grind::{poison, running_on_valgrind};

#[inline(never)]
fn leaky_is_nonzero(secret: &[u8; 1]) -> u32 {
    // A branch whose condition is the secret byte.
    if black_box(secret[0]) != 0 { 1 } else { 2 }
}

fn main() {
    assert!(running_on_valgrind(), "this check must run under Valgrind");
    let secret = [black_box(0x5a_u8)];
    poison(&secret);
    let result = leaky_is_nonzero(&secret);
    println!("selftest_leak finished with {result} (Valgrind should have complained)");
}
