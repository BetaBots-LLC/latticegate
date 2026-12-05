//! Positive control: the same decisions as `selftest_leak`, made the
//! disciplined way. Valgrind must report nothing here.

use std::hint::black_box;

use latticegate_ct::{declassify_bytes, declassify_u32, eq_bytes, is_zero_u32, lt_u32, select_bytes};
use latticegate_ct_grind::{poison, running_on_valgrind};

fn main() {
    assert!(running_on_valgrind(), "this check must run under Valgrind");

    // A constant-time select driven by a secret comparison.
    let secret = [black_box(3000_u32), black_box(4000_u32)];
    poison(&secret);
    let mut reduced = [0u32; 2];
    for (out, &x) in reduced.iter_mut().zip(secret.iter()) {
        let subtracted = x.wrapping_sub(3329);
        *out = lt_u32(x, 3329).select_u32(x, subtracted);
    }

    // Constant-time comparison of secret byte strings and selection of a key.
    let a = black_box([0x11_u8; 64]);
    let mut b = black_box([0x11_u8; 64]);
    b[63] ^= 1;
    poison(&a);
    poison(&b);
    let key_if_equal = black_box([0xaa_u8; 32]);
    let key_if_different = black_box([0x55_u8; 32]);
    let chosen = select_bytes(eq_bytes(&a, &b), &key_if_equal, &key_if_different);

    // Declassified values may be branched on.
    let public_flag = is_zero_u32(reduced[0]).declassify();
    let public_value = declassify_u32(reduced[1]);
    declassify_bytes(&chosen);
    let mut score = 0u32;
    if public_flag {
        score += 1;
    }
    if public_value == 671 {
        score += 2;
    }
    if chosen == key_if_different {
        score += 4;
    }
    assert_eq!(score, 6);
    println!("selftest_clean finished with score {score}");
}
