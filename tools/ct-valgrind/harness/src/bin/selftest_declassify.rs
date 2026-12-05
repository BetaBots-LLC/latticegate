//! Declassified values must be accepted: a branch on the result of
//! `declassify_u32` / `Choice::declassify` of a poisoned value is not an
//! error. Regression test for a declassification that returned a register
//! copy whose shadow state was still "secret".

use std::hint::black_box;

use latticegate_ct::{declassify_u16, declassify_u32, declassify_u64, declassify_u8, eq_u32};
use latticegate_ct_grind::{poison, running_on_valgrind};

#[inline(never)]
fn classify(x: u32) -> u32 {
    let public = declassify_u32(black_box(x).wrapping_mul(3));
    if public % 7 == 3 { 1 } else { 2 }
}

fn main() {
    assert!(running_on_valgrind(), "this check must run under Valgrind");
    let secret = [black_box(0x1234_5678_u32), black_box(42_u32)];
    poison(&secret);
    let mut score = 0;
    for &x in &secret {
        score += classify(x);
        if eq_u32(x, 42).declassify() {
            score += 10;
        }
        if declassify_u8(x.to_le_bytes()[0]) == 42 {
            score += 100;
        }
        if declassify_u16(x.to_le_bytes()[1].into()) == 0x56 {
            score += 1000;
        }
        if declassify_u64(u64::from(x)) > 1_000 {
            score += 10_000;
        }
    }
    println!("selftest_declassify finished with score {score}");
}
