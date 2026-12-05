//! Reproduction of a defect in `latticegate-ct` that this crate works around
//! (it is not part of this crate's Valgrind gate, `tests/ct_valgrind.rs`).
//!
//! In builds with the test-only `valgrind` feature, `latticegate-ct`'s value
//! declassification (`Choice::declassify`, `declassify_u8`/`u16`/`u32`) does
//!
//! ```text
//! let cell = [value];
//! latticegate_ct_grind::unpoison(&cell);   // MAKE_MEM_DEFINED on `cell`
//! black_box(cell)[0]
//! ```
//!
//! The Valgrind request receives the address of `cell` only as an integer,
//! and `cell` is immutable, so the compiler may keep using the register that
//! still holds `value` instead of reloading `cell` after the request. That
//! register keeps Valgrind's "undefined" shadow, and the branch that follows
//! is reported as secret-dependent. At opt-level 3 the reload happens to be
//! emitted; at opt-levels 1, `s` and `z` it is not (observed with rustc 1.96
//! on aarch64-unknown-linux-gnu). Before this crate routed its
//! declassifications through `src/ct_util.rs` (which stores the value, puts
//! `&mut` barriers on both sides of the request and reloads), its Valgrind
//! gate reported 447 errors from 19 contexts at opt-level 1, all at
//! declassification sites.
//!
//! This file keeps the minimal reproduction for `latticegate-ct`, where the
//! fix belongs (route the value through memory that the request is seen to
//! modify, as `ct_util::declassify_u8` does). Outside Valgrind it is a no-op
//! and passes. Under Valgrind (see `tests/ct_valgrind.rs` for the container
//! command, with `--test ct_declassify_upstream`) it passes at opt-level 3
//! and reports the defect (exit status 99) at opt-levels 1, `s` and `z`
//! until `latticegate-ct` is fixed.

#![allow(missing_docs)]

use latticegate_ct_grind::{poison, running_on_valgrind};
use latticegate_mlkem::Choice;

/// A secret-derived `Choice`, declassified, then branched on. A correct
/// declassification makes this branch public.
#[inline(never)]
fn branch_on_declassified(secret: &[u8; 1]) -> u32 {
    let choice = Choice::from_lsb(secret[0]);
    if choice.declassify() { 7 } else { 3 }
}

#[test]
fn latticegate_ct_value_declassification_under_valgrind() {
    if std::env::var_os("LATTICEGATE_REQUIRE_VALGRIND").is_some() {
        assert!(running_on_valgrind(), "not running under Valgrind");
    }
    let mut secret = [std::hint::black_box(1u8)];
    poison(&secret);
    let result = branch_on_declassified(&secret);
    std::hint::black_box(&mut secret)[0] = 0;
    assert_eq!(result, 7);
}
