//! Regression test for a defect that `latticegate-ct` had and that this crate
//! worked around. It runs in the Valgrind gate next to `tests/ct_valgrind.rs`
//! (`scripts/ct-valgrind.sh mlkem`) and must be clean at every optimisation
//! level.
//!
//! In builds with the test-only `valgrind` feature, `latticegate-ct`'s value
//! declassification (`Choice::declassify`, `declassify_u8`/`u16`/`u32`) did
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
//! `latticegate-ct` now routes the value through a mutable cell that the
//! request is seen to modify and reads it back through `black_box(&mut …)`,
//! as `ct_util::declassify_u8` here does. This file keeps the minimal
//! reproduction so that the defect cannot return unnoticed. Outside Valgrind
//! it is a no-op and passes. Under Valgrind it passed at opt-level 3 and
//! reported the defect (exit status 99) at opt-levels 1, `s` and `z` before
//! the fix; it passes at all five levels since.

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
