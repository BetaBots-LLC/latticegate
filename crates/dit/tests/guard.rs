//! The guard against the real processor state.
//!
//! Every assertion is written against the state the test found, so the suite
//! is meaningful where the bit exists and still passes (as a check that the
//! guard is inert) where it does not. Two tests make sure the first case is
//! really exercised on the machines where it must be: Apple silicon Macs
//! always, and Linux whenever the kernel lists `dit` for the processor.

use latticegate_dit::{Guard, is_enabled, is_supported, with};

#[test]
fn sets_the_bit_inside_and_restores_it_after() {
    let before = is_enabled();
    {
        let _dit = Guard::enable();
        assert_eq!(is_enabled(), is_supported() || before);
    }
    assert_eq!(is_enabled(), before);
}

#[test]
fn nested_guards_keep_the_bit_until_the_outermost_is_dropped() {
    let before = is_enabled();
    let outer = Guard::enable();
    let inside = is_enabled();
    assert_eq!(inside, is_supported() || before);
    {
        let _inner = Guard::enable();
        assert_eq!(is_enabled(), inside);
        {
            let _innermost = Guard::enable();
            assert_eq!(is_enabled(), inside);
        }
        assert_eq!(is_enabled(), inside);
    }
    // Dropping the inner guards must not end what the outer one started.
    assert_eq!(is_enabled(), inside);
    drop(outer);
    assert_eq!(is_enabled(), before);
}

#[test]
fn a_guard_made_while_the_bit_is_set_leaves_it_set() {
    let before = is_enabled();
    let outer = Guard::enable();
    let inside = is_enabled();
    let inner = Guard::enable();
    drop(inner);
    assert_eq!(is_enabled(), inside);
    drop(outer);
    assert_eq!(is_enabled(), before);
}

#[test]
fn with_restores_the_state_and_returns_the_value() {
    let before = is_enabled();
    let seen = with(is_enabled);
    assert_eq!(seen, is_supported() || before);
    assert_eq!(is_enabled(), before);
    assert_eq!(with(|| 6 * 7), 42);
}

#[test]
fn a_panic_inside_restores_the_state() {
    let before = is_enabled();
    let outcome = std::panic::catch_unwind(|| {
        with(|| {
            assert_eq!(is_enabled(), is_supported() || before);
            panic!("deliberate, to unwind through the guard");
        })
    });
    assert!(outcome.is_err());
    assert_eq!(is_enabled(), before);
}

#[test]
fn repeated_use_always_ends_where_it_started() {
    let before = is_enabled();
    for _ in 0..10_000 {
        let _dit = Guard::enable();
        assert_eq!(is_enabled(), is_supported() || before);
    }
    assert_eq!(is_enabled(), before);
}

#[test]
fn one_thread_does_not_change_another() {
    let before = is_enabled();
    let _dit = Guard::enable();
    // The other thread takes and drops its own guard; this thread's state
    // must be what it was before the other thread ran.
    let inside = is_enabled();
    std::thread::spawn(|| {
        let started_with = is_enabled();
        {
            let _dit = Guard::enable();
            assert_eq!(is_enabled(), is_supported() || started_with);
        }
        assert_eq!(is_enabled(), started_with);
    })
    .join()
    .expect("the other thread's assertions hold");
    assert_eq!(is_enabled(), inside);
    assert_eq!(inside, is_supported() || before);
}

/// Positive control. Every Apple silicon Mac has `FEAT_DIT` and the target
/// enables it at compile time, so here the tests above cannot pass by doing
/// nothing.
#[cfg(all(target_arch = "aarch64", target_os = "macos", not(miri)))]
#[test]
fn apple_silicon_always_has_the_bit() {
    assert!(is_supported());
    assert!(with(is_enabled));
}

/// Positive control, and a check of the run-time detection against an
/// independent source: when the Linux kernel lists `dit` among the
/// processor's features, the guard must act.
#[cfg(all(
    target_arch = "aarch64",
    target_os = "linux",
    feature = "std",
    not(miri)
))]
#[test]
fn detection_agrees_with_the_kernel() {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").expect("/proc/cpuinfo is readable");
    let kernel_lists_dit = cpuinfo
        .lines()
        .filter(|line| line.starts_with("Features"))
        .any(|line| line.split_whitespace().any(|feature| feature == "dit"));
    assert_eq!(is_supported(), kernel_lists_dit);
    assert_eq!(with(is_enabled), kernel_lists_dit);
}

/// Outside AArch64 there is no bit: the guard must report that and do
/// nothing.
#[cfg(not(target_arch = "aarch64"))]
#[test]
fn inert_on_other_architectures() {
    assert!(!is_supported());
    assert!(!with(is_enabled));
}
