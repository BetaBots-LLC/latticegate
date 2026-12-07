//! Data-independent timing on AArch64.
//!
//! On AArch64 the architecture promises that the duration of an instruction
//! does not depend on the values it works on only while the `DIT` bit of the
//! processor state (`PSTATE.DIT`, the feature `FEAT_DIT`) is set, and only for
//! the instructions it lists. Code written to avoid secret-dependent
//! branches and memory addresses still relies on that promise for every
//! addition, multiplication and shift it executes.
//!
//! This crate offers one thing: a [`Guard`] that sets the bit when the
//! processor has it and puts the previous state back when it is dropped.
//!
//! ```
//! let before = latticegate_dit::is_enabled();
//! {
//!     let _dit = latticegate_dit::Guard::enable();
//!     // ... work on secret data ...
//!     assert_eq!(latticegate_dit::is_enabled(), latticegate_dit::is_supported() || before);
//! }
//! assert_eq!(latticegate_dit::is_enabled(), before);
//! ```
//!
//! Or, for a closure:
//!
//! ```
//! let sum = latticegate_dit::with(|| 2 + 2);
//! assert_eq!(sum, 4);
//! ```
//!
//! # When the guard acts
//!
//! | Build | Guard |
//! | --- | --- |
//! | AArch64, target has `dit` (`aarch64-apple-darwin`, or `-C target-feature=+dit`) | sets `DIT` |
//! | AArch64, feature `std`, the operating system reports `FEAT_DIT` | sets `DIT` |
//! | AArch64, feature `std`, the processor lacks `FEAT_DIT` | does nothing |
//! | AArch64 without `std` and without the `dit` target feature | does nothing |
//! | Any other architecture, and under Miri | does nothing |
//!
//! [`is_supported`] says which row applies.
//!
//! # Limits
//!
//! Setting `DIT` is not what makes code constant-time, and this crate does
//! not claim that it does.
//!
//! - It covers only the instructions the architecture lists for `FEAT_DIT`.
//!   Integer division is not among them.
//! - It does nothing about branches or memory addresses that depend on
//!   secrets, about caches, speculative execution, power or electromagnetic
//!   emissions.
//! - On Apple M1 and M2 processors the data-memory-dependent prefetcher stays
//!   active with `DIT` set (the GoFetch attack); on M3 setting `DIT` turns it
//!   off.
//! - The compiler is not told that the guarded region is special. It keeps
//!   function calls inside the region, but it is free to move a load of an
//!   argument or the copy of a result across the two state changes.
//! - The bit belongs to the thread. Whether a thread started inside the
//!   region inherits it depends on the operating system, so start threads
//!   outside it or use a guard on each.
//! - x86-64 has an equivalent mode (DOITM) that only the operating system can
//!   switch on; this crate does nothing there.
//!
//! The only `unsafe` in this crate is the inline assembly that reads and
//! writes the bit: three short blocks, each with its reason.

#![no_std]

#[cfg(feature = "std")]
extern crate std;

use core::marker::PhantomData;

/// Compiles and runs the README's examples as documentation tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

/// Reading and writing `PSTATE.DIT` on AArch64.
#[cfg(all(target_arch = "aarch64", not(miri)))]
mod imp {
    use core::arch::asm;

    /// Bit 24 of the `DIT` system register is `PSTATE.DIT`; the other bits
    /// are reserved and read as zero (Arm Architecture Reference Manual for
    /// A-profile, DDI 0487, "DIT, Data Independent Timing").
    const DIT: u64 = 1 << 24;

    /// Whether this processor has `FEAT_DIT`.
    #[inline]
    pub(crate) fn supported() -> bool {
        #[cfg(target_feature = "dit")]
        {
            true
        }
        #[cfg(all(not(target_feature = "dit"), feature = "std"))]
        {
            std::arch::is_aarch64_feature_detected!("dit")
        }
        #[cfg(all(not(target_feature = "dit"), not(feature = "std")))]
        {
            false
        }
    }

    /// Reads `PSTATE.DIT`.
    ///
    /// # Safety
    ///
    /// The processor must have `FEAT_DIT` ([`supported`] returned `true`);
    /// without it the instruction is undefined and the process is killed.
    #[inline]
    pub(crate) unsafe fn read() -> bool {
        let state: u64;
        // SAFETY: `S3_3_C4_C2_5` is the encoding of the `DIT` system
        // register, written by its numbers so that the assembler accepts it
        // whatever target features the build has. `mrs` from it copies the
        // processor-state bit into a general-purpose register and has no
        // other effect: it is allowed at EL0, and it touches neither memory,
        // the stack nor the condition flags. The caller guarantees that the
        // processor has `FEAT_DIT`. The block is deliberately not `pure`:
        // the value changes between calls.
        unsafe {
            asm!(
                "mrs {state}, S3_3_C4_C2_5",
                state = out(reg) state,
                options(nomem, nostack, preserves_flags),
            );
        }
        state & DIT != 0
    }

    /// Writes `PSTATE.DIT`.
    ///
    /// # Safety
    ///
    /// The processor must have `FEAT_DIT` ([`supported`] returned `true`).
    #[inline]
    unsafe fn write(enabled: bool) {
        let state: u64 = if enabled { DIT } else { 0 };
        // SAFETY: `msr` to `S3_3_C4_C2_5` sets `PSTATE.DIT` from bit 24 of
        // the register and ignores the reserved bits, which are zero here.
        // It is allowed at EL0 and changes only how long later instructions
        // take, never what they compute. It touches neither the stack nor
        // the condition flags. The caller guarantees that the processor has
        // `FEAT_DIT`. The block is deliberately not marked `nomem`, so the
        // compiler must assume it may read and write memory and cannot move
        // a store across it.
        unsafe {
            asm!(
                "msr S3_3_C4_C2_5, {state}",
                state = in(reg) state,
                options(nostack, preserves_flags),
            );
        }
    }

    /// Sets `PSTATE.DIT`.
    ///
    /// # Safety
    ///
    /// The processor must have `FEAT_DIT` ([`supported`] returned `true`).
    #[inline]
    pub(crate) unsafe fn set() {
        // SAFETY: the caller guarantees `FEAT_DIT`.
        unsafe { write(true) };
        barrier();
    }

    /// Clears `PSTATE.DIT`.
    ///
    /// # Safety
    ///
    /// The processor must have `FEAT_DIT` ([`supported`] returned `true`).
    #[inline]
    pub(crate) unsafe fn clear() {
        // SAFETY: the caller guarantees `FEAT_DIT`.
        unsafe { write(false) };
    }

    /// Keeps the processor from running the instructions that follow
    /// speculatively with the old value of the bit.
    ///
    /// Arm states that writes to processor-state fields take effect in
    /// program order, so no barrier is needed. Apple's documentation for its
    /// processors asks for one after `DIT` is set ("Writing ARM64 code for
    /// Apple platforms", section "Enable DIT for constant-time cryptographic
    /// operations"). As Go does, this crate follows Apple on Apple targets
    /// and Arm elsewhere.
    #[cfg(target_vendor = "apple")]
    #[inline]
    fn barrier() {
        // SAFETY: `sb` (FEAT_SB, a target feature of this build) is the
        // speculation barrier. It has no operands and no effect on registers,
        // memory, the stack or the condition flags.
        #[cfg(target_feature = "sb")]
        unsafe {
            asm!("sb", options(nomem, nostack, preserves_flags));
        }
        // SAFETY: `dsb nsh` followed by `isb` is the barrier for processors
        // without FEAT_SB. Both are part of the base instruction set, allowed
        // at EL0, and have no effect on registers, memory, the stack or the
        // condition flags.
        #[cfg(not(target_feature = "sb"))]
        unsafe {
            asm!("dsb nsh", "isb", options(nomem, nostack, preserves_flags));
        }
    }

    /// See the Apple variant: no barrier outside Apple targets.
    #[cfg(not(target_vendor = "apple"))]
    #[inline]
    fn barrier() {}
}

/// Every other architecture, and Miri (which cannot run inline assembly):
/// the bit does not exist and nothing is done.
#[cfg(not(all(target_arch = "aarch64", not(miri))))]
mod imp {
    /// Never: there is no `DIT` bit here.
    #[inline]
    pub(crate) fn supported() -> bool {
        false
    }

    /// Never called, because [`supported`] is `false`.
    ///
    /// # Safety
    ///
    /// None needed; `unsafe` only to match the AArch64 signature.
    #[inline]
    pub(crate) unsafe fn read() -> bool {
        false
    }

    /// Never called, because [`supported`] is `false`.
    ///
    /// # Safety
    ///
    /// None needed; `unsafe` only to match the AArch64 signature.
    #[inline]
    pub(crate) unsafe fn set() {}

    /// Never called, because [`supported`] is `false`.
    ///
    /// # Safety
    ///
    /// None needed; `unsafe` only to match the AArch64 signature.
    #[inline]
    pub(crate) unsafe fn clear() {}
}

/// Whether a [`Guard`] acts in this build on this processor.
///
/// `true` on AArch64 when the build targets a processor with `FEAT_DIT`, or
/// when the `std` feature is on and the operating system reports it. `false`
/// everywhere else; the guard then does nothing.
#[must_use]
#[inline]
pub fn is_supported() -> bool {
    imp::supported()
}

/// Whether data-independent timing is on for the current thread right now.
///
/// Always `false` when [`is_supported`] is `false`, including on an AArch64
/// processor that has `FEAT_DIT` in a build that cannot detect it.
#[must_use]
#[inline]
pub fn is_enabled() -> bool {
    // SAFETY: `read` requires `FEAT_DIT`, which `supported` just reported.
    imp::supported() && unsafe { imp::read() }
}

/// Data-independent timing for as long as the value lives.
///
/// [`Guard::enable`] sets `PSTATE.DIT` if the processor has it and it was not
/// already set; dropping the guard puts the previous state back. Guards
/// nest: an inner guard finds the bit set, leaves it alone, and leaves it set
/// when it is dropped.
///
/// Drop guards in the reverse order of their creation, which is what scopes
/// do. A guard dropped before one created after it ends data-independent
/// timing for both.
///
/// The bit belongs to the thread, so a guard cannot be sent to another
/// thread, and a future that holds one across an `.await` is not `Send`:
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<latticegate_dit::Guard>();
/// ```
#[derive(Debug)]
#[must_use = "data-independent timing ends when the guard is dropped; bind it to a name that lives as long as the secret operation"]
pub struct Guard {
    /// The bit was clear and this guard set it: clear it again on drop.
    restore: bool,
    /// Not `Send`, not `Sync`: the processor state is the thread's.
    _thread: PhantomData<*mut ()>,
}

impl Guard {
    /// Turns data-independent timing on for the current thread, if the
    /// processor has it, until the returned guard is dropped.
    ///
    /// Costs a few instructions where the bit exists and nothing elsewhere.
    #[inline]
    pub fn enable() -> Self {
        let mut restore = false;
        if imp::supported() {
            // SAFETY: `read` requires `FEAT_DIT`, which `supported` just
            // reported.
            let already_set = unsafe { imp::read() };
            if !already_set {
                // SAFETY: as above.
                unsafe { imp::set() };
                restore = true;
            }
        }
        Self {
            restore,
            _thread: PhantomData,
        }
    }
}

impl Drop for Guard {
    #[inline]
    fn drop(&mut self) {
        if self.restore {
            // SAFETY: `restore` is `true` only if `supported` reported
            // `FEAT_DIT` when this guard was made. The guard cannot leave its
            // thread, and the features of a processor do not change while a
            // process runs.
            unsafe { imp::clear() };
        }
    }
}

/// Runs `operation` with data-independent timing on, and puts the previous
/// state back afterwards, also when `operation` panics.
///
/// The same as holding a [`Guard`] for the duration of the call.
#[inline]
pub fn with<T>(operation: impl FnOnce() -> T) -> T {
    let _dit = Guard::enable();
    operation()
}
