//! Valgrind memcheck client requests for constant-time taint testing.
//!
//! Memcheck tracks, bit by bit, whether memory holds a *defined* value, and
//! reports any conditional jump or memory address that depends on undefined
//! data. Marking secret inputs as undefined therefore turns memcheck into a
//! checker for the two classic timing leaks — secret-dependent branches and
//! secret-dependent memory accesses — on the machine code that actually
//! ships, after every compiler optimisation. This is the technique introduced
//! by Adam Langley's *ctgrind* and used by SUPERCOP's TIMECOP, BoringSSL and
//! mlkem-native.
//!
//! * [`poison`] marks memory as secret (undefined).
//! * [`unpoison`] marks memory as public (defined); call it where a value
//!   derived from secrets is deliberately revealed, such as an encapsulation
//!   key or a finished signature.
//!
//! Outside Valgrind the requests execute as a handful of instructions that
//! have no effect. On architectures other than x86-64 and AArch64 the
//! functions do nothing.
//!
//! # Limits
//!
//! Memcheck does not model instructions whose *duration* depends on their
//! operands (integer division on most processors, multiplication on some),
//! nor caches, speculation or power. A clean run is evidence about branches
//! and addresses on one target, one compiler and one set of inputs; it is not
//! a proof of constant-time behaviour.

#![no_std]

/// Base of memcheck's tool-specific requests: `VG_USERREQ_TOOL_BASE('M', 'C')`.
const MEMCHECK_BASE: usize = ((b'M' as usize) << 24) | ((b'C' as usize) << 16);

/// `VG_USERREQ__MAKE_MEM_UNDEFINED` from `memcheck.h`.
const MAKE_MEM_UNDEFINED: usize = MEMCHECK_BASE + 1;

/// `VG_USERREQ__MAKE_MEM_DEFINED` from `memcheck.h`.
const MAKE_MEM_DEFINED: usize = MEMCHECK_BASE + 2;

/// `VG_USERREQ__RUNNING_ON_VALGRIND` from `valgrind.h`.
const RUNNING_ON_VALGRIND: usize = 0x1001;

/// Issues a Valgrind client request and returns its result, or `default`
/// when the program is not running under Valgrind.
///
/// This is `VALGRIND_DO_CLIENT_REQUEST_EXPR` from `valgrind.h`: a sequence of
/// rotations that leaves its register unchanged, followed by a no-op that
/// Valgrind's instrumentation recognises as the request marker.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn client_request(default: usize, request: usize, address: usize, length: usize) -> usize {
    let arguments: [usize; 6] = [request, address, length, 0, 0, 0];
    let result: usize;
    // SAFETY: the rotations add up to 128 bits and leave `rdi` unchanged, and
    // `xchg rbx, rbx` is a no-op; natively the block only moves `default`
    // through `rdx`. Under Valgrind the marker makes the tool read the six
    // words at `rax`, which point to a live local array, and write the result
    // to `rdx`. The block is not marked `nomem` or `readonly` because the
    // tool may change the definedness of the memory the request names, and
    // not `preserves_flags` because `rol` modifies the flags.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            inout("rdx") default => result,
            in("rax") arguments.as_ptr(),
            options(nostack),
        );
    }
    result
}

/// Issues a Valgrind client request and returns its result, or `default`
/// when the program is not running under Valgrind.
///
/// This is `VALGRIND_DO_CLIENT_REQUEST_EXPR` from `valgrind.h`: a sequence of
/// rotations that leaves its register unchanged, followed by a no-op that
/// Valgrind's instrumentation recognises as the request marker.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn client_request(default: usize, request: usize, address: usize, length: usize) -> usize {
    let arguments: [usize; 6] = [request, address, length, 0, 0, 0];
    let result: usize;
    // SAFETY: the rotations add up to 128 bits and leave `x12` unchanged, and
    // `orr x10, x10, x10` is a no-op; natively the block only moves `default`
    // through `x3`. Under Valgrind the marker makes the tool read the six
    // words at `x4`, which point to a live local array, and write the result
    // to `x3`. The block is not marked `nomem` or `readonly` because the tool
    // may change the definedness of the memory the request names.
    unsafe {
        core::arch::asm!(
            "ror x12, x12, #3",
            "ror x12, x12, #13",
            "ror x12, x12, #51",
            "ror x12, x12, #61",
            "orr x10, x10, x10",
            inout("x3") default => result,
            in("x4") arguments.as_ptr(),
            options(nostack),
        );
    }
    result
}

/// On architectures without an implemented request sequence, behaves as if
/// the program were not running under Valgrind.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
fn client_request(default: usize, _request: usize, _address: usize, _length: usize) -> usize {
    default
}

/// Issues a memcheck request covering exactly the memory of `values`.
#[inline(always)]
fn mark<T>(request: usize, values: &[T]) {
    let length = core::mem::size_of_val(values);
    if length != 0 {
        // The address is passed to Valgrind as an integer; it is never
        // dereferenced by this program.
        client_request(0, request, values.as_ptr() as usize, length);
    }
}

/// Returns `true` when the program is running under Valgrind.
#[must_use]
pub fn running_on_valgrind() -> bool {
    client_request(0, RUNNING_ON_VALGRIND, 0, 0) != 0
}

/// Marks the memory of `values` as secret: memcheck will report any
/// conditional jump or memory address that depends on it.
///
/// `T` must be a plain integer type or an array of them; the functions are
/// generic only so that buffers of bytes, coefficients and words can all be
/// marked without the caller reinterpreting memory.
#[inline(always)]
pub fn poison<T: Plain>(values: &[T]) {
    mark(MAKE_MEM_UNDEFINED, values);
}

/// Marks the memory of `values` as public, ending the tracking started by
/// [`poison`] for values computed from secrets that are deliberately
/// revealed.
#[inline(always)]
pub fn unpoison<T: Plain>(values: &[T]) {
    mark(MAKE_MEM_DEFINED, values);
}

/// Integer types, and arrays of them, whose every byte is data.
///
/// The trait is sealed: it only restricts [`poison`] and [`unpoison`] to
/// buffers for which marking the whole memory range is meaningful.
pub trait Plain: sealed::Sealed {}

mod sealed {
    pub trait Sealed {}
}

macro_rules! plain {
    ($($t:ty),*) => {
        $(
            impl sealed::Sealed for $t {}
            impl Plain for $t {}
        )*
    };
}

plain!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize);

impl<T: Plain, const N: usize> sealed::Sealed for [T; N] {}
impl<T: Plain, const N: usize> Plain for [T; N] {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Natively the requests must be inert: no crash, no change to the data.
    #[test]
    fn requests_are_inert_outside_valgrind() {
        let bytes = [1u8, 2, 3, 4];
        let words = [0xdead_beef_u32; 9];
        let nested = [[7i32; 4]; 3];
        let empty: [u16; 0] = [];

        poison(&bytes);
        poison(&words);
        poison(&nested);
        poison(&empty);
        unpoison(&bytes);
        unpoison(&words);
        unpoison(&nested);
        unpoison(&empty);

        assert_eq!(bytes, [1, 2, 3, 4]);
        assert_eq!(words, [0xdead_beef_u32; 9]);
        assert_eq!(nested, [[7i32; 4]; 3]);
        if !running_on_valgrind() {
            assert_eq!(client_request(42, RUNNING_ON_VALGRIND, 0, 0), 42);
        }
    }
}
