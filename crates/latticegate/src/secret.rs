//! Containers for secret bytes and text, and the small helpers that handle
//! them.

use core::fmt;

use zeroize::Zeroize;

#[cfg(any(not(feature = "aws-lc"), feature = "hybrid"))]
use crate::Error;

/// Secret bytes: a private-key seed or a PKCS#8 document.
///
/// The bytes live on the heap in one place and are overwritten with zeros
/// when the value is dropped. The type implements neither `Clone` nor
/// `PartialEq`, and its `Debug` output shows only the length. Compare two
/// values with [`SecretBytes::ct_eq`].
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Takes ownership of `bytes`, which must not have been reallocated
    /// since they were written (no copy of them may remain elsewhere).
    pub(crate) fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copies `bytes` into a new heap allocation of exactly that size.
    pub(crate) fn copy_from(bytes: &[u8]) -> Self {
        let mut out = Vec::with_capacity(bytes.len());
        out.extend_from_slice(bytes);
        Self(out)
    }

    /// The secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, for the crate to fill in place.
    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Shortens the contents in place; the whole allocation is still
    /// wiped on drop (`zeroize` clears a vector's spare capacity too).
    pub(crate) fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }

    /// The number of bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Compares two values without stopping at the first difference. The
    /// lengths are compared first, and are treated as public.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        #[cfg(feature = "dit")]
        let _dit = latticegate_dit::Guard::enable();
        ct_eq(&self.0, &other.0)
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes {{ len: {}, .. }}", self.0.len())
    }
}

/// Secret text: a PEM-encoded private key.
///
/// Overwritten with zeros when dropped; no `Clone`, no `PartialEq`, and a
/// `Debug` output that shows only the length. Write it where it belongs
/// (a file with restrictive permissions, a secret store) with
/// [`SecretString::as_str`].
pub struct SecretString(String);

impl SecretString {
    /// Takes ownership of `text` (see [`SecretBytes::from_vec`]).
    pub(crate) fn from_string(text: String) -> Self {
        Self(text)
    }

    /// The secret text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretString {{ len: {}, .. }}", self.0.len())
    }
}

/// Compares two byte strings without an early exit on the first
/// difference. Lengths are public. The accumulated difference passes
/// through [`core::hint::black_box`] once, so that the compiler cannot turn
/// the loop back into an early-exit comparison; like every such barrier in
/// Rust it is best effort (see ADR 0003).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    // DECLASSIFY: the outcome of a comparison is returned to the caller,
    // who acts on it (an import is rejected or a check passes).
    core::hint::black_box(difference) == 0
}

/// Writes zeros over `WORDS * 8` bytes of stack directly below the caller's
/// frame.
///
/// The key constructors of this crate build a primitive key (up to 97 KB
/// for ML-DSA-87) in a never-inlined function and move it into a `Box`.
/// The copy left in that function's dead frame is not dropped, so nothing
/// zeroizes it. Calling this right after the builder returns overwrites
/// that frame. This is the technique of `latticegate-mldsa`'s `scrub`
/// module; like it, it is a mitigation whose effect depends on the
/// compiler's stack layout and is not a guarantee. It has not been measured
/// with a stack-residue tool for this crate.
// The helpers below build first-party keys: unused when the `aws-lc`
// backend holds every key (the hybrids' code is still compiled with
// `hybrid`).
#[cfg(any(not(feature = "aws-lc"), feature = "hybrid"))]
#[inline(never)]
pub(crate) fn scrub_stack<const WORDS: usize>() {
    let mut area = [0u64; WORDS];
    area.zeroize();
    core::hint::black_box(&area);
}

/// Stack (in 8-byte words) overwritten after a key of type `K` has
/// been built and boxed: two copies of the key object plus 4 KiB.
#[cfg(any(not(feature = "aws-lc"), feature = "hybrid"))]
pub(crate) const fn key_scrub_words<K>() -> usize {
    (size_of::<K>() >> 2) + 512
}

/// Builds a key with `build` in a frame of its own, boxes it, and then
/// overwrites that dead frame (see [`scrub_stack`]).
#[inline(always)]
#[cfg(any(not(feature = "aws-lc"), feature = "hybrid"))]
pub(crate) fn boxed<K, const WORDS: usize>(
    build: impl FnOnce() -> Result<K, Error>,
) -> Result<Box<K>, Error> {
    #[inline(never)]
    fn build_boxed<K>(build: impl FnOnce() -> Result<K, Error>) -> Result<Box<K>, Error> {
        build().map(Box::new)
    }
    let result = build_boxed(build);
    scrub_stack::<WORDS>();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_compares_whole_strings() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"xbc"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn debug_output_is_redacted() {
        let secret = SecretBytes::copy_from(&[0x41; 16]);
        let shown = format!("{secret:?}");
        assert_eq!(shown, "SecretBytes { len: 16, .. }");
        let text = SecretString::from_string("AAAA".to_owned());
        assert_eq!(format!("{text:?}"), "SecretString { len: 4, .. }");
    }

    #[cfg(any(not(feature = "aws-lc"), feature = "hybrid"))]
    #[test]
    fn scrub_runs() {
        scrub_stack::<512>();
    }
}
