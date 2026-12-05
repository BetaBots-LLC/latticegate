//! Strict base64url without padding (RFC 7515, Section 2 and Appendix C).

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

/// Encodes `bytes` as base64url without padding.
pub(crate) fn encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// The length of the unpadded base64url encoding of `len` bytes:
/// ⌈4·len / 3⌉. For lengths of buffers that exist in memory, which cannot
/// overflow; caller-supplied lengths go through [`checked_encoded_len`].
pub(crate) const fn encoded_len(len: usize) -> usize {
    match checked_encoded_len(len) {
        Some(encoded) => encoded,
        None => usize::MAX,
    }
}

/// As [`encoded_len`], or `None` if the result does not fit in a `usize`.
pub(crate) const fn checked_encoded_len(len: usize) -> Option<usize> {
    let tail = match len % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    match (len / 3).checked_mul(4) {
        Some(body) => body.checked_add(tail),
        None => None,
    }
}

/// Decodes unpadded base64url, rejecting padding, whitespace, characters
/// outside the URL-safe alphabet and non-canonical encodings (trailing bits
/// that are not zero), so that every value has exactly one encoding.
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let bytes = Base64UrlUnpadded::decode_vec(text).ok()?;
    is_canonical(text, bytes.len()).then_some(bytes)
}

/// Decodes a secret value of exactly `N` bytes into a buffer that is
/// zeroized on drop. Same strictness as [`decode`].
pub(crate) fn decode_secret<const N: usize>(text: &str) -> Option<Zeroizing<[u8; N]>> {
    if text.len() != encoded_len(N) {
        return None;
    }
    let mut out = Zeroizing::new([0u8; N]);
    let written = Base64UrlUnpadded::decode(text, &mut out[..]).ok()?.len();
    (written == N && is_canonical(text, N)).then_some(out)
}

/// Checks that the last character carries no non-zero padding bits, by
/// looking at its alphabet index (public data only: this is used on the
/// encoded text, whose characters are already known to be in the alphabet).
fn is_canonical(text: &str, decoded_len: usize) -> bool {
    if text.len() != encoded_len(decoded_len) {
        return false;
    }
    let unused_bits = match decoded_len % 3 {
        1 => 4,
        2 => 2,
        _ => return true,
    };
    let Some(last) = text.as_bytes().last() else {
        return true;
    };
    let value = match last {
        b'A'..=b'Z' => last - b'A',
        b'a'..=b'z' => last - b'a' + 26,
        b'0'..=b'9' => last - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return false,
    };
    value & ((1u8 << unused_bits) - 1) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_the_encoder() {
        for len in 0..200 {
            assert_eq!(encode(&vec![0xa5; len]).len(), encoded_len(len));
            assert_eq!(checked_encoded_len(len), Some(encoded_len(len)));
        }
    }

    #[test]
    fn checked_length_reports_overflow_instead_of_wrapping() {
        assert_eq!(checked_encoded_len(usize::MAX), None);
        assert_eq!(
            checked_encoded_len(usize::MAX / 4 * 3),
            Some(usize::MAX / 4 * 4)
        );
        assert_eq!(encoded_len(usize::MAX), usize::MAX, "saturates");
    }

    #[test]
    fn rejects_non_canonical_padding_and_foreign_characters() {
        assert_eq!(decode("AA"), Some(vec![0]));
        assert_eq!(decode("AB"), None, "non-zero trailing bits");
        assert_eq!(decode("AAA"), Some(vec![0, 0]));
        assert_eq!(decode("AAB"), None);
        assert_eq!(decode("AA=="), None, "padding");
        assert_eq!(decode("A"), None, "impossible length");
        assert_eq!(decode("A+"), None, "standard alphabet");
        assert_eq!(decode("A/"), None);
        assert_eq!(decode("AA AA"), None, "whitespace");
        assert_eq!(decode(""), Some(vec![]));
        assert_eq!(decode("_-8"), Some(vec![0xff, 0xef]));
    }

    #[test]
    fn secret_decoding_is_exact_length() {
        let text = encode(&[7u8; 32]);
        assert_eq!(*decode_secret::<32>(&text).expect("decodes"), [7u8; 32]);
        assert!(decode_secret::<32>(&encode(&[7u8; 31])).is_none());
        assert!(decode_secret::<32>(&encode(&[7u8; 33])).is_none());
    }
}
