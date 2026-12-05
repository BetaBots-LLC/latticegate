//! Hex and Base64 for keys, signatures, ciphertexts and shared secrets.
//!
//! Hex is used for private seeds and shared secrets, so the hex codec here
//! does not branch on, or index tables with, the value of a digit: each
//! digit is classified with wrapping arithmetic and masks. Base64 uses
//! `base64ct`, which is constant-time by design.

use base64ct::{Base64, Base64Unpadded, Base64Url, Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

/// The value of one hex digit and an all-ones mask if it is a hex digit,
/// computed without secret-dependent branches.
fn hex_value(byte: u8) -> (u16, u16) {
    let c = u16::from(byte);
    // `in_range(lo, hi)` is 1 when lo <= c <= hi: both wrapping differences
    // have their top bit set exactly then (c is at most 0xff).
    let in_range =
        |lo: u16, hi: u16| (lo.wrapping_sub(1).wrapping_sub(c) & c.wrapping_sub(hi + 1)) >> 15;
    let digit = 0u16.wrapping_sub(in_range(0x30, 0x39));
    let lower = 0u16.wrapping_sub(in_range(0x61, 0x66));
    let upper = 0u16.wrapping_sub(in_range(0x41, 0x46));
    let value = (digit & c.wrapping_sub(0x30))
        | (lower & c.wrapping_sub(0x61 - 10))
        | (upper & c.wrapping_sub(0x41 - 10));
    (value & 0x0f, digit | lower | upper)
}

/// One lowercase hex digit for a nibble, without branches on its value.
fn hex_digit(nibble: u8) -> u8 {
    let n = u16::from(nibble & 0x0f);
    let above_nine = 0u16.wrapping_sub(9u16.wrapping_sub(n) >> 15);
    let c = n + 0x30 + (above_nine & 0x27);
    c.to_le_bytes()[0]
}

/// Lowercase hex, in a buffer that is wiped when dropped.
pub(crate) fn hex_encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() * 2));
    for byte in bytes {
        out.push(hex_digit(byte >> 4));
        out.push(hex_digit(byte & 0x0f));
    }
    // Only ASCII digits and a-f were pushed.
    let text = String::from_utf8(core::mem::take(&mut *out)).unwrap_or_default();
    Zeroizing::new(text)
}

/// Decodes hex (either case), ignoring ASCII whitespace. `None` if a
/// character is not a hex digit or the number of digits is odd. The result
/// is wiped when dropped.
pub(crate) fn hex_decode(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    let mut valid: u16 = 0xffff;
    let mut high: Option<u16> = None;
    // Whitespace is layout, not key material; skipping it reveals only
    // where the line breaks are.
    for &byte in text.iter().filter(|b| !b.is_ascii_whitespace()) {
        let (value, ok) = hex_value(byte);
        valid &= ok;
        match high.take() {
            None => high = Some(value),
            Some(h) => out.push(((h << 4) | value).to_le_bytes()[0]),
        }
    }
    (valid == 0xffff && high.is_none()).then_some(out)
}

/// Standard Base64 with padding (RFC 4648, Section 4).
pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

/// Decodes Base64 in any of the four common forms (standard or URL-safe,
/// with or without padding), ignoring surrounding whitespace.
pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    Base64::decode_vec(text)
        .or_else(|_| Base64Unpadded::decode_vec(text))
        .or_else(|_| Base64UrlUnpadded::decode_vec(text))
        .or_else(|_| Base64Url::decode_vec(text))
        .ok()
}

/// base64url without padding (RFC 7515, Section 2), strict.
pub(crate) fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(text).ok()
}

/// Reads a public binary value (a signature or a ciphertext) of a known
/// length from a file's contents: the raw bytes, or the same bytes as hex
/// or Base64 text. The lengths cannot collide, because hex and Base64 text
/// is longer than the raw value.
pub(crate) fn decode_blob(contents: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if contents.len() == expected_len {
        return Ok(contents.to_vec());
    }
    if let Ok(text) = core::str::from_utf8(contents) {
        let trimmed = text.trim();
        if trimmed.len() == expected_len * 2 {
            if let Some(bytes) = hex_decode(trimmed.as_bytes()) {
                return Ok(bytes.to_vec());
            }
        }
        if let Some(bytes) = base64_decode(trimmed) {
            if bytes.len() == expected_len {
                return Ok(bytes);
            }
            return Err(format!(
                "decoded {} bytes of Base64, expected {expected_len}",
                bytes.len()
            ));
        }
    }
    Err(format!(
        "expected {expected_len} raw bytes, or the same bytes as hex or Base64 text; got {} bytes \
         that are none of these",
        contents.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_every_byte() {
        let all: Vec<u8> = (0..=255).collect();
        let text = hex_encode(&all);
        assert_eq!(&text[..8], "00010203");
        assert_eq!(&text[text.len() - 4..], "feff");
        assert_eq!(
            hex_decode(text.as_bytes()).unwrap().as_slice(),
            all.as_slice()
        );
        assert_eq!(
            hex_decode(text.to_uppercase().as_bytes())
                .unwrap()
                .as_slice(),
            all.as_slice()
        );
    }

    #[test]
    fn hex_classifies_every_character_like_the_standard_library() {
        for byte in 0..=255u8 {
            let (value, ok) = hex_value(byte);
            let expected = char::from(byte).to_digit(16);
            assert_eq!(ok == 0xffff, expected.is_some(), "byte {byte:#04x}");
            assert!(ok == 0 || ok == 0xffff);
            if let Some(expected) = expected {
                assert_eq!(u32::from(value), expected, "byte {byte:#04x}");
            }
        }
        for nibble in 0..16u8 {
            let expected = char::from_digit(u32::from(nibble), 16).unwrap();
            assert_eq!(char::from(hex_digit(nibble)), expected);
        }
    }

    #[test]
    fn hex_rejects_odd_length_and_non_digits() {
        assert!(hex_decode(b"abc").is_none());
        assert!(hex_decode(b"zz").is_none());
        assert!(hex_decode(b"0g").is_none());
        assert_eq!(hex_decode(b" 0a\n0B ").unwrap().as_slice(), &[0x0a, 0x0b]);
        assert_eq!(hex_decode(b"").unwrap().len(), 0);
    }

    #[test]
    fn blobs_in_every_encoding() {
        let raw: Vec<u8> = (0..48).collect();
        assert_eq!(decode_blob(&raw, 48).unwrap(), raw);
        assert_eq!(decode_blob(hex_encode(&raw).as_bytes(), 48).unwrap(), raw);
        let b64 = base64_encode(&raw);
        assert_eq!(decode_blob(format!("{b64}\n").as_bytes(), 48).unwrap(), raw);
        let url = Base64UrlUnpadded::encode_string(&raw);
        assert_eq!(decode_blob(url.as_bytes(), 48).unwrap(), raw);
        assert!(decode_blob(&raw[..47], 48).is_err());
        assert!(decode_blob(b"not base64 at all!", 48).is_err());
        assert!(decode_blob(base64_encode(&raw[..10]).as_bytes(), 48).is_err());
    }
}
