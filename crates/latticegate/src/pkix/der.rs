//! The small subset of DER (ITU-T X.690) that PKCS#8 and
//! SubjectPublicKeyInfo for ML-DSA, ML-KEM and X-Wing need, written by hand
//! with a strict parser.
//!
//! Strictness: single-byte tags only; definite lengths only; the shortest
//! length encoding only (short form below 128, one length byte from 128 to
//! 255, two from 256 to 65 535; anything longer is rejected because no
//! structure here comes close); no trailing bytes after any element. The
//! parser never panics and never allocates.

use crate::Error;

/// Universal tag: INTEGER.
pub(crate) const INTEGER: u8 = 0x02;
/// Universal tag: BIT STRING.
pub(crate) const BIT_STRING: u8 = 0x03;
/// Universal tag: OCTET STRING.
pub(crate) const OCTET_STRING: u8 = 0x04;
/// Universal tag: OBJECT IDENTIFIER.
pub(crate) const OBJECT_IDENTIFIER: u8 = 0x06;
/// Universal tag: SEQUENCE (constructed).
pub(crate) const SEQUENCE: u8 = 0x30;
/// Context-specific, primitive, tag number 0: `[0] IMPLICIT OCTET STRING`.
pub(crate) const CONTEXT_0_PRIMITIVE: u8 = 0x80;
/// Context-specific, primitive, tag number 1: `[1] IMPLICIT BIT STRING`.
pub(crate) const CONTEXT_1_PRIMITIVE: u8 = 0x81;
/// Context-specific, constructed, tag number 0: `[0] Attributes`.
pub(crate) const CONTEXT_0_CONSTRUCTED: u8 = 0xa0;

fn invalid(reason: &'static str) -> Error {
    Error::InvalidEncoding { reason }
}

/// A cursor over DER input.
pub(crate) struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `input`.
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// The tag of the next element, if any.
    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.input.first().copied()
    }

    /// Reads one element and returns its tag and contents.
    pub(crate) fn read_any(&mut self) -> Result<(u8, &'a [u8]), Error> {
        let (&tag, rest) = self
            .input
            .split_first()
            .ok_or_else(|| invalid("DER: unexpected end of input"))?;
        if tag & 0x1f == 0x1f {
            return Err(invalid("DER: multi-byte tags are not used here"));
        }
        let (&first, rest) = rest
            .split_first()
            .ok_or_else(|| invalid("DER: missing length"))?;
        let (length, rest) = match first {
            0x00..=0x7f => (usize::from(first), rest),
            0x80 => return Err(invalid("DER: indefinite length is not allowed")),
            0x81 => {
                let (&b0, rest) = rest
                    .split_first()
                    .ok_or_else(|| invalid("DER: truncated length"))?;
                if b0 < 0x80 {
                    return Err(invalid("DER: length not minimally encoded"));
                }
                (usize::from(b0), rest)
            }
            0x82 => {
                let [b0, b1, rest @ ..] = rest else {
                    return Err(invalid("DER: truncated length"));
                };
                let length = (usize::from(*b0) << 8) | usize::from(*b1);
                if length < 0x100 {
                    return Err(invalid("DER: length not minimally encoded"));
                }
                (length, rest)
            }
            _ => return Err(invalid("DER: length too large")),
        };
        if rest.len() < length {
            return Err(invalid("DER: element longer than the input"));
        }
        let (contents, rest) = rest.split_at(length);
        self.input = rest;
        Ok((tag, contents))
    }

    /// Reads one element that must have tag `tag`.
    pub(crate) fn read(&mut self, tag: u8, what: &'static str) -> Result<&'a [u8], Error> {
        match self.read_any()? {
            (found, contents) if found == tag => Ok(contents),
            _ => Err(invalid(what)),
        }
    }

    /// Fails unless all input has been consumed.
    pub(crate) fn finish(&self, what: &'static str) -> Result<(), Error> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(invalid(what))
        }
    }
}

/// Parses `input` as exactly one element with tag `tag` and returns its
/// contents.
pub(crate) fn single<'a>(input: &'a [u8], tag: u8, what: &'static str) -> Result<&'a [u8], Error> {
    let mut reader = Reader::new(input);
    let contents = reader.read(tag, what)?;
    reader.finish("DER: trailing bytes after the outer element")?;
    Ok(contents)
}

/// Appends a DER element with tag `tag` and contents `contents`.
pub(crate) fn write(out: &mut Vec<u8>, tag: u8, contents: &[u8]) {
    out.push(tag);
    write_length(out, contents.len());
    out.extend_from_slice(contents);
}

/// Appends the header (tag and length) of an element whose contents the
/// caller appends next.
pub(crate) fn write_header(out: &mut Vec<u8>, tag: u8, length: usize) {
    out.push(tag);
    write_length(out, length);
}

/// The number of bytes a DER element with `length` bytes of contents
/// occupies.
pub(crate) const fn encoded_len(length: usize) -> usize {
    1 + length_len(length) + length
}

/// The number of bytes of a DER length field.
const fn length_len(length: usize) -> usize {
    if length < 0x80 {
        1
    } else if length < 0x100 {
        2
    } else {
        3
    }
}

/// Appends a definite, minimal DER length. Every structure here is below
/// 64 KiB.
fn write_length(out: &mut Vec<u8>, length: usize) {
    debug_assert!(length < 0x1_0000, "DER structures here are below 64 KiB");
    let bytes = length.to_be_bytes();
    let [.., hi, lo] = bytes;
    if length < 0x80 {
        out.push(lo);
    } else if length < 0x100 {
        out.extend_from_slice(&[0x81, lo]);
    } else {
        out.extend_from_slice(&[0x82, hi, lo]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_round_trip_at_the_boundaries() {
        for length in [0usize, 1, 0x7f, 0x80, 0xff, 0x100, 0x1234, 0xffff] {
            let contents = vec![0xa5u8; length];
            let mut out = Vec::new();
            write(&mut out, OCTET_STRING, &contents);
            assert_eq!(out.len(), encoded_len(length));
            assert_eq!(single(&out, OCTET_STRING, "x").unwrap(), &contents[..]);
        }
    }

    #[test]
    fn non_minimal_and_indefinite_lengths_are_rejected() {
        // 0x81 0x05: a length below 128 in long form.
        assert!(single(&[0x04, 0x81, 0x05, 0, 0, 0, 0, 0], OCTET_STRING, "x").is_err());
        // 0x82 0x00 0x80: a length below 256 in two bytes.
        let mut long = vec![0x04, 0x82, 0x00, 0x80];
        long.extend(vec![0u8; 0x80]);
        assert!(single(&long, OCTET_STRING, "x").is_err());
        // Indefinite length.
        assert!(single(&[0x30, 0x80, 0x00, 0x00], SEQUENCE, "x").is_err());
        // Three length bytes.
        assert!(single(&[0x04, 0x83, 0x00, 0x00, 0x01, 0x00], OCTET_STRING, "x").is_err());
        // Multi-byte tag.
        assert!(single(&[0x1f, 0x01, 0x00], 0x1f, "x").is_err());
    }

    #[test]
    fn truncation_and_trailing_bytes_are_rejected() {
        assert!(single(&[], OCTET_STRING, "x").is_err());
        assert!(single(&[0x04], OCTET_STRING, "x").is_err());
        assert!(single(&[0x04, 0x02, 0x00], OCTET_STRING, "x").is_err());
        assert!(single(&[0x04, 0x81], OCTET_STRING, "x").is_err());
        assert!(single(&[0x04, 0x82, 0x01], OCTET_STRING, "x").is_err());
        assert!(single(&[0x04, 0x01, 0x00, 0x00], OCTET_STRING, "x").is_err());
        assert!(single(&[0x05, 0x00], OCTET_STRING, "x").is_err());
    }
}
