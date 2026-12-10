//! The bearer credential in the `Authorization` header.
//!
//! RFC 6750, Section 2.1: `credentials = "Bearer" 1*SP b64token`, with
//! `b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`.
//! RFC 9110, Section 11.1: the scheme is case-insensitive. Section 11.6.2:
//! `Authorization = credentials`, one credential, not a list; with Section
//! 5.3 (a sender MUST NOT send a field that is not a list in more than one
//! line, and a recipient MAY join lines with a comma), more than one field
//! line is invalid, and so is one value that a comma and `Bearer` show to
//! be two joined. Section 5.5: a field value is visible ASCII, SP and HTAB,
//! without leading or trailing whitespace. Section 5.4: a field value
//! larger than the server wishes to process is answered with a 4xx; here,
//! longer than any token the verifier reads (`ERR_JWT_TOO_LARGE`).
//!
//! The checks, in this order, are the rules every middleware of latticegate
//! follows (the npm package's `bearerToken`, the Go middleware's
//! `BearerToken`, and the Python package through this file):
//!
//! 1. no field line: missing; two or more: `ERR_BEARER_MULTIPLE`;
//! 2. longer than the limit: `ERR_JWT_TOO_LARGE`, before anything is read;
//! 3. a byte other than visible ASCII, SP and HTAB: malformed;
//! 4. a comma followed, after spaces and tabs, by the word `Bearer` (any
//!    case, then whitespace, a comma or the end): `ERR_BEARER_MULTIPLE`;
//! 5. a scheme other than `Bearer`: another scheme (401, no error code);
//! 6. a tab before the token, no token, whitespace in it, or a character
//!    outside `b64token`: malformed.
//!
//! Only the header is read. A token in the query string or the body
//! (RFC 6750, Sections 2.2 and 2.3) is never looked at: it ends up in logs
//! and caches.
//!
//! This is the one reading of the header: the Tower layer, the actix-web
//! adapter (`latticegate-actix`, through
//! [`AuthLayer::authenticate_values`](crate::AuthLayer::authenticate_values))
//! and the gRPC forms (feature `tonic`) all call [`extract`].

use http::header::AUTHORIZATION;
use http::{HeaderMap, HeaderValue};

use crate::MalformedCredentials;

/// What the `Authorization` header holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Credential<'a> {
    /// A syntactically valid bearer token.
    Bearer(&'a str),
    /// No `Authorization` header.
    Missing,
    /// An `Authorization` header with another scheme (`Basic`, `DPoP` …).
    OtherScheme,
    /// An `Authorization` header that is not a valid bearer credential.
    Malformed(MalformedCredentials),
    /// An `Authorization` value longer than `max` bytes: refused before it
    /// is read.
    TooLarge {
        /// Its length in bytes.
        len: usize,
        /// The limit.
        max: usize,
    },
}

impl<'a> Credential<'a> {
    /// The token, if the header held a well-formed bearer credential.
    pub(crate) fn token(self) -> Option<&'a str> {
        match self {
            Self::Bearer(token) => Some(token),
            _ => None,
        }
    }
}

/// The room for the scheme and spaces beside the longest token: an
/// `Authorization` value longer than the verifier's token limit plus this
/// is refused before it is read (16,448 bytes with the default limit, the
/// limit of the npm package and the Go middleware).
pub(crate) const SCHEME_ROOM: usize = 64;

/// Reads the bearer token from the `Authorization` field lines of an
/// `http` request; a value longer than `max_len` is not read.
pub(crate) fn from_headers(headers: &HeaderMap, max_len: usize) -> Credential<'_> {
    extract(
        headers
            .get_all(AUTHORIZATION)
            .iter()
            .map(HeaderValue::as_bytes),
        max_len,
    )
}

/// Reads the bearer token from the values of every `Authorization` field
/// line of a request, in the order received, borrowing it from them (no
/// allocation); a value longer than `max_len` is not read. Linear in the
/// length of the value.
pub(crate) fn extract<'a>(
    values: impl IntoIterator<Item = &'a [u8]>,
    max_len: usize,
) -> Credential<'a> {
    let mut values = values.into_iter();
    let Some(bytes) = values.next() else {
        return Credential::Missing;
    };
    if values.next().is_some() {
        return Credential::Malformed(MalformedCredentials::MultipleAuthorizationHeaders);
    }
    if bytes.len() > max_len {
        return Credential::TooLarge {
            len: bytes.len(),
            max: max_len,
        };
    }
    if !bytes
        .iter()
        .all(|&byte| byte == b' ' || byte == b'\t' || byte.is_ascii_graphic())
    {
        return Credential::Malformed(MalformedCredentials::NotVisibleAscii);
    }
    // Every byte is ASCII, so this cannot fail; the error arm keeps it
    // free of panics.
    let Ok(text) = core::str::from_utf8(bytes) else {
        return Credential::Malformed(MalformedCredentials::NotVisibleAscii);
    };
    let text = text.trim_matches([' ', '\t']);
    if has_second_bearer(text.as_bytes()) {
        return Credential::Malformed(MalformedCredentials::MultipleCredentials);
    }
    let scheme_end = text.find([' ', '\t']).unwrap_or(text.len());
    let (scheme, rest) = text.split_at(scheme_end);
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Credential::OtherScheme;
    }
    // 1*SP between the scheme and the token; a tab is not allowed there.
    let token = rest.trim_start_matches(' ');
    if token.starts_with('\t') {
        return Credential::Malformed(MalformedCredentials::WhitespaceInToken);
    }
    if token.is_empty() {
        return Credential::Malformed(MalformedCredentials::EmptyToken);
    }
    if token.contains([' ', '\t']) {
        return Credential::Malformed(MalformedCredentials::WhitespaceInToken);
    }
    let body = token.trim_end_matches('=');
    if body.is_empty() || !body.bytes().all(is_b64token_char) {
        return Credential::Malformed(MalformedCredentials::InvalidCharacter);
    }
    Credential::Bearer(token)
}

/// Whether a comma in `value` is followed, after spaces and tabs, by the
/// word `Bearer` (any case) and then whitespace, a comma or the end: a
/// second bearer credential, as two `Authorization` lines joined by a comma
/// make (RFC 9110, Section 5.3; a third line, `Basic x, Bearer, Basic y`,
/// included). Not `Bearer=`: an auth-param of another scheme's credential.
/// One pass: the whitespace after a comma is skipped once, and the scan
/// goes on from the word after it.
fn has_second_bearer(value: &[u8]) -> bool {
    let mut rest = value;
    while let Some(comma) = rest.iter().position(|&byte| byte == b',') {
        let after = &rest[comma + 1..];
        let start = after
            .iter()
            .position(|&byte| byte != b' ' && byte != b'\t')
            .unwrap_or(after.len());
        let word = &after[start..];
        if word.len() >= 6
            && word[..6].eq_ignore_ascii_case(b"bearer")
            && word
                .get(6)
                .is_none_or(|&byte| matches!(byte, b' ' | b'\t' | b','))
        {
            return true;
        }
        rest = word;
    }
    false
}

fn is_b64token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::{Credential, MalformedCredentials, from_headers};

    const MAX: usize = 16_384 + super::SCHEME_ROOM;

    fn one(value: &[u8]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_bytes(value).expect("valid header bytes"),
        );
        headers
    }

    fn extract(headers: &HeaderMap) -> Credential<'_> {
        from_headers(headers, MAX)
    }

    #[test]
    fn values_are_read_as_header_lines_are() {
        let values = |lines: &[&'static [u8]]| super::extract(lines.iter().copied(), MAX);
        assert_eq!(values(&[]), Credential::Missing);
        assert_eq!(values(&[b"Bearer abc"]), Credential::Bearer("abc"));
        assert_eq!(
            values(&[b"Bearer abc", b"Bearer abc"]),
            Credential::Malformed(MalformedCredentials::MultipleAuthorizationHeaders)
        );
        assert_eq!(
            values(&[b"Bearer \xff"]),
            Credential::Malformed(MalformedCredentials::NotVisibleAscii)
        );
        // Bytes that `http` refuses in a header value: still refused.
        assert_eq!(
            values(&[b"Bearer a\r\nb"]),
            Credential::Malformed(MalformedCredentials::NotVisibleAscii)
        );
    }

    #[test]
    fn a_value_longer_than_the_limit_is_not_read() {
        let line = |len: usize| {
            let mut line = b"Bearer ".to_vec();
            line.resize(len, b'A');
            line
        };
        let at_limit = line(MAX);
        assert!(matches!(
            super::extract([at_limit.as_slice()], MAX),
            Credential::Bearer(_)
        ));
        for value in [line(MAX + 1), b"Basic ".repeat(4_000), vec![0xff; MAX + 1]] {
            assert_eq!(
                super::extract([value.as_slice()], MAX),
                Credential::TooLarge {
                    len: value.len(),
                    max: MAX
                }
            );
        }
        // Two lines are refused as two lines, whatever their length.
        let long = line(MAX + 1);
        assert_eq!(
            super::extract([long.as_slice(), long.as_slice()], MAX),
            Credential::Malformed(MalformedCredentials::MultipleAuthorizationHeaders)
        );
    }

    #[test]
    fn a_comma_then_bearer_is_a_second_credential() {
        use MalformedCredentials as M;
        for value in [
            &b"Basic x, Bearer y"[..],
            b"Basic x,Bearer y",
            b"Bearer a,Bearer b",
            b"Bearer a, bearer b",
            b"Bearer a,\tBEARER\tb",
            b"Bearer a, Bearer",
            b"Bearer\ta, Bearer b",
            b"Bearer , Bearer b",
            b", Bearer b",
            b"x,, Bearer y",
            b"DPoP a, Basic b, Bearer c",
            b"Basic x, Bearer, Basic y",
            b"Basic x,Bearer,",
        ] {
            assert_eq!(
                extract(&one(value)),
                Credential::Malformed(M::MultipleCredentials),
                "{:?}",
                String::from_utf8_lossy(value)
            );
        }
        // A comma not followed by the word Bearer.
        for (value, expected) in [
            (&b"Basic x, Digest y"[..], Credential::OtherScheme),
            (b"Basic x, Bearerx y", Credential::OtherScheme),
            (b"Basic x, xBearer y", Credential::OtherScheme),
            (b"Foo a=b, Bearer=c", Credential::OtherScheme),
            (b"Bearer a,b", Credential::Malformed(M::InvalidCharacter)),
            (b"Bearer a,", Credential::Malformed(M::InvalidCharacter)),
            (
                b"Bearer a, Basic b",
                Credential::Malformed(M::WhitespaceInToken),
            ),
            (
                b"Bearer a,bearer.b",
                Credential::Malformed(M::InvalidCharacter),
            ),
        ] {
            assert_eq!(
                extract(&one(value)),
                expected,
                "{:?}",
                String::from_utf8_lossy(value)
            );
        }
    }

    #[test]
    fn accepts_the_rfc_6750_syntax() {
        for (value, token) in [
            (&b"Bearer abc.def.ghi"[..], "abc.def.ghi"),
            (b"bearer abc", "abc"),
            (b"BEARER abc", "abc"),
            (b"BeArEr abc", "abc"),
            (b"Bearer   abc", "abc"),
            (b"Bearer a-b_c~d+e/f==", "a-b_c~d+e/f=="),
        ] {
            assert_eq!(extract(&one(value)), Credential::Bearer(token));
        }
    }

    #[test]
    fn classifies_every_failure() {
        use MalformedCredentials as M;
        assert_eq!(extract(&HeaderMap::new()), Credential::Missing);
        for (value, expected) in [
            (&b"Basic dXNlcjpwYXNz"[..], Credential::OtherScheme),
            (b"DPoP abc", Credential::OtherScheme),
            (b"Bearerabc", Credential::OtherScheme),
            (b"Bearer", Credential::Malformed(M::EmptyToken)),
            (b"Bearer ", Credential::Malformed(M::EmptyToken)),
            (b"Bearer a b", Credential::Malformed(M::WhitespaceInToken)),
            (b"Bearer a\tb", Credential::Malformed(M::WhitespaceInToken)),
            (b"Bearer\tabc", Credential::Malformed(M::WhitespaceInToken)),
            (b"Bearer ===", Credential::Malformed(M::InvalidCharacter)),
            (b"Bearer a=b", Credential::Malformed(M::InvalidCharacter)),
            (b"Bearer a,b", Credential::Malformed(M::InvalidCharacter)),
            (
                b"Bearer token=\"abc\"",
                Credential::Malformed(M::InvalidCharacter),
            ),
            (
                b"Bearer \xe2\x82\xac",
                Credential::Malformed(M::NotVisibleAscii),
            ),
            (b"Bearer \xff", Credential::Malformed(M::NotVisibleAscii)),
        ] {
            assert_eq!(extract(&one(value)), expected, "{value:?}");
        }
        let mut two = one(b"Bearer abc");
        two.append(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(
            extract(&two),
            Credential::Malformed(M::MultipleAuthorizationHeaders)
        );
    }
}
