//! The bearer credential in the `Authorization` header.
//!
//! RFC 6750, Section 2.1: `credentials = "Bearer" 1*SP b64token`, with
//! `b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`.
//! RFC 9110, Section 11.1: the scheme is case-insensitive. Section 11.6.2
//! and 5.3: `Authorization` is a singleton field, so more than one field
//! line is invalid. Section 5.5: a field value is visible ASCII, SP and
//! HTAB, without leading or trailing whitespace.
//!
//! Only the header is read. A token in the query string or the body
//! (RFC 6750, Sections 2.2 and 2.3) is never looked at: it ends up in logs
//! and caches.

use http::HeaderMap;
use http::header::AUTHORIZATION;

use crate::MalformedCredentials;

/// What the `Authorization` header holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Credential<'a> {
    /// A syntactically valid bearer token.
    Bearer(&'a str),
    /// No `Authorization` header.
    Missing,
    /// An `Authorization` header with another scheme (`Basic`, `DPoP` …).
    OtherScheme,
    /// An `Authorization` header that is not a valid bearer credential.
    Malformed(MalformedCredentials),
}

/// Reads the bearer token, borrowing it from the header (no allocation).
pub(crate) fn extract(headers: &HeaderMap) -> Credential<'_> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Credential::Missing;
    };
    if values.next().is_some() {
        return Credential::Malformed(MalformedCredentials::MultipleAuthorizationHeaders);
    }
    let bytes = value.as_bytes();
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

fn is_b64token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::{Credential, MalformedCredentials, extract};

    fn one(value: &[u8]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_bytes(value).expect("valid header bytes"),
        );
        headers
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
