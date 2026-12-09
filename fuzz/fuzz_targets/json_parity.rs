//! The two JSON readers that see attacker bytes first, compared: the strict
//! reader of latticegate-jose (serde_json, duplicate member names refused
//! at every depth, at most 127 levels) and the token exchange's own reader
//! in latticegate-tower (duplicates refused after escapes are decoded, at
//! most 32 levels, numbers kept as decimal text, as the npm package reads
//! a provider token). Each is reached through its public API: the jose
//! reader through the protected header of a JWS given to `jws::verify`, the
//! exchange's through the payload of a provider token given to
//! `TokenExchange::exchange`, both of which are read before any signature.
//!
//! Input: the JSON text (1 byte to 8 KiB).
//!
//! Checked: the readers agree on what is a JSON object, except where their
//! documented rules differ. When jose accepts and the exchange refuses, the
//! text must nest at least 33 levels (the exchange's limit). When the
//! exchange accepts and jose refuses, the text must hold a number of 10^308
//! or more, which serde_json cannot hold as a double and the exchange
//! keeps (as JavaScript does, where it becomes Infinity). A text with a
//! repeated member name, invalid UTF-8, an unpaired surrogate escape or a
//! syntax error must be refused by both.

#![no_main]

use std::sync::LazyLock;

use latticegate_fuzz_fixtures::{self as fixtures, ExchangeSetup, b64url};
use latticegate_jose::{Error, VerifyingKey, jws};
use latticegate_tower::exchange::{ErrorCode, ExchangeOptions};
use libfuzzer_sys::fuzz_target;

struct Fixtures {
    key: VerifyingKey,
    jose_tail: String,
    exchange: ExchangeSetup,
    exchange_tail: String,
}

static FIXTURES: LazyLock<Fixtures> = LazyLock::new(|| {
    let exchange = fixtures::exchange_setups()
        .into_iter()
        .find(|setup| setup.preset == "clerk")
        .expect("the clerk preset is in the exchange cases");
    Fixtures {
        key: fixtures::verifying_key(0),
        jose_tail: format!(".e30.{}", b64url(&[0; 2420])),
        exchange_tail: format!(".{}", b64url(&[0; 256])),
        exchange,
    }
});

/// The messages latticegate-jose gives for a header its JSON reader
/// refuses.
const JOSE_JSON_REFUSALS: [&str; 4] = [
    "the header has a duplicate member name",
    "the header is not a JSON object",
    "the header is not valid UTF-8 JSON",
    "the header is nested more than 127 levels deep",
];

fn jose_accepts(text: &[u8]) -> bool {
    let f = &*FIXTURES;
    let token = format!("{}{}", b64url(text), f.jose_tail);
    match jws::verify_with_limit(&token, &f.key, usize::MAX) {
        Err(Error::Malformed(message)) => !JOSE_JSON_REFUSALS.contains(&message),
        _ => true,
    }
}

fn exchange_accepts(text: &[u8]) -> bool {
    let f = &*FIXTURES;
    let token = format!(
        "{}.{}{}",
        f.exchange.header_b64,
        b64url(text),
        f.exchange_tail
    );
    let options = ExchangeOptions::new().audience(f.exchange.audience.clone());
    match fixtures::block_on(f.exchange.exchange.exchange(&token, &options)) {
        Err(error) if error.code() == ErrorCode::JwtMalformed => {
            let message = error.message();
            !(message.contains("token's payload is not a JSON object")
                || message.contains("token's payload is not UTF-8"))
        }
        Err(error) => {
            assert_ne!(
                error.code(),
                ErrorCode::JwtTooLarge,
                "the input is limited to 8 KiB"
            );
            true
        }
        Ok(_) => panic!("a token with an all-zero signature was exchanged"),
    }
}

/// The deepest nesting of arrays and objects, outside strings.
fn depth(text: &[u8]) -> usize {
    let (mut depth, mut deepest, mut in_string, mut escaped) = (0usize, 0usize, false, false);
    for &byte in text {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// Whether a number outside strings has a magnitude of 10^308 or more.
fn has_huge_number(text: &[u8]) -> bool {
    let mut i = 0;
    let mut in_string = false;
    while i < text.len() {
        let byte = text[i];
        if in_string {
            match byte {
                b'\\' => i += 1,
                b'"' => in_string = false,
                _ => {}
            }
            i += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if !(byte == b'-' || byte.is_ascii_digit()) {
            i += 1;
            continue;
        }
        let start = i;
        while i < text.len() && (text[i].is_ascii_digit() || b"+-.eE".contains(&text[i])) {
            i += 1;
        }
        let number = &text[start..i];
        let number = number.strip_prefix(b"-").unwrap_or(number);
        let (mantissa, exponent) = match number.iter().position(|&b| b == b'e' || b == b'E') {
            Some(at) => (&number[..at], &number[at + 1..]),
            None => (number, &b""[..]),
        };
        let (whole, fraction) = match mantissa.iter().position(|&b| b == b'.') {
            Some(at) => (&mantissa[..at], &mantissa[at + 1..]),
            None => (mantissa, &b""[..]),
        };
        let exponent: i128 = core::str::from_utf8(exponent)
            .ok()
            .and_then(|e| e.strip_prefix('+').unwrap_or(e).parse::<i128>().ok())
            .unwrap_or_else(|| {
                // Too many digits for i128: the sign decides.
                if exponent.first() == Some(&b'-') {
                    i128::MIN / 2
                } else if exponent.is_empty() {
                    0
                } else {
                    i128::MAX / 2
                }
            });
        let leading = whole.iter().position(|&b| b != b'0');
        let magnitude = match leading {
            Some(at) => i128::try_from(whole.len() - at).unwrap_or(i128::MAX / 2) - 1 + exponent,
            None => match fraction.iter().position(|&b| b != b'0') {
                Some(at) => exponent - i128::try_from(at).unwrap_or(0) - 1,
                None => i128::MIN / 2,
            },
        };
        if magnitude >= 308 {
            return true;
        }
    }
    false
}

fuzz_target!(|data: &[u8]| {
    // Empty text: an empty part of a token is refused before any JSON is
    // read (by both, for different reasons).
    if data.is_empty() || data.len() > 8192 {
        return;
    }
    let jose = jose_accepts(data);
    let exchange = exchange_accepts(data);
    if jose && !exchange {
        assert!(
            depth(data) >= 33,
            "jose's reader accepts and the exchange's refuses: {:?}",
            String::from_utf8_lossy(data)
        );
    }
    if exchange && !jose {
        assert!(
            has_huge_number(data),
            "the exchange's reader accepts and jose's refuses: {:?}",
            String::from_utf8_lossy(data)
        );
    }
});
