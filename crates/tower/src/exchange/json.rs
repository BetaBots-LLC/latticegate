//! The JSON and base64url rules of the provider token, as the npm package
//! applies them (`parseJsonObject` and `fromBase64url`), so that both
//! languages accept and refuse the same tokens.
//!
//! Why a second JSON reader beside `latticegate-jose`'s strict one: parity
//! with the npm package, which reads the provider token with `JSON.parse`
//! behind a scan that refuses duplicate member names (after decoding
//! escapes) and nesting deeper than 32 levels (jose allows 127); and
//! numbers. `JSON.parse` turns a number too large for a double (`1e400`)
//! into `Infinity`, a value the time checks then refuse by name, where
//! `serde_json` would refuse the whole document. This reader keeps every
//! number as its decimal text ([`Decimal`]): no floating point touches the
//! token, and a number of 10^308 or more counts as not finite. Linear time,
//! recursion at most 33 levels deep.

use serde_json::{Map, Number, Value};

use super::decimal::Decimal;

/// The deepest nesting accepted, as in the npm package: the top-level
/// object is at depth 0, and nothing deeper than 32 is read.
pub(crate) const MAX_JSON_DEPTH: usize = 32;

/// A JSON object, with the decimal text of each of its members that is a
/// number. A number of 10^308 or more ([`Decimal::out_of_range`]) is `null`
/// in the map: `JSON.parse` turns such values into `Infinity` (from about
/// 1.8e308), which every check here refuses the same way as `null`, except
/// the time claims, which name the difference (`ERR_JWT_INVALID_CLAIM`,
/// "not finite"). Other numbers that are not integers are given to the
/// exchange's hooks as `serde_json` numbers; the checks read the text.
#[derive(Debug, Default)]
pub(crate) struct Object {
    pub(crate) map: Map<String, Value>,
    pub(crate) numbers: Vec<(String, String)>,
}

impl Object {
    /// The decimal text of member `name`, if it is a number.
    pub(crate) fn number(&self, name: &str) -> Option<&str> {
        self.numbers
            .iter()
            .find(|(member, _)| member == name)
            .map(|(_, text)| text.as_str())
    }

    /// Whether member `name` is a number of 10^308 or more.
    pub(crate) fn is_infinite(&self, name: &str) -> bool {
        self.number(name)
            .and_then(Decimal::parse)
            .is_some_and(|number| number.out_of_range())
    }
}

/// Parses `text` as one JSON object, or `None` if it is not one, repeats a
/// member name, nests deeper than [`MAX_JSON_DEPTH`], or has a string with
/// an unpaired surrogate escape (which JavaScript accepts and a Rust string
/// cannot hold: refused, see `docs/parity.md`). A byte order mark is not
/// whitespace, so a text that starts with one is refused.
pub(crate) fn parse_object(text: &str) -> Option<Object> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        at: 0,
        numbers: Vec::new(),
    };
    parser.ws();
    if parser.peek() != Some(b'{') {
        return None;
    }
    let Value::Object(map) = parser.value(0, None)? else {
        return None;
    };
    parser.ws();
    (parser.at == parser.bytes.len()).then_some(Object {
        map,
        numbers: parser.numbers,
    })
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
    numbers: Vec<(String, String)>,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        (self.peek() == Some(byte)).then(|| self.at += 1)
    }

    /// A value at `depth`; `member` is its name when it is a member of the
    /// top-level object (for the record of numbers that are not finite).
    fn value(&mut self, depth: usize, member: Option<&str>) -> Option<Value> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.ws();
        match self.peek()? {
            b'{' => {
                self.at += 1;
                let mut map = Map::new();
                self.ws();
                if self.eat(b'}').is_some() {
                    return Some(Value::Object(map));
                }
                loop {
                    self.ws();
                    if self.peek() != Some(b'"') {
                        return None;
                    }
                    let name = self.string()?;
                    if map.contains_key(&name) {
                        return None;
                    }
                    self.ws();
                    self.eat(b':')?;
                    let top = (depth == 0).then_some(name.as_str());
                    let value = self.value(depth + 1, top)?;
                    map.insert(name, value);
                    self.ws();
                    match self.peek() {
                        Some(b'}') => {
                            self.at += 1;
                            return Some(Value::Object(map));
                        }
                        Some(b',') => self.at += 1,
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                self.ws();
                if self.eat(b']').is_some() {
                    return Some(Value::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1, None)?);
                    self.ws();
                    match self.peek() {
                        Some(b']') => {
                            self.at += 1;
                            return Some(Value::Array(items));
                        }
                        Some(b',') => self.at += 1,
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(Value::String),
            b't' => self.literal("true", Value::Bool(true)),
            b'f' => self.literal("false", Value::Bool(false)),
            b'n' => self.literal("null", Value::Null),
            _ => self.number(member),
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Option<Value> {
        let end = self.at.checked_add(word.len())?;
        (self.bytes.get(self.at..end)? == word.as_bytes()).then(|| {
            self.at = end;
            value
        })
    }

    /// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?` (RFC 8259, Section 6).
    fn number(&mut self, member: Option<&str>) -> Option<Value> {
        let start = self.at;
        let digits = |parser: &mut Self| {
            let from = parser.at;
            while parser.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                parser.at += 1;
            }
            parser.at > from
        };
        let _ = self.eat(b'-');
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                digits(self);
            }
            _ => return None,
        }
        let mut integer = true;
        if self.eat(b'.').is_some() {
            integer = false;
            if !digits(self) {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            integer = false;
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if !digits(self) {
                return None;
            }
        }
        // ASCII digits and signs only, so always UTF-8.
        let text = core::str::from_utf8(&self.bytes[start..self.at]).ok()?;
        if let Some(name) = member {
            self.numbers.push((name.to_owned(), text.to_owned()));
        }
        if Decimal::parse(text)?.out_of_range() {
            return Some(Value::Null);
        }
        if integer {
            if let Ok(value) = text.parse::<i64>() {
                return Some(Value::Number(value.into()));
            }
            if let Ok(value) = text.parse::<u64>() {
                return Some(Value::Number(value.into()));
            }
        }
        // Another number, for the hooks only: as `serde_json` reads it.
        Some(
            serde_json::from_str::<Number>(text)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        )
    }

    /// A string at `self.at` (a quote), decoded.
    fn string(&mut self) -> Option<String> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let start = self.at;
            while let Some(byte) = self.peek() {
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.at += 1;
            }
            // The input is a `str` and the run stops only at ASCII bytes,
            // so it is whole UTF-8.
            out.push_str(core::str::from_utf8(&self.bytes[start..self.at]).ok()?);
            match self.peek()? {
                b'"' => {
                    self.at += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.at += 1;
                    let escape = self.peek()?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.hex4()?;
                            let code = if (0xd800..0xdc00).contains(&unit) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                let low = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return None;
                                }
                                0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00)
                            } else {
                                unit
                            };
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                // A control character.
                _ => return None,
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let end = self.at.checked_add(4)?;
        let digits = self.bytes.get(self.at..end)?;
        let mut value = 0u32;
        for &digit in digits {
            value = value * 16 + char::from(digit).to_digit(16)?;
        }
        self.at = end;
        Some(value)
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Canonical base64url without padding, as the npm package's
/// `fromBase64url`: the URL-safe alphabet only, no padding, and the unused
/// bits of the last character zero, so that every byte string has exactly
/// one spelling. The empty text decodes to nothing.
pub(crate) fn from_base64url(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let mut bits = 0u32;
    let mut value = 0u32;
    for byte in text.bytes() {
        let index = ALPHABET.iter().position(|&a| a == byte)?;
        // At most 13 bits are pending at any time.
        value = ((value << 6) | u32::try_from(index).ok()?) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((value >> bits) & 0xff).ok()?);
        }
    }
    (value & ((1 << bits) - 1) == 0).then_some(out)
}

/// Base64url without padding.
pub(crate) fn to_base64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            let index = (n >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(ALPHABET[index as usize]));
        }
    }
    out
}

/// A string's length as JavaScript counts it: UTF-16 code units.
pub(crate) fn js_length(text: &str) -> usize {
    text.chars().map(char::len_utf16).sum()
}

/// A string from a token, for an error message, as the npm package's
/// `quote` shows it: at most 64 characters, without control characters,
/// quotes, backslashes, line separators or bidirectional controls
/// ([`shown_in_messages`]), so that a message never carries a token or
/// anything that could forge or reorder a log line; a value that is not a
/// string is shown as its JavaScript type.
pub(crate) fn quote(value: Option<&Value>) -> String {
    let text = match value {
        Some(Value::String(text)) => text,
        Some(Value::Number(_)) => return "number".to_owned(),
        Some(Value::Bool(_)) => return "boolean".to_owned(),
        Some(Value::Null | Value::Array(_) | Value::Object(_)) => return "object".to_owned(),
        None => return "undefined".to_owned(),
    };
    let mut out = String::new();
    let mut kept = 0;
    for c in text.chars() {
        if kept >= 64 {
            break;
        }
        if shown_in_messages(c) {
            out.push(c);
            kept += c.len_utf16();
        }
    }
    let more = if js_length(text) > 64 { "…" } else { "" };
    format!("\"{out}{more}\"")
}

/// Whether `c` may appear in an error message: not a C0 or C1 control
/// character, DEL, a quote or a backslash, a line or paragraph separator, or
/// a bidirectional control, so that a value from a token can neither forge a
/// log line nor reorder one (the npm package's `quote` drops the same).
fn shown_in_messages(c: char) -> bool {
    !(c < ' '
        || ('\u{7f}'..='\u{9f}').contains(&c)
        || matches!(
            c,
            '"' | '\\' | '\u{2028}' | '\u{2029}' | '\u{61c}' | '\u{200e}' | '\u{200f}'
        )
        || ('\u{202a}'..='\u{202e}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c))
}

/// A string as a JSON string literal, as `JSON.stringify` writes it.
pub(crate) fn json_string(text: &str) -> String {
    Value::String(text.to_owned()).to_string()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{from_base64url, parse_object, quote, to_base64url};

    #[test]
    fn duplicates_at_any_depth_and_after_escapes_are_refused() {
        assert!(parse_object(r#"{"a":{"b":1,"b":2}}"#).is_none());
        assert!(parse_object(r#"{"a":1,"a":2}"#).is_none());
        let parsed = parse_object(r#"{"a":[{"x":1},{"x":2}]}"#).expect("object");
        assert_eq!(parsed.map["a"], json!([{"x":1},{"x":2}]));
        let parsed = parse_object(r#"{"a":"\"}","b":1}"#).expect("object");
        assert_eq!(parsed.map["a"], json!("\"}"));
        let parsed =
            parse_object(r#" { "a" : 1e3 , "b" : [ true , false , null ] } "#).expect("object");
        assert_eq!(parsed.map["b"], json!([true, false, null]));
        for bad in [
            "",
            "{",
            "[]",
            "1",
            r#"{"a":1,}"#,
            r#"{"a" 1}"#,
            r#"{"a":1}x"#,
            r#"{"a":01}"#,
            "{'a':1}",
            "\u{feff}{}",
            r#"{"a":"\ud800"}"#,
            r#"{"a":1.}"#,
            r#"{"a":-}"#,
            r#"{"a":"x
"}"#,
        ] {
            assert!(parse_object(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn depth_is_limited_to_32() {
        let ok = format!(r#"{{"a":{}{}}}"#, "[".repeat(32), "]".repeat(32));
        let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(33), "]".repeat(33));
        assert!(parse_object(&ok).is_some());
        assert!(parse_object(&deep).is_none());
        let scalar_too_deep = format!(r#"{{"a":{}1{}}}"#, "[".repeat(32), "]".repeat(32));
        assert!(parse_object(&scalar_too_deep).is_none());
    }

    #[test]
    fn numbers_keep_their_text_and_huge_ones_are_not_finite() {
        let parsed = parse_object(
            r#"{"exp":1e400,"n":[1e999],"f":1.5,"big":18446744073709551616,"edge":1e308}"#,
        )
        .expect("object");
        assert!(parsed.is_infinite("exp"));
        assert!(parsed.is_infinite("edge"));
        assert!(!parsed.is_infinite("n"));
        assert!(!parsed.is_infinite("f"));
        assert_eq!(parsed.map["exp"], json!(null));
        assert_eq!(parsed.map["n"], json!([null]));
        assert_eq!(parsed.number("f"), Some("1.5"));
        assert_eq!(parsed.number("big"), Some("18446744073709551616"));
        assert!(parsed.map["big"].is_number() && parsed.map["f"].is_number());
    }

    #[test]
    fn base64url_is_canonical() {
        assert_eq!(from_base64url("").expect("empty"), b"");
        assert_eq!(from_base64url("YQ").expect("a"), b"a");
        assert!(from_base64url("YR").is_none());
        assert!(from_base64url("YQ==").is_none());
        assert!(from_base64url("Y").is_none());
        assert!(from_base64url("a+b/").is_none());
        for len in 0..20 {
            let bytes: Vec<u8> = (0u8..len)
                .map(|i| i.wrapping_mul(37).wrapping_add(5))
                .collect();
            assert_eq!(
                from_base64url(&to_base64url(&bytes)).expect("round trip"),
                bytes
            );
        }
    }

    #[test]
    fn quote_shows_strings_cut_and_other_types_by_name() {
        assert_eq!(quote(Some(&json!("a\"b\\c\nd"))), "\"abcd\"");
        assert_eq!(quote(Some(&json!(1))), "number");
        assert_eq!(quote(None), "undefined");
        assert!(quote(Some(&json!("x".repeat(70)))).ends_with("…\""));
        let forged = "a\u{85}b\u{202e}c\u{2028}d\u{2066}e\u{9f}f\u{200f}g\u{61c}";
        assert_eq!(quote(Some(&json!(forged))), "\"abcdefg\"");
    }
}
