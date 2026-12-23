//! JSON parsing that rejects duplicate member names at every depth.
//!
//! RFC 7515 (Section 4), RFC 7517 (Sections 4 and 5) and RFC 7519 (Section
//! 4) allow a parser either to reject duplicate member names or to keep the
//! last one. Keeping one silently lets two parsers disagree about what a
//! token says, so this crate rejects them. `serde_json` itself keeps the
//! last value, hence this wrapper.

use core::cell::Cell;
use core::fmt;

use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use zeroize::Zeroize as _;

/// How deeply arrays and objects may nest: 127 levels, the most
/// `serde_json`'s recursion limit (128) lets through.
pub(crate) const MAX_DEPTH: usize = 127;

/// Why a JSON text was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JsonError {
    /// Not valid JSON (or not UTF-8).
    Syntax,
    /// Arrays and objects nested more than [`MAX_DEPTH`] levels deep.
    TooDeep,
    /// An object has two members with the same name.
    Duplicate,
    /// Valid JSON, but not an object.
    NotObject,
}

/// Parses `bytes` as a JSON object, rejecting duplicate member names.
///
/// On an error, the text of every string parsed until then is wiped before
/// it is freed: the text may be a private JWK. What `serde_json` itself
/// allocates (its scratch buffer for strings written with escapes) is out of
/// reach.
pub(crate) fn parse_object(bytes: &[u8]) -> Result<Map<String, Value>, JsonError> {
    match serde_json::from_slice::<Strict>(bytes) {
        Ok(mut strict) => match strict.take() {
            Value::Object(map) => Ok(map),
            mut other => {
                wipe(&mut other);
                Err(JsonError::NotObject)
            }
        },
        Err(error) => {
            let text = error.to_string();
            if text.starts_with(DUPLICATE_MARKER) {
                Err(JsonError::Duplicate)
            } else if text.starts_with("recursion limit exceeded") {
                Err(JsonError::TooDeep)
            } else {
                Err(JsonError::Syntax)
            }
        }
    }
}

/// Overwrites the text of every string in `value`, at every depth. Member
/// names are not secret and are left alone.
pub(crate) fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(map) => wipe_members(map),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// [`wipe`] for every member of an object.
pub(crate) fn wipe_members(map: &mut Map<String, Value>) {
    map.values_mut().for_each(wipe);
}

/// Prefix of the custom error raised for duplicates.
const DUPLICATE_MARKER: &str = "latticegate-jose: duplicate member";

/// The member name under which `serde_json` hands over a number it keeps as
/// text, when any crate of the build enables its `arbitrary_precision`
/// feature: a fraction, a number with an exponent, `-0`, or an integer that
/// fits neither `u64` nor `i64`.
const NUMBER_MEMBER: &str = "$serde_json::private::Number";

/// A `Value` whose `Deserialize` implementation rejects duplicate members.
/// What it still holds when it is dropped (because the parser failed after
/// it was built) is wiped.
struct Strict(Value);

impl Strict {
    fn take(&mut self) -> Value {
        core::mem::take(&mut self.0)
    }
}

impl Drop for Strict {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(StrictVisitor { owned_text: None })
            .map(Strict)
    }
}

/// The value of a member named [`NUMBER_MEMBER`]. `serde_json` passes the
/// text of a number as an owned `String` and the text of a JSON string as a
/// `&str`, whatever its features, which is what tells a number from an
/// object in the token that merely has a member of that name. If a later
/// version changed that, such numbers would become objects again, which no
/// check here accepts; `tools/serde-json-unification` would show it.
struct MaybeNumber<'a>(&'a Cell<bool>);

impl<'de> DeserializeSeed<'de> for MaybeNumber<'_> {
    type Value = Strict;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Strict, D::Error> {
        deserializer
            .deserialize_any(StrictVisitor {
                owned_text: Some(self.0),
            })
            .map(Strict)
    }
}

/// The number `text` stands for, as `serde_json` reads it without
/// `arbitrary_precision`: an integer if it is one that fits, otherwise a
/// finite `f64`. `None` if it is out of range.
fn number(text: &str) -> Option<Number> {
    if let Ok(unsigned) = text.parse::<u64>() {
        return Some(unsigned.into());
    }
    // "-0" is a floating-point zero, not the integer 0.
    if let Some(signed) = text.parse::<i64>().ok().filter(|value| *value != 0) {
        return Some(signed.into());
    }
    text.parse::<f64>().ok().and_then(Number::from_f64)
}

/// An object being read: wiped if the parser fails before it is complete.
struct PartialObject(Map<String, Value>);

impl Drop for PartialObject {
    fn drop(&mut self) {
        wipe_members(&mut self.0);
    }
}

struct StrictVisitor<'a> {
    /// Set when the value is a string that arrives as an owned `String`.
    owned_text: Option<&'a Cell<bool>>,
}

impl<'de> Visitor<'de> for StrictVisitor<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        if let Some(owned_text) = self.owned_text {
            owned_text.set(true);
        }
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        // `Strict` values wipe themselves if a later element fails.
        let mut items: Vec<Strict> = Vec::new();
        while let Some(item) = seq.next_element::<Strict>()? {
            items.push(item);
        }
        Ok(Value::Array(items.iter_mut().map(Strict::take).collect()))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut object = PartialObject(Map::new());
        while let Some(name) = access.next_key::<String>()? {
            if object.0.contains_key(&name) {
                return Err(de::Error::custom(DUPLICATE_MARKER));
            }
            let value = if name == NUMBER_MEMBER && object.0.is_empty() {
                let is_number = Cell::new(false);
                let value = access.next_value_seed(MaybeNumber(&is_number))?.take();
                if let (true, Value::String(text)) = (is_number.get(), &value) {
                    return number(text)
                        .map(Value::Number)
                        .ok_or_else(|| de::Error::custom("number out of range"));
                }
                value
            } else {
                access.next_value::<Strict>()?.take()
            };
            object.0.insert(name, value);
        }
        Ok(Value::Object(core::mem::take(&mut object.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_are_rejected_at_every_depth() {
        assert_eq!(parse_object(br#"{"a":1,"a":2}"#), Err(JsonError::Duplicate));
        assert_eq!(
            parse_object(br#"{"a":{"b":1,"b":1}}"#),
            Err(JsonError::Duplicate)
        );
        assert_eq!(
            parse_object(br#"{"a":[{"b":1,"b":1}]}"#),
            Err(JsonError::Duplicate)
        );
        // Escapes are resolved before comparing: "a" is "a".
        assert_eq!(parse_object(br#"{"a":1,"a":2}"#), Err(JsonError::Duplicate));
        assert!(parse_object(br#"{"a":1,"b":{"a":2}}"#).is_ok());
    }

    #[test]
    fn non_objects_and_bad_text_are_rejected() {
        assert_eq!(parse_object(b"[]"), Err(JsonError::NotObject));
        assert_eq!(parse_object(b"1"), Err(JsonError::NotObject));
        assert_eq!(parse_object(b"{"), Err(JsonError::Syntax));
        assert_eq!(parse_object(b"{} x"), Err(JsonError::Syntax));
        assert_eq!(parse_object(b"{\"a\":\"\xff\"}"), Err(JsonError::Syntax));
        assert_eq!(parse_object(br#"{"a":"\ud800"}"#), Err(JsonError::Syntax));
        let deep = format!("{}{}", "{\"a\":".repeat(10_000), "}".repeat(10_000));
        assert_eq!(parse_object(deep.as_bytes()), Err(JsonError::TooDeep));
    }

    /// RUSTSEC-2026-0649 and RUSTSEC-2026-0650: with `serde_json`'s
    /// `raw_value` feature, `serde_json::Value` treats an object whose only
    /// member is named `$serde_json::private::RawValue` as JSON text to parse
    /// again, which before 1.0.157 got round the nesting limit (a stack
    /// overflow from one small input) and round validation. This parser
    /// reads member names as plain strings, so that name has no meaning
    /// here whatever features the build has: the advisory's input is an
    /// object with one member whose value is a string. Run with
    /// `--features serde_json/raw_value` to see it hold with the feature on.
    #[test]
    fn the_raw_value_member_name_is_an_ordinary_name() {
        const MAGIC: &str = "$serde_json::private::RawValue";
        // The stack-overflow input of RUSTSEC-2026-0650, 400 layers deep.
        let mut nested = "1".to_owned();
        for _ in 0..400 {
            let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
                .replace('\\', "\\u005c")
                .replace('"', "\\u0022");
            nested = format!(r#"{{"{MAGIC}":"{text}"}}"#);
        }
        let parsed = parse_object(nested.as_bytes()).expect("one member with a string value");
        assert_eq!(parsed.len(), 1);
        let inner = parsed[MAGIC].as_str().expect("the value stays a string");
        assert!(inner.starts_with(&"[".repeat(120)));

        // The validation bypass of RUSTSEC-2026-0649: the text is never
        // spliced in as JSON, so no `role` member appears.
        let smuggled = format!(r#"{{"{MAGIC}":"1,\"role\":\"admin\""}}"#);
        let parsed = parse_object(smuggled.as_bytes()).expect("one member with a string value");
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[MAGIC],
            Value::String(r#"1,"role":"admin""#.to_owned())
        );
        assert!(!parsed.contains_key("role"));
    }

    /// The same for the name `serde_json`'s `arbitrary_precision` feature
    /// uses: in a token it is an ordinary member, with the feature
    /// (`tools/serde-json-unification` runs this case with it) or without.
    #[test]
    fn the_number_member_name_is_an_ordinary_name() {
        for text in [
            r#"{"exp":{"$serde_json::private::Number":"1.5"}}"#,
            r#"{"exp":{"\u0024serde_json::private::Number":"1\u002e5"}}"#,
        ] {
            let parsed = parse_object(text.as_bytes()).expect("an object");
            assert_eq!(parsed["exp"][NUMBER_MEMBER], "1.5", "{text}");
            assert!(parsed["exp"].is_object(), "{text}");
        }
        let two = r#"{"$serde_json::private::Number":"1","a":2}"#;
        assert_eq!(parse_object(two.as_bytes()).expect("an object").len(), 2);
        let twice = format!(r#"{{"{NUMBER_MEMBER}":"1","{NUMBER_MEMBER}":"1"}}"#);
        assert_eq!(parse_object(twice.as_bytes()), Err(JsonError::Duplicate));
    }

    /// The numbers `arbitrary_precision` hands over as text mean what they
    /// mean without it.
    #[test]
    fn numbers_kept_as_text_are_read_as_without_the_feature() {
        for text in [
            "0",
            "-0",
            "7",
            "-7",
            "1.5",
            "-1.5e3",
            "1e3",
            "0e9999999999",
            "1e-999",
            "18446744073709551615",
            "18446744073709551616",
            "-9223372036854775808",
            "-9223372036854775809",
            "99999999999999999999",
        ] {
            let read = parse_object(format!(r#"{{"n":{text}}}"#).as_bytes()).expect(text);
            assert_eq!(
                number(text).map(Value::Number).as_ref(),
                read.get("n"),
                "{text}"
            );
        }
        assert_eq!(number("-0").and_then(|n| n.as_i64()), None);
        for text in ["1e400", "-1e400", "1e99999999999"] {
            assert_eq!(number(text), None, "{text}");
            let whole = format!(r#"{{"n":{text}}}"#);
            assert_eq!(parse_object(whole.as_bytes()), Err(JsonError::Syntax));
        }
    }

    /// `wipe` reaches every string. That the error paths call it is checked
    /// by `tools/seed-wiping`, which looks at the memory they free (a global
    /// allocator needs `unsafe`, which this workspace forbids).
    #[test]
    fn wipe_empties_strings_at_every_depth() {
        let mut map = parse_object(br#"{"priv":"s","a":[{"d":"s"},["s"]],"n":1}"#).expect("object");
        wipe_members(&mut map);
        let expected = parse_object(br#"{"priv":"","a":[{"d":""},[""]],"n":1}"#).expect("object");
        assert_eq!(map, expected);
    }

    #[test]
    fn the_depth_limit_is_max_depth() {
        let nested = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
        assert!(parse_object(nested(MAX_DEPTH).as_bytes()).is_ok());
        assert_eq!(
            parse_object(nested(MAX_DEPTH + 1).as_bytes()),
            Err(JsonError::TooDeep)
        );
    }
}
