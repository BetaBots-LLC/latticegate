//! JSON parsing that rejects duplicate member names at every depth.
//!
//! RFC 7515 (Section 4), RFC 7517 (Sections 4 and 5) and RFC 7519 (Section
//! 4) allow a parser either to reject duplicate member names or to keep the
//! last one. Keeping one silently lets two parsers disagree about what a
//! token says, so this crate rejects them. `serde_json` itself keeps the
//! last value, hence this wrapper.

use core::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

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
pub(crate) fn parse_object(bytes: &[u8]) -> Result<Map<String, Value>, JsonError> {
    match serde_json::from_slice::<Strict>(bytes) {
        Ok(Strict(Value::Object(map))) => Ok(map),
        Ok(_) => Err(JsonError::NotObject),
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

/// Prefix of the custom error raised for duplicates.
const DUPLICATE_MARKER: &str = "latticegate-jose: duplicate member";

/// A `Value` whose `Deserialize` implementation rejects duplicate members.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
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
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element::<Strict>()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(name) = access.next_key::<String>()? {
            if map.contains_key(&name) {
                return Err(de::Error::custom(DUPLICATE_MARKER));
            }
            let Strict(value) = access.next_value::<Strict>()?;
            map.insert(name, value);
        }
        Ok(Value::Object(map))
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
