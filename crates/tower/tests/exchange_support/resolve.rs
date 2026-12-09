//! Puts the provider tokens of the shared case file back
//! (`tests/exchange-cases/cases.json`). One copy of the rule for every Rust
//! reader of the file: the tests of this crate (through `exchange_support`)
//! and the fuzz fixtures (`fuzz/fixtures/src/lib.rs`, which include this
//! file by path). So it uses only `std` and `serde_json`, refers to nothing
//! outside itself, and builds without warnings in both.

use serde_json::Value;

/// Puts the provider tokens back. The file holds no compact JWS, because
/// secret scanners (GitHub's push protection, and those of anyone who
/// vendors the crate) read a token whose `iss` is a real identity
/// provider's as a leaked credential: each token is stored once, in the
/// table `tokens`, as its header and payload JSON texts and its signature
/// (a segment that is not canonical base64url as the hex of its
/// characters), and the strings that held it hold `{{jws:<index>}}`. This is
/// `resolveCaseFile` of `packages/latticegate/test/exchange-cases.ts`: the
/// table is removed and every placeholder replaced, byte for byte.
pub(crate) fn resolve_case_file(mut file: Value) -> Value {
    let tokens: Vec<String> = file
        .as_object_mut()
        .and_then(|members| members.remove("tokens"))
        .map(|table| {
            table
                .as_array()
                .expect("tokens is an array")
                .iter()
                .map(rebuild_token)
                .collect()
        })
        .unwrap_or_default();
    resolve(&mut file, &tokens);
    file
}

/// The compact JWS a stored token stands for.
pub(crate) fn rebuild_token(token: &Value) -> String {
    let segment = |name: &str| -> String {
        if let Some(text) = token.get(name).and_then(Value::as_str) {
            return b64url(text.as_bytes());
        }
        let hex = token
            .get(format!("{name}SegmentHex"))
            .and_then(Value::as_str)
            .expect("a stored token has the JSON text or the hex of each segment");
        (0..hex.len())
            .step_by(2)
            .map(|i| char::from(u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")))
            .collect()
    };
    format!(
        "{}.{}.{}",
        segment("header"),
        segment("payload"),
        token["signature"].as_str().expect("signature")
    )
}

fn resolve(value: &mut Value, tokens: &[String]) {
    match value {
        Value::String(text) if text.contains("{{jws:") => *text = substitute(text, tokens),
        Value::Array(items) => items.iter_mut().for_each(|item| resolve(item, tokens)),
        Value::Object(members) => members.values_mut().for_each(|item| resolve(item, tokens)),
        _ => {}
    }
}

/// `text` with each `{{jws:<index>}}` replaced by that token.
fn substitute(text: &str, tokens: &[String]) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("{{jws:") {
        let after = &rest[at + "{{jws:".len()..];
        let digits = after
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after.len());
        out.push_str(&rest[..at]);
        if digits > 0 && after[digits..].starts_with("}}") {
            let index: usize = after[..digits].parse().expect("index");
            out.push_str(
                tokens
                    .get(index)
                    .unwrap_or_else(|| panic!("cases.json: no token {index} in the table")),
            );
            rest = &after[digits + 2..];
        } else {
            out.push_str("{{jws:");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Unpadded base64url.
fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(TABLE[((n >> (18 - 6 * i)) & 0x3f) as usize]));
        }
    }
    out
}
