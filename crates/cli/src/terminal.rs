//! Text from a token or a key file on a terminal.
//!
//! Anyone can write a token, and `jwt inspect` prints it before anything is
//! verified. Every string of it that reaches a human report or a warning
//! goes through this module, so that it cannot move the cursor, rewrite the
//! lines above it (such as the one that says UNVERIFIED), start a new line,
//! or reorder or hide text. Unsafe characters are written as JSON writes
//! them, `\uXXXX`, so a printed header or claims object is still JSON.

use std::fmt::Write as _;

use serde_json::Value;

/// What `scan` refuses to print (C0 and C1 controls, DEL, bidirectional
/// controls, zero-width and other invisible format characters, line and
/// paragraph separators), and the invisible tag characters.
fn is_unsafe(c: char) -> bool {
    crate::scan::text::is_unsafe(c) || matches!(c, '\u{E0000}'..='\u{E007F}')
}

/// Appends `c` as JSON escapes: one per UTF-16 code unit.
fn push_escaped(out: &mut String, c: char) {
    for unit in c.encode_utf16(&mut [0; 2]) {
        let _ = write!(out, "\\u{unit:04x}");
    }
}

/// `text` for one line of a report: as inside a JSON string, but with double
/// quotes left alone. Backslashes are doubled, so that a token containing the
/// six characters `\u001b` does not look like one containing an escape.
pub(crate) fn line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if is_unsafe(c) => push_escaped(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

/// `value` as indented JSON. `serde_json` escapes C0 controls inside strings
/// only; this escapes the rest. The newlines left are the ones between
/// members, so the text parses back to `value`.
pub(crate) fn json(value: &Value) -> String {
    let text = serde_json::to_string_pretty(value).unwrap_or_default();
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c != '\n' && is_unsafe(c) {
            push_escaped(&mut out, c);
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_unsafe_character_is_escaped_and_json_still_parses() {
        let ranges = [
            0x00..=0x1f,
            0x7f..=0x9f,
            0x61c..=0x61c,
            0x200b..=0x200f,
            0x2028..=0x202e,
            0x2060..=0x206f,
            0xfeff..=0xfeff,
            0xe0000..=0xe007f,
        ];
        for c in ranges.into_iter().flatten().filter_map(char::from_u32) {
            let text = format!("a{c}b");
            assert!(line(&text).is_ascii(), "{:x}", u32::from(c));
            assert!(!line(&text).contains(char::is_control));
            let value = serde_json::json!({ text.clone(): [text] });
            let shown = json(&value);
            assert!(shown.is_ascii(), "{:x}", u32::from(c));
            assert!(!shown.replace('\n', "").contains(char::is_control));
            assert_eq!(serde_json::from_str::<Value>(&shown).unwrap(), value);
        }
        assert_eq!(line("\u{1b}[2K\n"), "\\u001b[2K\\u000a");
        assert_eq!(line("\\u001b"), "\\\\u001b");
        assert_eq!(
            line("caf\u{e9} \u{65e5}\u{672c} \"x\""),
            "caf\u{e9} \u{65e5}\u{672c} \"x\""
        );
    }
}
