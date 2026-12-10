//! Text from a scanned tree or a scanned endpoint on a terminal.
//!
//! File names, setting names, suppression reasons, certificate names and
//! everything else `scan` did not write itself pass through [`clean`] before
//! they reach a human report or a warning, so that they cannot move the
//! cursor, erase or rewrite lines, or reorder text (ANSI and other control
//! sequences, Unicode bidirectional and format characters). JSON output needs
//! no such step for control characters (`serde_json` escapes them); the
//! suppression file refuses them outright ([`is_unsafe`]).

use std::borrow::Cow;

/// Whether `c` must not reach a terminal as is: C0 and C1 controls, DEL, and
/// the Unicode bidirectional and invisible format characters.
pub(crate) fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
}

/// `text` with every unsafe character written as `\u{XXXX}` and every
/// backslash doubled, so that the result is unambiguous: two different
/// inputs never print the same.
pub(crate) fn clean(text: &str) -> Cow<'_, str> {
    if !text.chars().any(|c| is_unsafe(c) || c == '\\') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if is_unsafe(c) {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_and_bidi_are_escaped() {
        assert_eq!(clean("src/auth.js"), "src/auth.js");
        assert_eq!(
            clean("src/\u{1b}[2K\rok.js"),
            "src/\\u{001B}[2K\\u{000D}ok.js"
        );
        assert_eq!(clean("a\u{202E}b"), "a\\u{202E}b");
        assert_eq!(clean("a\u{85}b\u{7f}"), "a\\u{0085}b\\u{007F}");
        // Unambiguous: a literal "\u{001B}" in a name is not an escape.
        assert_eq!(clean("\\u{001B}"), "\\\\u{001B}");
        assert_eq!(clean("é漢字"), "é漢字");
    }
}
