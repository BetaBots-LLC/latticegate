//! `vectors/adapter-cases/bearer-values.json`: what "the same rules" for the
//! `Authorization` header means. Sets of header lines, each with the answer
//! of this crate's reading of the header ([`crate::bearer::extract`], the
//! reference): the token it finds, or the error code and HTTP status of the
//! refusal. The npm package (`test/bearer-values.test.ts`), the Go
//! middleware (`middleware/bearer_values_test.go`) and the Python package
//! (`tests/test_bearer_values.py`) run the whole file against their own
//! reading and assert its count.
//!
//! This test writes nothing by default: it compares the file with what the
//! reference answers now and fails on any difference (the `--check` of the
//! file). To write it after a change of the rules or of the inputs:
//! `LATTICEGATE_WRITE_BEARER_VALUES=1 cargo test -p latticegate-tower --lib bearer_values`.
//!
//! The inputs cover every rule and its boundaries: no line, one, two and
//! three; the limit minus one, at, and plus one; the scheme's case; spaces,
//! tabs and repeated spaces; commas with and without `Bearer` after them;
//! empty values; bytes that are not visible ASCII (NUL, DEL, CR, LF,
//! non-ASCII); and the short entries of the `bearer` fuzz target's corpus.

use std::collections::HashSet;

use serde_json::{Map, Value, json};

use crate::Rejection;
use crate::bearer::{Credential, SCHEME_ROOM, extract};

/// The file, from `crates/tower`.
const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/adapter-cases/bearer-values.json"
);
/// The format the readers check.
const FORMAT: &str = "latticegate-bearer-values/v1";
/// The longest value read: the default token limit and the scheme's room.
const LIMIT: usize = latticegate_jose::jws::DEFAULT_MAX_TOKEN_LEN + SCHEME_ROOM;
/// A run of one byte at least this long is written as `{"repeat", "count"}`.
const RUN: usize = 32;

const SCHEMES: &[&[u8]] = &[
    b"Bearer", b"bearer", b"BEARER", b"bEaReR", b"Basic", b"DPoP", b"", b"Bearerx", b"Bear", b",",
];
const SEPARATORS: &[&[u8]] = &[b"", b" ", b"   ", b"\t", b" \t", b"\t "];
const TOKENS: &[&[u8]] = &[
    b"abc",
    b"a.b.c",
    b"a-b_c~d+e/f==",
    b"a=",
    b"=",
    b"a=b",
    b"a,b",
    b"a b",
    b"",
    b"a\tb",
    b"\xc3\xa9",
    b"\xff",
    b"a;b",
    b"\"a\"",
    b"\x7f",
    b"\x00a",
    b"a\x00",
    b"a\r\nb",
];
const SUFFIXES: &[&[u8]] = &[
    b"",
    b" ",
    b"\t",
    b",",
    b", ",
    b",Bearer x",
    b", Bearer x",
    b", bearer",
    b",Bearer",
    b",BEARER\tx",
    b", Basic y",
    b",\tBearer x",
    b", Bearerx y",
    b", Bearer=x",
    b", Bearer, Basic y",
    b",, Bearer x",
    b" , Bearer x",
];
const PREFIXES: &[&[u8]] = &[b"", b" ", b"\t", b", ", b","];
const LINES: &[&[u8]] = &[
    b"Bearer a",
    b"Bearer b",
    b"",
    b"Basic x",
    b"Bearer",
    b" ",
    b"bearer a,Bearer b",
    b"Bearer \xc3\xa9",
];

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn run(byte: u8, count: usize) -> Vec<u8> {
    vec![byte; count]
}

/// The inputs, in a fixed order, without repeats.
fn inputs() -> Vec<Vec<Vec<u8>>> {
    let mut all: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
    for scheme in SCHEMES {
        for separator in SEPARATORS {
            for token in TOKENS {
                all.push(vec![cat(&[scheme, separator, token])]);
            }
        }
    }
    for (separator, token) in [(&b" "[..], &b"abc"[..]), (b"\t", b"a.b.c")] {
        for scheme in SCHEMES {
            for suffix in SUFFIXES {
                all.push(vec![cat(&[scheme, separator, token, suffix])]);
            }
        }
    }
    for prefix in PREFIXES {
        for scheme in SCHEMES {
            for rest in [&b" abc"[..], b"\tabc", b""] {
                for suffix in [&b""[..], b", Bearer x"] {
                    all.push(vec![cat(&[prefix, scheme, rest, suffix])]);
                }
            }
        }
    }
    for first in LINES {
        for second in LINES {
            all.push(vec![first.to_vec(), second.to_vec()]);
        }
    }
    all.push(vec![b"Bearer a".to_vec(); 3]);
    all.push(vec![Vec::new(); 3]);
    // The limit: one byte under it, at it, one over.
    for len in [LIMIT - 1, LIMIT, LIMIT + 1] {
        all.push(vec![cat(&[b"Bearer ", &run(b'A', len - 7)])]);
        all.push(vec![cat(&[b"Basic ", &run(b'A', len - 6)])]);
        all.push(vec![cat(&[b"Bearer ", &run(b'A', len - 9), b" x"])]);
        all.push(vec![cat(&[b"Bearer", &run(b' ', len - 7), b"x"])]);
        all.push(vec![cat(&[b"Bearer ", &run(b'A', len - 8), b"\xff"])]);
        all.push(vec![cat(&[b"\tBearer ", &run(b'A', len - 8)])]);
        all.push(vec![cat(&[
            b"Bearer ",
            &run(b'A', len - 17),
            b", Bearer x",
        ])]);
    }
    // The token limit (16,384 bytes): the header is read, and a verifier
    // refuses the longer token before it looks at any key.
    for len in [16_383, 16_384, 16_385] {
        all.push(vec![cat(&[b"Bearer ", &run(b'A', len)])]);
    }
    // Two lines, each under the limit and together over it: two lines are
    // refused as two, wherever the server keeps them apart.
    all.push(vec![cat(&[b"Bearer ", &run(b'A', 9_000)]); 2]);
    all.push(vec![cat(&[
        b"Bearer ",
        &run(b'A', 9_000),
        b", Bearer ",
        &run(b'A', 9_000),
    ])]);
    for line in include_str!("bearer_values_fuzz.txt").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        all.push(fuzz_input(&from_hex(line)));
    }
    let mut seen = HashSet::new();
    all.retain(|lines| seen.insert(lines.clone()));
    all
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hexadecimal"))
        .collect()
}

/// The header lines of a `bearer` fuzz target input.
fn fuzz_input(data: &[u8]) -> Vec<Vec<u8>> {
    let Some((&count, rest)) = data.split_first() else {
        return Vec::new();
    };
    match count % 3 {
        0 => Vec::new(),
        1 => vec![rest.to_vec()],
        _ => {
            let Some((&at, rest)) = rest.split_first() else {
                return Vec::new();
            };
            let (first, second) = rest.split_at(usize::from(at).min(rest.len()));
            vec![first.to_vec(), second.to_vec()]
        }
    }
}

/// The reference's answer: the token, or the refusal's code and status.
fn answer(lines: &[Vec<u8>]) -> Map<String, Value> {
    let rejection = match extract(lines.iter().map(Vec::as_slice), LIMIT) {
        Credential::Bearer(token) => {
            let mut map = Map::new();
            map.insert("token".to_owned(), encode(token.as_bytes()));
            return map;
        }
        Credential::Missing => Rejection::MissingCredentials,
        Credential::OtherScheme => Rejection::OtherScheme,
        Credential::Malformed(why) => Rejection::MalformedCredentials(why),
        Credential::TooLarge { len, max } => {
            Rejection::InvalidToken(latticegate_jose::Error::TokenTooLarge { len, max })
        }
    };
    let mut map = Map::new();
    map.insert("code".to_owned(), json!(rejection.code()));
    map.insert("status".to_owned(), json!(rejection.status().as_u16()));
    map
}

/// A line as JSON: its bytes as the characters U+0000 to U+00FF, with long
/// runs of one byte as `{"repeat": c, "count": n}` parts.
fn encode(line: &[u8]) -> Value {
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut i = 0;
    while i < line.len() {
        let byte = line[i];
        let count = line[i..].iter().take_while(|&&b| b == byte).count();
        if count >= RUN {
            if !text.is_empty() {
                parts.push(Value::String(std::mem::take(&mut text)));
            }
            parts.push(json!({ "repeat": char::from(byte).to_string(), "count": count }));
            i += count;
        } else {
            text.push(char::from(byte));
            i += 1;
        }
    }
    if parts.is_empty() {
        return Value::String(text);
    }
    if !text.is_empty() {
        parts.push(Value::String(text));
    }
    Value::Array(parts)
}

fn document() -> String {
    let values: Vec<Value> = inputs()
        .iter()
        .map(|lines| {
            let mut entry = Map::new();
            entry.insert(
                "lines".to_owned(),
                Value::Array(lines.iter().map(|line| encode(line)).collect()),
            );
            entry.extend(answer(lines));
            if lines.iter().flatten().any(|&byte| byte >= 0x80) {
                entry.insert("nonAscii".to_owned(), Value::Bool(true));
            }
            Value::Object(entry)
        })
        .collect();
    let document = json!({
        "format": FORMAT,
        "generated": "by crates/tower/src/bearer_values.rs, latticegate-tower's reading of the header; do not \
                      edit (LATTICEGATE_WRITE_BEARER_VALUES=1 cargo test -p latticegate-tower --lib \
                      bearer_values writes it)",
        "encoding": "each line (and each token) is a string whose characters U+0000 to U+00FF are its bytes \
                     (Latin-1), or a list of such strings and {\"repeat\": character, \"count\": n} runs; \
                     nonAscii marks a set with a \
                     byte from 0x80, which TypeScript receives as that Latin-1 character (Node.js and undici \
                     decode header bytes so; a runtime that decodes UTF-8 may give another code, never accept)",
        "limit": LIMIT,
        "count": values.len(),
    });
    // The header members pretty, then one value per line.
    let head = serde_json::to_string_pretty(&document).expect("JSON");
    let head = head.trim_end().trim_end_matches('}').trim_end();
    let lines: Vec<String> = values
        .iter()
        .map(|value| format!("    {}", serde_json::to_string(value).expect("JSON")))
        .collect();
    let text = format!(
        "{head},
  \"values\": [\n{}\n  ]\n}}",
        lines.join(",\n")
    );
    // Every character outside printable ASCII escaped, so that the file is
    // ASCII and a byte cannot hide in it.
    let mut ascii = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '\u{7f}' || !c.is_ascii() {
            ascii.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            ascii.push(c);
        }
    }
    ascii.push('\n');
    ascii
}

#[test]
fn bearer_values_is_the_reference_s_answers() {
    let expected = document();
    if std::env::var_os("LATTICEGATE_WRITE_BEARER_VALUES").is_some() {
        std::fs::write(FILE, &expected).expect("write the file");
        return;
    }
    let current = std::fs::read_to_string(FILE).unwrap_or_default();
    assert!(
        current == expected,
        "{FILE} is not the reference's answers to its inputs; if the rules or the inputs changed on \
         purpose, write it again with LATTICEGATE_WRITE_BEARER_VALUES=1 cargo test -p \
         latticegate-tower --lib bearer_values, and run the npm, Go and Python tests of the file"
    );
}

#[test]
fn every_rule_has_inputs() {
    let all = inputs();
    let codes: HashSet<String> = all
        .iter()
        .map(|lines| {
            let answer = answer(lines);
            answer
                .get("code")
                .map_or_else(|| "token".to_owned(), |code| code.to_string())
        })
        .collect();
    for code in [
        "token",
        "\"ERR_BEARER_MISSING\"",
        "\"ERR_BEARER_MULTIPLE\"",
        "\"ERR_BEARER_MALFORMED\"",
        "\"ERR_JWT_TOO_LARGE\"",
    ] {
        assert!(codes.contains(code), "no input gets {code}");
    }
    assert!(
        all.len() > 1_500 && all.len() < 4_000,
        "{} inputs",
        all.len()
    );
}
