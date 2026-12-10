//! A JSON reader that keeps the line of every value, for configuration and
//! JWK files: `serde_json` does not say where a value was. It also reads the
//! comments and trailing commas of JSONC (`tsconfig.json`, VS Code
//! settings), which are common in configuration directories.

/// A JSON value and the 1-based line it starts on.
#[derive(Debug)]
pub(crate) struct Node {
    pub(crate) line: usize,
    pub(crate) value: Val,
}

#[derive(Debug)]
pub(crate) enum Val {
    Object(Vec<(String, Node)>),
    Array(Vec<Node>),
    Str(String),
    /// A number, `true`, `false` or `null`.
    Other,
}

impl Node {
    /// The string value of member `name` of an object.
    pub(crate) fn member_str(&self, name: &str) -> Option<(&str, usize)> {
        match &self.value {
            Val::Object(members) => members.iter().find_map(|(key, node)| match &node.value {
                Val::Str(s) if key == name => Some((s.as_str(), node.line)),
                _ => None,
            }),
            _ => None,
        }
    }

    /// Every string value of member `name` (a member may appear twice).
    pub(crate) fn members_str(&self, name: &str) -> Vec<(&str, usize)> {
        match &self.value {
            Val::Object(members) => members
                .iter()
                .filter_map(|(key, node)| match &node.value {
                    Val::Str(s) if key == name => Some((s.as_str(), node.line)),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn has_member(&self, name: &str) -> bool {
        matches!(&self.value, Val::Object(members) if members.iter().any(|(k, _)| k == name))
    }
}

/// Nesting deeper than this is refused (a configuration file is never that
/// deep, and recursion must stay bounded).
const MAX_DEPTH: usize = 128;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl Parser<'_> {
    fn skip(&mut self) {
        loop {
            match self.bytes.get(self.pos) {
                Some(b'\n') => {
                    self.line += 1;
                    self.pos += 1;
                }
                Some(b' ' | b'\t' | b'\r') => self.pos += 1,
                Some(b'/') if self.bytes.get(self.pos + 1) == Some(&b'/') => {
                    while self.bytes.get(self.pos).is_some_and(|b| *b != b'\n') {
                        self.pos += 1;
                    }
                }
                Some(b'/') if self.bytes.get(self.pos + 1) == Some(&b'*') => {
                    self.pos += 2;
                    while self.pos < self.bytes.len() {
                        if self.bytes[self.pos] == b'*'
                            && self.bytes.get(self.pos + 1) == Some(&b'/')
                        {
                            self.pos += 2;
                            break;
                        }
                        if self.bytes[self.pos] == b'\n' {
                            self.line += 1;
                        }
                        self.pos += 1;
                    }
                }
                _ => return,
            }
        }
    }

    fn error(&self, what: &str) -> String {
        format!("{what} on line {}", self.line)
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.error("a short \\u escape"))?;
        let text = std::str::from_utf8(digits).map_err(|_| self.error("an invalid \\u escape"))?;
        let value =
            u32::from_str_radix(text, 16).map_err(|_| self.error("an invalid \\u escape"))?;
        self.pos += 4;
        Ok(value)
    }

    /// A string, with its escapes decoded (RFC 8259, Section 7): `"\u0061lg"`
    /// is the member `alg`, as every JSON parser reads it. Unescaped control
    /// characters and lone surrogates are refused.
    fn string(&mut self) -> Result<String, String> {
        // The opening quote.
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            match self.bytes.get(self.pos) {
                None | Some(b'\n') => return Err(self.error("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    break;
                }
                Some(b'\\') => {
                    let escaped = *self
                        .bytes
                        .get(self.pos + 1)
                        .ok_or_else(|| self.error("unterminated string"))?;
                    self.pos += 2;
                    let c = match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(self.error("a lone surrogate"));
                                }
                                self.pos += 2;
                                let second = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(self.error("a lone surrogate"));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else {
                                first
                            };
                            char::from_u32(code).ok_or_else(|| self.error("a lone surrogate"))?
                        }
                        _ => return Err(self.error("invalid escape")),
                    };
                    let mut buffer = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
                }
                Some(byte) if *byte < 0x20 => {
                    return Err(self.error("a control character in a string"));
                }
                Some(byte) => {
                    out.push(*byte);
                    self.pos += 1;
                }
            }
        }
        String::from_utf8(out).map_err(|_| self.error("a string that is not UTF-8"))
    }

    fn scalar(&mut self) -> Result<(), String> {
        let start = self.pos;
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.error("unexpected character"));
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<Node, String> {
        if depth > MAX_DEPTH {
            return Err(self.error("nesting deeper than 128 levels"));
        }
        self.skip();
        let line = self.line;
        let value = match self.bytes.get(self.pos) {
            None => return Err(self.error("unexpected end of file")),
            Some(b'{') => {
                self.pos += 1;
                let mut members = Vec::new();
                loop {
                    self.skip();
                    match self.bytes.get(self.pos) {
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        Some(b'"') => {}
                        _ => return Err(self.error("expected a member name")),
                    }
                    let key = self.string()?;
                    self.skip();
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return Err(self.error("expected ':'"));
                    }
                    self.pos += 1;
                    let node = self.value(depth + 1)?;
                    members.push((key, node));
                    self.skip();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err(self.error("expected ',' or '}'")),
                    }
                }
                Val::Object(members)
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip();
                    if self.bytes.get(self.pos) == Some(&b']') {
                        self.pos += 1;
                        break;
                    }
                    items.push(self.value(depth + 1)?);
                    self.skip();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err(self.error("expected ',' or ']'")),
                    }
                }
                Val::Array(items)
            }
            Some(b'"') => Val::Str(self.string()?),
            Some(_) => {
                self.scalar()?;
                Val::Other
            }
        };
        Ok(Node { line, value })
    }
}

/// Parses one JSON (or JSONC) document.
pub(crate) fn parse(bytes: &[u8]) -> Result<Node, String> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let mut parser = Parser {
        bytes,
        pos: 0,
        line: 1,
    };
    let node = parser.value(0)?;
    parser.skip();
    if parser.pos != bytes.len() {
        return Err(parser.error("content after the JSON value"));
    }
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_comments_and_trailing_commas() {
        let text = b"{\n  // a comment with \"alg\": \"RS256\"\n  \"keys\": [\n    {\"alg\": \"ES256\",},\n  ],\n  /* x */ \"n\": 1\n}\n";
        let node = parse(text).unwrap();
        let Val::Object(members) = &node.value else {
            panic!()
        };
        assert_eq!(members[0].0, "keys");
        let Val::Array(keys) = &members[0].1.value else {
            panic!()
        };
        assert_eq!(keys[0].member_str("alg"), Some(("ES256", 4)));
        assert!(parse(b"{\"a\": }").is_err());
        assert!(parse(b"[1] 2").is_err());
        assert!(parse("[".repeat(1000).as_bytes()).is_err());
        assert!(parse(b"\"unterminated").is_err());
        // Escapes are decoded as every parser decodes them.
        let node = parse(br#"{"\u0061lg": "RS\u0032\u00356", "e": "\ud83d\ude00"}"#).unwrap();
        assert_eq!(node.member_str("alg"), Some(("RS256", 1)));
        assert_eq!(node.member_str("e"), Some(("\u{1F600}", 1)));
        assert!(parse(br#"["\ud83d"]"#).is_err());
        assert!(parse(b"[\"a\x1bb\"]").is_err());
    }
}
