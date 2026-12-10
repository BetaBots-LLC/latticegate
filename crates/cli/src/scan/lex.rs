//! A tokenizer for the source languages `scan code` reads: JavaScript and
//! TypeScript, Rust, Python and Go. It is not a parser: it knows comments,
//! string literals, identifiers and punctuation, which is what the rules in
//! `rules.rs` need to tell an algorithm name in a call or a setting from the
//! same letters in a comment, a documentation string or an identifier.
//!
//! Nothing it reads is executed or imported. Malformed input (an unclosed
//! string or comment) ends the token, never the scan.

/// A source language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lang {
    JavaScript,
    Rust,
    Python,
    Go,
}

/// One token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    /// An identifier or keyword.
    Ident(String),
    /// The contents of a string literal, escapes left as written (an
    /// algorithm name has none). Template literals and f-strings included.
    Str(String),
    /// One punctuation character.
    Punct(char),
    /// A number or anything else the rules ignore.
    Other,
}

/// A token and the 1-based line it starts on.
#[derive(Clone, Debug)]
pub(crate) struct Token {
    pub(crate) tok: Tok,
    pub(crate) line: usize,
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    lang: Lang,
    out: Vec<Token>,
}

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_' || c == '$'
}

fn is_ident_continue(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

impl Lexer {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.pos + ahead).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        if c == '\n' {
            self.line += 1;
        }
        Some(c)
    }

    fn push(&mut self, tok: Tok, line: usize) {
        self.out.push(Token { tok, line });
    }

    fn line_comment(&mut self) {
        while let Some(c) = self.peek(0) {
            if c == '\n' {
                break;
            }
            self.bump();
        }
    }

    /// `/* ... */`, nested in Rust.
    fn block_comment(&mut self) {
        self.bump();
        self.bump();
        let mut depth = 1usize;
        while let Some(c) = self.bump() {
            if c == '*' && self.peek(0) == Some('/') {
                self.bump();
                depth -= 1;
                if depth == 0 {
                    return;
                }
            } else if c == '/' && self.peek(0) == Some('*') && self.lang == Lang::Rust {
                self.bump();
                depth += 1;
            }
        }
    }

    /// A quoted string that ends at `quote`; `\` escapes unless `raw`.
    /// Single-line strings stop at a line end (an unclosed string).
    fn quoted(&mut self, quote: char, raw: bool, multiline: bool) -> String {
        let mut text = String::new();
        while let Some(c) = self.peek(0) {
            if c == '\n' && !multiline {
                break;
            }
            self.bump();
            if c == quote {
                return text;
            }
            if c == '\\' && !raw {
                if let Some(next) = self.bump() {
                    text.push('\\');
                    text.push(next);
                }
                continue;
            }
            text.push(c);
        }
        text
    }

    /// Python's `'''` and `"""`.
    fn triple_quoted(&mut self, quote: char, raw: bool) -> String {
        for _ in 0..3 {
            self.bump();
        }
        let mut text = String::new();
        while let Some(c) = self.peek(0) {
            if c == quote && self.peek(1) == Some(quote) && self.peek(2) == Some(quote) {
                for _ in 0..3 {
                    self.bump();
                }
                return text;
            }
            self.bump();
            if c == '\\' && !raw {
                if let Some(next) = self.bump() {
                    text.push('\\');
                    text.push(next);
                }
                continue;
            }
            text.push(c);
        }
        text
    }

    /// Rust's `r"..."`, `r#"..."#`, `br"..."`: the hashes have been counted.
    fn rust_raw(&mut self, hashes: usize) -> String {
        let mut text = String::new();
        while let Some(c) = self.bump() {
            if c == '"' && (0..hashes).all(|i| self.peek(i) == Some('#')) {
                for _ in 0..hashes {
                    self.bump();
                }
                return text;
            }
            text.push(c);
        }
        text
    }

    /// Whether a `/` at this point starts a JavaScript regular expression
    /// literal rather than a division, from the previous token.
    fn regex_allowed(&self) -> bool {
        match self.out.last().map(|t| &t.tok) {
            None => true,
            Some(Tok::Punct(c)) => !matches!(c, ')' | ']' | '}'),
            Some(Tok::Ident(word)) => matches!(
                word.as_str(),
                "return"
                    | "typeof"
                    | "case"
                    | "do"
                    | "else"
                    | "in"
                    | "of"
                    | "new"
                    | "delete"
                    | "void"
                    | "throw"
                    | "yield"
                    | "await"
            ),
            Some(Tok::Str(_) | Tok::Other) => false,
        }
    }

    fn regex(&mut self) {
        self.bump();
        let mut class = false;
        while let Some(c) = self.peek(0) {
            if c == '\n' {
                return;
            }
            self.bump();
            match c {
                '\\' => {
                    self.bump();
                }
                '[' => class = true,
                ']' => class = false,
                '/' if !class => break,
                _ => {}
            }
        }
        while self.peek(0).is_some_and(is_ident_continue) {
            self.bump();
        }
    }

    fn number(&mut self) {
        while self
            .peek(0)
            .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
        {
            self.bump();
        }
    }

    fn ident(&mut self) -> String {
        let mut word = String::new();
        while let Some(c) = self.peek(0) {
            if !is_ident_continue(c) {
                break;
            }
            word.push(c);
            self.bump();
        }
        word
    }

    /// A string prefix before a quote: Python `r`, `b`, `f`, `rb` ...;
    /// Rust `b`, `r`, `br`, `c`, `cr`. Returns (prefix length, raw).
    fn string_prefix(&self) -> Option<(usize, bool, usize)> {
        let mut len = 0;
        let mut raw = false;
        while len < 3 {
            match self.peek(len) {
                Some(c @ ('r' | 'R' | 'b' | 'B' | 'f' | 'F' | 'u' | 'U' | 'c')) => {
                    if c == 'r' || c == 'R' {
                        raw = true;
                    }
                    len += 1;
                }
                _ => break,
            }
        }
        if len == 0 {
            return None;
        }
        let mut hashes = 0;
        if self.lang == Lang::Rust && raw {
            while self.peek(len + hashes) == Some('#') {
                hashes += 1;
            }
        }
        match self.peek(len + hashes) {
            Some('"') => Some((len, raw, hashes)),
            Some('\'') if self.lang == Lang::Python => Some((len, raw, 0)),
            _ => None,
        }
    }

    fn run(&mut self) {
        while let Some(c) = self.peek(0) {
            let line = self.line;
            match c {
                c if c.is_whitespace() => {
                    self.bump();
                }
                '/' if self.lang != Lang::Python && self.peek(1) == Some('/') => {
                    self.line_comment();
                }
                '/' if self.lang != Lang::Python && self.peek(1) == Some('*') => {
                    self.block_comment();
                }
                '#' if self.lang == Lang::Python => self.line_comment(),
                '/' if self.lang == Lang::JavaScript && self.regex_allowed() => {
                    self.regex();
                    self.push(Tok::Other, line);
                }
                '"' | '\'' | '`' => self.literal(c, line),
                c if is_ident_start(c) => {
                    if self.lang == Lang::Python || self.lang == Lang::Rust {
                        if let Some((len, raw, hashes)) = self.string_prefix() {
                            for _ in 0..len + hashes {
                                self.bump();
                            }
                            let text = if self.lang == Lang::Rust && raw {
                                self.bump();
                                self.rust_raw(hashes)
                            } else {
                                let quote = self.peek(0).unwrap_or('"');
                                if self.lang == Lang::Python
                                    && self.peek(1) == Some(quote)
                                    && self.peek(2) == Some(quote)
                                {
                                    self.triple_quoted(quote, raw)
                                } else {
                                    self.bump();
                                    self.quoted(quote, raw, self.lang == Lang::Rust)
                                }
                            };
                            self.push(Tok::Str(text), line);
                            continue;
                        }
                    }
                    let word = self.ident();
                    self.push(Tok::Ident(word), line);
                }
                c if c.is_ascii_digit() => {
                    self.number();
                    self.push(Tok::Other, line);
                }
                _ => {
                    self.bump();
                    self.push(Tok::Punct(c), line);
                }
            }
        }
    }

    fn literal(&mut self, quote: char, line: usize) {
        match (self.lang, quote) {
            (Lang::Python, q) if self.peek(1) == Some(q) && self.peek(2) == Some(q) => {
                let text = self.triple_quoted(q, false);
                self.push(Tok::Str(text), line);
            }
            (Lang::Rust, '\'') => {
                // A character literal ('a', '\n', '\u{1F600}') or a lifetime
                // or label ('a, 'static): only the first is a literal.
                if self.peek(1) == Some('\\') || self.peek(2) == Some('\'') {
                    self.bump();
                    let _ = self.quoted('\'', false, false);
                    self.push(Tok::Other, line);
                } else {
                    self.bump();
                    self.push(Tok::Punct('\''), line);
                }
            }
            (Lang::Go, '`') => {
                self.bump();
                let text = self.quoted('`', true, true);
                self.push(Tok::Str(text), line);
            }
            (Lang::JavaScript, '`') => {
                self.bump();
                let text = self.quoted('`', false, true);
                self.push(Tok::Str(text), line);
            }
            (Lang::Rust | Lang::Python, '`') => {
                self.bump();
                self.push(Tok::Punct('`'), line);
            }
            (lang, q) => {
                self.bump();
                let text = self.quoted(q, false, lang == Lang::Rust);
                self.push(Tok::Str(text), line);
            }
        }
    }
}

/// The tokens of `text`.
pub(crate) fn tokenize(text: &str, lang: Lang) -> Vec<Token> {
    let mut lexer = Lexer {
        chars: text.chars().collect(),
        pos: 0,
        line: 1,
        lang,
        out: Vec::new(),
    };
    lexer.run();
    lexer.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(text: &str, lang: Lang) -> Vec<(String, usize)> {
        tokenize(text, lang)
            .into_iter()
            .filter_map(|t| match t.tok {
                Tok::Str(s) => Some((s, t.line)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn comments_are_not_strings() {
        let js = "// 'RS256'\n/* \"ES256\" */ const a = 'PS256'; // x\n";
        assert_eq!(strings(js, Lang::JavaScript), [("PS256".to_owned(), 2)]);
        let py = "# 'RS256'\nx = \"\"\"ES256\nmore\"\"\"\ny = r'PS256'\n";
        assert_eq!(
            strings(py, Lang::Python),
            [("ES256\nmore".to_owned(), 2), ("PS256".to_owned(), 4)]
        );
        let rs = "/* /* nested 'RS256' */ */ fn f<'a>(x: &'a str) -> char { 'c' }\nlet s = r#\"ES256\"#;";
        assert_eq!(strings(rs, Lang::Rust), [("ES256".to_owned(), 2)]);
        let go = "// \"RS256\"\nvar s = `ES256`\nvar r = 'x'\n";
        assert_eq!(
            strings(go, Lang::Go),
            [("ES256".to_owned(), 2), ("x".to_owned(), 3)]
        );
    }

    #[test]
    fn regular_expressions_and_division() {
        let js = "const r = /'RS256/g; const d = a / 2; const s = 'ES256';";
        assert_eq!(strings(js, Lang::JavaScript), [("ES256".to_owned(), 1)]);
        let js = "x = y / z / 'PS256'.length";
        assert_eq!(strings(js, Lang::JavaScript), [("PS256".to_owned(), 1)]);
    }

    #[test]
    fn unclosed_literals_end_at_the_line() {
        let js = "const a = 'RS256\nconst b = 'ES256';";
        assert_eq!(
            strings(js, Lang::JavaScript),
            [("RS256".to_owned(), 1), ("ES256".to_owned(), 2)]
        );
        // Never panics on odd input.
        for text in ["'", "\"", "/*", "r#\"", "`", "'''", "\\", "/", "'\\"] {
            for lang in [Lang::JavaScript, Lang::Rust, Lang::Python, Lang::Go] {
                let _ = tokenize(text, lang);
            }
        }
    }
}
