//! The rules that turn a file's text into findings (decision record 0020,
//! "Detection").
//!
//! - Source code (JavaScript and TypeScript, Rust, Python, Go) is tokenized
//!   (`lex.rs`), so comments and documentation strings are never read as
//!   code. An exact classical algorithm name is a finding when it is bound
//!   to a use: an argument of a call of a known library, or the value of a
//!   setting whose name says it is an algorithm. A bare string is not.
//! - JSON (and JWK and JWK Set) files are parsed (`jsonpos.rs`); YAML,
//!   TOML, env, INI and properties files are read line by line for
//!   `key: value` and `key = value` settings.

use super::algorithms::{self, Classical, Purpose};
use super::finding::{Alg, Confidence, Finding, Kind, Use};
use super::jsonpos::{self, Node, Val};
use super::lex::{Lang, Tok, Token, tokenize};

/// How a setting's name matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeyMatch {
    /// `alg`, `algs`, `algorithm` or `algorithms` exactly (letter case and
    /// `_`, `-` aside).
    exact: bool,
    /// A list of accepted algorithms (`algorithms`, `..._alg_values_supported`).
    plural: bool,
}

/// Whether `key` names an algorithm setting: `alg`, `algorithm`,
/// `algorithms`, or a name ending in one of them (`jwtAlgorithm`, `JWT_ALG`,
/// `id_token_signing_alg_values_supported`). The last segment of a dotted
/// key (`jwt.algorithm`) counts.
fn key_match(key: &str) -> Option<KeyMatch> {
    let last = key.rsplit('.').next().unwrap_or(key);
    let norm: String = last
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    const EXACT: [&str; 4] = ["alg", "algs", "algorithm", "algorithms"];
    const SUFFIX: [&str; 5] = [
        "alg",
        "algs",
        "algorithm",
        "algorithms",
        "algvaluessupported",
    ];
    let exact = EXACT.contains(&norm.as_str());
    if !exact && !SUFFIX.iter().any(|s| norm.ends_with(s)) {
        return None;
    }
    let plural = norm.ends_with("algs")
        || norm.ends_with("algorithms")
        || norm.ends_with("algvaluessupported");
    Some(KeyMatch { exact, plural })
}

fn usage_for(alg: &Classical, plural: bool, call: Option<Use>) -> Use {
    if alg.purpose == Purpose::KeyEstablishment {
        return Use::KeyEstablishment;
    }
    match call {
        Some(usage) => usage,
        None if plural => Use::Verify,
        None => Use::Unknown,
    }
}

// ------------------------------------------------------------ source code

/// A library this file imports, and what its calls do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Library {
    JsonWebTokenJs,
    Jose,
    JsonWebTokenRust,
    PyJwt,
    GolangJwt,
}

impl Library {
    const fn name(self) -> &'static str {
        match self {
            Self::JsonWebTokenJs => "jsonwebtoken",
            Self::Jose => "jose",
            Self::JsonWebTokenRust => "jsonwebtoken (Rust)",
            Self::PyJwt => "PyJWT",
            Self::GolangJwt => "golang-jwt",
        }
    }

    /// What a call whose last path segment is `last` does, if it is one of
    /// this library's calls that takes an algorithm.
    fn call(self, last: &str) -> Option<Use> {
        Some(match (self, last) {
            (Self::JsonWebTokenJs, "sign") => Use::Sign,
            (Self::JsonWebTokenJs, "verify") => Use::Verify,
            (Self::Jose, "setProtectedHeader" | "importPKCS8" | "generateKeyPair") => Use::Sign,
            (
                Self::Jose,
                "importSPKI" | "importX509" | "jwtVerify" | "compactVerify" | "flattenedVerify"
                | "generalVerify",
            ) => Use::Verify,
            (
                Self::Jose,
                "importJWK" | "jwtDecrypt" | "compactDecrypt" | "flattenedDecrypt"
                | "generalDecrypt",
            ) => Use::Unknown,
            (Self::JsonWebTokenRust, "new") => Use::Unknown,
            (Self::JsonWebTokenRust, "encode") => Use::Sign,
            (Self::JsonWebTokenRust, "decode") => Use::Verify,
            (Self::PyJwt, "encode") => Use::Sign,
            (Self::PyJwt, "decode") => Use::Verify,
            (Self::GolangJwt, "New" | "NewWithClaims") => Use::Sign,
            (Self::GolangJwt, "WithValidMethods" | "Parse" | "ParseWithClaims" | "NewParser") => {
                Use::Verify
            }
            (Self::GolangJwt, "GetSigningMethod") => Use::Unknown,
            _ => return None,
        })
    }

    /// Rust `Header::new` signs, `Validation::new` verifies.
    fn refine(self, callee: &str, usage: Use) -> Use {
        match (self, callee) {
            (Self::JsonWebTokenRust, c) if c.ends_with("Header::new") => Use::Sign,
            (Self::JsonWebTokenRust, c) if c.ends_with("Validation::new") => Use::Verify,
            _ => usage,
        }
    }
}

const GO_JWT_MODULES: [&str; 3] = [
    "github.com/golang-jwt/jwt",
    "github.com/dgrijalva/jwt-go",
    "github.com/form3tech-oss/jwt-go",
];

/// The libraries a file imports, and the names it binds them to (`jwt` in
/// `const jwt = require('jsonwebtoken')`, `jwtVerify` in `import {
/// jwtVerify } from 'jose'`, the package name of a Go import). Nothing is
/// resolved or loaded: only the import statements are read.
#[derive(Debug, Default)]
struct Imports {
    libraries: Vec<Library>,
    /// (library, local name, imported name): a namespace or default binding
    /// has the imported name `*`.
    bindings: Vec<(Library, String, String)>,
}

impl Imports {
    /// Whether `callee` is a call of `function` from `library` through a
    /// binding of this file.
    fn calls(&self, library: Library, callee: &str, function: &str) -> bool {
        self.bindings.iter().any(|(l, local, imported)| {
            *l == library
                && ((imported == "*"
                    && callee
                        .strip_prefix(local.as_str())
                        .and_then(|r| r.strip_prefix('.'))
                        == Some(function))
                    || (imported == function && callee == local))
        })
    }
}

/// The names bound by the JavaScript import or require whose module
/// specifier is the string token at `at`.
fn js_bindings(tokens: &[Token], at: usize) -> Vec<(String, String)> {
    let tok = |i: usize| tokens.get(i).map(|t| &t.tok);
    let mut found = Vec::new();
    let braces = |close: usize| {
        // `{ a, b as c }` (ESM) or `{ a, b: c }` (destructuring), walking
        // back from the `}` at `close` to its `{`, at most 64 tokens.
        let mut names = Vec::new();
        let mut i = close;
        let mut steps = 0;
        while i > 0 && steps < 64 {
            i -= 1;
            steps += 1;
            match tok(i) {
                Some(Tok::Punct('{')) => break,
                Some(Tok::Ident(local))
                    if !matches!(tok(i + 1), Some(Tok::Punct(':')))
                        && !matches!(tok(i + 1), Some(Tok::Ident(w)) if w == "as") =>
                {
                    let imported = match (tok(i.wrapping_sub(1)), tok(i.wrapping_sub(2))) {
                        (Some(Tok::Ident(kw)), Some(Tok::Ident(orig))) if kw == "as" => {
                            orig.clone()
                        }
                        (Some(Tok::Punct(':')), Some(Tok::Ident(orig))) => orig.clone(),
                        _ => local.clone(),
                    };
                    if local != "as" {
                        names.push((local.clone(), imported));
                    }
                }
                _ => {}
            }
        }
        names
    };
    if at >= 1 && matches!(tok(at - 1), Some(Tok::Ident(w)) if w == "from") {
        // import X from, import * as X from, import { .. } from, import X, { .. } from
        let mut i = at - 1;
        let mut steps = 0;
        while i > 0 && steps < 80 {
            i -= 1;
            steps += 1;
            match tok(i) {
                Some(Tok::Ident(w)) if w == "import" => break,
                Some(Tok::Punct('}')) => found.extend(braces(i)),
                Some(Tok::Ident(name)) if name != "as" && name != "type" => {
                    let star = i >= 2
                        && matches!(tok(i - 1), Some(Tok::Ident(w)) if w == "as")
                        && matches!(tok(i - 2), Some(Tok::Punct('*')));
                    let in_braces = matches!(tok(i + 1), Some(Tok::Punct(',' | '}')))
                        && !matches!(tok(i + 1), Some(Tok::Punct(',')) if matches!(tok(i + 2), Some(Tok::Punct('{'))));
                    if star
                        || !in_braces
                        || matches!(tok(i + 1), Some(Tok::Ident(w)) if w == "from")
                    {
                        found.push((name.clone(), "*".to_owned()));
                    }
                }
                _ => {}
            }
        }
    } else if at >= 4
        && matches!(tok(at - 1), Some(Tok::Punct('(')))
        && matches!(tok(at - 2), Some(Tok::Ident(w)) if w == "require")
        && matches!(tok(at - 3), Some(Tok::Punct('=')))
    {
        match tok(at - 4) {
            Some(Tok::Ident(name)) => found.push((name.clone(), "*".to_owned())),
            Some(Tok::Punct('}')) => found.extend(braces(at - 4)),
            _ => {}
        }
    }
    found.sort();
    found.dedup();
    found
}

fn imports(tokens: &[Token], lang: Lang) -> Imports {
    let mut found = Imports::default();
    let ident = |i: usize| match tokens.get(i).map(|t| &t.tok) {
        Some(Tok::Ident(s)) => Some(s.as_str()),
        _ => None,
    };
    let punct =
        |i: usize, c: char| matches!(tokens.get(i).map(|t| &t.tok), Some(Tok::Punct(p)) if *p == c);
    for (i, token) in tokens.iter().enumerate() {
        match (lang, &token.tok) {
            (Lang::JavaScript, Tok::Str(module)) => {
                let specifier = i > 0
                    && (matches!(ident(i - 1), Some("from" | "import"))
                        || (punct(i - 1, '(')
                            && i > 1
                            && matches!(ident(i - 2), Some("require" | "import"))));
                let library = match module.as_str() {
                    "jsonwebtoken" => Library::JsonWebTokenJs,
                    "jose" => Library::Jose,
                    _ => continue,
                };
                if specifier {
                    found.libraries.push(library);
                    for (local, imported) in js_bindings(tokens, i) {
                        found.bindings.push((library, local, imported));
                    }
                }
            }
            (Lang::Rust, Tok::Ident(name)) if name == "jsonwebtoken" => {
                found.libraries.push(Library::JsonWebTokenRust);
            }
            (Lang::Python, Tok::Ident(name)) if name == "jwt" || name == "jose" => {
                if i > 0 && matches!(ident(i - 1), Some("import" | "from")) {
                    found.libraries.push(Library::PyJwt);
                }
            }
            (Lang::Go, Tok::Str(module))
                if GO_JWT_MODULES.iter().any(|m| module.starts_with(m)) =>
            {
                found.libraries.push(Library::GolangJwt);
                // `jwt "github.com/golang-jwt/jwt/v5"`, or the package's own
                // name, `jwt`.
                let alias = match ident(i.wrapping_sub(1)) {
                    Some(alias) if alias != "import" => alias.to_owned(),
                    _ => "jwt".to_owned(),
                };
                found
                    .bindings
                    .push((Library::GolangJwt, alias, "*".to_owned()));
            }
            _ => {}
        }
    }
    found.libraries.sort_by_key(|l| l.name());
    found.libraries.dedup();
    found
}

/// Deeper bracket nesting than this ends the file's scan: no source a
/// person writes is that deep, and it bounds the work per token.
pub(crate) const MAX_NESTING: usize = 128;

/// Longest callee path read back from a `(`: bounds the work per call.
const MAX_CALLEE_SEGMENTS: usize = 16;

/// An open bracket and, for `(`, the call it opens.
struct Frame {
    open: char,
    index: usize,
    callee: Option<String>,
    /// Top-level arguments seen so far (a call frame).
    args: usize,
    /// The token index where the current top-level argument starts.
    arg_start: usize,
    /// Whether the third argument is an object literal (options).
    options_literal: Option<bool>,
    /// The call names an algorithm somewhere inside: a setting whose name
    /// says it is an algorithm, an algorithm string, `WithValidMethods`, or a
    /// golang-jwt `SigningMethod` type.
    pinned: bool,
}

/// Keywords that precede `(` without being a call.
const NOT_CALLS: [&str; 14] = [
    "if", "while", "for", "switch", "match", "return", "function", "fn", "catch", "with", "elif",
    "and", "or", "not",
];

/// The callee before the `(` at `index`: `jwt.sign`, `Header::new`, or
/// `.setProtectedHeader` after a call; at most 16 segments.
fn callee(tokens: &[Token], index: usize) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut i = index;
    while parts.len() < 2 * MAX_CALLEE_SEGMENTS {
        if i == 0 {
            break;
        }
        match &tokens[i - 1].tok {
            Tok::Ident(name) => {
                if parts.is_empty() && NOT_CALLS.contains(&name.as_str()) {
                    return None;
                }
                parts.push(name.clone());
                i -= 1;
            }
            _ => break,
        }
        // A separator before the identifier: `.`, `?.` or `::`.
        if i >= 1 && matches!(tokens[i - 1].tok, Tok::Punct('.')) {
            parts.push(".".to_owned());
            i -= 1;
            if i >= 1 && matches!(tokens[i - 1].tok, Tok::Punct('?')) {
                i -= 1;
            }
        } else if i >= 2
            && matches!(tokens[i - 1].tok, Tok::Punct(':'))
            && matches!(tokens[i - 2].tok, Tok::Punct(':'))
        {
            parts.push("::".to_owned());
            i -= 2;
        } else {
            break;
        }
    }
    if parts.is_empty() {
        return None;
    }
    parts.reverse();
    Some(parts.concat())
}

fn last_segment(callee: &str) -> &str {
    callee.rsplit(['.', ':']).next().unwrap_or(callee)
}

/// The text of a setting's name token.
fn key_text(token: Option<&Token>) -> Option<&str> {
    match token.map(|t| &t.tok) {
        Some(Tok::Ident(s) | Tok::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn punct_at(tokens: &[Token], i: usize) -> Option<char> {
    match tokens.get(i).map(|t| &t.tok) {
        Some(Tok::Punct(c)) => Some(*c),
        _ => None,
    }
}

/// The setting name before the value starting at `value` (`key: value`,
/// `key = value`, Go `key := value`), excluding comparisons (`==`, `!=`,
/// `<=`, `>=`) and Rust paths (`::`).
fn direct_key(tokens: &[Token], value: usize) -> Option<&str> {
    let punct = |i: usize| punct_at(tokens, i);
    if value == 0 {
        return None;
    }
    match punct(value - 1)? {
        ':' => {
            if value >= 2 && punct(value - 2) == Some(':') {
                return None;
            }
            key_text(tokens.get(value.checked_sub(2)?))
        }
        '=' => {
            let before = value.checked_sub(2)?;
            match punct(before) {
                Some(':') => key_text(tokens.get(before.checked_sub(1)?)),
                Some('=' | '!' | '<' | '>' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^') => None,
                _ => annotated_key(tokens, before).or_else(|| key_text(tokens.get(before))),
            }
        }
        _ => None,
    }
}

/// The setting a default value belongs to: `KEY = process.env.JWT_ALG ||
/// 'RS256'` (also `??`, Python `or`), and the second argument of a call
/// whose first argument names the setting, `os.environ.get("JWT_ALG",
/// "RS256")`. The key is the setting the expression is assigned to, or else
/// the last name of the expression (`JWT_ALG`).
fn default_key(tokens: &[Token], value: usize) -> Option<&str> {
    let punct = |i: usize| punct_at(tokens, i);
    // `get("JWT_ALG", "RS256")`.
    if value >= 3
        && punct(value - 1) == Some(',')
        && matches!(tokens[value - 2].tok, Tok::Str(_))
        && punct(value - 3) == Some('(')
        && matches!(punct(value + 1), Some(')' | ','))
    {
        let key = key_text(tokens.get(value - 2))?;
        return key_match(key).map(|_| key);
    }
    let doubled =
        |c: char| value >= 2 && punct(value - 1) == Some(c) && punct(value - 2) == Some(c);
    let operator = if doubled('|') || doubled('?') {
        value - 2
    } else if value >= 1 && matches!(&tokens[value - 1].tok, Tok::Ident(w) if w == "or") {
        value - 1
    } else {
        return None;
    };
    // The left operand: `a.b.c`, `a['b']`, `a.get("B")`, at most 16 steps.
    let mut start = operator.checked_sub(1)?;
    let mut last_name: Option<&str> = None;
    for _ in 0..MAX_CALLEE_SEGMENTS {
        match &tokens[start].tok {
            Tok::Ident(name) => {
                last_name.get_or_insert(name.as_str());
            }
            Tok::Punct(']') if start >= 2 && punct(start - 2) == Some('[') => {
                last_name.get_or_insert(key_text(tokens.get(start - 1))?);
                start -= 2;
                if start >= 1 {
                    start -= 1;
                    continue;
                }
            }
            Tok::Punct(')') if start >= 2 && punct(start - 2) == Some('(') => {
                last_name.get_or_insert(key_text(tokens.get(start - 1))?);
                start -= 2;
                if start >= 1 {
                    start -= 1;
                    continue;
                }
            }
            _ => return None,
        }
        if start >= 2 && punct(start - 1) == Some('.') {
            start -= 2;
        } else {
            break;
        }
    }
    direct_key(tokens, start)
        .filter(|k| key_match(k).is_some())
        .or(last_name.filter(|k| key_match(k).is_some()))
}

fn setting_key(tokens: &[Token], value: usize) -> Option<&str> {
    direct_key(tokens, value).or_else(|| default_key(tokens, value))
}

/// The name before a type annotation ending at `type_at`: TypeScript and
/// Python `alg: string = ...`, Rust `const JWT_ALG: &str = ...`.
fn annotated_key(tokens: &[Token], type_at: usize) -> Option<&str> {
    let punct = |i: usize| punct_at(tokens, i);
    if !matches!(tokens.get(type_at).map(|t| &t.tok), Some(Tok::Ident(_))) {
        return None;
    }
    let mut colon = type_at.checked_sub(1)?;
    if punct(colon) == Some('&') {
        colon = colon.checked_sub(1)?;
    }
    if punct(colon) != Some(':') || punct(colon.checked_sub(1)?) == Some(':') {
        return None;
    }
    key_text(tokens.get(colon - 1))
}

/// The token index where the list literal opened by the frame starts, for
/// its setting name: `[` itself, or Go's `[]string{` from the `{`.
fn list_start(tokens: &[Token], frame: &Frame) -> usize {
    if frame.open == '{' && frame.index >= 3 {
        let t = |i: usize| &tokens[i].tok;
        if matches!(t(frame.index - 1), Tok::Ident(_))
            && matches!(t(frame.index - 2), Tok::Punct(']'))
            && matches!(t(frame.index - 3), Tok::Punct('['))
        {
            return frame.index - 3;
        }
    }
    frame.index
}

/// The open frames, with the indices of the call frames among them, so
/// that the innermost call is found in constant time.
struct Frames {
    all: Vec<Frame>,
    calls: Vec<usize>,
}

impl Frames {
    /// The innermost call frame, if it is a call of an imported library
    /// that takes an algorithm: (library, callee, use, depth).
    fn library_call(&self, libraries: &[Library]) -> Option<(Library, String, Use, usize)> {
        let depth = *self.calls.last()?;
        let callee = self.all[depth].callee.as_ref()?;
        let last = last_segment(callee);
        libraries.iter().find_map(|library| {
            library.call(last).map(|usage| {
                (
                    *library,
                    callee.clone(),
                    library.refine(callee, usage),
                    depth,
                )
            })
        })
    }

    /// An algorithm named inside calls pins every open call: a key function
    /// that checks `SigningMethodECDSA` pins the `Parse` it is passed to.
    /// At most [`MAX_NESTING`] frames.
    fn pin_calls(&mut self) {
        for &depth in &self.calls {
            self.all[depth].pinned = true;
        }
    }
}

/// The verification calls that choose their algorithm from the key when
/// none is named: (library, function, index of the options argument).
const UNPINNED: [(Library, &str, usize); 7] = [
    (Library::JsonWebTokenJs, "verify", 2),
    (Library::Jose, "jwtVerify", 2),
    (Library::Jose, "compactVerify", 2),
    (Library::Jose, "flattenedVerify", 2),
    (Library::Jose, "generalVerify", 2),
    (Library::GolangJwt, "Parse", usize::MAX),
    (Library::GolangJwt, "ParseWithClaims", usize::MAX),
];

/// A known verification call that names no algorithm: it accepts whatever
/// the key allows. Its options must be absent or an object literal without
/// an algorithm setting; options passed in a variable are not followed, and
/// the call is not reported (decision record 0020).
fn unpinned_finding(
    frame: &Frame,
    imports: &Imports,
    tokens: &[Token],
    file: &str,
) -> Option<Finding> {
    let callee = frame.callee.as_deref()?;
    if frame.pinned {
        return None;
    }
    let (library, _, options) = UNPINNED.iter().find(|(library, function, _)| {
        imports.libraries.contains(library) && imports.calls(*library, callee, function)
    })?;
    if *options != usize::MAX && frame.args > *options && frame.options_literal != Some(true) {
        return None;
    }
    Some(Finding {
        file: file.to_owned(),
        line: tokens[frame.index].line,
        alg: Alg::Unpinned,
        kind: Kind::Unpinned,
        confidence: Confidence::High,
        library: Some(library.name()),
        symbol: callee.to_owned(),
        usage: Use::Verify,
    })
}

/// Scans the tokens of a source file. `Err` when brackets nest deeper than
/// [`MAX_NESTING`].
pub(crate) fn source(text: &str, lang: Lang, file: &str) -> Result<Vec<Finding>, String> {
    let tokens = tokenize(text, lang);
    let imports = imports(&tokens, lang);
    let libraries = &imports.libraries;
    let mut frames = Frames {
        all: Vec::new(),
        calls: Vec::new(),
    };
    let mut findings = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        // Argument bookkeeping of the innermost call frame.
        if let Some(frame) = frames.all.last_mut() {
            if frame.open == '(' {
                match &token.tok {
                    Tok::Punct(',') => {
                        frame.arg_start = i + 1;
                    }
                    _ if frame.arg_start == i => {
                        frame.args += 1;
                        if frame.args == 3 {
                            frame.options_literal = Some(matches!(token.tok, Tok::Punct('{')));
                        }
                    }
                    _ => {}
                }
            }
        }
        match &token.tok {
            Tok::Punct(open @ ('(' | '[' | '{')) => {
                if frames.all.len() >= MAX_NESTING {
                    return Err(format!("brackets nested deeper than {MAX_NESTING}"));
                }
                let callee = if *open == '(' {
                    callee(&tokens, i)
                } else {
                    None
                };
                if *open == '(' {
                    frames.calls.push(frames.all.len());
                }
                frames.all.push(Frame {
                    open: *open,
                    index: i,
                    callee,
                    args: 0,
                    arg_start: i + 1,
                    options_literal: None,
                    pinned: false,
                });
            }
            Tok::Punct(')' | ']' | '}') => {
                if let Some(frame) = frames.all.pop() {
                    if frame.open == '(' {
                        frames.calls.pop();
                        if let Some(finding) = unpinned_finding(&frame, &imports, &tokens, file) {
                            findings.push(finding);
                        }
                    }
                }
            }
            Tok::Str(value) => {
                if key_match(value).is_some() && matches!(punct_at(&tokens, i + 1), Some(':')) {
                    frames.pin_calls();
                }
                if let Some(alg) = algorithms::classical(value) {
                    frames.pin_calls();
                    if let Some(finding) = string_finding(&tokens, &frames, libraries, i, alg, file)
                    {
                        findings.push(finding);
                    }
                } else if value.starts_with("HS") || value.starts_with("ML-DSA") || value == "EdDSA"
                {
                    frames.pin_calls();
                }
            }
            Tok::Ident(name) => {
                if key_match(name).is_some() && matches!(punct_at(&tokens, i + 1), Some(':' | '='))
                    || name == "WithValidMethods"
                    || name.starts_with("SigningMethod")
                {
                    frames.pin_calls();
                }
                if let Some(finding) =
                    ident_finding(&tokens, &frames, libraries, i, name, lang, file)
                {
                    findings.push(finding);
                }
            }
            Tok::Other | Tok::Punct(_) => {}
        }
    }
    findings.sort_by_key(Finding::sort_key);
    Ok(findings)
}

fn string_finding(
    tokens: &[Token],
    frames: &Frames,
    libraries: &[Library],
    i: usize,
    alg: &'static Classical,
    file: &str,
) -> Option<Finding> {
    let call = frames.library_call(libraries);
    let line = tokens[i].line;
    let make = |kind, confidence, library, symbol: String, usage| Finding {
        file: file.to_owned(),
        line,
        alg: Alg::Named(alg),
        kind,
        confidence,
        library,
        symbol,
        usage,
    };
    // 1. The value of a setting: `algorithm: 'RS256'`, `alg = "ES256"`, or
    //    its default: `process.env.JWT_ALG || 'RS256'`.
    let mut key = setting_key(tokens, i);
    // 2. An element of a list that is the value of a setting:
    //    `algorithms: ['RS256']`, Go `[]string{"RS256"}`.
    let element_of = frames.all.last().filter(|f| {
        matches!(f.open, '[' | '{' | '(')
            && f.callee.is_none()
            && matches!(tokens[i - 1].tok, Tok::Punct('[' | '{' | '(' | ','))
            && matches!(
                tokens.get(i + 1).map(|t| &t.tok),
                Some(Tok::Punct(']' | '}' | ')' | ','))
            )
    });
    if key.is_none() {
        if let Some(frame) = element_of {
            key = setting_key(tokens, list_start(tokens, frame));
        }
    }
    if let Some((name, matched)) = key.and_then(|k| key_match(k).map(|m| (k, m))) {
        return Some(match call {
            Some((library, callee, usage, _)) => make(
                Kind::LibraryCall,
                Confidence::High,
                Some(library.name()),
                callee,
                usage_for(alg, matched.plural, Some(usage)),
            ),
            None => make(
                Kind::SourceSetting,
                Confidence::Medium,
                None,
                name.to_owned(),
                usage_for(alg, matched.plural, None),
            ),
        });
    }
    // 3. A direct argument of a known library call, or an element of a
    //    list literal that is one: `importSPKI(spki, 'RS256')`,
    //    `jwt.WithValidMethods([]string{"RS256"})`.
    let (library, callee, usage, depth) = call?;
    let open = frames.all.len();
    let direct = depth + 1 == open
        && matches!(tokens[i - 1].tok, Tok::Punct('(' | ','))
        && matches!(
            tokens.get(i + 1).map(|t| &t.tok),
            Some(Tok::Punct(')' | ','))
        );
    let in_list_argument = depth + 2 == open && element_of.is_some() && {
        let start = list_start(tokens, &frames.all[depth + 1]);
        start > 0 && matches!(tokens[start - 1].tok, Tok::Punct('(' | ','))
    };
    if direct || in_list_argument {
        return Some(make(
            Kind::LibraryCall,
            Confidence::High,
            Some(library.name()),
            callee,
            usage_for(alg, false, Some(usage)),
        ));
    }
    None
}

/// Identifiers that name an algorithm: Rust `Algorithm::RS256` and Go
/// `jwt.SigningMethodRS256`.
fn ident_finding(
    tokens: &[Token],
    frames: &Frames,
    libraries: &[Library],
    i: usize,
    name: &str,
    lang: Lang,
    file: &str,
) -> Option<Finding> {
    let punct =
        |j: usize, c: char| matches!(tokens.get(j).map(|t| &t.tok), Some(Tok::Punct(p)) if *p == c);
    let (alg, library, symbol) = match lang {
        Lang::Rust => {
            let alg = algorithms::classical(name)?;
            let path = i >= 3
                && punct(i - 1, ':')
                && punct(i - 2, ':')
                && matches!(&tokens[i - 3].tok, Tok::Ident(t) if t == "Algorithm");
            if !path {
                return None;
            }
            (
                alg,
                libraries
                    .contains(&Library::JsonWebTokenRust)
                    .then_some(Library::JsonWebTokenRust),
                format!("Algorithm::{name}"),
            )
        }
        Lang::Go => {
            let suffix = name.strip_prefix("SigningMethod")?;
            let alg = algorithms::classical(suffix)?;
            if i == 0 || !punct(i - 1, '.') {
                return None;
            }
            (
                alg,
                libraries
                    .contains(&Library::GolangJwt)
                    .then_some(Library::GolangJwt),
                name.to_owned(),
            )
        }
        Lang::JavaScript | Lang::Python => return None,
    };
    let line = tokens[i].line;
    let finding = match library {
        Some(library) => {
            let call = frames.library_call(&[library]);
            let usage = call
                .as_ref()
                .map_or(Use::Unknown, |(_, _, usage, _)| *usage);
            let symbol = call.map_or(symbol, |(_, callee, _, _)| callee);
            Finding {
                file: file.to_owned(),
                line,
                alg: Alg::Named(alg),
                kind: Kind::LibraryCall,
                confidence: Confidence::High,
                library: Some(library.name()),
                symbol,
                usage: usage_for(alg, false, Some(usage)),
            }
        }
        None => Finding {
            file: file.to_owned(),
            line,
            alg: Alg::Named(alg),
            kind: Kind::SourceSetting,
            confidence: Confidence::Medium,
            library: None,
            symbol,
            usage: usage_for(alg, false, None),
        },
    };
    Some(finding)
}

// ---------------------------------------------------------- configuration

/// A JSON, JWK or JWK Set file: its findings, and notes for the reader
/// (members that appear twice). `Err` if it does not parse.
pub(crate) fn json(bytes: &[u8], file: &str) -> Result<(Vec<Finding>, Vec<String>), String> {
    let root = jsonpos::parse(bytes)?;
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    walk_json(&root, file, &mut findings, &mut notes);
    Ok((findings, notes))
}

fn config_finding(
    file: &str,
    line: usize,
    alg: &'static Classical,
    key: &str,
    matched: KeyMatch,
) -> Finding {
    Finding {
        file: file.to_owned(),
        line,
        alg: Alg::Named(alg),
        kind: Kind::Config,
        confidence: if matched.exact {
            Confidence::High
        } else {
            Confidence::Medium
        },
        library: None,
        symbol: key.to_owned(),
        usage: usage_for(alg, matched.plural, None),
    }
}

/// A member that appears twice in one object: JSON parsers disagree on which
/// value counts (`JSON.parse` takes the last, others the first), so every
/// value is read, and the report says so.
fn duplicates(node: &Node, file: &str, notes: &mut Vec<String>) {
    if let Val::Object(members) = &node.value {
        // A set, so that an object of many members is checked in linear time.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (key, child) in members {
            if !seen.insert(key.as_str()) {
                notes.push(format!(
                    "{file}:{}: the member {key:?} appears more than once in one object; JSON \
                     parsers disagree on which value counts, so every value was read",
                    child.line
                ));
            }
        }
    }
}

fn walk_json(node: &Node, file: &str, findings: &mut Vec<Finding>, notes: &mut Vec<String>) {
    duplicates(node, file, notes);
    match &node.value {
        Val::Object(members) => {
            if let Some((kty, kty_line)) = node.member_str("kty") {
                jwk(node, kty, kty_line, file, findings);
                return;
            }
            for (key, child) in members {
                if let Some(matched) = key_match(key) {
                    match &child.value {
                        Val::Str(value) => {
                            if let Some(alg) = algorithms::classical(value) {
                                findings.push(config_finding(file, child.line, alg, key, matched));
                            }
                        }
                        Val::Array(items) => {
                            for item in items {
                                if let Val::Str(value) = &item.value {
                                    if let Some(alg) = algorithms::classical(value) {
                                        findings.push(config_finding(
                                            file, item.line, alg, key, matched,
                                        ));
                                    }
                                }
                            }
                        }
                        Val::Object(_) | Val::Other => {}
                    }
                }
                walk_json(child, file, findings, notes);
            }
        }
        Val::Array(items) => {
            for item in items {
                walk_json(item, file, findings, notes);
            }
        }
        Val::Str(_) | Val::Other => {}
    }
}

/// A JWK (RFC 7517): every classical `alg` it states; otherwise, when its
/// key type is classical, the key type, whatever else `alg` says (a typo, a
/// name that is not JOSE's, a post-quantum name on an RSA key). A private
/// JWK (with `d`) signs; a public one verifies. Post-quantum (`AKP`) and
/// symmetric (`oct`) keys with no classical `alg` are not findings.
fn jwk(node: &Node, kty: &str, kty_line: usize, file: &str, findings: &mut Vec<Finding>) {
    let usage = if node.has_member("d") {
        Use::Sign
    } else {
        Use::Verify
    };
    // An encryption key (`"use": "enc"`, or an ECDH curve) establishes keys.
    let encryption = node.member_str("use").is_some_and(|(u, _)| u == "enc");
    let mut named = false;
    for (alg, line) in node.members_str("alg") {
        if let Some(alg) = algorithms::classical(alg) {
            named = true;
            findings.push(Finding {
                file: file.to_owned(),
                line,
                alg: Alg::Named(alg),
                kind: Kind::Jwk,
                confidence: Confidence::High,
                library: None,
                symbol: "alg".to_owned(),
                usage: if alg.purpose == Purpose::KeyEstablishment {
                    Use::KeyEstablishment
                } else {
                    usage
                },
            });
        }
    }
    if named {
        return;
    }
    let crv = node.member_str("crv").map(|(c, _)| c);
    if let Some((label, family, curve)) = algorithms::jwk_key_type(kty, crv) {
        findings.push(Finding {
            file: file.to_owned(),
            line: kty_line,
            alg: Alg::KeyType {
                label,
                family,
                curve,
            },
            kind: Kind::Jwk,
            confidence: Confidence::High,
            library: None,
            symbol: "kty".to_owned(),
            usage: if encryption || family == "ECDH" {
                Use::KeyEstablishment
            } else {
                usage
            },
        });
    }
}

/// The syntax of a line-oriented configuration file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineFormat {
    Yaml,
    Toml,
    /// `.env`, INI, properties: `KEY=VALUE` or `key: value`.
    KeyValue,
}

/// Removes a trailing comment (` #` for YAML and env, `#` outside quotes
/// for TOML, ` ;` for INI) and surrounding space.
fn strip_comment(value: &str, format: LineFormat) -> &str {
    let mut quote: Option<char> = None;
    let mut previous = ' ';
    for (index, c) in value.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' && (format == LineFormat::Toml || previous.is_whitespace()) => {
                return value[..index].trim();
            }
            None if c == ';' && format == LineFormat::KeyValue && previous.is_whitespace() => {
                return value[..index].trim();
            }
            None => {}
        }
        previous = c;
    }
    value.trim()
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    for q in ['"', '\''] {
        if let Some(inner) = value.strip_prefix(q).and_then(|v| v.strip_suffix(q)) {
            return inner;
        }
    }
    value
}

/// `key: value` (YAML), `key = value` (TOML), `KEY=VALUE` / `key: value`
/// (env, INI, properties): (indentation, key, value).
fn split_setting(line: &str, format: LineFormat) -> Option<(usize, &str, &str)> {
    let indent = line.len() - line.trim_start().len();
    let mut rest = line.trim_start();
    if format == LineFormat::Yaml {
        rest = rest.strip_prefix("- ").unwrap_or(rest);
    }
    if format == LineFormat::KeyValue {
        rest = rest.strip_prefix("export ").unwrap_or(rest);
    }
    if rest.starts_with('#') || rest.starts_with(';') || rest.starts_with('[') {
        return None;
    }
    let separators: &[char] = match format {
        LineFormat::Yaml => &[':'],
        LineFormat::Toml => &['='],
        LineFormat::KeyValue => &['=', ':'],
    };
    let at = rest.find(separators)?;
    let key = unquote(rest[..at].trim());
    if key.is_empty() || key.contains(char::is_whitespace) && format != LineFormat::Toml {
        return None;
    }
    let value = &rest[at + 1..];
    if format == LineFormat::Yaml && !(value.is_empty() || value.starts_with(' ')) {
        // `a:b` is a plain scalar, not a mapping.
        return None;
    }
    Some((indent, key, value))
}

/// A YAML, TOML, env, INI or properties file.
pub(crate) fn lines(text: &str, format: LineFormat, file: &str) -> Vec<Finding> {
    let all: Vec<&str> = text.lines().collect();
    let mut findings = Vec::new();
    let mut index = 0;
    while index < all.len() {
        let line_no = index + 1;
        let Some((indent, key, value)) = split_setting(all[index], format) else {
            index += 1;
            continue;
        };
        let Some(matched) = key_match(key) else {
            index += 1;
            continue;
        };
        let value = strip_comment(value, format);
        let mut push = |item: &str, line: usize| {
            if let Some(alg) = algorithms::classical(unquote(item)) {
                findings.push(config_finding(file, line, alg, key, matched));
            }
        };
        if let Some(list) = value.strip_prefix('[') {
            // A flow sequence (YAML) or an array (TOML), possibly over
            // several lines.
            let mut current = list.to_owned();
            let mut line = line_no;
            loop {
                let (body, closed) = match current.find(']') {
                    Some(end) => (current[..end].to_owned(), true),
                    None => (current.clone(), false),
                };
                for item in body.split(',') {
                    push(strip_comment(item, format), line);
                }
                if closed || index + 1 >= all.len() {
                    break;
                }
                index += 1;
                line = index + 1;
                current = strip_comment(all[index], format).to_owned();
            }
        } else if value.is_empty() && format == LineFormat::Yaml {
            // A block sequence: `- RS256` lines indented below the key.
            while index + 1 < all.len() {
                let next = all[index + 1];
                let next_indent = next.len() - next.trim_start().len();
                let Some(item) = next.trim_start().strip_prefix("- ") else {
                    break;
                };
                if next_indent < indent {
                    break;
                }
                index += 1;
                push(strip_comment(item, format), index + 1);
            }
        } else {
            push(value, line_no);
        }
        index += 1;
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(findings: &[Finding]) -> Vec<(usize, &'static str, &'static str, &'static str)> {
        findings
            .iter()
            .map(|f| (f.line, f.alg.name(), f.kind.name(), f.confidence.name()))
            .collect()
    }

    #[test]
    fn setting_names() {
        assert_eq!(key_match("alg").map(|m| m.exact), Some(true));
        assert_eq!(key_match("Algorithms").map(|m| m.plural), Some(true));
        assert_eq!(key_match("JWT_ALGORITHM").map(|m| m.exact), Some(false));
        assert_eq!(
            key_match("id_token_signing_alg_values_supported").map(|m| m.plural),
            Some(true)
        );
        assert_eq!(key_match("jwt.algorithm").map(|m| m.exact), Some(true));
        assert!(key_match("signal").is_none());
        assert!(key_match("hashAlgo").is_none());
    }

    #[test]
    fn javascript_calls_settings_and_bare_strings() {
        let js = "const jwt = require('jsonwebtoken');\n\
                  jwt.sign(p, k, { algorithm: 'RS256' });\n\
                  jwt.verify(t, k, { algorithms: ['ES256', 'HS256'] });\n\
                  const supported = ['PS256'];\n\
                  if (header.alg === 'RS384') {}\n\
                  // jwt.sign(p, k, { algorithm: 'RS512' })\n\
                  const options = { algorithm: 'EdDSA' };\n";
        let findings = source(js, Lang::JavaScript, "a.js").unwrap();
        assert_eq!(
            found(&findings),
            [
                (2, "RS256", "library-call", "high"),
                (3, "ES256", "library-call", "high"),
                (7, "EdDSA", "source-setting", "medium"),
            ]
        );
        assert_eq!(findings[0].usage, Use::Sign);
        assert_eq!(findings[1].usage, Use::Verify);
    }

    #[test]
    fn jose_positional_arguments() {
        let js = "import { importSPKI, SignJWT, jwtVerify } from 'jose';\n\
                  const key = await importSPKI(spki, 'RS256');\n\
                  await new SignJWT(c).setProtectedHeader({ alg: 'ES384' }).sign(k);\n\
                  await jwtVerify(t, k, { algorithms: ['PS256'] });\n\
                  log('RS512');\n";
        assert_eq!(
            found(&source(js, Lang::JavaScript, "a.mjs").unwrap()),
            [
                (2, "RS256", "library-call", "high"),
                (3, "ES384", "library-call", "high"),
                (4, "PS256", "library-call", "high"),
            ]
        );
    }

    #[test]
    fn rust_python_go() {
        let rs = "use jsonwebtoken::{Algorithm, Header};\n\
                  let h = Header::new(Algorithm::RS256);\n\
                  // Algorithm::ES256\n";
        let findings = source(rs, Lang::Rust, "a.rs").unwrap();
        assert_eq!(found(&findings), [(2, "RS256", "library-call", "high")]);
        assert_eq!(findings[0].usage, Use::Sign);
        let py = "import jwt\n\
                  t = jwt.encode(c, k, algorithm=\"ES256\")\n\
                  jwt.decode(t, k, algorithms=[\"RS256\"])\n\
                  \"\"\"Uses PS256.\"\"\"\n";
        assert_eq!(
            found(&source(py, Lang::Python, "a.py").unwrap()),
            [
                (2, "ES256", "library-call", "high"),
                (3, "RS256", "library-call", "high"),
            ]
        );
        let go = "import \"github.com/golang-jwt/jwt/v5\"\n\
                  t := jwt.NewWithClaims(jwt.SigningMethodES256, c)\n\
                  p := jwt.NewParser(jwt.WithValidMethods([]string{\"RS256\"}))\n";
        assert_eq!(
            found(&source(go, Lang::Go, "a.go").unwrap()),
            [
                (2, "ES256", "library-call", "high"),
                (3, "RS256", "library-call", "high"),
            ]
        );
    }

    #[test]
    fn configuration_files() {
        let yaml = "jwt:\n  algorithm: RS256 # comment\n  algorithms:\n    - ES256\n    - ML-DSA-65\n  signing_alg: [\"PS256\"]\ntitle: RS512\n";
        assert_eq!(
            found(&lines(yaml, LineFormat::Yaml, "c.yaml")),
            [
                (2, "RS256", "config", "high"),
                (4, "ES256", "config", "high"),
                (6, "PS256", "config", "medium"),
            ]
        );
        let toml =
            "[jwt]\nalgorithm = \"ES256\" # x\nalgorithms = [\n  \"RS256\",\n]\nname = \"PS256\"\n";
        assert_eq!(
            found(&lines(toml, LineFormat::Toml, "c.toml")),
            [
                (2, "ES256", "config", "high"),
                (4, "RS256", "config", "high")
            ]
        );
        let env = "JWT_ALGORITHM=RS256\nexport JWT_ALG=\"ES256\"\nSECRET=RS256\n";
        assert_eq!(
            found(&lines(env, LineFormat::KeyValue, ".env")),
            [
                (1, "RS256", "config", "medium"),
                (2, "ES256", "config", "medium")
            ]
        );
        let jwks = b"{\"keys\": [\n {\"kty\": \"RSA\", \"alg\": \"RS256\", \"n\": \"x\", \"e\": \"AQAB\"},\n {\"kty\": \"EC\", \"crv\": \"P-256\", \"x\": \"x\", \"y\": \"y\"},\n {\"kty\": \"AKP\", \"alg\": \"ML-DSA-65\", \"pub\": \"x\"}\n]}";
        assert_eq!(
            found(&json(jwks, "jwks.json").unwrap().0),
            [
                (2, "RS256", "jwk", "high"),
                (3, "EC P-256 key", "jwk", "high")
            ]
        );
    }

    #[test]
    fn unpinned_verify_calls() {
        let js = "const jwt = require('jsonwebtoken');\n\
                  jwt.verify(t, publicKey);\n\
                  jwt.verify(t, k, { audience: 'a' });\n\
                  jwt.verify(t, k, options);\n\
                  jwt.verify(t, k, { algorithms: ['ES256'] });\n";
        assert_eq!(
            found(&source(js, Lang::JavaScript, "a.js").unwrap()),
            [
                (2, "(not pinned)", "unpinned", "high"),
                (3, "(not pinned)", "unpinned", "high"),
                (5, "ES256", "library-call", "high"),
            ]
        );
        let ts = "import { jwtVerify as check } from 'jose';\n\
                  await check(t, JWKS);\n\
                  await check(t, JWKS, { algorithms: ['ML-DSA-65'] });\n";
        assert_eq!(
            found(&source(ts, Lang::JavaScript, "a.ts").unwrap()),
            [(2, "(not pinned)", "unpinned", "high")]
        );
        let go = "import j \"github.com/golang-jwt/jwt/v5\"\n\
                  j.Parse(raw, kf)\n\
                  j.Parse(raw, kf, j.WithValidMethods([]string{\"ML-DSA-65\"}))\n\
                  j.Parse(raw, func(t *j.Token) (any, error) { _, ok := t.Method.(*j.SigningMethodECDSA); return k, nil })\n";
        assert_eq!(
            found(&source(go, Lang::Go, "a.go").unwrap()),
            [(2, "(not pinned)", "unpinned", "high")]
        );
        // PyJWT refuses a decode without algorithms at run time.
        let py = "import jwt\njwt.decode(t, k)\n";
        assert!(source(py, Lang::Python, "a.py").unwrap().is_empty());
    }

    #[test]
    fn defaults_in_expressions() {
        let js = "const JWT_ALG = process.env.A || 'RS256';\nconst o = { algorithm: process.env.B ?? 'ES384' };\n";
        assert_eq!(
            found(&source(js, Lang::JavaScript, "a.js").unwrap()),
            [
                (1, "RS256", "source-setting", "medium"),
                (2, "ES384", "source-setting", "medium"),
            ]
        );
        let py = "import os\nJWT_ALG = os.environ.get(\"JWT_ALG\", \"RS256\")\nX = os.getenv(\"ALGORITHM\") or \"PS256\"\n";
        assert_eq!(
            found(&source(py, Lang::Python, "a.py").unwrap()),
            [
                (2, "RS256", "source-setting", "medium"),
                (3, "PS256", "source-setting", "medium"),
            ]
        );
    }

    #[test]
    fn a_wide_json_object_is_checked_in_linear_time() {
        let mut text = String::from("{");
        for n in 0..150_000 {
            text.push_str(&format!("\"m{n}\": 1, "));
        }
        text.push_str("\"m7\": 2}");
        let started = std::time::Instant::now();
        let (findings, notes) = json(text.as_bytes(), "wide.json").unwrap();
        assert!(findings.is_empty());
        assert_eq!(notes.len(), 1);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn deep_nesting_is_refused_and_fast() {
        // Nesting beyond the limit is refused, not scanned.
        let deep = format!(
            "{}{}",
            "f(".repeat(MAX_NESTING + 1),
            ")".repeat(MAX_NESTING + 1)
        );
        assert!(source(&deep, Lang::JavaScript, "a.js").is_err());
        // At the limit, with many strings inside: linear time.
        let mut text = String::from("const jwt = require('jsonwebtoken');\n");
        text.push_str(&"jwt.sign(".repeat(MAX_NESTING - 1));
        for _ in 0..50_000 {
            text.push_str("'x', ");
        }
        text.push_str(&")".repeat(MAX_NESTING - 1));
        let started = std::time::Instant::now();
        assert!(source(&text, Lang::JavaScript, "a.js").is_ok());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn jwk_falls_back_to_the_key_type_and_notes_duplicates() {
        let jwks = br#"{"keys": [
 {"kty": "RSA", "alg": "RS1", "n": "x", "e": "AQAB"},
 {"kty": "RSA", "alg": "ML-DSA-65", "n": "x", "e": "AQAB"},
 {"kty": "EC", "crv": "P-256", "alg": "ML-DSA-65", "alg": "ES256", "x": "x", "y": "y"}
]}"#;
        let (findings, notes) = json(jwks, "jwks.json").unwrap();
        assert_eq!(
            found(&findings),
            [
                (2, "RSA key", "jwk", "high"),
                (3, "RSA key", "jwk", "high"),
                (4, "ES256", "jwk", "high"),
            ]
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("\"alg\""), "{notes:?}");
    }
}
