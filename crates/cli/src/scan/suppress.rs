//! The suppression file of `scan code`: `.latticegate-scan.toml` in the
//! scanned directory (or `--suppressions FILE`). A suppression names a
//! file (or a directory, ending in `/`), an algorithm and a reason, and the
//! report lists every finding it suppressed with that reason, so that a
//! suppression is never silent. A suppression that matches nothing is
//! reported as stale.
//!
//! ```toml
//! # Paths are relative to the scanned directory, with `/`.
//! exclude = ["tests/fixtures/"]          # not walked; listed in the report
//!
//! [[suppress]]
//! path = "legacy/partner.js"             # a file, or a directory ending in /
//! algorithm = "RS256"
//! line = 12                              # optional
//! reason = "Partner tokens until 2027-06 (SEC-42)"
//! ```

use serde::Deserialize;

use super::finding::Finding;
use crate::error::CliError;

/// The default name, in the scanned directory.
pub(crate) const FILE_NAME: &str = ".latticegate-scan.toml";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    suppress: Vec<RawEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    path: String,
    algorithm: String,
    line: Option<usize>,
    reason: String,
}

/// One suppression.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub(crate) path: String,
    pub(crate) algorithm: String,
    pub(crate) line: Option<usize>,
    pub(crate) reason: String,
}

impl Entry {
    fn matches(&self, finding: &Finding) -> bool {
        let path = if self.path.ends_with('/') {
            finding.file.starts_with(&self.path)
        } else {
            finding.file == self.path
        };
        path && finding.alg.name() == self.algorithm && self.line.is_none_or(|l| l == finding.line)
    }
}

/// Where the suppression file came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Origin {
    /// None was read (none exists, or `--no-suppression-file`).
    #[default]
    None,
    /// `.latticegate-scan.toml` in the scanned tree: whoever changes the tree
    /// changes it.
    ScannedTree,
    /// `--suppressions FILE`.
    CommandLine,
}

impl Origin {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ScannedTree => "scanned-tree",
            Self::CommandLine => "command-line",
        }
    }
}

/// The parsed file.
#[derive(Debug, Clone, Default)]
pub(crate) struct Suppressions {
    /// Where it was read from, for the report.
    pub(crate) source: Option<String>,
    pub(crate) origin: Origin,
    /// A `--suppressions` file that lies inside the scanned tree.
    pub(crate) inside_scanned_tree: bool,
    pub(crate) exclude: Vec<String>,
    pub(crate) entries: Vec<Entry>,
}

/// An error that names the file and a position, never the file's content:
/// the file may be a link to something else, or hold anything.
fn invalid(source: &str, message: impl Into<String>) -> CliError {
    CliError::input(
        "invalid-suppressions",
        format!("{source}: {}", message.into()),
    )
    .hint(
        "fix the file (docs/scan.md, \"Suppressing a finding\", shows its form), or scan \
         without it (--no-suppression-file)",
    )
}

/// 1-based line and column of byte `offset` in `text`.
fn position(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..offset.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, column)
}

/// A relative path with `/`, without `..`, `.` or an absolute start.
fn check_path(source: &str, what: &str, path: &str) -> Result<(), CliError> {
    let bad = path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.split('/').any(|part| part == ".." || part == ".")
        || path.contains(':');
    if bad {
        return Err(invalid(
            source,
            format!(
                "{what} must be a path relative to the scanned directory, written with `/`, \
                 without `.` or `..` (a directory ends in `/`)"
            ),
        ));
    }
    Ok(())
}

/// Control, bidirectional and format characters are refused: the report
/// prints these fields.
fn check_text(source: &str, what: &str, text: &str) -> Result<(), CliError> {
    if text.chars().any(super::text::is_unsafe) {
        return Err(invalid(
            source,
            format!("{what} holds a control, bidirectional or format character, which is refused"),
        ));
    }
    Ok(())
}

impl Suppressions {
    /// Parses the file's text. Errors name a line and a column, or the
    /// number of an entry, never what the file holds.
    pub(crate) fn parse(source: &str, text: &str, origin: Origin) -> Result<Self, CliError> {
        let raw: Raw = toml::from_str(text).map_err(|e| {
            let at = match e.span() {
                Some(span) => {
                    let (line, column) = position(text, span.start);
                    format!(" at line {line}, column {column}")
                }
                None => String::new(),
            };
            // Only what names this program's own form is repeated: a missing
            // member (`reason`). Anything else may quote the file.
            let message = e.message();
            let why = match message
                .strip_prefix("missing field `")
                .and_then(|rest| rest.strip_suffix('`'))
            {
                Some(field @ ("path" | "algorithm" | "reason")) => {
                    format!("an entry has no `{field}`, which every [[suppress]] entry needs")
                }
                _ if message.starts_with("unknown field") => {
                    "a key that is not part of the form (exclude, and path, algorithm, line and \
                     reason in [[suppress]])"
                        .to_owned()
                }
                _ => "not TOML, or not the form docs/scan.md shows".to_owned(),
            };
            invalid(
                source,
                format!(
                    "not a valid suppression file{at}: {why} (the file's text is not repeated \
                     here)"
                ),
            )
        })?;
        for (index, path) in raw.exclude.iter().enumerate() {
            let what = format!("exclude entry {}", index + 1);
            check_text(source, &what, path)?;
            check_path(source, &what, path)?;
        }
        let mut entries = Vec::new();
        for (index, entry) in raw.suppress.into_iter().enumerate() {
            let what = format!("suppression {}", index + 1);
            check_text(source, &format!("the path of {what}"), &entry.path)?;
            check_text(
                source,
                &format!("the algorithm of {what}"),
                &entry.algorithm,
            )?;
            check_text(source, &format!("the reason of {what}"), &entry.reason)?;
            check_path(source, &format!("the path of {what}"), &entry.path)?;
            if entry.reason.trim().is_empty() {
                return Err(invalid(
                    source,
                    format!(
                        "{what} has an empty reason; every suppression says why, and the report \
                         shows it"
                    ),
                ));
            }
            if entry.algorithm.trim().is_empty() {
                return Err(invalid(source, format!("{what} has an empty algorithm")));
            }
            entries.push(Entry {
                path: entry.path,
                algorithm: entry.algorithm,
                line: entry.line,
                reason: entry.reason.trim().to_owned(),
            });
        }
        Ok(Self {
            source: Some(source.to_owned()),
            origin,
            inside_scanned_tree: origin == Origin::ScannedTree,
            exclude: raw.exclude,
            entries,
        })
    }

    /// Whether the walk leaves `path` (relative, with `/`) out.
    pub(crate) fn excludes(&self, path: &str, is_dir: bool) -> bool {
        self.exclude.iter().any(|e| {
            if let Some(dir) = e.strip_suffix('/') {
                path == dir || path.starts_with(e)
            } else {
                !is_dir && path == e
            }
        })
    }

    /// Splits findings into reported and suppressed (with the reason), and
    /// returns the entries that matched nothing.
    pub(crate) fn apply(
        &self,
        findings: Vec<Finding>,
    ) -> (Vec<Finding>, Vec<(Finding, String)>, Vec<Entry>) {
        let mut used = vec![false; self.entries.len()];
        let mut reported = Vec::new();
        let mut suppressed = Vec::new();
        for finding in findings {
            match self.entries.iter().position(|e| e.matches(&finding)) {
                Some(index) => {
                    used[index] = true;
                    let reason = self.entries[index].reason.clone();
                    suppressed.push((finding, reason));
                }
                None => reported.push(finding),
            }
        }
        let stale = self
            .entries
            .iter()
            .zip(used)
            .filter(|(_, used)| !used)
            .map(|(e, _)| e.clone())
            .collect();
        (reported, suppressed, stale)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_required_and_paths_relative() {
        let ok = Suppressions::parse(
            "s",
            "exclude = [\"docs/\"]\n[[suppress]]\npath = \"a.js\"\nalgorithm = \"RS256\"\nreason = \"why\"\n",
            Origin::ScannedTree,
        )
        .unwrap();
        assert_eq!(ok.entries.len(), 1);
        assert!(ok.excludes("docs", true));
        assert!(ok.excludes("docs/x.md", false));
        assert!(!ok.excludes("docsx", true));
        for bad in [
            "[[suppress]]\npath = \"a.js\"\nalgorithm = \"RS256\"\nreason = \" \"\n",
            "[[suppress]]\npath = \"../a.js\"\nalgorithm = \"RS256\"\nreason = \"x\"\n",
            "[[suppress]]\npath = \"/a.js\"\nalgorithm = \"RS256\"\nreason = \"x\"\n",
            "[[suppress]]\npath = \"a.js\"\nalgorithm = \"RS256\"\n",
            "unknown = 1\n",
            "exclude = [\"C:/x\"]\n",
            "[[suppress]]\npath = \"a.js\"\nalgorithm = \"RS256\"\nreason = \"x\\u001b[2K\"\n",
            "[[suppress]]\npath = \"a\\u202e.js\"\nalgorithm = \"RS256\"\nreason = \"x\"\n",
        ] {
            assert!(
                Suppressions::parse("s", bad, Origin::ScannedTree).is_err(),
                "{bad}"
            );
        }
        // Errors never repeat the file's text.
        let secret = "MARKER-not-in-any-output = 1\nAWS_SECRET=MARKER-2\n";
        let error = Suppressions::parse("s", secret, Origin::ScannedTree).unwrap_err();
        assert!(!error.message.contains("MARKER"), "{}", error.message);
        assert!(
            error.message.contains("line 2, column 12"),
            "{}",
            error.message
        );
        let error = Suppressions::parse("s", "MARKER-key = 1\n", Origin::ScannedTree).unwrap_err();
        assert!(!error.message.contains("MARKER"), "{}", error.message);
        assert!(
            error.message.contains("not part of the form"),
            "{}",
            error.message
        );
        let error = Suppressions::parse(
            "s",
            "[[suppress]]\npath = \"a.js\"\nalgorithm = \"RS256\"\n",
            Origin::ScannedTree,
        )
        .unwrap_err();
        assert!(error.message.contains("no `reason`"), "{}", error.message);
    }
}
