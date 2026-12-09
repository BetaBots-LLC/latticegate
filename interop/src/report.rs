//! Results of a run: one row per (implementation, operation, parameter set),
//! and the compact matrix printed at the end.
//!
//! The same JSON format (`latticegate-interop-results/v1`) is written by the
//! Rust harness, the Go program and the Node.js script, so that
//! `latticegate-interop matrix` can merge all of them.

use std::collections::HashMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Format tag of a results file.
pub const RESULTS_FORMAT: &str = "latticegate-interop-results/v1";

/// At most this many disagreements are kept per row (all are counted).
const KEPT_FAILURES: usize = 10;

/// One cell of the matrix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// The other implementation, with its version.
    pub implementation: String,
    /// What was compared.
    pub operation: String,
    /// `ML-KEM-512`, `ML-DSA-65`, ...
    pub parameter_set: String,
    /// Cases on which both sides gave the same answer.
    #[serde(default)]
    pub agreed: u64,
    /// Cases on which the answers differ in a way the documentation of
    /// latticegate explains (see `note`). Not a failure.
    #[serde(default)]
    pub documented: u64,
    /// Cases on which the answers differ without explanation. Any non-zero
    /// value fails the run.
    #[serde(default)]
    pub disagreed: u64,
    /// Why the implementation cannot express this operation, if it cannot.
    #[serde(default)]
    pub unsupported: Option<String>,
    /// Explanation of the `documented` cases, or another remark.
    #[serde(default)]
    pub note: Option<String>,
    /// The first disagreements, each with what is needed to reproduce it.
    #[serde(default)]
    pub failures: Vec<String>,
}

/// A collection of rows.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    /// Always [`RESULTS_FORMAT`].
    pub format: String,
    /// The rows, in the order they were first recorded.
    pub rows: Vec<Row>,
    #[serde(skip)]
    index: HashMap<(String, String, String), usize>,
}

impl Report {
    /// An empty report.
    #[must_use]
    pub fn new() -> Self {
        Self {
            format: RESULTS_FORMAT.to_owned(),
            rows: Vec::new(),
            index: HashMap::new(),
        }
    }

    fn row(&mut self, implementation: &str, operation: &str, parameter_set: &str) -> &mut Row {
        let key = (
            implementation.to_owned(),
            operation.to_owned(),
            parameter_set.to_owned(),
        );
        let position = match self.index.get(&key) {
            Some(&position) => position,
            None => {
                self.rows.push(Row {
                    implementation: key.0.clone(),
                    operation: key.1.clone(),
                    parameter_set: key.2.clone(),
                    ..Row::default()
                });
                let position = self.rows.len() - 1;
                self.index.insert(key, position);
                position
            }
        };
        &mut self.rows[position]
    }

    /// Records one compared case: `agreed` says whether both sides gave the
    /// same answer; `describe` is called only on a disagreement and must
    /// return everything needed to reproduce it.
    pub fn check(
        &mut self,
        implementation: &str,
        operation: &str,
        parameter_set: &str,
        agreed: bool,
        describe: impl FnOnce() -> String,
    ) {
        let row = self.row(implementation, operation, parameter_set);
        if agreed {
            row.agreed = row.agreed.saturating_add(1);
        } else {
            row.disagreed = row.disagreed.saturating_add(1);
            if row.failures.len() < KEPT_FAILURES {
                row.failures.push(describe());
            }
        }
    }

    /// Records one case on which the answers differ as latticegate's
    /// documentation says they will; `note` says where.
    pub fn documented(
        &mut self,
        implementation: &str,
        operation: &str,
        parameter_set: &str,
        note: &str,
    ) {
        let row = self.row(implementation, operation, parameter_set);
        row.documented = row.documented.saturating_add(1);
        row.note = Some(note.to_owned());
    }

    /// Records that `implementation` cannot express `operation`.
    pub fn unsupported(
        &mut self,
        implementation: &str,
        operation: &str,
        parameter_set: &str,
        reason: &str,
    ) {
        let row = self.row(implementation, operation, parameter_set);
        row.unsupported = Some(reason.to_owned());
    }

    /// Attaches a remark to a row (creating it if needed).
    pub fn note(&mut self, implementation: &str, operation: &str, parameter_set: &str, note: &str) {
        let row = self.row(implementation, operation, parameter_set);
        row.note = Some(note.to_owned());
    }

    /// Adds the rows of `other` to this report, summing counts of equal rows.
    pub fn merge(&mut self, other: Report) {
        for incoming in other.rows {
            let row = self.row(
                &incoming.implementation,
                &incoming.operation,
                &incoming.parameter_set,
            );
            // Results files come from other programs and are untrusted: the
            // counts saturate instead of overflowing (overflow checks are on
            // in every profile of this package, so `+` would panic).
            row.agreed = row.agreed.saturating_add(incoming.agreed);
            row.documented = row.documented.saturating_add(incoming.documented);
            row.disagreed = row.disagreed.saturating_add(incoming.disagreed);
            if incoming.unsupported.is_some() {
                row.unsupported = incoming.unsupported;
            }
            if incoming.note.is_some() {
                row.note = incoming.note;
            }
            for failure in incoming.failures {
                if row.failures.len() < KEPT_FAILURES {
                    row.failures.push(failure);
                }
            }
        }
    }

    /// The row for a key, if any case was recorded for it.
    #[must_use]
    pub fn get(&self, implementation: &str, operation: &str, parameter_set: &str) -> Option<&Row> {
        self.rows.iter().find(|row| {
            row.implementation == implementation
                && row.operation == operation
                && row.parameter_set == parameter_set
        })
    }

    /// Total number of unexplained disagreements.
    #[must_use]
    pub fn disagreements(&self) -> u64 {
        self.rows
            .iter()
            .fold(0, |total: u64, row| total.saturating_add(row.disagreed))
    }

    /// Total number of agreeing cases.
    #[must_use]
    pub fn agreements(&self) -> u64 {
        self.rows
            .iter()
            .fold(0, |total: u64, row| total.saturating_add(row.agreed))
    }

    /// Serializes the report as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// If serialization fails (it does not for this type).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Parses a results file written by any of the three harnesses.
    ///
    /// # Errors
    ///
    /// If `text` is not JSON of the expected shape or has another format tag.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let mut report: Report =
            serde_json::from_str(text).map_err(|error| format!("not a results file: {error}"))?;
        if report.format != RESULTS_FORMAT {
            return Err(format!(
                "results file has format {:?}, expected {RESULTS_FORMAT:?}",
                report.format
            ));
        }
        report.index = report
            .rows
            .iter()
            .enumerate()
            .map(|(position, row)| {
                (
                    (
                        row.implementation.clone(),
                        row.operation.clone(),
                        row.parameter_set.clone(),
                    ),
                    position,
                )
            })
            .collect();
        if report.index.len() != report.rows.len() {
            return Err("results file repeats a row".to_owned());
        }
        Ok(report)
    }

    /// The compact matrix: one table per algorithm family, rows
    /// (implementation, operation), columns parameter sets. Cells:
    /// `ok N` (agreed on N cases), `ok N +D doc` (D documented differences),
    /// `n/s` (not supported), `DISAGREED k/N`, `-` (not run).
    #[must_use]
    pub fn render_matrix(&self) -> String {
        let mut out = String::new();
        for family in ["ML-KEM", "ML-DSA", "SLH-DSA"] {
            let rows: Vec<&Row> = self
                .rows
                .iter()
                .filter(|row| row.parameter_set.starts_with(family))
                .collect();
            if rows.is_empty() {
                continue;
            }
            let mut columns: Vec<&str> =
                rows.iter().map(|row| row.parameter_set.as_str()).collect();
            columns.sort_unstable_by_key(|name| parameter_set_order(name));
            columns.dedup();
            // Operations in the order they were first recorded; within an
            // operation, implementations in the order they were first seen.
            let mut operations: Vec<&str> = Vec::new();
            let mut implementations: Vec<&str> = Vec::new();
            for row in &self.rows {
                if !implementations.contains(&row.implementation.as_str()) {
                    implementations.push(&row.implementation);
                }
            }
            for row in &rows {
                if !operations.contains(&row.operation.as_str()) {
                    operations.push(&row.operation);
                }
            }
            let mut lines: Vec<(String, String, Vec<String>)> = Vec::new();
            for operation in &operations {
                for implementation in &implementations {
                    let mut cells = vec!["-".to_owned(); columns.len()];
                    let mut any = false;
                    for row in rows.iter().filter(|r| {
                        r.operation == *operation && r.implementation == *implementation
                    }) {
                        let column = columns
                            .iter()
                            .position(|name| *name == row.parameter_set)
                            .unwrap_or(0);
                        cells[column] = cell(row);
                        any = true;
                    }
                    if any {
                        lines.push(((*operation).to_owned(), (*implementation).to_owned(), cells));
                    }
                }
            }
            let width_name = lines
                .iter()
                .map(|l| 2 + l.1.chars().count())
                .max()
                .unwrap_or(0)
                .max(family.len() + 35);
            let width_cell = lines
                .iter()
                .flat_map(|l| l.2.iter().map(|c| c.chars().count()))
                .chain(columns.iter().map(|c| column_label(c).len()))
                .max()
                .unwrap_or(0);
            let _ = write!(
                out,
                "{:width_name$}",
                format!("{family} (operation / other implementation)")
            );
            for column in &columns {
                let _ = write!(out, "  {:width_cell$}", column_label(column));
            }
            out.push('\n');
            let mut previous = String::new();
            for (operation, implementation, cells) in &lines {
                if *operation != previous {
                    let _ = writeln!(out, "{operation}");
                    previous.clone_from(operation);
                }
                let width = width_name - 2;
                let _ = write!(out, "  {implementation:width$}");
                for cell in cells {
                    let _ = write!(out, "  {cell:width_cell$}");
                }
                out.push('\n');
            }
            out.push('\n');
        }

        let mut digests: Vec<String> = Vec::new();
        for row in self
            .rows
            .iter()
            .filter(|r| r.operation.starts_with("accumulated") && r.agreed > 0)
        {
            let Some(digest) = row.note.as_deref().and_then(|n| n.strip_prefix("digest ")) else {
                continue;
            };
            let key = format!("  {} / {}: {digest}", row.parameter_set, row.operation);
            if !digests.iter().any(|line| line.starts_with(&key)) {
                let producers: Vec<&str> = self
                    .rows
                    .iter()
                    .filter(|r| {
                        r.operation == row.operation
                            && r.parameter_set == row.parameter_set
                            && r.agreed > 0
                            && r.disagreed == 0
                    })
                    .map(|r| r.implementation.as_str())
                    .collect();
                digests.push(format!(
                    "{key}\n      reproduced by: {}",
                    producers.join(", ")
                ));
            }
        }
        if !digests.is_empty() {
            digests.sort();
            out.push_str("Accumulated digests (equal to the values pinned in crates/mlkem/tests/accumulated.rs):\n");
            for line in digests {
                out.push_str(&line);
                out.push('\n');
            }
            out.push('\n');
        }

        let mut unsupported: Vec<String> = self
            .rows
            .iter()
            .filter_map(|row| {
                row.unsupported.as_ref().map(|reason| {
                    format!(
                        "  n/s  {} / {}: {reason}",
                        row.implementation, row.operation
                    )
                })
            })
            .collect();
        unsupported.sort();
        unsupported.dedup();
        if !unsupported.is_empty() {
            out.push_str("Not supported by the other implementation:\n");
            for line in unsupported {
                out.push_str(&line);
                out.push('\n');
            }
            out.push('\n');
        }

        let mut notes: Vec<String> = self
            .rows
            .iter()
            .filter(|row| row.unsupported.is_none() && !row.operation.starts_with("accumulated"))
            .filter_map(|row| {
                row.note
                    .as_ref()
                    .map(|note| format!("  {} / {}: {note}", row.implementation, row.operation))
            })
            .collect();
        notes.sort();
        notes.dedup();
        if !notes.is_empty() {
            out.push_str("Notes:\n");
            for line in notes {
                out.push_str(&line);
                out.push('\n');
            }
            out.push('\n');
        }

        let failing: Vec<&Row> = self.rows.iter().filter(|row| row.disagreed > 0).collect();
        if failing.is_empty() {
            let _ = writeln!(
                out,
                "No disagreements ({} agreeing cases in {} rows).",
                self.agreements(),
                self.rows.len()
            );
        } else {
            let _ = writeln!(out, "DISAGREEMENTS ({} cases):", self.disagreements());
            for row in failing {
                let _ = writeln!(
                    out,
                    "  {} / {} / {}: {} of {}",
                    row.implementation,
                    row.operation,
                    row.parameter_set,
                    row.disagreed,
                    total(row)
                );
                for failure in &row.failures {
                    let _ = writeln!(out, "    {failure}");
                }
            }
        }
        out
    }
}

/// All cases of a row. Saturates: a results file may carry any count.
fn total(row: &Row) -> u64 {
    row.agreed
        .saturating_add(row.documented)
        .saturating_add(row.disagreed)
}

fn cell(row: &Row) -> String {
    if row.disagreed > 0 {
        format!("DISAGREED {}/{}", row.disagreed, total(row))
    } else if row.agreed == 0 && row.documented == 0 && row.unsupported.is_some() {
        "n/s".to_owned()
    } else if row.documented > 0 {
        format!("ok {} +{} doc", row.agreed, row.documented)
    } else {
        format!("ok {}", row.agreed)
    }
}

fn parameter_set_order(name: &str) -> (u8, String) {
    let rank = match name {
        "ML-KEM-512" | "ML-DSA-44" | "SLH-DSA-SHAKE-128s" => 0,
        "ML-KEM-768" | "ML-DSA-65" | "SLH-DSA-SHAKE-128f" => 1,
        "ML-KEM-1024" | "ML-DSA-87" | "SLH-DSA-SHAKE-192s" => 2,
        "SLH-DSA-SHAKE-192f" => 3,
        "SLH-DSA-SHAKE-256s" => 4,
        "SLH-DSA-SHAKE-256f" => 5,
        _ => 6,
    };
    (rank, name.to_owned())
}

/// The column heading: the parameter-set name, without the `SLH-DSA-`
/// prefix that the table heading already carries (six columns of
/// `SLH-DSA-SHAKE-128s` would make the table too wide to read).
fn column_label(name: &str) -> &str {
    name.strip_prefix("SLH-DSA-").unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_merge_and_render() {
        let mut a = Report::new();
        a.check("x", "op", "ML-KEM-512", true, String::new);
        a.check("x", "op", "ML-KEM-512", false, || "case 3".to_owned());
        a.unsupported("y", "op", "ML-KEM-768", "cannot");
        let mut b = Report::new();
        b.check("x", "op", "ML-KEM-512", true, String::new);
        b.documented("x", "op", "ML-KEM-512", "documented");
        a.merge(b);
        let row = a.get("x", "op", "ML-KEM-512").expect("row");
        assert_eq!((row.agreed, row.documented, row.disagreed), (2, 1, 1));
        assert_eq!(a.disagreements(), 1);
        let text = a.render_matrix();
        assert!(text.contains("DISAGREED 1/4"), "{text}");
        assert!(text.contains("n/s"), "{text}");
        assert!(text.contains("case 3"), "{text}");
        let round = Report::from_json(&a.to_json().expect("json")).expect("parse");
        assert_eq!(round.rows, a.rows);
    }
}
