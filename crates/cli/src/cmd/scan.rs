//! `latticegate scan code` and `latticegate scan tls` (decision record 0020).

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use latticegate_policy::{CivilDate, Profile};
use serde_json::{Value, json};

use crate::cli::{ScanCodeArgs, ScanCommonArgs, ScanTlsArgs};
use crate::cmd::profile;
use crate::error::{CliError, Exit};
use crate::files::{self, Location, Mode, Target, WriteOptions};
use crate::output::Report;
use crate::scan::finding::Finding;
use crate::scan::judge::Judgement;
use crate::scan::suppress::{self, Origin, Suppressions};
use crate::scan::text::clean;
use crate::scan::walk::{self, Limits, Paths};
use crate::scan::{CODE_NOTE, cbom};
use crate::time::parse_date;

/// The profile, the date and the CBOM destination, checked before anything
/// is scanned, so that a refusal (an existing file) costs nothing.
pub(crate) struct Common {
    pub(crate) profile: Profile,
    pub(crate) date: CivilDate,
    pub(crate) cbom: Option<Location>,
    force: bool,
}

/// The canonical directory a path lies in, or the path itself for a
/// directory.
fn canonical_directory(path: &Path) -> Option<PathBuf> {
    let directory = if path.is_dir() {
        path.to_path_buf()
    } else {
        match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        }
    };
    std::fs::canonicalize(directory).ok()
}

/// `path` made absolute and with `.` and `..` removed, without resolving a
/// link: where the path says it is.
fn lexical(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    Some(out)
}

/// Whether `destination` lies in the tree of `root`, as written or once
/// links are resolved: a directory of the tree may be a link that sends the
/// file elsewhere, and a link outside the tree may lead into it.
fn inside_tree(destination: &Path, root: &Path) -> bool {
    let as_written = match (lexical(destination), lexical(root)) {
        (Some(destination), Some(root)) => destination.starts_with(root),
        _ => false,
    };
    let resolved = match (canonical_directory(destination), canonical_directory(root)) {
        (Some(destination), Some(root)) => destination.starts_with(root),
        _ => false,
    };
    as_written || resolved
}

/// `scanned`: the root of `scan code`, whose tree must not receive the CBOM
/// unless `--force` (a directory of the tree may be a link planted to send
/// the file elsewhere).
pub(super) fn common(
    args: &ScanCommonArgs,
    json_mode: bool,
    scanned: Option<&Path>,
) -> Result<Common, CliError> {
    let profile = profile(args.profile.as_deref().unwrap_or("pq-web"))?;
    let date = parse_date(args.date.as_deref())?;
    let cbom = args.cbom.as_ref().map(Location::parse);
    if let Some(location) = &cbom {
        files::refuse_json_stdout(json_mode, location, "CBOM", "--cbom FILE")?;
        if let (Location::Path(path), Some(root)) = (location, scanned) {
            if root.is_dir() && inside_tree(path, root) && !args.force {
                return Err(CliError::refused(
                    "cbom-inside-scanned-tree",
                    format!(
                        "refusing to write the CBOM to {} inside the scanned directory: a \
                         directory of the scanned tree may be a link that sends it elsewhere",
                        clean(&path.display().to_string())
                    ),
                )
                .hint(
                    "write it outside the scanned directory, or pass --force if you trust the tree",
                ));
            }
        }
        files::check_outputs(
            &[Target {
                what: "CBOM",
                location,
                mode: Mode::Public,
            }],
            WriteOptions {
                force: args.force,
                force_terminal: false,
            },
        )?;
    }
    Ok(Common {
        profile,
        date,
        cbom,
        force: args.force,
    })
}

impl Common {
    /// Writes the CBOM, if one was asked for; returns where, for the report.
    pub(crate) fn write_cbom(&self, document: Option<Value>) -> Result<Option<String>, CliError> {
        let (Some(location), Some(document)) = (&self.cbom, document) else {
            return Ok(None);
        };
        let mut text = serde_json::to_string_pretty(&document).map_err(|e| {
            CliError::system("internal", format!("the CBOM could not be serialised: {e}"))
                .hint("report this as a bug in latticegate")
        })?;
        text.push('\n');
        files::write_output(
            "CBOM",
            location,
            text.as_bytes(),
            Mode::Public,
            WriteOptions {
                force: self.force,
                force_terminal: false,
            },
        )?;
        Ok(Some(location.describe("standard output")))
    }

    /// The human report goes to standard error when the CBOM is on
    /// standard output.
    pub(crate) fn cbom_on_stdout(&self) -> bool {
        self.cbom == Some(Location::Std)
    }
}

fn suppression_error(name: &str, message: &str) -> CliError {
    CliError::input(
        "invalid-suppressions",
        format!("{}: {message}", clean(name)),
    )
    .hint(
        "replace it with a regular file of the scanned tree, or scan without it \
         (--no-suppression-file, or --suppressions FILE from outside the tree)",
    )
}

/// The suppression file: `--suppressions FILE` (the user's file, links
/// followed), or `.latticegate-scan.toml` of the scanned directory, which
/// must be a regular file of the tree: a link or a special file there is
/// refused without being opened through.
fn read_suppressions(root: &Path, args: &ScanCodeArgs) -> Result<Suppressions, CliError> {
    if args.no_suppression_file {
        return Ok(Suppressions::default());
    }
    if let Some(path) = &args.suppressions {
        let location = Location::parse(path);
        let bytes = files::read_public("suppression file", &location, files::MAX_SMALL_FILE)?;
        let name = location.describe("standard input");
        let text = String::from_utf8(bytes)
            .map_err(|_| suppression_error(&name, "the suppression file is not UTF-8 text"))?;
        let mut parsed = Suppressions::parse(&clean(&name), &text, Origin::CommandLine)?;
        if let Location::Path(path) = &location {
            parsed.inside_scanned_tree =
                match (canonical_directory(path), canonical_directory(root)) {
                    (Some(file), Some(root)) => root.is_dir() && file.starts_with(root),
                    _ => false,
                };
        }
        return Ok(parsed);
    }
    if !root.is_dir() {
        return Ok(Suppressions::default());
    }
    let path = root.join(suppress::FILE_NAME);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(Suppressions::default());
    }
    let name = path.display().to_string();
    let mut bytes = Vec::new();
    walk::open_no_follow(&path)
        .and_then(|f| f.take(files::MAX_SMALL_FILE + 1).read_to_end(&mut bytes))
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidInput {
                suppression_error(
                    &name,
                    "is not a regular file (a symbolic link or a special file); a suppression \
                     file in the scanned tree is refused unless it is a file of the tree",
                )
            } else {
                suppression_error(&name, &format!("could not be read: {}", e.kind()))
            }
        })?;
    if bytes.len() as u64 > files::MAX_SMALL_FILE {
        return Err(suppression_error(&name, "is larger than 1 MiB"));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| suppression_error(&name, "the suppression file is not UTF-8 text"))?;
    Suppressions::parse(&clean(&name), &text, Origin::ScannedTree)
}

fn finding_line(finding: &Finding) -> String {
    let mut how = finding.kind.name().to_owned();
    match finding.library {
        Some(library) => {
            let _ = write!(how, " ({library}, {})", clean(&finding.symbol));
        }
        None => {
            let _ = write!(how, " ({})", clean(&finding.symbol));
        }
    }
    format!(
        "{}:{}  {}  {how}, {} confidence, use: {}",
        clean(&finding.file),
        finding.line,
        finding.alg.name(),
        finding.confidence.name(),
        finding.usage.name()
    )
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn paths_json(paths: &Paths) -> Value {
    json!({"paths": paths.items, "total": paths.total})
}

/// Up to 20 paths of a list for people, cleaned, with how many more.
fn paths_text(paths: &Paths) -> String {
    let mut shown: Vec<String> = paths
        .items
        .iter()
        .take(20)
        .map(|p| clean(p).into_owned())
        .collect();
    if paths.total > shown.len() {
        shown.push(format!(
            "and {} more (--json lists up to 1000)",
            paths.total - shown.len()
        ));
    }
    shown.join(", ")
}

pub(crate) fn code(args: &ScanCodeArgs, json_mode: bool) -> Result<Report, CliError> {
    let root = Path::new(&args.path);
    let shown = root.display().to_string();
    if let Err(error) = std::fs::metadata(root) {
        let code = if error.kind() == std::io::ErrorKind::NotFound {
            "file-not-found"
        } else {
            "read-failed"
        };
        return Err(CliError::input(
            code,
            format!("could not scan {}: {}", clean(&shown), error.kind()),
        )
        .hint("check the path; scan a directory or a single file you can read"));
    }
    let common = common(&args.common, json_mode, Some(root))?;
    let suppressions = read_suppressions(root, args)?;
    let limits = Limits {
        max_entries: usize::try_from(args.max_files).unwrap_or(usize::MAX),
        max_bytes: args.max_bytes,
    };
    let mut walk = walk::walk(root, &suppressions, limits);
    walk.findings.sort_by_key(Finding::sort_key);
    let (reported, suppressed, stale) = suppressions.apply(std::mem::take(&mut walk.findings));
    let judged: Vec<(Finding, Judgement)> = reported
        .into_iter()
        .map(|f| {
            let j = f.judge(&common.profile, common.date);
            (f, j)
        })
        .collect();
    let suppressed: Vec<(Finding, Judgement, String)> = suppressed
        .into_iter()
        .map(|(f, reason)| {
            let j = f.judge(&common.profile, common.date);
            (f, j, reason)
        })
        .collect();
    let counts = &walk.counts;
    let complete = walk.complete();
    let not_read_total: usize = counts.not_read.values().map(|p| p.total).sum();

    // What `--strict` refuses: anything that changes what the scan saw.
    let mut strict_failures: Vec<String> = Vec::new();
    if !suppressed.is_empty() {
        strict_failures.push(format!(
            "{} suppressed",
            plural(suppressed.len(), "finding", "findings")
        ));
    }
    if !walk.excluded.is_empty() {
        strict_failures.push(format!(
            "{} excluded",
            plural(walk.excluded.total, "path", "paths")
        ));
    }
    if !stale.is_empty() {
        strict_failures.push(plural(
            stale.len(),
            "stale suppression",
            "stale suppressions",
        ));
    }
    if not_read_total > 0 {
        strict_failures.push(format!(
            "{} in scope not read",
            plural(not_read_total, "file", "files")
        ));
    }
    if walk.could_not_read() {
        strict_failures
            .push("files or directories could not be read, or a bound was reached".to_owned());
    }
    let exit = if !judged.is_empty() || (args.strict && !suppressed.is_empty()) {
        Exit::Negative
    } else if walk.could_not_read() || (args.strict && !strict_failures.is_empty()) {
        Exit::Input
    } else {
        Exit::Success
    };

    let source_name = suppressions.source.clone();
    let mut warnings = Vec::new();
    for entry in &stale {
        warnings.push(format!(
            "the suppression of {} in {}{} matched nothing; remove it from {}",
            clean(&entry.algorithm),
            clean(&entry.path),
            entry
                .line
                .map(|l| format!(" (line {l})"))
                .unwrap_or_default(),
            source_name.as_deref().unwrap_or(suppress::FILE_NAME)
        ));
    }
    if suppressions.origin == Origin::CommandLine && suppressions.inside_scanned_tree {
        warnings.push(format!(
            "the suppression file {} lies inside the scanned directory: a change to the tree \
             changes it; keep it outside to pin it",
            source_name.as_deref().unwrap_or_default()
        ));
    }
    if let Some(stopped) = &walk.stopped {
        warnings.push(format!(
            "{stopped}; the report covers only what was read: narrow the path or raise the bound"
        ));
    }
    for unreadable in &counts.unreadable.items {
        warnings.push(format!(
            "could not read {}; it was not scanned (check its permissions)",
            clean(unreadable)
        ));
    }
    for note in &walk.notes.items {
        warnings.push(clean(note).into_owned());
    }

    let profile_name = common.profile.name().to_owned();
    let date = common.date.to_string();
    let excluded_by = if walk.excluded.is_empty() {
        None
    } else {
        source_name.clone()
    };
    let document = if common.cbom.is_some() {
        let coverage = cbom::Coverage {
            complete,
            excluded: &walk.excluded,
            excluded_by: excluded_by.as_deref(),
            not_read: &counts.not_read,
            skipped_directories: &counts.skipped_directories,
            suppressed: suppressed.len(),
        };
        Some(cbom::document(
            "code",
            &profile_name,
            &date,
            CODE_NOTE,
            cbom::code_components(&judged, &suppressed),
            Some(&coverage),
        )?)
    } else {
        None
    };
    let cbom_written = common.write_cbom(document)?;

    // The report for people.
    let mut h = String::new();
    let _ = writeln!(
        h,
        "latticegate scan code {} (profile {profile_name}, {date})",
        clean(&shown)
    );
    if judged.is_empty() {
        let _ = writeln!(h, "\nNo classical algorithm found in what was read.");
    } else {
        let _ = writeln!(
            h,
            "\n{} (classical, quantum-vulnerable algorithms in use, or verification calls that \
             name none):",
            plural(judged.len(), "finding", "findings")
        );
        for (finding, judgement) in &judged {
            let _ = writeln!(h, "  {}", finding_line(finding));
            let _ = writeln!(h, "      {profile_name}: {}", judgement.describe());
        }
    }
    if !suppressed.is_empty() {
        let _ = writeln!(h, "\nSuppressed ({}), not counted:", suppressed.len());
        for (finding, _, reason) in &suppressed {
            let _ = writeln!(h, "  {}", finding_line(finding));
            let _ = writeln!(h, "      suppressed: {}", clean(reason));
        }
    }
    // Always said, so that a change to the suppression file cannot go
    // unnoticed.
    let origin = match suppressions.origin {
        Origin::None if args.no_suppression_file => {
            "none (--no-suppression-file: the scanned tree's file was not read)".to_owned()
        }
        Origin::None => "none".to_owned(),
        Origin::ScannedTree => format!(
            "{} (from the scanned tree: whoever changes the tree changes it)",
            source_name.as_deref().unwrap_or_default()
        ),
        Origin::CommandLine => format!(
            "{} (--suppressions)",
            source_name.as_deref().unwrap_or_default()
        ),
    };
    let _ = writeln!(
        h,
        "\nSuppression file: {origin}; {} suppressed, {} excluded.",
        plural(suppressed.len(), "finding", "findings"),
        plural(walk.excluded.total, "path", "paths")
    );
    if !walk.excluded.is_empty() {
        let _ = writeln!(h, "Excluded: {}.", paths_text(&walk.excluded));
    }
    let _ = writeln!(
        h,
        "Read {} ({} bytes, {} directory entries visited).",
        plural(counts.scanned, "file", "files"),
        counts.bytes,
        counts.entries
    );
    for (reason, paths) in &counts.not_read {
        let _ = writeln!(h, "Not read ({reason}): {}.", paths_text(paths));
    }
    if !counts.skipped_directories.is_empty() {
        let _ = writeln!(
            h,
            "Directories not entered: {}.",
            paths_text(&counts.skipped_directories)
        );
    }
    if !counts.out_of_scope.is_empty() {
        let parts: Vec<String> = counts
            .out_of_scope
            .iter()
            .map(|(reason, n)| format!("{n} {reason}"))
            .collect();
        let _ = writeln!(h, "Out of scope: {}.", parts.join(", "));
    }
    if !complete {
        let _ = writeln!(
            h,
            "INCOMPLETE: not every file in scope was read (listed above and in the warnings)."
        );
    }
    if args.strict && !strict_failures.is_empty() {
        let _ = writeln!(h, "--strict: {}.", strict_failures.join("; "));
    }
    if let Some(written) = &cbom_written {
        let _ = writeln!(
            h,
            "CBOM (CycloneDX {}) written to {}.",
            cbom::SPEC_VERSION,
            clean(written)
        );
    }
    let _ = writeln!(h, "\n{CODE_NOTE}");

    let not_read: serde_json::Map<String, Value> = counts
        .not_read
        .iter()
        .map(|(reason, paths)| ((*reason).to_owned(), paths_json(paths)))
        .collect();
    let json = json!({
        "root": shown,
        "profile": profile_name,
        "date": date,
        "findings": judged.iter().map(|(f, j)| f.to_json(j)).collect::<Vec<_>>(),
        "suppressed": suppressed.iter().map(|(f, j, reason)| {
            let mut value = f.to_json(j);
            value["reason"] = json!(reason);
            value
        }).collect::<Vec<_>>(),
        "stale_suppressions": stale.iter().map(|e| json!({
            "path": e.path, "algorithm": e.algorithm, "line": e.line, "reason": e.reason,
        })).collect::<Vec<_>>(),
        "suppression_file": {
            "path": source_name,
            "origin": suppressions.origin.name(),
            "inside_scanned_tree": suppressions.inside_scanned_tree,
            "ignored": args.no_suppression_file,
        },
        "excluded": {"by": excluded_by, "paths": walk.excluded.items, "total": walk.excluded.total},
        "files": {
            "scanned": counts.scanned,
            "bytes": counts.bytes,
            "entries": counts.entries,
            "out_of_scope": counts.out_of_scope,
            "not_read": not_read,
            "skipped_directories": paths_json(&counts.skipped_directories),
            "unreadable": paths_json(&counts.unreadable),
        },
        "notes": walk.notes.items,
        "complete": complete,
        "strict": args.strict,
        "strict_failures": strict_failures,
        "cbom": cbom_written,
        "note": CODE_NOTE,
    });
    let mut report = Report::new(h, json).exit(exit).warnings(warnings);
    report.human_to_stderr = common.cbom_on_stdout();
    Ok(report)
}

#[cfg(feature = "scan-tls")]
pub(crate) fn tls(args: &ScanTlsArgs, json_mode: bool) -> Result<Report, CliError> {
    let common = common(&args.common, json_mode, None)?;
    crate::scan::tls::run(args, &common)
}

#[cfg(not(feature = "scan-tls"))]
pub(crate) fn tls(args: &ScanTlsArgs, json_mode: bool) -> Result<Report, CliError> {
    let _ = (args, json_mode);
    Err(CliError::new(
        Exit::Usage,
        "feature-not-enabled",
        "`scan tls` is not built into this latticegate tool",
    )
    .hint(
        "use a prebuilt binary (they are built with it), or rebuild with the `scan-tls` Cargo \
         feature: cargo install latticegate-cli --locked --features scan-tls",
    ))
}
