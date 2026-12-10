//! What `scan code` walks, and what it leaves out (decision record 0020,
//! "What is walked").
//!
//! - Every file is opened without following a symbolic link and without
//!   blocking, and must be a regular file once open: a link, a FIFO or a
//!   device put in place of a file between listing and opening is refused.
//!   Symbolic links met in a listing are not followed either. The root itself
//!   may be a link (it was named on the command line).
//! - A directory is left out by its name only where something explains it:
//!   version control (`.git`, `.hg`, `.svn`) anywhere; dependencies and build
//!   output only next to the manifest or lockfile that makes them
//!   (`node_modules` next to `package.json`, `target` next to `Cargo.toml`
//!   …, [`explained`]). Every directory left out is listed with its reason.
//!   `.gitignore` is not read.
//! - Out of scope, by type: lockfiles and every type the scan does not read.
//!   In scope but not read, listed by path: files over 1 MiB, binary files,
//!   files that are not UTF-8, minified source (`.min.` in the name, or a line
//!   over 4,096 bytes; never JSON), JSON that does not parse, source nested
//!   deeper than 128 brackets, links, special files and names that are not
//!   UTF-8. These make the scan incomplete.
//! - At most `max_entries` directory entries are visited and `max_bytes`
//!   bytes read, counting every entry and every byte; beyond them the scan
//!   stops. Every list in the report is bounded.
//! - Nothing found is executed, imported or loaded; no network is used.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use super::finding::Finding;
use super::lex::Lang;
use super::rules::{self, LineFormat};
use super::suppress::{self, Suppressions};

/// The largest file read.
pub(crate) const MAX_FILE_BYTES: u64 = 1 << 20;
/// A longer line marks a source file as minified or generated.
const MAX_LINE_BYTES: usize = 4096;
/// Bytes inspected for a NUL byte.
const BINARY_PROBE: usize = 8192;
/// Paths kept in each list of the report; the rest are counted.
pub(crate) const LIST_LIMIT: usize = 1000;

/// Lockfiles: they name libraries, never how they are used.
const LOCKFILES: [&str; 14] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "Cargo.lock",
    "go.sum",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "composer.lock",
    "Gemfile.lock",
    "flake.lock",
];

const JS_MANIFESTS: [&str; 7] = [
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];
const PYTHON_MANIFESTS: [&str; 3] = ["pyproject.toml", "setup.py", "setup.cfg"];
const RUST_MANIFESTS: [&str; 2] = ["Cargo.toml", "Cargo.lock"];
const VENDOR_MANIFESTS: [&str; 6] = [
    "go.mod",
    "go.sum",
    "composer.json",
    "composer.lock",
    "Gemfile",
    "Gemfile.lock",
];

/// Why a directory named `name` in a directory holding `siblings` is left
/// out, or `None` if it is walked. A name alone is not enough: `build/` in
/// `src/auth/` is walked, `build/` next to `package.json` is not.
fn explained(name: &str, siblings: &[String], path: &Path) -> Option<String> {
    let has = |names: &[&str]| -> Option<String> {
        names
            .iter()
            .find(|n| siblings.iter().any(|s| s == *n))
            .map(|n| format!("next to {n}"))
    };
    let why = match name {
        ".git" | ".hg" | ".svn" => Some("version control".to_owned()),
        "node_modules" | "jspm_packages" | ".next" | ".nuxt" | "coverage" => has(&JS_MANIFESTS),
        "bower_components" => has(&["bower.json"]),
        "dist" | "build" => has(&JS_MANIFESTS).or_else(|| has(&PYTHON_MANIFESTS)),
        "target" => has(&RUST_MANIFESTS),
        "vendor" => has(&VENDOR_MANIFESTS),
        ".tox" => has(&["tox.ini"]),
        ".venv" | "venv" => fs::symlink_metadata(path.join("pyvenv.cfg"))
            .is_ok_and(|m| m.is_file())
            .then(|| "a Python virtual environment (pyvenv.cfg)".to_owned()),
        _ => None,
    }?;
    Some(format!("{name}: {why}"))
}

/// The bounds of one scan.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) max_entries: usize,
    pub(crate) max_bytes: u64,
}

/// How a file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileType {
    Source(Lang),
    Json,
    Lines(LineFormat),
    Lockfile,
    /// Documentation, images, anything else: not read.
    Other,
}

fn file_type(name: &str) -> FileType {
    if LOCKFILES.contains(&name) {
        return FileType::Lockfile;
    }
    if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
        return FileType::Lines(LineFormat::KeyValue);
    }
    let extension = name.rsplit_once('.').map_or("", |(_, e)| e);
    match extension {
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" => {
            FileType::Source(Lang::JavaScript)
        }
        "rs" => FileType::Source(Lang::Rust),
        "py" => FileType::Source(Lang::Python),
        "go" => FileType::Source(Lang::Go),
        "json" | "jwk" | "jwks" => FileType::Json,
        "yml" | "yaml" => FileType::Lines(LineFormat::Yaml),
        "toml" => FileType::Lines(LineFormat::Toml),
        "properties" | "ini" | "cfg" | "conf" => FileType::Lines(LineFormat::KeyValue),
        _ => FileType::Other,
    }
}

/// A list of paths that keeps at most [`LIST_LIMIT`] and counts the rest.
#[derive(Debug, Default, Clone)]
pub(crate) struct Paths {
    pub(crate) items: Vec<String>,
    pub(crate) total: usize,
}

impl Paths {
    pub(crate) fn push(&mut self, item: String) {
        self.total += 1;
        if self.items.len() < LIST_LIMIT {
            self.items.push(item);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.total == 0
    }
}

/// What the walk counted.
#[derive(Debug, Default)]
pub(crate) struct Counts {
    /// Files read and scanned.
    pub(crate) scanned: usize,
    /// Bytes read, of every file opened.
    pub(crate) bytes: u64,
    /// Directory entries visited.
    pub(crate) entries: usize,
    /// Files out of scope, by reason (`other-type`, `lockfile`).
    pub(crate) out_of_scope: BTreeMap<&'static str, usize>,
    /// Files in scope that were not read, by reason, with their paths.
    pub(crate) not_read: BTreeMap<&'static str, Paths>,
    /// Directories left out, as `path: why`.
    pub(crate) skipped_directories: Paths,
    /// Files and directories that could not be read, with the error.
    pub(crate) unreadable: Paths,
}

impl Counts {
    fn out_of_scope(&mut self, reason: &'static str) {
        *self.out_of_scope.entry(reason).or_insert(0) += 1;
    }

    fn not_read(&mut self, reason: &'static str, path: &str) {
        self.not_read
            .entry(reason)
            .or_default()
            .push(path.to_owned());
    }
}

/// The result of a walk.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    pub(crate) findings: Vec<Finding>,
    pub(crate) counts: Counts,
    /// Paths the suppression file excluded that exist.
    pub(crate) excluded: Paths,
    /// Why the scan stopped early, if it did: a bound was reached.
    pub(crate) stopped: Option<String>,
    /// Things a reader should know about what was read (duplicate members).
    pub(crate) notes: Paths,
}

impl Walk {
    /// Whether something stopped the scan from reading what it set out to:
    /// a bound, or a file or directory that could not be read.
    pub(crate) fn could_not_read(&self) -> bool {
        self.stopped.is_some() || !self.counts.unreadable.is_empty()
    }

    /// Whether every file in scope was read: nothing excluded, nothing
    /// skipped for its size or shape, nothing unreadable, no bound reached.
    pub(crate) fn complete(&self) -> bool {
        !self.could_not_read()
            && self.excluded.is_empty()
            && self.counts.not_read.values().all(Paths::is_empty)
    }
}

/// The path of `path` below `root`, with `/`; `None` if a part is not UTF-8.
fn relative(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut parts = Vec::new();
    for component in rel.components() {
        parts.push(component.as_os_str().to_str()?.to_owned());
    }
    if parts.is_empty() {
        return path.file_name()?.to_str().map(str::to_owned);
    }
    Some(parts.join("/"))
}

/// Opens a file the scanned tree names without following a symbolic link
/// and without blocking (a FIFO, a device), and checks that what was opened
/// is a regular file. `ErrorKind::InvalidInput` means "not a regular file".
pub(crate) fn open_no_follow(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open a symbolic link or junction
        // itself, never what it points to.
        options.custom_flags(0x0020_0000);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        // O_NOFOLLOW on a link: ELOOP.
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a symbolic link",
            ));
        }
        Err(e) => return Err(e),
    };
    let metadata = file.metadata()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Reads and scans one file.
fn scan_file(path: &Path, rel: &str, name: &str, walk: &mut Walk, limits: Limits) {
    let kind = file_type(name);
    match kind {
        FileType::Other => {
            walk.counts.out_of_scope("other-type");
            return;
        }
        FileType::Lockfile => {
            walk.counts.out_of_scope("lockfile");
            return;
        }
        _ => {}
    }
    if kind != FileType::Json && name.contains(".min.") {
        walk.counts.not_read("minified", rel);
        return;
    }
    let mut data = Vec::new();
    let read = open_no_follow(path).and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut data));
    walk.counts.bytes += data.len() as u64;
    match read {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
            walk.counts.not_read("not-a-regular-file", rel);
            return;
        }
        Err(e) => {
            walk.counts.unreadable.push(format!("{rel}: {e}"));
            return;
        }
    }
    if walk.counts.bytes > limits.max_bytes {
        walk.stopped.get_or_insert_with(|| {
            format!(
                "the scan stopped after reading {} bytes (--max-bytes)",
                walk.counts.bytes
            )
        });
        return;
    }
    if data.len() as u64 > MAX_FILE_BYTES {
        walk.counts.not_read("larger-than-1-mib", rel);
        return;
    }
    if data[..data.len().min(BINARY_PROBE)].contains(&0) {
        walk.counts.not_read("binary", rel);
        return;
    }
    let Ok(text) = String::from_utf8(data) else {
        walk.counts.not_read("not-utf-8", rel);
        return;
    };
    if kind != FileType::Json && text.lines().any(|l| l.len() > MAX_LINE_BYTES) {
        walk.counts.not_read("minified", rel);
        return;
    }
    match kind {
        FileType::Source(lang) => match rules::source(&text, lang, rel) {
            Ok(found) => walk.findings.extend(found),
            Err(_) => {
                walk.counts.not_read("nested-too-deep", rel);
                return;
            }
        },
        FileType::Lines(format) => walk.findings.extend(rules::lines(&text, format, rel)),
        FileType::Json => match rules::json(text.as_bytes(), rel) {
            Ok((found, notes)) => {
                walk.findings.extend(found);
                for note in notes {
                    walk.notes.push(note);
                }
            }
            Err(_) => {
                walk.counts.not_read("invalid-json", rel);
                return;
            }
        },
        FileType::Other | FileType::Lockfile => {}
    }
    walk.counts.scanned += 1;
}

fn budget(walk: &mut Walk, limits: Limits) -> bool {
    walk.counts.entries += 1;
    if walk.counts.entries > limits.max_entries {
        walk.stopped.get_or_insert_with(|| {
            format!(
                "the scan stopped after {} directory entries (--max-files)",
                limits.max_entries
            )
        });
        return false;
    }
    true
}

/// Walks `root` (a directory or one file).
pub(crate) fn walk(root: &Path, suppressions: &Suppressions, limits: Limits) -> Walk {
    let mut walk = Walk::default();
    let suppression_file = root.join(suppress::FILE_NAME);
    let metadata = match fs::metadata(root) {
        Ok(m) => m,
        Err(error) => {
            walk.counts
                .unreadable
                .push(format!("{}: {error}", root.display()));
            return walk;
        }
    };
    if metadata.is_file() {
        let Some(name) = root.file_name().and_then(|n| n.to_str()) else {
            walk.counts
                .not_read("name-not-utf-8", &root.to_string_lossy());
            return walk;
        };
        let name = name.to_owned();
        if budget(&mut walk, limits) {
            scan_file(root, &name, &name, &mut walk, limits);
        }
        return walk;
    }
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rel_dir = relative(root, &dir).unwrap_or_else(|| dir.to_string_lossy().into_owned());
        let listing = match fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(error) => {
                walk.counts.unreadable.push(format!("{rel_dir}: {error}"));
                continue;
            }
        };
        // Collect at most what the budget allows, then sort.
        let mut entries = Vec::new();
        for entry in listing {
            if !budget(&mut walk, limits) {
                return walk;
            }
            match entry {
                Ok(entry) => entries.push(entry),
                Err(error) => walk.counts.unreadable.push(format!("{rel_dir}: {error}")),
            }
        }
        entries.sort_by_key(fs::DirEntry::file_name);
        let siblings: Vec<String> = entries
            .iter()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .collect();
        let mut subdirectories = Vec::new();
        for entry in entries {
            let path = entry.path();
            let Some(rel) = relative(root, &path) else {
                walk.counts
                    .not_read("name-not-utf-8", &path.to_string_lossy());
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(file_type) = entry.file_type() else {
                walk.counts
                    .unreadable
                    .push(format!("{rel}: unknown file type"));
                continue;
            };
            if file_type.is_symlink() {
                walk.counts.not_read("symbolic-link", &rel);
                continue;
            }
            if file_type.is_dir() {
                if suppressions.excludes(&rel, true) {
                    walk.excluded.push(format!("{rel}/"));
                } else if let Some(why) = explained(&name, &siblings, &path) {
                    let parent = rel.rsplit_once('/').map_or("", |(p, _)| p);
                    let shown = if parent.is_empty() {
                        why
                    } else {
                        format!("{parent}/{why}")
                    };
                    walk.counts.skipped_directories.push(shown);
                } else {
                    subdirectories.push(path);
                }
                continue;
            }
            if !file_type.is_file() {
                walk.counts.not_read("not-a-regular-file", &rel);
                continue;
            }
            if path == suppression_file {
                continue;
            }
            if suppressions.excludes(&rel, false) {
                walk.excluded.push(rel);
                continue;
            }
            scan_file(&path, &rel, &name, &mut walk, limits);
            if walk.stopped.is_some() {
                return walk;
            }
        }
        // Depth first, in name order.
        stack.extend(subdirectories.into_iter().rev());
    }
    walk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_types() {
        assert_eq!(file_type("a.ts"), FileType::Source(Lang::JavaScript));
        assert_eq!(
            file_type(".env.production"),
            FileType::Lines(LineFormat::KeyValue)
        );
        assert_eq!(file_type("prod.env"), FileType::Lines(LineFormat::KeyValue));
        assert_eq!(file_type("package-lock.json"), FileType::Lockfile);
        assert_eq!(file_type("jwks.json"), FileType::Json);
        assert_eq!(file_type("README.md"), FileType::Other);
        assert_eq!(file_type("Makefile"), FileType::Other);
    }

    #[test]
    fn directories_are_left_out_only_where_something_explains_them() {
        let here = Path::new(".");
        let js = vec!["package.json".to_owned(), "src".to_owned()];
        let none = vec!["jwt.js".to_owned()];
        assert!(explained("node_modules", &js, here).is_some());
        assert!(explained("build", &js, here).is_some());
        assert!(explained("build", &none, here).is_none());
        assert!(explained("vendor", &js, here).is_none());
        assert!(explained("vendor", &["go.mod".to_owned()], here).is_some());
        assert!(explained("target", &["Cargo.toml".to_owned()], here).is_some());
        assert!(explained(".git", &none, here).is_some());
        assert!(explained("third_party", &js, here).is_none());
        assert!(explained("__pycache__", &js, here).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn opening_refuses_links_and_special_files() {
        let dir = std::env::temp_dir().join(format!("lg-open-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("real.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(dir.join("real.json"), dir.join("link.json")).unwrap();
        assert!(open_no_follow(&dir.join("real.json")).is_ok());
        let error = open_no_follow(&dir.join("link.json")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        // A FIFO is refused at once instead of blocking the scan.
        let fifo = dir.join("pipe.json");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if made {
            let started = std::time::Instant::now();
            let error = open_no_follow(&fifo).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
