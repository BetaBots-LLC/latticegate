//! Reading inputs and writing outputs.
//!
//! Private keys, shared secrets and issued tokens are written with
//! [`write_outputs`] in [`Mode::Secret`]: to a temporary file created with
//! owner-only permissions (0600 on Unix) next to the destination, then moved
//! into place, so the secret never exists in a file anyone else can read,
//! and an existing file is never truncated or overwritten without `--force`.
//! The outputs of one command are written all or none, and two spellings of
//! one file are refused. Secret output to standard output is refused while
//! standard output is a terminal, unless the caller passed
//! `--force-terminal`.
//!
//! On Windows a new file inherits the permissions (the access control list)
//! of its folder: the tool sets no owner-only permissions there, and says
//! so ([`SECRET_FILE_NOTE`]). Everything else above holds on Windows too.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use latticegate::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::encoding::hex_encode;
use crate::error::CliError;

/// Largest key file accepted (keys are a few kilobytes; JWK Sets more).
pub(crate) const MAX_KEY_FILE: u64 = 1 << 20;
/// Largest claims, token or signature file accepted.
pub(crate) const MAX_SMALL_FILE: u64 = 1 << 20;

/// Where an input comes from or an output goes: a file or `-` (standard
/// input or output).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Location {
    Std,
    Path(PathBuf),
}

impl Location {
    pub(crate) fn parse(text: &OsString) -> Self {
        if text == "-" {
            Self::Std
        } else {
            Self::Path(PathBuf::from(text))
        }
    }

    /// For messages: the file name, or `<stdin>` / `<stdout>`.
    pub(crate) fn describe(&self, std_name: &str) -> String {
        match self {
            Self::Std => std_name.to_owned(),
            Self::Path(path) => path.display().to_string(),
        }
    }
}

impl From<&str> for Location {
    fn from(text: &str) -> Self {
        Self::parse(&OsString::from(text))
    }
}

/// `true` if standard output is a terminal. The environment variable
/// `LATTICEGATE_ASSUME_TTY=1` makes the tool treat it as one (tests use it;
/// it can only make the tool refuse more, never less).
pub(crate) fn stdout_is_terminal() -> bool {
    std::env::var_os("LATTICEGATE_ASSUME_TTY").is_some_and(|v| v == "1")
        || io::stdout().is_terminal()
}

pub(crate) fn stdin_is_terminal() -> bool {
    io::stdin().is_terminal()
}

fn read_error(what: &str, location: &Location, error: &io::Error) -> CliError {
    let name = location.describe("standard input");
    match error.kind() {
        io::ErrorKind::NotFound => {
            CliError::input("file-not-found", format!("{what}: {name} does not exist"))
                .hint("check the path; `ls` the directory, or create the file first")
        }
        io::ErrorKind::PermissionDenied => CliError::input(
            "permission-denied",
            format!("{what}: permission denied reading {name}"),
        ),
        _ => CliError::input(
            "read-failed",
            format!("{what}: could not read {name}: {error}"),
        ),
    }
}

fn refuse_terminal_stdin(what: &str) -> Result<(), CliError> {
    if stdin_is_terminal() {
        return Err(CliError::usage(format!(
            "{what}: no file given and standard input is a terminal"
        ))
        .hint("pass a file name, or pipe the data in (for example `cat file | latticegate ...`)"));
    }
    Ok(())
}

/// Reads a public input completely, up to `limit` bytes.
pub(crate) fn read_public(
    what: &str,
    location: &Location,
    limit: u64,
) -> Result<Vec<u8>, CliError> {
    let mut data = Vec::new();
    let result = match location {
        Location::Std => {
            refuse_terminal_stdin(what)?;
            io::stdin().lock().take(limit + 1).read_to_end(&mut data)
        }
        Location::Path(path) => {
            File::open(path).and_then(|f| f.take(limit + 1).read_to_end(&mut data))
        }
    };
    result.map_err(|e| read_error(what, location, &e))?;
    if data.len() as u64 > limit {
        return Err(CliError::input(
            "input-too-large",
            format!(
                "{what}: {} is larger than {limit} bytes",
                location.describe("standard input")
            ),
        ));
    }
    Ok(data)
}

/// Reads a secret input (a private key) into a buffer that is wiped when
/// dropped. The buffer is sized before reading so it is never reallocated
/// (a reallocation would leave an unwiped copy behind).
pub(crate) fn read_secret(what: &str, location: &Location) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let capacity = match location {
        Location::Std => 64 * 1024,
        Location::Path(path) => {
            let len = fs::metadata(path)
                .map_err(|e| read_error(what, location, &e))?
                .len();
            if len > MAX_KEY_FILE {
                return Err(CliError::input(
                    "input-too-large",
                    format!(
                        "{what}: {} is larger than {MAX_KEY_FILE} bytes; it is not a key file",
                        path.display()
                    ),
                ));
            }
            usize::try_from(len).unwrap_or(0).saturating_add(1)
        }
    };
    let mut data = Zeroizing::new(Vec::with_capacity(capacity));
    // A file was measured; standard input may hold a large JWK Set (public
    // keys), so it may grow the buffer up to the key-file limit.
    let limit = match location {
        Location::Std => MAX_KEY_FILE,
        Location::Path(_) => u64::try_from(capacity)
            .unwrap_or(MAX_KEY_FILE)
            .min(MAX_KEY_FILE),
    };
    let result = match location {
        Location::Std => {
            refuse_terminal_stdin(what)?;
            io::stdin().lock().take(limit).read_to_end(&mut data)
        }
        Location::Path(path) => File::open(path).and_then(|f| f.take(limit).read_to_end(&mut data)),
    };
    result.map_err(|e| read_error(what, location, &e))?;
    Ok(data)
}

/// Opens an input for streaming (the message to sign or verify).
pub(crate) fn open_stream(what: &str, location: &Location) -> Result<Box<dyn Read>, CliError> {
    match location {
        Location::Std => {
            refuse_terminal_stdin(what)?;
            Ok(Box::new(io::stdin()))
        }
        Location::Path(path) => File::open(path)
            .map(|f| Box::new(f) as Box<dyn Read>)
            .map_err(|e| read_error(what, location, &e)),
    }
}

/// A warning if a private key file can be read by other users (Unix).
pub(crate) fn shared_permissions_warning(location: &Location) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Location::Path(path) = location {
            let mode = fs::metadata(path).ok()?.permissions().mode();
            if mode & 0o077 != 0 {
                return Some(format!(
                    "private key file {} can be read by other users (mode {:03o}); restrict it with \
                     `chmod 600 {}`",
                    path.display(),
                    mode & 0o777,
                    path.display()
                ));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = location;
    None
}

/// How a file written in [`Mode::Secret`] is protected, as the summaries
/// of `keygen` and `jwt sign` state it.
pub(crate) const SECRET_FILE_NOTE: &str = if cfg!(unix) {
    "owner-only, mode 0600"
} else {
    "not owner-only: it inherits its folder's permissions"
};

/// How an output file is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Owner-only (0600 on Unix; on Windows the folder's permissions);
    /// refused on a terminal.
    Secret,
    /// Normal permissions (0644 before the umask).
    Public,
}

/// Options shared by every command that writes files.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WriteOptions {
    /// Replace an existing file.
    pub(crate) force: bool,
    /// Allow secret output on a terminal.
    pub(crate) force_terminal: bool,
}

/// Refuses `--out -` with `--json`: standard output carries the one JSON
/// report, which already holds the data as `member`.
pub(crate) fn refuse_json_stdout(
    json_mode: bool,
    location: &Location,
    what: &str,
    member: &str,
) -> Result<(), CliError> {
    if json_mode && *location == Location::Std {
        return Err(CliError::usage(format!(
            "--json prints its report on standard output, so the {what} cannot go there too"
        ))
        .hint(format!(
            "leave out --out (the JSON report carries the {what} as `{member}`), or write it to a \
             file with --out FILE"
        )));
    }
    Ok(())
}

/// One destination of a command's output, before the data exists.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Target<'a> {
    /// What is written, for messages (`private key`, `ciphertext`, ...).
    pub(crate) what: &'a str,
    pub(crate) location: &'a Location,
    pub(crate) mode: Mode,
}

/// What identifies the file a directory entry names, so that two
/// spellings of one file can be recognised after it exists and only files
/// this invocation wrote are removed again: the device and inode, without
/// following a symbolic link (Unix); the volume serial number and file
/// index (Windows, where a symbolic link is followed); `None` if it does
/// not exist, or on other systems. A file keeps its identity when it is
/// renamed or hard-linked.
fn entry_id(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        // The standard library keeps these two numbers unstable
        // (`windows_by_handle`); winapi-util reads them with
        // GetFileInformationByHandle. Opening also works on a directory.
        let handle = winapi_util::Handle::from_path_any(path).ok()?;
        let info = winapi_util::file::information(&handle).ok()?;
        Some((info.volume_serial_number(), info.file_index()))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// The directory (resolved) and the name a path's entry lives under.
fn entry_key(path: &Path) -> Option<(PathBuf, OsString)> {
    let name = path.file_name()?.to_owned();
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Some((fs::canonicalize(parent).ok()?, name))
}

/// `true` if two paths name the same directory entry, however they are
/// spelled (`c.jwk`, `./c.jwk`, `d/../c.jwk`, a symbolic link to the
/// directory), or the same existing file (a hard link, or another case on a
/// case-insensitive file system).
fn same_destination(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Some(x), Some(y)) = (entry_key(a), entry_key(b)) {
        if x == y {
            return true;
        }
    }
    matches!((entry_id(a), entry_id(b)), (Some(x), Some(y)) if x == y)
}

fn same_file_error(first: &Target<'_>, second: &Target<'_>, path: &Path) -> CliError {
    CliError::usage(format!(
        "the {} and the {} would both be written to {}",
        first.what,
        second.what,
        path.display()
    ))
    .hint("give each output its own file name")
}

fn exists_error(what: &str, path: &Path) -> CliError {
    CliError::refused(
        "file-exists",
        format!(
            "{} already exists; not overwriting it with the {what}",
            path.display()
        ),
    )
    .hint("choose another file name, or pass --force to replace it")
}

fn terminal_error(what: &str) -> CliError {
    CliError::refused(
        "secret-to-terminal",
        format!("refusing to print the {what} to a terminal"),
    )
    .hint(
        "write it to a file instead, pipe it to a program, or pass --force-terminal if you accept \
         that it may stay in your scrollback, screen recordings or logs",
    )
}

/// Refuses, before anything is computed or written, what writing these
/// outputs would refuse: two outputs to standard output, two outputs to the
/// same file, an existing file without `--force`, and a secret to a
/// terminal without `--force-terminal`.
pub(crate) fn check_outputs(targets: &[Target<'_>], options: WriteOptions) -> Result<(), CliError> {
    let to_stdout: Vec<&Target<'_>> = targets
        .iter()
        .filter(|t| *t.location == Location::Std)
        .collect();
    if let [first, second, ..] = to_stdout.as_slice() {
        return Err(CliError::usage(format!(
            "the {} and the {} cannot both go to standard output",
            first.what, second.what
        )));
    }
    for (index, target) in targets.iter().enumerate() {
        match target.location {
            Location::Std => {
                if target.mode == Mode::Secret && stdout_is_terminal() && !options.force_terminal {
                    return Err(terminal_error(target.what));
                }
            }
            Location::Path(path) => {
                for earlier in &targets[..index] {
                    if let Location::Path(other) = earlier.location {
                        if same_destination(other, path) {
                            return Err(same_file_error(earlier, target, path));
                        }
                    }
                }
                if !options.force && fs::symlink_metadata(path).is_ok() {
                    return Err(exists_error(target.what, path));
                }
            }
        }
    }
    Ok(())
}

/// Writes `data` to `location` (one output; see [`write_outputs`]).
pub(crate) fn write_output(
    what: &str,
    location: &Location,
    data: &[u8],
    mode: Mode,
    options: WriteOptions,
) -> Result<(), CliError> {
    write_outputs(
        &[(
            Target {
                what,
                location,
                mode,
            },
            data,
        )],
        options,
    )
}

/// A file written to its temporary name, not yet moved into place.
struct Staged<'a> {
    target: Target<'a>,
    path: &'a Path,
    temp: PathBuf,
    id: Option<(u64, u64)>,
}

/// Removes what this invocation created: temporary files, and destination
/// entries that still hold the file written here.
fn roll_back(staged: &[Staged<'_>], committed: &[&Staged<'_>]) {
    for s in staged {
        let _ = fs::remove_file(&s.temp);
    }
    for s in committed {
        if s.id.is_some() && entry_id(s.path) == s.id {
            let _ = fs::remove_file(s.path);
        }
    }
}

/// Writes every output of one command, or none of them.
///
/// Files are first written to temporary files (0600 for secrets) in their
/// destination directories, then moved into place, public outputs before
/// secret ones: an existing file is kept unless `force` is set (then it is
/// replaced atomically), and a secret is never in a file with wider
/// permissions. If any step fails, or is refused, the files this
/// invocation created are removed again, so a failed command leaves no
/// orphan private key or shared secret behind. Standard output is written
/// last.
pub(crate) fn write_outputs(
    outputs: &[(Target<'_>, &[u8])],
    options: WriteOptions,
) -> Result<(), CliError> {
    let targets: Vec<Target<'_>> = outputs.iter().map(|(t, _)| *t).collect();
    check_outputs(&targets, options)?;
    // Public files are moved into place first, so that a later failure
    // can only leave public data behind (and that is removed too).
    let mut order: Vec<&(Target<'_>, &[u8])> = outputs.iter().collect();
    order.sort_by_key(|(t, _)| t.mode == Mode::Secret);

    let mut staged: Vec<Staged<'_>> = Vec::new();
    for (target, data) in &order {
        if let Location::Path(path) = target.location {
            match stage(target, path, data) {
                Ok(s) => staged.push(s),
                Err(error) => {
                    roll_back(&staged, &[]);
                    return Err(error);
                }
            }
        }
    }
    let mut committed: Vec<&Staged<'_>> = Vec::new();
    for (index, s) in staged.iter().enumerate() {
        if let Err(error) = commit(s, &committed, options.force) {
            roll_back(&staged[index..], &committed);
            return Err(error);
        }
        committed.push(s);
    }
    for (target, data) in &order {
        if *target.location == Location::Std {
            let mut stdout = io::stdout().lock();
            if let Err(e) = stdout.write_all(data).and_then(|()| stdout.flush()) {
                roll_back(&[], &committed);
                return Err(CliError::system(
                    "write-failed",
                    format!(
                        "could not write the {} to standard output: {e}",
                        target.what
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn write_error(what: &str, path: &Path, e: &io::Error) -> CliError {
    let code = if e.kind() == io::ErrorKind::NotFound {
        "directory-not-found"
    } else {
        "write-failed"
    };
    let error = CliError::system(
        code,
        format!("could not write the {what} to {}: {e}", path.display()),
    );
    if code == "directory-not-found" {
        error.hint("create the directory first, or choose a file in an existing directory")
    } else {
        error
    }
}

/// Writes `data` to a new temporary file next to `path`.
fn stage<'a>(target: &Target<'a>, path: &'a Path, data: &[u8]) -> Result<Staged<'a>, CliError> {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| CliError::usage(format!("{} is not a file name", path.display())))?;
    let mut nonce = [0u8; 8];
    SystemRandom.fill(&mut nonce).map_err(|_| {
        CliError::system(
            "random-source",
            "the operating system's random source failed",
        )
    })?;
    let mut temp_name = OsString::from(".");
    temp_name.push(file_name);
    temp_name.push(".");
    temp_name.push(hex_encode(&nonce).as_str());
    temp_name.push(".tmp");
    let temp = directory.join(temp_name);

    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(if target.mode == Mode::Secret {
            0o600
        } else {
            0o644
        });
    }
    let mut file = open
        .open(&temp)
        .map_err(|e| write_error(target.what, path, &e))?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let _ = fs::remove_file(&temp);
        return Err(write_error(target.what, path, &e));
    }
    let id = entry_id(&temp);
    Ok(Staged {
        target: *target,
        path,
        temp,
        id,
    })
}

/// Moves a staged file into place.
fn commit(s: &Staged<'_>, committed: &[&Staged<'_>], force: bool) -> Result<(), CliError> {
    // Another spelling of a file written moments ago (for example another
    // case on a case-insensitive file system): replacing it would destroy
    // that output while reporting success.
    if let Some(id) = entry_id(s.path) {
        if let Some(earlier) = committed.iter().find(|c| c.id == Some(id)) {
            return Err(same_file_error(&earlier.target, &s.target, s.path));
        }
    }
    let what = s.target.what;
    if force {
        return fs::rename(&s.temp, s.path).map_err(|e| write_error(what, s.path, &e));
    }
    // A hard link fails if the destination appeared in the meantime, so a
    // file created by someone else is never replaced.
    match fs::hard_link(&s.temp, s.path) {
        Ok(()) => {
            let _ = fs::remove_file(&s.temp);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(exists_error(what, s.path)),
        // File systems without hard links: check, then rename. The check
        // and the rename are not atomic together.
        Err(_) => {
            if fs::symlink_metadata(s.path).is_ok() {
                return Err(exists_error(what, s.path));
            }
            fs::rename(&s.temp, s.path).map_err(|e| write_error(what, s.path, &e))
        }
    }
}
