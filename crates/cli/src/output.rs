//! Parsing the command line, running the command, and printing the result
//! as text or as one JSON object.

use std::ffi::OsString;
use std::io::{self, Write};

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use serde_json::{Map, Value, json};

use crate::cli::Cli;
use crate::cmd;
use crate::error::{CliError, Exit};

/// The version of the `--json` output format.
pub(crate) const JSON_SCHEMA: u64 = 1;

/// The result of a command.
#[derive(Debug)]
pub(crate) struct Report {
    pub(crate) exit: Exit,
    /// Text for people.
    pub(crate) human: String,
    /// Send `human` to standard error (because standard output carries
    /// data, such as a key written with `--out -`).
    pub(crate) human_to_stderr: bool,
    /// Members of the `--json` object.
    pub(crate) json: Map<String, Value>,
    /// Printed on standard error, and listed in `--json` output.
    pub(crate) warnings: Vec<String>,
}

impl Report {
    pub(crate) fn new(human: String, json: Value) -> Self {
        let json = match json {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        Self {
            exit: Exit::Success,
            human,
            human_to_stderr: false,
            json,
            warnings: Vec::new(),
        }
    }

    #[must_use]
    pub(crate) fn exit(mut self, exit: Exit) -> Self {
        self.exit = exit;
        self
    }

    #[must_use]
    pub(crate) fn warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings.extend(warnings);
        self
    }
}

fn write_stdout(text: &str) {
    let mut out = io::stdout().lock();
    // A closed pipe (`| head`) is not an error worth reporting.
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

fn write_stderr(text: &str) {
    let mut err = io::stderr().lock();
    let _ = err.write_all(text.as_bytes()).and_then(|()| err.flush());
}

/// A line of information on standard error (not a warning).
pub(crate) fn note(text: &str) {
    write_stderr(&ensure_newline(text.to_owned()));
}

fn ensure_newline(mut text: String) -> String {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

fn envelope(command: Option<&str>, exit: Exit) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("schema".into(), json!(JSON_SCHEMA));
    map.insert("command".into(), command.map_or(Value::Null, |c| json!(c)));
    map.insert("ok".into(), json!(exit == Exit::Success));
    map.insert("exit_code".into(), json!(exit.code()));
    map
}

fn print_error(json_mode: bool, command: Option<&str>, error: &CliError) {
    if json_mode {
        let mut map = envelope(command, error.exit);
        let mut body = Map::new();
        body.insert("code".into(), json!(error.code));
        body.insert("message".into(), json!(error.message));
        body.insert(
            "hint".into(),
            error.hint.as_ref().map_or(Value::Null, |h| json!(h)),
        );
        for (name, value) in &error.details {
            body.insert(name.clone(), value.clone());
        }
        map.insert("error".into(), Value::Object(body));
        write_stdout(&format!("{}\n", Value::Object(map)));
    } else {
        let mut text = format!("error: {}\n", error.message);
        if let Some(hint) = &error.hint {
            text.push_str(&format!("hint: {hint}\n"));
        }
        write_stderr(&text);
    }
}

/// The subcommands named on a command line that did not parse (for
/// example `["jwt", "verify"]`), found by walking the command tree.
fn subcommand_path(args: &[OsString]) -> Vec<String> {
    let mut command = Cli::command();
    let mut path = Vec::new();
    for arg in args.iter().skip(1) {
        let Some(arg) = arg.to_str() else { break };
        if arg.starts_with('-') {
            continue;
        }
        let Some(sub) = command.find_subcommand(arg).cloned() else {
            break;
        };
        path.push(sub.get_name().to_owned());
        command = sub;
    }
    path
}

/// The message and hint of a `--json` usage error: clap's whole message
/// (which names the missing or invalid argument), without its usage line.
fn usage_error_text(error: &clap::Error, rendered: &str, path: &[String]) -> (String, String) {
    let full = std::iter::once("latticegate")
        .chain(path.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    let hint = format!("run `{full} --help`");
    if error.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        let mut command = Cli::command();
        for name in path {
            if let Some(sub) = command.find_subcommand(name).cloned() {
                command = sub;
            }
        }
        let names = command
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .filter(|n| n != "help")
            .collect::<Vec<_>>();
        let message = if names.is_empty() {
            format!("`{full}` needs more arguments")
        } else {
            format!("`{full}` needs a subcommand: {}", names.join(", "))
        };
        return (message, hint);
    }
    let message = rendered
        .lines()
        .map(str::trim)
        .take_while(|line| !line.starts_with("Usage:"))
        .filter(|line| !line.is_empty() && !line.starts_with("For more information"))
        .map(|line| line.trim_start_matches("error: "))
        .collect::<Vec<_>>()
        .join(" ");
    let message = if message.is_empty() {
        "invalid command line".to_owned()
    } else {
        message
    };
    (message, hint)
}

/// Runs the tool with `args` (including the program name) and returns the
/// exit status.
pub(crate) fn run(args: &[OsString]) -> u8 {
    let json_mode = args.iter().skip(1).any(|a| a == "--json");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            if error.exit_code() == 0 {
                write_stdout(&error.render().to_string());
                return Exit::Success.code();
            }
            let rendered = error.render().to_string();
            if json_mode {
                let path = subcommand_path(args);
                let (message, hint) = usage_error_text(&error, &rendered, &path);
                let command = (!path.is_empty()).then(|| path.join(" "));
                print_error(
                    true,
                    command.as_deref(),
                    &CliError::usage(message).hint(hint),
                );
            } else {
                write_stderr(&rendered);
            }
            return Exit::Usage.code();
        }
    };
    let name = cmd::name(&cli.command);
    match cmd::run(cli.command, cli.json) {
        Ok(report) => {
            for warning in &report.warnings {
                write_stderr(&format!("warning: {warning}\n"));
            }
            if cli.json {
                let mut map = envelope(Some(name), report.exit);
                for (key, value) in report.json {
                    map.insert(key, value);
                }
                map.insert("warnings".into(), json!(report.warnings));
                write_stdout(&format!("{}\n", Value::Object(map)));
            } else if report.human_to_stderr {
                write_stderr(&ensure_newline(report.human));
            } else {
                write_stdout(&ensure_newline(report.human));
            }
            report.exit.code()
        }
        Err(error) => {
            print_error(cli.json, Some(name), &error);
            error.exit.code()
        }
    }
}
