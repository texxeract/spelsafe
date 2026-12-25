// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! `spelsafe-archive` — command-line front end over the [`spelsafe_archive`] library.
//!
//! Every subcommand is a thin call into [`Archive`]; this binary owns argument
//! parsing and text output only. See the library's crate docs for the
//! semantics (content-addressing, secret-mode hardening, restore-archives-
//! current-content-first) — this front end does not re-decide any of them.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use spelsafe_archive::Archive;
use spelsafe_write::{Mode, WriteOptions};

const USAGE: &str = "\
spelsafe-archive — durable pre-write archive, from the command line

USAGE:
    spelsafe-archive <COMMAND> [ARGS] (--app <NAME> | --root <DIR>) [OPTIONS]

COMMANDS:
    snapshot <PATH>                 Archive PATH's current content; PATH is left untouched.
    replace  <DEST> <CONTENT-FILE>  Archive DEST's current content, then atomically replace
                                     DEST with the bytes of CONTENT-FILE.
    restore  <PATH> <HASH>          Restore the archived version HASH back to PATH. The
                                     content PATH holds right now is archived first.
    versions <PATH>                 List every archived version of PATH, oldest first.
    root                            Print the resolved archive root directory.

ARCHIVE LOCATION (exactly one required):
    --app <NAME>     Use the canonical per-application archive (XDG state dir).
    --root <DIR>     Use an explicit archive root directory.

OPTIONS:
    --secrets        Permit archiving/restoring owner-only (mode 0600-class) content.
    --tool <NAME>    Label snapshot/replace records with the tool doing the replacing.
    --mode <MODE>    For `replace`: secret | data | executable (default: keep DEST's
                     owner, group and rwx bits if it exists, else data).
";

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Usage(msg)) => {
            eprintln!("{msg}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(CliError::Archive(e)) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
        Err(CliError::Io { context, source }) => {
            eprintln!("error: {context}: {source}");
            ExitCode::FAILURE
        }
    }
}

/// Why a CLI invocation failed. Distinct from [`spelsafe_archive::Error`] so a bad
/// invocation (wrong arg count, unknown flag) reports as a usage error, not a
/// library failure — the two mean different things to a script parsing exit
/// codes.
enum CliError {
    /// The invocation itself was malformed.
    Usage(String),
    /// An `Archive` operation failed.
    Archive(spelsafe_archive::Error),
    /// Reading a CLI-supplied input file or writing the report failed (not an
    /// archive operation).
    Io { context: String, source: io::Error },
}

/// The commands and the operands each one takes.
const COMMANDS: &[(&str, &[&str])] = &[
    ("snapshot", &["PATH"]),
    ("replace", &["DEST", "CONTENT-FILE"]),
    ("restore", &["PATH", "HASH"]),
    ("versions", &["PATH"]),
    ("root", &[]),
];

impl From<spelsafe_archive::Error> for CliError {
    fn from(e: spelsafe_archive::Error) -> Self {
        Self::Archive(e)
    }
}

fn run(args: Vec<OsString>) -> Result<(), CliError> {
    let args: Vec<String> = args
        .into_iter()
        .map(|a| {
            a.into_string()
                .map_err(|bad| CliError::Usage(format!("argument {bad:?} is not valid UTF-8")))
        })
        .collect::<Result<_, _>>()?;

    let mut positionals = Vec::new();
    let mut app: Option<String> = None;
    let mut root: Option<String> = None;
    let mut secrets = false;
    let mut tool: Option<String> = None;
    let mut mode: Option<String> = None;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--app" => app = Some(next_value(&mut iter, "--app")?),
            "--root" => root = Some(next_value(&mut iter, "--root")?),
            "--secrets" => secrets = true,
            "--tool" => tool = Some(next_value(&mut iter, "--tool")?),
            "--mode" => mode = Some(next_value(&mut iter, "--mode")?),
            "-h" | "--help" => return say(format_args!("{}", USAGE.trim_end())),
            flag if flag.starts_with("--") => {
                return Err(CliError::Usage(format!("unknown flag {flag:?}")));
            }
            positional => positionals.push(positional.to_owned()),
        }
    }

    let words: Vec<&str> = positionals.iter().map(String::as_str).collect();
    let (&command, operands) = words
        .split_first()
        .ok_or_else(|| CliError::Usage("missing command".to_owned()))?;
    check_operands(command, operands)?;
    if mode.is_some() && command != "replace" {
        return Err(CliError::Usage(format!("`{command}` takes no --mode")));
    }
    let archive = open_archive(app, root, secrets, tool)?;

    match (command, operands) {
        ("snapshot", [path]) => cmd_snapshot(&archive, path),
        ("replace", [dest, content]) => cmd_replace(&archive, dest, content, mode.as_deref()),
        ("restore", [path, hash]) => cmd_restore(&archive, path, hash),
        ("versions", [path]) => cmd_versions(&archive, path),
        _ => say(format_args!("{}", archive.root().display())),
    }
}

/// Refuse an unknown command and any operand too few or too many. A path that
/// was dropped would look archived when it is not.
fn check_operands(command: &str, operands: &[&str]) -> Result<(), CliError> {
    let Some((_, wanted)) = COMMANDS.iter().find(|(name, _)| *name == command) else {
        return Err(CliError::Usage(format!("unknown command {command:?}")));
    };
    if let Some(missing) = wanted.get(operands.len()) {
        return Err(CliError::Usage(format!("`{command}` requires {missing}")));
    }
    match operands.get(wanted.len()) {
        Some(extra) => Err(CliError::Usage(format!(
            "`{command}` takes no further argument, got {extra:?}"
        ))),
        None => Ok(()),
    }
}

/// Print one line of the report. A reader that has seen enough (`| head`) is
/// not a failure; the work is done by then.
fn say(line: fmt::Arguments<'_>) -> Result<(), CliError> {
    match writeln!(io::stdout(), "{line}") {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        printed => printed.map_err(|source| CliError::Io {
            context: "writing to stdout".to_owned(),
            source,
        }),
    }
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, CliError> {
    iter.next()
        .ok_or_else(|| CliError::Usage(format!("{flag} requires a value")))
}

fn open_archive(
    app: Option<String>,
    root: Option<String>,
    secrets: bool,
    tool: Option<String>,
) -> Result<Archive, CliError> {
    let mut archive = match (app, root) {
        (Some(app), None) => {
            let env = spelsafe_env::HostEnv::capture();
            Archive::for_app(&app, &env)?
        }
        (None, Some(root)) => Archive::new(PathBuf::from(root))?,
        (Some(_), Some(_)) => {
            return Err(CliError::Usage(
                "--app and --root are mutually exclusive".to_owned(),
            ));
        }
        (None, None) => {
            return Err(CliError::Usage(
                "one of --app <NAME> or --root <DIR> is required".to_owned(),
            ));
        }
    };
    if secrets {
        archive = archive.with_secrets();
    }
    if let Some(tool) = tool {
        archive = archive.with_tool(tool);
    }
    Ok(archive)
}

fn cmd_snapshot(archive: &Archive, path: &str) -> Result<(), CliError> {
    match archive.snapshot(path)? {
        Some(record) => print_record(&record),
        None => say(format_args!(
            "{path}: nothing to archive (file does not exist)"
        )),
    }
}

fn cmd_replace(
    archive: &Archive,
    dest: &str,
    content_file: &str,
    mode_flag: Option<&str>,
) -> Result<(), CliError> {
    let data = fs::read(content_file).map_err(|source| CliError::Io {
        context: format!("reading {content_file}"),
        source,
    })?;
    let replaced = match mode_flag.map(named_mode).transpose()? {
        Some(mode) => archive.replace(dest, &data, WriteOptions::new(mode))?,
        None => archive.replace_in_kind(dest, &data)?,
    };
    match replaced {
        Some(record) => {
            say(format_args!("archived prior content of {dest}:"))?;
            print_record(&record)
        }
        None => say(format_args!(
            "{dest} did not exist; wrote it fresh, nothing to archive"
        )),
    }
}

fn cmd_restore(archive: &Archive, path: &str, hash: &str) -> Result<(), CliError> {
    let restored = archive.restore(path, hash)?;
    say(format_args!("restored {path} to {}", restored.hash))?;
    print_record(&restored)
}

fn cmd_versions(archive: &Archive, path: &str) -> Result<(), CliError> {
    let versions = archive.versions(path)?;
    if versions.is_empty() {
        return say(format_args!("{path}: no archived versions"));
    }
    versions.iter().try_for_each(print_record)
}

fn print_record(record: &spelsafe_archive::Record) -> Result<(), CliError> {
    let tool = record.tool.as_deref().unwrap_or("-");
    say(format_args!(
        "{}  {} bytes  mode={:04o}  archived_at={}  tool={tool}",
        record.hash, record.size, record.mode, record.archived_at
    ))
}

/// The mode `--mode` names. Mirrors the library's own naming
/// ([`Mode::SECRET`], [`Mode::DATA`], [`Mode::EXECUTABLE`]) rather than
/// accepting raw octal, per `spelsafe-write`'s "name the intent, don't type 0o600
/// again" design.
fn named_mode(name: &str) -> Result<Mode, CliError> {
    match name {
        "secret" => Ok(Mode::SECRET),
        "data" => Ok(Mode::DATA),
        "executable" => Ok(Mode::EXECUTABLE),
        other => Err(CliError::Usage(format!(
            "unknown --mode {other:?}; expected secret, data, or executable"
        ))),
    }
}
