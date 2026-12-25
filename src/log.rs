// SPDX-License-Identifier: Apache-2.0
//! One-line structured logging setup, built on [`tracing`].
//!
//! Structured logging means using `tracing` with
//! structured fields, never `println!` or string concatenation. This module is
//! the setup boilerplate every binary would otherwise copy.
//!
//! Call once at process start:
//!
//! ```no_run
//! let env = spelsafe::env::HostEnv::capture();
//! spelsafe::log::init(&env).expect("logging");
//! tracing::info!(user_id = "u1", tokens = 42, "processing request");
//! ```
//!
//! The level filter comes from the snapshot's `RUST_LOG` variable (e.g.
//! `RUST_LOG=info,myapp=debug`). Absent or empty defaults to `info`. A
//! non-UTF-8 or unparseable value is refused as [`crate::Error::InvalidInput`].
//!
//! ## Log output goes to stderr
//!
//! Every installer here writes to **stderr**, leaving **stdout** free as a
//! clean data channel. A binary whose stdout carries a payload (JSON, a
//! rendered artifact, anything a caller pipes onward) can log freely without
//! corrupting it, and `2>/dev/null` / `1>file` redirect the two separately.
//! This is the reverse of `tracing_subscriber::fmt()`'s own default, which
//! writes to stdout.
//!
//! The human-readable logger colours its output only when stderr is a
//! terminal; into a pipe or a file it writes plain text.

use std::io::IsTerminal as _;

use tracing_subscriber::EnvFilter;

use crate::env::HostEnv;
use crate::error::{Error, Result};

fn filter_from(env: &HostEnv) -> Result<EnvFilter> {
    match env.var_os("RUST_LOG") {
        None => Ok(EnvFilter::new("info")),
        Some(raw) if raw.is_empty() => Ok(EnvFilter::new("info")),
        Some(raw) => {
            let Some(directives) = raw.to_str() else {
                return Err(Error::InvalidInput {
                    what: format!("log filter {raw:?}: not valid UTF-8"),
                });
            };
            EnvFilter::try_new(directives).map_err(|e| Error::InvalidInput {
                what: format!("log filter {directives:?}: {e}"),
            })
        }
    }
}

fn install(filter: EnvFilter, json: bool) -> Result<()> {
    // Diagnostics go to stderr so stdout stays a clean data channel. A binary
    // that emits a payload on stdout (JSON, a rendered artifact, a stream a
    // caller pipes onward) must not have log lines interleaved into it, and a
    // caller must be able to redirect the two independently. `fmt()` defaults
    // to stdout, so this is set explicitly.
    //
    // Colour escapes are for a person at a terminal. When stderr is a pipe or
    // a file (a log collector, `2> log`, a test harness) they are noise in
    // every line, so they are written only when stderr is a terminal.
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr);
    let outcome = if json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
    outcome.map_err(|e| Error::Config {
        what: format!("tracing subscriber init failed: {e}"),
    })
}

/// Install a human-readable structured logger with the snapshot's `RUST_LOG`
/// filter (default `info`). Call once at startup.
///
/// # Errors
/// Returns [`crate::Error::InvalidInput`] if `RUST_LOG` is not UTF-8 or not a
/// valid filter, or [`crate::Error::Config`] if a global subscriber is already
/// set.
pub fn init(env: &HostEnv) -> Result<()> {
    install(filter_from(env)?, false)
}

/// Install a JSON-lines structured logger (for machine ingestion) with the
/// snapshot's `RUST_LOG` filter (default `info`). Call once at startup.
///
/// # Errors
/// Returns [`crate::Error::InvalidInput`] if `RUST_LOG` is not UTF-8 or not a
/// valid filter, or [`crate::Error::Config`] if a global subscriber is already
/// set.
pub fn init_json(env: &HostEnv) -> Result<()> {
    install(filter_from(env)?, true)
}

/// Install a logger with an explicit filter directive string (e.g.
/// `"info,myapp=debug"`), choosing JSON or human output.
///
/// # Errors
/// Returns [`crate::Error::InvalidInput`] if `directives` is not a valid filter,
/// or [`crate::Error::Config`] if a global subscriber is already set.
pub fn init_with(directives: &str, json: bool) -> Result<()> {
    let filter = EnvFilter::try_new(directives).map_err(|e| Error::InvalidInput {
        what: format!("log filter {directives:?}: {e}"),
    })?;
    install(filter, json)
}
