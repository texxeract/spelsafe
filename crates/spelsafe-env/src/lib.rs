// SPDX-License-Identifier: Apache-2.0
//! Injected host environment for the `spelsafe` family.
//!
//! [`HostEnv`] is an immutable snapshot of environment variables. Capture it
//! once in `main` and pass it down; tests build one with [`HostEnv::builder`].
//! After capture, no `spelsafe` code reads the process environment except
//! [`HostEnv::capture`].
//!
//! # Environment
//!
//! - Capture once in `main` with [`HostEnv::capture`]. Tests inject a snapshot
//!   with [`HostEnvBuilder`]; they never call `set_var`.
//! - `HOME` must be absolute. There is no passwd or `getpwuid` fallback. An
//!   unset, empty, or relative `HOME` yields [`HOME_UNRESOLVED`].
//! - `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`,
//!   and `XDG_RUNTIME_DIR` are honoured only when absolute. Empty values count
//!   as unset. A relative value is ignored and the `HOME` default is used
//!   (except [`HostEnv::runtime_dir`], which has no `HOME` default).
//! - [`HostEnv::override_dir`] reads a caller-named override variable (for
//!   example `LEGACYAPP_CACHE`). Unset is `None`; empty and relative values are
//!   refused with [`HOME_UNRESOLVED`] and are never ignored.
//! - [`HostEnv::resolve_first`] returns the first resolvable directory in a
//!   caller-supplied order. `AppPaths` uses it to fall back from an
//!   unresolvable runtime dir to the cache dir. [`HostEnv::runtime_dir`]
//!   itself does not.
//! - Children spawned with [`HostEnv::command`] receive exactly the snapshot
//!   (`env_clear` then the captured pairs). The process environment is not
//!   overlaid.
//! - [`HostEnv::find_program`] and [`HostEnv::command`] resolve a bare program
//!   name only on absolute `PATH` entries, in order, that name a regular file
//!   with an executable bit (the bit check is Unix-only). A name containing
//!   `/` is used as given. An empty name, or a bare name that does not
//!   resolve, is `NotFound`.
//! - `RUST_LOG` is read from the snapshot by `spelsafe::log`. Absent or empty
//!   yields `info`. A non-UTF-8 or unparseable value is `INVALID_INPUT`.
//!
//! Values are used byte-exact: no trim and no lossy decode. [`Debug`] prints
//! variable names, never values.
//!
//! ```
//! use spelsafe_env::HostEnv;
//!
//! # fn main() -> spelsafe_error::Result<()> {
//! let env = HostEnv::builder().var("HOME", "/home/u").build()?;
//! assert_eq!(env.home()?.as_os_str(), "/home/u");
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use std::path::{Component, Path};

mod host;
mod program;

pub use host::{BaseDir, HostEnv, HostEnvBuilder};

/// Stable machine code for an unusable directory variable.
///
/// Covers an unset, empty, or non-absolute `HOME` / XDG variable, and an
/// empty or non-absolute per-app override (see [`HostEnv::override_dir`]).
/// Branch on this, never on the message.
pub const HOME_UNRESOLVED: &str = "HOME_UNRESOLVED";

/// Check that `app` can name an application's directory beneath a base one:
/// it is one path component, so that joining it stays inside.
///
/// # Errors
///
/// [`InvalidInput`](spelsafe_error::Error::InvalidInput) for an empty or absolute
/// name, for `.` and `..`, and for one that holds a separator.
pub fn check_app_name(app: &str) -> spelsafe_error::Result<()> {
    let mut components = Path::new(app).components();
    match (components.next(), components.next()) {
        // Parsing drops a trailing `/` and `/.`; the name must hold neither.
        (Some(Component::Normal(only)), None) if only == app => Ok(()),
        _ => Err(spelsafe_error::Error::InvalidInput {
            what: format!("app name {app:?} is not a single path component"),
        }),
    }
}

/// Why a consulted directory variable could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    Unset,
    Empty,
    NotAbsolute,
}

impl Why {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::Empty => "empty",
            Self::NotAbsolute => "not absolute",
        }
    }
}

/// Build a [`HOME_UNRESOLVED`] error naming each consulted variable, its
/// reason, and the remedy. Values are never echoed.
fn unresolved(chain: &[(&str, Why)]) -> spelsafe_error::Error {
    debug_assert!(
        !chain.is_empty(),
        "unresolved() requires at least one variable"
    );
    let mut reasons = String::new();
    for (i, (var, why)) in chain.iter().enumerate() {
        if i > 0 {
            reasons.push_str("; ");
        }
        reasons.push_str(var);
        reasons.push(' ');
        reasons.push_str(why.as_str());
    }
    let remedy = match chain {
        [] => "set an absolute HOME".to_owned(),
        [(first, _), rest @ ..] => {
            let mut s = format!("set an absolute {first}");
            if let Some((last, mids)) = rest.split_last() {
                for (var, _) in mids {
                    s.push_str(", ");
                    s.push_str(var);
                }
                s.push_str(" or ");
                s.push_str(last.0);
            }
            s
        }
    };
    spelsafe_error::Error::External {
        code: HOME_UNRESOLVED.to_owned(),
        message: format!("{reasons}; {remedy}"),
        recoverable: false,
    }
}
