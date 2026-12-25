// SPDX-License-Identifier: Apache-2.0
//! # spelsafe — Strings, Paths, Errors, Logging, Env
//!
//! The cross-cutting concerns every project should centralize (no literal
//! path strings, no scattered user-facing strings, typed errors, structured
//! logging, an injected host environment) — provided once, so each project
//! imports them instead of re-implementing them.
//!
//! | Module | Concern | What it gives you |
//! |--------|---------|-------------------|
//! | [`mod@env`] | **Env**     | Injected host environment ([`env::HostEnv`]) — capture once, pass down; the only process-environment read. |
//! | [`paths`]   | **P**aths   | XDG-correct, app-scoped directories ([`paths::AppPaths`]) so a path is never a literal string. |
//! | [`strings`] | **S**trings | A named-placeholder message catalog ([`strings::Catalog`], [`strings::render`]) — interpolation that can't silently drop an argument. |
//! | [`error`]   | **E**rrors  | A typed base error ([`error::Error`]), a crate [`error::Result`], and an FFI/JNI-safe wire envelope ([`error::WireError`]). |
//! | [`log`]     | **L**ogging | One-line structured `tracing` setup ([`log::init`], [`log::init_json`]). |
//!
//! ```
//! use spelsafe::prelude::*;
//!
//! # fn demo() -> spelsafe::Result<()> {
//! let env = HostEnv::builder().var("HOME", "/home/u").build()?;
//! let paths = AppPaths::new("myapp", &env);
//! let db = paths.data_dir()?.join("myapp.db");   // never a literal path
//! let msg = spelsafe::strings::render("Alarm set for {time}", &[("time", "7:00 AM")]);
//! assert_eq!(msg, "Alarm set for 7:00 AM");
//! # let _ = db;
//! # Ok(())
//! # }
//! ```
//!
//! # Environment
//!
//! Capture the host environment once in `main` with [`env::HostEnv::capture`]
//! and pass it into [`paths::AppPaths`], [`log::init`], and child processes.
//! `HOME` must be absolute; there is no passwd fallback. XDG values are
//! honoured only when absolute. [`paths::AppPaths::runtime_dir`] uses
//! [`env::HostEnv::resolve_first`] over runtime then cache. Children spawned
//! through [`env::HostEnv::command`] receive exactly the snapshot. Programs
//! resolve only on absolute `PATH` entries. `RUST_LOG` is read from the
//! snapshot: absent or empty is `info`; a non-UTF-8 or unparseable value is
//! [`error::Error::InvalidInput`].
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

/// Typed errors and the FFI/JNI/IPC-safe wire envelope, re-exported from the
/// [`spelsafe_error`] crate so `spelsafe::error::Error`, `spelsafe::Error`, and
/// `spelsafe::Result` remain stable facade paths.
pub mod error {
    pub use spelsafe_error::{Error, Result, WireError};
}
/// Injected host environment: the sole process-environment snapshot, XDG
/// directory resolution, and hermetic child spawn.
pub mod env {
    pub use spelsafe_env::{BaseDir, HOME_UNRESOLVED, HostEnv, HostEnvBuilder, check_app_name};
}
pub mod log;
pub mod paths;
pub mod strings;

pub use error::{Error, Result, WireError};

// ── Family primitives (feature-gated, never in the prelude) ─────────────────
//
// These re-export the family's standalone primitive crates under the facade.
// They are deliberately kept OUT of the `prelude`: a glob of `spelsafe::write` /
// `spelsafe::secret` would pull a second `Error`/`Result` into scope and shadow the
// facade's own, so importing a primitive is always an explicit, greppable act.

/// Secure randomness — the family's single blessed CSPRNG entry point,
/// re-exported from the [`spelsafe_random`] crate (feature `random`). Not in the
/// [`prelude`]; import it explicitly.
#[cfg(feature = "random")]
pub mod random {
    pub use spelsafe_random::*;
}

/// Type-based secret hygiene — zeroizing, redacted, non-serializable secret
/// wrappers, constant-time comparison, and the canonical OWASP Argon2id
/// parameters — re-exported from the [`spelsafe_secret`] crate (feature `secret`).
/// Not in the [`prelude`].
#[cfg(feature = "secret")]
pub mod secret {
    pub use spelsafe_secret::*;
}

/// Atomic, mode-correct, durable file writes — re-exported from the
/// [`spelsafe_write`] crate (feature `write`). Because the facade enables
/// spelsafe-write's `spelsafe-error` bridge, a [`write::Error`] converts into
/// [`Error`], so a write op `?`-propagates inside a [`Result`] function. Not in
/// the [`prelude`].
#[cfg(feature = "write")]
pub mod write {
    pub use spelsafe_write::*;
}

/// Durable pre-write archiving — re-exported from the [`spelsafe_archive`] crate
/// (feature `archive`, which implies `write`). Retains what a file held before
/// a generator, formatter, or codemod replaced it. Not in the [`prelude`].
#[cfg(feature = "archive")]
pub mod archive {
    pub use spelsafe_archive::*;
}

/// EPIPE-safe, panic-free buffered stream writes — re-exported from the
/// [`spelsafe_stream`] crate (feature `stream`). A [`stream::StreamError`]
/// converts into [`Error`]. Not in the [`prelude`].
#[cfg(feature = "stream")]
pub mod stream {
    pub use spelsafe_stream::*;
}

/// Exit status as a returned value, not a called action — re-exported from
/// the [`spelsafe_exit`] crate (feature `exit`). `Exit::from(&spelsafe::Error)` gives
/// the conventional code for an error. Not in the [`prelude`].
#[cfg(feature = "exit")]
pub mod exit {
    pub use spelsafe_exit::*;
}

/// The secret scrubber — secrets in text, URLs and JSON string values,
/// user paths, and the per-redaction [`redact::Hit`] report — re-exported
/// from the [`spelsafe_redact`] crate (feature `redact`). Not in the [`prelude`].
#[cfg(feature = "redact")]
pub mod redact {
    pub use spelsafe_redact::*;
}

/// The common imports: bring the core into scope with one `use`.
///
/// The feature-gated family primitives ([`crate::random`], [`crate::secret`],
/// [`crate::write`]) are intentionally excluded — import those explicitly.
pub mod prelude {
    pub use crate::env::HostEnv;
    pub use crate::error::{Error, Result, WireError};
    pub use crate::paths::AppPaths;
    pub use crate::strings::Catalog;
}

#[cfg(all(test, feature = "write"))]
mod facade_write_tests {
    // The `write` feature must wire spelsafe-write's family-error bridge so a write
    // failure converts into the facade's own `Error` and `?`-propagates inside
    // a `spelsafe::Result` function.
    #[test]
    fn write_error_converts_into_facade_error_with_step_code() {
        let e = crate::write::Error::CrossDevice {
            dest: std::path::PathBuf::from("/x"),
        };
        let mapped: crate::Error = e.into();
        assert_eq!(mapped.code(), "WRITE_CROSS_DEVICE");
    }

    // Compile-time proof that `?` on a write op works in a `spelsafe::Result` fn —
    // the whole point of enabling the bridge at the facade.
    #[allow(dead_code)]
    fn write_op_propagates_via_question_mark(dest: &std::path::Path) -> crate::Result<()> {
        crate::write::WriteOptions::new(crate::write::Mode::DATA).write(dest, b"x")?;
        Ok(())
    }
}

#[cfg(all(test, feature = "secret"))]
mod facade_secret_tests {
    #[test]
    fn secret_reexport_redacts_and_exposes() {
        let s = crate::secret::SecretString::new("hunter2");
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert_eq!(s.expose_secret(), "hunter2");
        assert!(crate::secret::ct_eq(b"abc", b"abc"));
    }
}

#[cfg(all(test, feature = "random"))]
mod facade_random_tests {
    #[test]
    fn random_reexport_produces_distinct_draws() {
        let a = crate::random::array::<16>().expect("csprng fill");
        let b = crate::random::array::<16>().expect("csprng fill");
        assert_ne!(a, b, "two CSPRNG draws must differ");
    }
}

#[cfg(all(test, feature = "write-testing"))]
mod facade_write_testing_tests {
    use crate::write::inject::{FailingFileSyncer, OsRenamer};

    // Compile-time proof that the doubles are reachable through the facade.
    // Without the `write-testing` passthrough this does not resolve, and a
    // consumer is pushed into a second, direct dependency on spelsafe-write —
    // pinned separately from the facade it already depends on.
    #[test]
    fn fault_injection_doubles_are_reachable_through_the_facade() {
        let dest = std::env::temp_dir().join("spelsafe-facade-write-testing-probe");
        let err = crate::write::WriteOptions::new(crate::write::Mode::DATA)
            .write_injected(&dest, b"x", &FailingFileSyncer, &OsRenamer)
            .expect_err("a failing file syncer must surface as a write error");
        // The double drives a real durability failure rather than merely
        // existing, so the passthrough is proven useful, not just importable.
        assert_eq!(crate::Error::from(err).code(), "WRITE_FSYNC_FILE");
    }
}
