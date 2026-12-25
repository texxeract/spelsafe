// SPDX-License-Identifier: Apache-2.0
//! # spelsafe-write — atomic, mode-correct, durable file writes
//!
//! The spelsafe-family crate for writing a config file, a secret, or a binary to
//! disk *correctly*. Never hand-roll `std::fs::write` for anything that matters
//! again.
//!
//! `std::fs::write` is three latent bugs wearing a trench coat:
//!
//! 1. **It is not atomic.** A reader (or a crash) can observe a half-written
//!    file. Replacing an existing file truncates it first, so a crash leaves
//!    you with *neither* the old nor the new contents.
//! 2. **It is not durable.** It returns before the bytes — or the directory
//!    entry — have reached stable storage. A power loss can lose the write or
//!    resurrect the old file.
//! 3. **It gets the mode wrong.** The resulting permissions are
//!    `0o666 & !umask`, so the *process umask* decides whether your secret is
//!    world-readable and whether your binary keeps its executable bit. Two
//!    real, opposite bugs motivated this crate: a build tool that **dropped
//!    the `+x` bit** on a rewritten binary, and a secret store that wrote a
//!    **group/world-readable** credential.
//!
//! `spelsafe-write` fixes all three by construction:
//!
//! - **Atomic**: write to a temp file in the destination's directory, then
//!   `rename(2)` it into place. Readers see the old file or the new file,
//!   never a torn one.
//! - **Durable** (tiered, see [`Durability`]): `fsync` the file *and* the
//!   parent directory, so after `Ok` the write survives a power loss.
//! - **Mode-correct** (umask-immune): the mode is set with `fchmod` on the
//!   staged file descriptor **before** the rename, so the umask can never
//!   strip or widen it. You name the *intent* ([`Mode::SECRET`],
//!   [`Mode::DATA`], [`Mode::EXECUTABLE`], or [`Mode::of`] to preserve a
//!   rewrite) — nobody types `0o600` again.
//!
//! ## Example
//!
//! ```
//! use spelsafe_write::{Durability, Mode, WriteOptions};
//!
//! # fn main() -> Result<(), spelsafe_write::Error> {
//! let dest = std::env::temp_dir().join("spelsafe-write-doctest-config.toml");
//! WriteOptions::new(Mode::DATA)            // 0o644, regardless of umask
//!     .durability(Durability::Fsync)       // POSIX-durable: survives power loss
//!     .write(&dest, b"key = \"value\"\n")?;
//! # std::fs::remove_file(&dest).ok();
//! # Ok(())
//! # }
//! ```
//!
//! Or the one-liner [`write()`] for the common case:
//!
//! ```
//! # fn main() -> Result<(), spelsafe_write::Error> {
//! let dest = std::env::temp_dir().join("spelsafe-write-doctest-secret.key");
//! spelsafe_write::write(&dest, spelsafe_write::Mode::SECRET, b"hunter2")?; // 0o600
//! # std::fs::remove_file(&dest).ok();
//! # Ok(())
//! # }
//! ```
//!
//! ## Durability matrix (Linux)
//!
//! | [`Durability`]      | file fsync | dir fsync | survives process crash | survives power loss |
//! |---------------------|:----------:|:---------:|:----------------------:|:-------------------:|
//! | [`Lazy`]            | —          | —         | yes (atomic rename)    | no                  |
//! | [`Fdatasync`]       | `fdatasync`| —         | yes                    | contents only¹      |
//! | [`Fsync`] (default) | `fsync`    | `fsync`   | yes                    | **yes**             |
//! | [`Paranoid`]        | `fsync`²   | `fsync`   | yes                    | **yes**             |
//!
//! ¹ The bytes are durable but the `tmp → dest` rename may not be; after a
//!   power loss the destination may be absent (with the old file restored),
//!   never torn. ² On macOS, [`Paranoid`] is where `fcntl(F_FULLFSYNC)`
//!   belongs (plain `fsync` does not flush the drive cache on macOS); macOS
//!   support is documented for a future release.
//!
//! ## Cross-device (`EXDEV`) safety
//!
//! Atomic rename only works *within a filesystem*. On a bind mount, overlayfs,
//! or tmpfs boundary — exactly the environments containers and sandboxes ship
//! in — the rename can fail with `EXDEV`. `spelsafe-write` **detects this and fails
//! loud** ([`Error::CrossDevice`]) rather than silently degrading to a
//! non-atomic copy. Opt into an explicit, documented non-atomic fallback with
//! [`WriteOptions::best_effort_cross_device`].
//!
//! ## Symlink semantics
//!
//! Unlike `std::fs::write` (which `open`s the destination and so writes
//! *through* a symlink to its target), `spelsafe-write` `rename`s onto the
//! destination *name*, **replacing** a symlink at that path rather than
//! following it. This is deliberately TOCTOU-safe: an attacker who plants a
//! symlink at the destination cannot redirect your write to an arbitrary file.
//!
//! ## Repointing a symlink
//!
//! [`symlink()`] and [`LinkOptions`] (Unix) replace a symlink atomically, the
//! `dist/current → <version>` swap: the new link is staged under a unique name
//! beside the old one and renamed over it, then the directory is fsynced. Unlike
//! `ln -sfn`, there is no moment with no link.
//!
//! ## Testing your own durability
//!
//! The fsync and rename steps are abstracted behind the [`inject::Syncer`] and
//! [`inject::Renamer`] traits. Enable the `testing` feature to reuse the
//! fault-injection doubles ([`inject::FailingFileSyncer`],
//! [`inject::CrossDeviceRenamer`], …) in your own crate's tests via
//! [`WriteOptions::write_injected`].
//!
//! ## Family error integration
//!
//! By default `spelsafe-write` stands alone (only `thiserror` + `tempfile`) and its
//! [`Error`] is the primary type callers see — each variant tags the exact
//! publish step that failed. Enable the `spelsafe-error` feature to add
//! `impl From<Error> for spelsafe_error::Error`, so a write failure `?`-propagates
//! into the family's unified [`spelsafe_error::Result`]. The conversion preserves
//! the *whole* step-tagged error (as a `spelsafe_error::Error::External` carrying a
//! stable `WRITE_*` machine code) — it never flattens to a generic `Io` that
//! would lose which step failed or the "on disk but not durable"
//! [`Error::FsyncDir`] semantics.
//!
//! [`Lazy`]: Durability::Lazy
//! [`Fdatasync`]: Durability::Fdatasync
//! [`Fsync`]: Durability::Fsync
//! [`Paranoid`]: Durability::Paranoid

#![forbid(unsafe_code)]
#![deny(missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use std::io;
use std::path::{Path, PathBuf};

mod durability;
pub mod inject;
#[cfg(unix)]
mod link;
mod mode;
mod write;

pub use durability::Durability;
#[cfg(unix)]
pub use link::LinkOptions;
pub use mode::Mode;
pub use write::WriteOptions;

/// Unix `EXDEV` errno — a rename across filesystems. The same value (`18`) on
/// Linux and macOS.
pub(crate) const EXDEV: i32 = 18;

/// The result type for [`spelsafe-write`](crate) operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Atomically write `data` to `dest` with the given [`Mode`] at the
/// fully-durable [`Durability::Fsync`] level. Sugar over [`WriteOptions`] for
/// the common case.
///
/// # Errors
///
/// Returns [`Error`], tagged with the publish step that failed.
pub fn write(dest: impl AsRef<Path>, mode: Mode, data: &[u8]) -> Result<()> {
    WriteOptions::new(mode).write(dest, data)
}

/// Atomically make `link` a symlink to `target` at the fully-durable
/// [`Durability::Fsync`] level: a reader sees the old target or the new one,
/// never no link. Sugar over [`LinkOptions`], which documents the semantics.
/// Argument order follows [`std::os::unix::fs::symlink`].
///
/// # Errors
///
/// Returns [`Error`], tagged with the step that failed.
#[cfg(unix)]
pub fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) -> Result<()> {
    LinkOptions::new().link(target, link)
}

/// A failure during an atomic write, tagged with the step that broke so a
/// caller knows exactly *where* in the publish sequence it failed.
///
/// The variants follow the publish order:
/// `NoParent → CreateParent → CreateTemp → Write → SetMode → FsyncFile →
/// Rename → FsyncDir`, plus [`Error::CrossDevice`] for the `EXDEV` case.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The destination path has no parent directory (e.g. it is the
    /// filesystem root). There is nowhere to stage the temp file.
    #[error("destination `{path}` has no parent directory")]
    NoParent {
        /// The offending destination path.
        path: PathBuf,
    },

    /// Creating the parent directory failed (only attempted when
    /// [`WriteOptions::create_dirs`] is set).
    #[error("creating parent directory `{path}`: {source}")]
    CreateParent {
        /// The directory that could not be created.
        path: PathBuf,
        /// The underlying IO error.
        #[source]
        source: io::Error,
    },

    /// Creating the staging temp file failed (e.g. the parent directory does
    /// not exist and `create_dirs` was not set, or it is not writable).
    #[error("creating temp file in `{dir}`: {source}")]
    CreateTemp {
        /// The directory the temp file was being created in.
        dir: PathBuf,
        /// The underlying IO error.
        #[source]
        source: io::Error,
    },

    /// Creating the staging symlink beside the link failed (e.g. the link's
    /// directory does not exist or is not writable). Only [`LinkOptions`]
    /// produces it; nothing was published.
    #[error("creating staging symlink to `{target}` in `{dir}`: {source}")]
    CreateLink {
        /// The directory the staging link was being created in.
        dir: PathBuf,
        /// The target the link was to point at.
        target: PathBuf,
        /// The underlying IO error.
        #[source]
        source: io::Error,
    },

    /// Writing the payload into the staging temp file failed.
    #[error("writing payload to temp file for `{dest}`: {source}")]
    Write {
        /// The intended destination.
        dest: PathBuf,
        /// The underlying IO error.
        #[source]
        source: io::Error,
    },

    /// Setting the mode (`fchmod`) on the staging file failed.
    #[error("setting mode {mode:#o} on temp file for `{dest}`: {source}")]
    SetMode {
        /// The intended destination.
        dest: PathBuf,
        /// The mode that was being applied.
        mode: u32,
        /// The underlying IO error.
        #[source]
        source: io::Error,
    },

    /// `fsync` of the staging file failed; the destination was **not**
    /// published.
    #[error("fsync of temp file for `{dest}`: {source}")]
    FsyncFile {
        /// The intended destination.
        dest: PathBuf,
        /// The underlying IO error.
        #[source]
        source: io::Error,
    },

    /// The atomic rename failed for a reason other than `EXDEV`; the
    /// destination was **not** published.
    #[error("renaming temp file onto `{dest}`: {source}")]
    Rename {
        /// The intended destination.
        dest: PathBuf,
        /// The underlying IO error.
        #[source]
        source: io::Error,
    },

    /// `fsync` of the parent directory failed. The destination **is** on disk
    /// (the rename succeeded), but its durability is not guaranteed — a caller
    /// must treat this as "do not assume durable" and must not record any
    /// metadata that promises persistence.
    #[error("fsync of parent directory `{dir}`: {source}")]
    FsyncDir {
        /// The parent directory.
        dir: PathBuf,
        /// The underlying IO error.
        #[source]
        source: io::Error,
    },

    /// The staging file and the destination are on different filesystems (a
    /// bind-mount / overlayfs / tmpfs boundary). An atomic rename is
    /// impossible across devices, and `spelsafe-write` refuses to silently degrade
    /// to a non-atomic copy. Pass
    /// [`WriteOptions::best_effort_cross_device(true)`] to opt into an
    /// explicit, documented non-atomic fallback.
    ///
    /// [`WriteOptions::best_effort_cross_device(true)`]: WriteOptions::best_effort_cross_device
    #[error(
        "cross-device rename onto `{dest}`: staging file and destination are on \
         different filesystems (bind-mount / overlayfs / tmpfs boundary). Atomic \
         rename is impossible across devices; refusing to silently copy. Use \
         `.best_effort_cross_device(true)` to opt into a non-atomic fallback."
    )]
    CrossDevice {
        /// The intended destination.
        dest: PathBuf,
    },
}

impl Error {
    /// A stable, machine-matchable code for this write failure — one per
    /// publish step. Prefixed `WRITE_` so it is unambiguous inside the family's
    /// unified [`spelsafe_error`] vocabulary. Branch on this, never on the rendered
    /// message.
    #[cfg(feature = "spelsafe-error")]
    #[must_use]
    fn wire_code(&self) -> &'static str {
        match self {
            Error::NoParent { .. } => "WRITE_NO_PARENT",
            Error::CreateParent { .. } => "WRITE_CREATE_PARENT",
            Error::CreateTemp { .. } => "WRITE_CREATE_TEMP",
            Error::CreateLink { .. } => "WRITE_CREATE_LINK",
            Error::Write { .. } => "WRITE_PAYLOAD",
            Error::SetMode { .. } => "WRITE_SET_MODE",
            Error::FsyncFile { .. } => "WRITE_FSYNC_FILE",
            Error::Rename { .. } => "WRITE_RENAME",
            Error::FsyncDir { .. } => "WRITE_FSYNC_DIR",
            Error::CrossDevice { .. } => "WRITE_CROSS_DEVICE",
        }
    }
}

/// Bridge a [`spelsafe-write`](crate) failure into the family's unified error
/// vocabulary. The *whole* step-tagged error is preserved: the destination
/// [`spelsafe_error::Error::External`] carries a stable per-step `WRITE_*` machine
/// code plus the full rendered message — it is never flattened to a generic
/// `Io` that would erase which publish step failed or the "on disk but not
/// durable" [`Error::FsyncDir`] semantics. A durable-write failure is
/// conservatively **not** marked recoverable: silently retrying a write whose
/// durability is in doubt is exactly the footgun the family avoids.
#[cfg(feature = "spelsafe-error")]
impl From<Error> for spelsafe_error::Error {
    fn from(e: Error) -> Self {
        spelsafe_error::Error::External {
            code: e.wire_code().to_owned(),
            message: e.to_string(),
            recoverable: false,
        }
    }
}

#[cfg(all(test, feature = "spelsafe-error"))]
mod bridge_tests {
    use super::*;

    // the bridge into the family error vocabulary must preserve the WHOLE
    // step-tagged error — a stable, per-step `WRITE_*` code (branchable via
    // `spelsafe_error::Error::code`) plus the full rendered message inside the
    // envelope — never flattening a step onto `Io` or losing its detail.
    #[test]
    fn bridge_preserves_step_code_and_full_message() {
        let cases: [(Error, &str); 4] = [
            (
                Error::CreateLink {
                    dir: PathBuf::from("/x"),
                    target: PathBuf::from("1.0.0"),
                    source: io::Error::other("boom"),
                },
                "WRITE_CREATE_LINK",
            ),
            (
                Error::CrossDevice {
                    dest: PathBuf::from("/x/y"),
                },
                "WRITE_CROSS_DEVICE",
            ),
            (
                Error::FsyncDir {
                    dir: PathBuf::from("/x"),
                    source: io::Error::other("boom"),
                },
                "WRITE_FSYNC_DIR",
            ),
            (
                Error::NoParent {
                    path: PathBuf::from("/"),
                },
                "WRITE_NO_PARENT",
            ),
        ];
        for (err, expected_code) in cases {
            let original = err.to_string();
            let mapped: spelsafe_error::Error = err.into();
            assert_eq!(
                mapped.code(),
                expected_code,
                "the per-step machine code must survive the bridge"
            );
            assert!(
                mapped.to_string().contains(&original),
                "the full step-tagged message must survive inside the envelope"
            );
        }
    }

    // Distinct publish steps must map to DISTINCT codes — a bridge that
    // collapsed every failure onto one code (or onto `Io`) would erase which
    // step failed, defeating the whole point of the step-tagged error.
    #[test]
    fn bridge_codes_are_distinct_per_step() {
        let file: spelsafe_error::Error = Error::FsyncFile {
            dest: PathBuf::from("/x"),
            source: io::Error::other("a"),
        }
        .into();
        let dir: spelsafe_error::Error = Error::FsyncDir {
            dir: PathBuf::from("/x"),
            source: io::Error::other("b"),
        }
        .into();
        assert_ne!(
            file.code(),
            dir.code(),
            "FsyncFile and FsyncDir must not share a code"
        );
    }

    // A durable-write failure must be conservatively NON-recoverable.
    // Advertising "retry me" for a write whose durability is in doubt is exactly
    // the footgun the family's typed errors exist to prevent.
    #[test]
    fn bridge_marks_write_failures_non_recoverable() {
        let mapped: spelsafe_error::Error = Error::FsyncDir {
            dir: PathBuf::from("/x"),
            source: io::Error::other("boom"),
        }
        .into();
        assert!(
            !mapped.recoverable(),
            "a durable-write failure must not be marked recoverable"
        );
    }
}
