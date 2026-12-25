// SPDX-License-Identifier: Apache-2.0
//! Tiered durability levels — how hard to push a write toward stable storage.
//!
//! See the durability matrix in the crate docs for exactly what survives a
//! power loss at each level.

/// How hard to push a write toward stable storage before [`WriteOptions::write`]
/// returns `Ok`.
///
/// Atomicity (a reader never sees a torn file) holds at **every** level — even
/// [`Lazy`] — because the publish is always a `rename`. The levels differ only
/// in *durability* (what survives the machine losing power).
///
/// [`WriteOptions::write`]: crate::WriteOptions::write
/// [`Lazy`]: Durability::Lazy
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Durability {
    /// No fsync. The rename is still atomic, but neither the contents nor the
    /// rename are forced to disk — a power loss may lose the write entirely or
    /// restore the old file. A crash of the *process* is still safe (the OS
    /// page cache holds the bytes); a crash of the *machine* is not.
    Lazy,

    /// `fdatasync` the file contents (data reaches stable storage) but do not
    /// fsync the parent directory. After a power loss the bytes are durable,
    /// but the directory entry promoting `tmp → dest` may not be — the
    /// destination can be absent (with the old file restored), never torn.
    Fdatasync,

    /// `fsync` the file (data + metadata) **and** the parent directory. This
    /// is the POSIX-durable contract: after `Ok`, a power loss leaves the
    /// destination present with the new contents. This is the default.
    #[default]
    Fsync,

    /// As [`Durability::Fsync`], but request the strongest barrier the platform
    /// offers. On Linux this is identical to [`Fsync`]. On macOS this is where
    /// `fcntl(F_FULLFSYNC)` belongs — plain `fsync` does not flush the drive's
    /// volatile cache on macOS. macOS `F_FULLFSYNC` support is documented for a
    /// future release.
    ///
    /// [`Fsync`]: Durability::Fsync
    Paranoid,
}

impl Durability {
    /// Whether the staging file is fsync'd at this level.
    pub(crate) const fn syncs_file(self) -> bool {
        !matches!(self, Durability::Lazy)
    }

    /// Whether the parent directory is fsync'd at this level.
    pub(crate) const fn syncs_dir(self) -> bool {
        matches!(self, Durability::Fsync | Durability::Paranoid)
    }
}
