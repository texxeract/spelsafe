// SPDX-License-Identifier: Apache-2.0
//! The injectable fsync / rename seam.
//!
//! The two fsync points and the rename of a durable atomic publish are
//! abstracted behind [`Syncer`] and [`Renamer`] so that tests — yours as well
//! as this crate's — can inject counting and failure probes without patching
//! real kernel syscalls. The production implementations are [`OsSyncer`] and
//! [`OsRenamer`]; pass alternatives to [`WriteOptions::write_injected`].
//!
//! Enable the `testing` feature to make the fault-injection doubles
//! ([`CountingSyncer`], [`FailingFileSyncer`], [`FailingDirSyncer`],
//! [`CrossDeviceRenamer`], [`FailingRenamer`]) available to your own crate.
//!
//! [`WriteOptions::write_injected`]: crate::WriteOptions::write_injected

use std::fs::File;
use std::io;
use std::path::Path;

use crate::Durability;

/// The two fsync points of a durable atomic publish.
pub trait Syncer: Send + Sync {
    /// Flush the staging file's contents to stable storage at the strength
    /// implied by `durability` (`fdatasync` for [`Durability::Fdatasync`],
    /// `fsync` for [`Durability::Fsync`]/[`Durability::Paranoid`]). Never
    /// called for [`Durability::Lazy`].
    ///
    /// # Errors
    ///
    /// Any underlying IO failure.
    fn sync_file(&self, file: &File, durability: Durability) -> io::Result<()>;

    /// Flush a directory's entries (the rename) to stable storage.
    ///
    /// # Errors
    ///
    /// Any underlying IO failure.
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
}

/// The atomic publish step.
pub trait Renamer: Send + Sync {
    /// Atomically rename `from` onto `to`.
    ///
    /// # Errors
    ///
    /// Any underlying IO failure, including `EXDEV` (errno 18) when `from` and
    /// `to` are on different filesystems.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
}

/// The production [`Syncer`] — real kernel `fdatasync` / `fsync`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsSyncer;

impl Syncer for OsSyncer {
    fn sync_file(&self, file: &File, durability: Durability) -> io::Result<()> {
        match durability {
            // The write loop never calls us for `Lazy`; treat it as a no-op
            // for completeness.
            Durability::Lazy => Ok(()),
            Durability::Fdatasync => file.sync_data(),
            // `Fsync` / `Paranoid`: full file sync. macOS `F_FULLFSYNC` for
            // `Paranoid` is a documented future addition — see the platform
            // matrix in the crate docs.
            Durability::Fsync | Durability::Paranoid => file.sync_all(),
        }
    }

    #[cfg(unix)]
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        File::open(dir)?.sync_all()
    }

    #[cfg(not(unix))]
    fn sync_dir(&self, _dir: &Path) -> io::Result<()> {
        // Directory fsync is not portable; on non-Unix the rename's durability
        // is governed by the platform's own filesystem guarantees.
        Ok(())
    }
}

/// The production [`Renamer`] — `std::fs::rename`, atomic within a filesystem.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRenamer;

impl Renamer for OsRenamer {
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }
}

#[cfg(any(test, feature = "testing"))]
mod doubles {
    //! Fault-injection [`Syncer`]/[`Renamer`] doubles for testing durability
    //! and failure handling. Available under `cfg(test)` and behind the
    //! `testing` feature.

    use std::fs::File;
    use std::io;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use crate::Durability;

    use super::{Renamer, Syncer};

    /// Counts `sync_file` / `sync_dir` calls without performing real syncs.
    /// Clones share the same counters.
    #[derive(Clone, Default)]
    pub struct CountingSyncer {
        file_syncs: Arc<AtomicU32>,
        dir_syncs: Arc<AtomicU32>,
    }

    impl CountingSyncer {
        /// Number of `sync_file` calls observed.
        #[must_use]
        pub fn file_sync_count(&self) -> u32 {
            self.file_syncs.load(Ordering::Relaxed)
        }

        /// Number of `sync_dir` calls observed.
        #[must_use]
        pub fn dir_sync_count(&self) -> u32 {
            self.dir_syncs.load(Ordering::Relaxed)
        }
    }

    impl Syncer for CountingSyncer {
        fn sync_file(&self, _file: &File, _durability: Durability) -> io::Result<()> {
            self.file_syncs.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn sync_dir(&self, _dir: &Path) -> io::Result<()> {
            self.dir_syncs.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// Fails on `sync_file`; succeeds on `sync_dir`. Simulates a crash on the
    /// data fsync — the destination must not be published.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct FailingFileSyncer;

    impl Syncer for FailingFileSyncer {
        fn sync_file(&self, _file: &File, _durability: Durability) -> io::Result<()> {
            Err(io::Error::other("intentional file fsync failure"))
        }

        fn sync_dir(&self, _dir: &Path) -> io::Result<()> {
            Ok(())
        }
    }

    /// Succeeds on `sync_file`; fails on `sync_dir`. Simulates a crash on the
    /// directory fsync — the destination is on disk but not durable.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct FailingDirSyncer;

    impl Syncer for FailingDirSyncer {
        fn sync_file(&self, _file: &File, _durability: Durability) -> io::Result<()> {
            Ok(())
        }

        fn sync_dir(&self, _dir: &Path) -> io::Result<()> {
            Err(io::Error::other("intentional dir fsync failure"))
        }
    }

    /// Returns a cross-device (`EXDEV`, errno 18) error from every rename, so a
    /// test can drive the [`Error::CrossDevice`] path deterministically.
    ///
    /// [`Error::CrossDevice`]: crate::Error::CrossDevice
    #[derive(Debug, Default, Clone, Copy)]
    pub struct CrossDeviceRenamer;

    impl Renamer for CrossDeviceRenamer {
        fn rename(&self, _from: &Path, _to: &Path) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(crate::EXDEV))
        }
    }

    /// Returns a generic (non-`EXDEV`) error from every rename.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct FailingRenamer;

    impl Renamer for FailingRenamer {
        fn rename(&self, _from: &Path, _to: &Path) -> io::Result<()> {
            Err(io::Error::other("intentional rename failure"))
        }
    }
}

#[cfg(any(test, feature = "testing"))]
pub use doubles::{
    CountingSyncer, CrossDeviceRenamer, FailingDirSyncer, FailingFileSyncer, FailingRenamer,
};
