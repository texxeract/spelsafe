// SPDX-License-Identifier: Apache-2.0
//! The atomic, mode-correct, durable write primitive.

use std::fs::File;
use std::io::{self, Seek, Write};
use std::path::Path;

use crate::inject::{OsRenamer, OsSyncer, Renamer, Syncer};
use crate::{Durability, Error, Mode, Result};

/// Builder for a single atomic write.
///
/// [`Mode`] is required up front — there is deliberately no silent mode default
/// (a silent default is exactly how the motivating bugs happened). Durability
/// defaults to the fully-durable [`Durability::Fsync`].
///
/// ```
/// use spelsafe_write::{Durability, Mode, WriteOptions};
/// # fn main() -> Result<(), spelsafe_write::Error> {
/// let dest = std::env::temp_dir().join("spelsafe-write-builder-example.bin");
/// WriteOptions::new(Mode::EXECUTABLE)         // 0o755 regardless of umask
///     .durability(Durability::Paranoid)
///     .create_dirs(true)                      // make parent dirs if absent
///     .write(&dest, b"#!/bin/sh\necho hi\n")?;
/// # std::fs::remove_file(&dest).ok();
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct WriteOptions {
    // The permission mode is applied with `fchmod` only on Unix (other targets
    // have no Unix mode concept — see [`Mode::of`]), so on a non-Unix target
    // the field is stored by `new` but never read. Keep it uniform in the
    // public API across platforms rather than cfg-gating the constructor.
    #[cfg_attr(not(unix), allow(dead_code))]
    mode: Mode,
    #[cfg(unix)]
    owner: Option<(u32, u32)>,
    durability: Durability,
    create_dirs: bool,
    best_effort_cross_device: bool,
}

impl WriteOptions {
    /// Start a write with the given [`Mode`]. Durability defaults to
    /// [`Durability::Fsync`]; parent-dir creation and the cross-device fallback
    /// are off.
    #[must_use]
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            #[cfg(unix)]
            owner: None,
            durability: Durability::Fsync,
            create_dirs: false,
            best_effort_cross_device: false,
        }
    }

    /// Publish the file as `uid:gid`, the owner and group its [`Mode`] was read
    /// from.
    ///
    /// Permission bits mean nothing without the owner and group they were set
    /// for: `0o640` copied to a file with a different group lets that group
    /// read it. A process may not be allowed to give a file away, so when the
    /// staged file does not end up as `uid:gid` the write still succeeds, with
    /// [`Mode::without_owner`] as its mode. Without this option the file has
    /// the writer's own user and group and exactly the requested mode.
    #[cfg(unix)]
    #[must_use]
    pub fn owner(mut self, uid: u32, gid: u32) -> Self {
        self.owner = Some((uid, gid));
        self
    }

    /// Set the [`Durability`] level.
    #[must_use]
    pub fn durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }

    /// Create the destination's parent directories if they do not exist
    /// (`create_dir_all`, mode governed by the process umask). Off by default,
    /// matching `std::fs::write` (which requires the parent to exist). Only
    /// the destination's own directory is fsynced, not the ones above it, so a
    /// power cut may still take a tree that was created here a moment before.
    #[must_use]
    pub fn create_dirs(mut self, yes: bool) -> Self {
        self.create_dirs = yes;
        self
    }

    /// Opt into a documented, **non-atomic** copy fallback when the atomic
    /// rename fails with `EXDEV` (the staging file and destination are on
    /// different filesystems). Off by default — the default is to fail loud
    /// with [`Error::CrossDevice`]. Enable this only when you understand that
    /// the write is no longer atomic across that boundary: the old file is
    /// unlinked first, so a failure part way leaves no old version and at most
    /// a truncated new one.
    ///
    /// Like the rename it stands in for, the fallback publishes a new file. A
    /// symlink at the destination is replaced, not followed, and a process that
    /// holds the old file open does not see the new content.
    #[must_use]
    pub fn best_effort_cross_device(mut self, yes: bool) -> Self {
        self.best_effort_cross_device = yes;
        self
    }

    /// Atomically write `data` to `dest`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`], tagged with the publish step that failed.
    pub fn write(&self, dest: impl AsRef<Path>, data: &[u8]) -> Result<()> {
        self.commit(dest.as_ref(), |f| f.write_all(data), &OsSyncer, &OsRenamer)
    }

    /// Atomically write to `dest`, filling the staging file via the `fill`
    /// callback. Use this for zero-copy / streaming writes that should not be
    /// buffered into a single `&[u8]` first.
    ///
    /// The callback receives the staging file; it must write the complete
    /// payload. The mode, fsync, atomic rename, and directory fsync are applied
    /// after it returns.
    ///
    /// # Errors
    ///
    /// Returns [`Error`], tagged with the publish step that failed. An error
    /// from `fill` is reported as [`Error::Write`].
    pub fn write_with<F>(&self, dest: impl AsRef<Path>, fill: F) -> Result<()>
    where
        F: FnOnce(&mut File) -> io::Result<()>,
    {
        self.commit(dest.as_ref(), fill, &OsSyncer, &OsRenamer)
    }

    /// Like [`write`](Self::write), but with an injected [`Syncer`] and
    /// [`Renamer`] for fault-injection testing. Downstream crates use this
    /// (with the `testing` feature) to drive their own durability and
    /// failure-handling tests.
    ///
    /// # Errors
    ///
    /// Returns [`Error`], tagged with the publish step that failed.
    pub fn write_injected(
        &self,
        dest: impl AsRef<Path>,
        data: &[u8],
        syncer: &dyn Syncer,
        renamer: &dyn Renamer,
    ) -> Result<()> {
        self.commit(dest.as_ref(), |f| f.write_all(data), syncer, renamer)
    }

    fn commit<F>(
        &self,
        dest: &Path,
        fill: F,
        syncer: &dyn Syncer,
        renamer: &dyn Renamer,
    ) -> Result<()>
    where
        F: FnOnce(&mut File) -> io::Result<()>,
    {
        let parent = dest.parent().ok_or_else(|| Error::NoParent {
            path: dest.to_path_buf(),
        })?;
        // `Path::new("foo").parent()` yields an empty path — stage in the
        // current directory instead.
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };

        if self.create_dirs {
            std::fs::create_dir_all(parent).map_err(|source| Error::CreateParent {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        // Stage in the SAME directory as the destination so the rename is
        // atomic within one filesystem. `tempfile` creates the temp with
        // `O_CREAT|O_EXCL` at mode 0o600 (unique per call — concurrent writers
        // never collide).
        let mut tmp =
            tempfile::NamedTempFile::new_in(parent).map_err(|source| Error::CreateTemp {
                dir: parent.to_path_buf(),
                source,
            })?;

        fill(tmp.as_file_mut()).map_err(|source| Error::Write {
            dest: dest.to_path_buf(),
            source,
        })?;

        // Set the mode via `fchmod` on the fd, BEFORE the rename. `fchmod`
        // ignores the umask, so the destination lands at exactly the requested
        // mode with no transient wrong-mode window at the destination path.
        #[cfg(unix)]
        self.apply_access(tmp.as_file(), dest)?;

        if self.durability.syncs_file() {
            syncer
                .sync_file(tmp.as_file(), self.durability)
                .map_err(|source| Error::FsyncFile {
                    dest: dest.to_path_buf(),
                    source,
                })?;
        }

        match renamer.rename(tmp.path(), dest) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(crate::EXDEV) => {
                if self.best_effort_cross_device {
                    self.best_effort_publish(tmp.as_file_mut(), dest, syncer)?;
                } else {
                    return Err(Error::CrossDevice {
                        dest: dest.to_path_buf(),
                    });
                }
            }
            Err(source) => {
                return Err(Error::Rename {
                    dest: dest.to_path_buf(),
                    source,
                });
            }
        }
        // `tmp` is still in scope: after a successful rename its path no longer
        // exists (drop's delete is a harmless no-op); after any failure its
        // drop deletes the staging file — no turd is left behind.

        if self.durability.syncs_dir() {
            syncer.sync_dir(parent).map_err(|source| Error::FsyncDir {
                dir: parent.to_path_buf(),
                source,
            })?;
        }

        Ok(())
    }

    /// Set the owner, when one was asked for, and then the mode, through the
    /// open file. The order matters: `chown` clears setuid and setgid.
    #[cfg(unix)]
    fn apply_access(&self, file: &File, dest: &Path) -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
        let failed = |source| Error::SetMode {
            dest: dest.to_path_buf(),
            mode: self.mode.bits(),
            source,
        };
        let mut mode = self.mode;
        if let Some((uid, gid)) = self.owner {
            // The file's own metadata decides, not the result of `chown`: a
            // refusal is expected, and an ID of `u32::MAX` reports success
            // without changing anything.
            let _ = fchown(file, Some(uid), Some(gid));
            let now = file.metadata().map_err(failed)?;
            if (now.uid(), now.gid()) != (uid, gid) {
                mode = mode.without_owner();
            }
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode.bits()))
            .map_err(failed)
    }

    /// Non-atomic `EXDEV` fallback: unlink the destination, copy the staging
    /// file into a new file there, and apply the mode and fsync through that
    /// one descriptor. `create_new` refuses anything planted at the name in
    /// between, and nothing is opened or changed by path afterwards. Only
    /// reached when [`best_effort_cross_device`](Self::best_effort_cross_device)
    /// is enabled. The parent-directory fsync is performed by the caller.
    fn best_effort_publish(
        &self,
        staged: &mut File,
        dest: &Path,
        syncer: &dyn Syncer,
    ) -> Result<()> {
        let failed = |source| Error::Rename {
            dest: dest.to_path_buf(),
            source,
        };
        match std::fs::remove_file(dest) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(failed(e)),
            _ => {}
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(Mode::SECRET.bits());
        }
        let mut published = options.open(dest).map_err(failed)?;
        staged.rewind().map_err(failed)?;
        io::copy(staged, &mut published).map_err(failed)?;

        #[cfg(unix)]
        self.apply_access(&published, dest)?;

        if self.durability.syncs_file() {
            syncer
                .sync_file(&published, self.durability)
                .map_err(|source| Error::FsyncFile {
                    dest: dest.to_path_buf(),
                    source,
                })?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mode;
    use crate::inject::{
        CountingSyncer, CrossDeviceRenamer, FailingDirSyncer, FailingFileSyncer, FailingRenamer,
        OsRenamer, OsSyncer,
    };

    fn tmpdir() -> tempfile::TempDir {
        tempfile::tempdir().expect("create tempdir")
    }

    fn dir_entry_count(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .expect("read_dir")
            .filter_map(std::result::Result::ok)
            .count()
    }

    #[test]
    fn fsync_durability_syncs_file_and_dir_once_each_and_leaves_no_turd() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        let counter = CountingSyncer::default();
        WriteOptions::new(Mode::DATA)
            .durability(Durability::Fsync)
            .write_injected(&dest, b"data", &counter, &OsRenamer)
            .expect("write");
        assert_eq!(
            counter.file_sync_count(),
            1,
            "Fsync must fsync the file once"
        );
        assert_eq!(
            counter.dir_sync_count(),
            1,
            "Fsync must fsync the parent dir once"
        );
        assert_eq!(std::fs::read(&dest).expect("read"), b"data");
        assert_eq!(dir_entry_count(dir.path()), 1, "no .tmp turd may remain");
    }

    #[test]
    fn lazy_durability_performs_no_syncs() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        let counter = CountingSyncer::default();
        WriteOptions::new(Mode::DATA)
            .durability(Durability::Lazy)
            .write_injected(&dest, b"x", &counter, &OsRenamer)
            .expect("write");
        assert_eq!(counter.file_sync_count(), 0);
        assert_eq!(counter.dir_sync_count(), 0);
        assert_eq!(std::fs::read(&dest).expect("read"), b"x");
    }

    #[test]
    fn fdatasync_syncs_file_but_not_dir() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        let counter = CountingSyncer::default();
        WriteOptions::new(Mode::DATA)
            .durability(Durability::Fdatasync)
            .write_injected(&dest, b"x", &counter, &OsRenamer)
            .expect("write");
        assert_eq!(counter.file_sync_count(), 1);
        assert_eq!(
            counter.dir_sync_count(),
            0,
            "Fdatasync must not fsync the parent dir"
        );
    }

    #[test]
    fn file_fsync_failure_does_not_publish_destination() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        let err = WriteOptions::new(Mode::DATA)
            .write_injected(&dest, b"data", &FailingFileSyncer, &OsRenamer)
            .expect_err("file fsync failure must bubble");
        assert!(matches!(err, Error::FsyncFile { .. }), "got {err:?}");
        assert!(
            !dest.exists(),
            "destination must NOT be published when the file fsync failed"
        );
        assert_eq!(
            dir_entry_count(dir.path()),
            0,
            "no turd after a pre-rename failure"
        );
    }

    #[test]
    fn dir_fsync_failure_publishes_but_signals_non_durable() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        let err = WriteOptions::new(Mode::DATA)
            .durability(Durability::Fsync)
            .write_injected(&dest, b"data", &FailingDirSyncer, &OsRenamer)
            .expect_err("dir fsync failure must bubble");
        assert!(matches!(err, Error::FsyncDir { .. }), "got {err:?}");
        // Rename preceded the failing dir fsync, so the file IS on disk — the
        // Err is the signal "do not assume durable".
        assert!(
            dest.exists(),
            "destination is on disk; caller is signaled non-durable"
        );
        assert_eq!(std::fs::read(&dest).expect("read"), b"data");
    }

    #[test]
    fn cross_device_rename_fails_loud_by_default() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        let err = WriteOptions::new(Mode::DATA)
            .write_injected(&dest, b"data", &OsSyncer, &CrossDeviceRenamer)
            .expect_err("EXDEV must fail loud, not silently copy");
        assert!(matches!(err, Error::CrossDevice { .. }), "got {err:?}");
        assert!(!dest.exists(), "must NOT publish on a cross-device rename");
        assert_eq!(
            dir_entry_count(dir.path()),
            0,
            "no turd after a failed-loud EXDEV"
        );
    }

    #[test]
    fn best_effort_cross_device_falls_back_to_copy() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        WriteOptions::new(Mode::DATA)
            .best_effort_cross_device(true)
            .write_injected(&dest, b"data", &OsSyncer, &CrossDeviceRenamer)
            .expect("best-effort fallback must publish");
        assert_eq!(std::fs::read(&dest).expect("read"), b"data");
        assert_eq!(
            dir_entry_count(dir.path()),
            1,
            "only the destination remains after copy fallback"
        );
    }

    #[test]
    fn generic_rename_failure_does_not_publish() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        let err = WriteOptions::new(Mode::DATA)
            .write_injected(&dest, b"data", &OsSyncer, &FailingRenamer)
            .expect_err("rename failure must bubble");
        assert!(matches!(err, Error::Rename { .. }), "got {err:?}");
        assert!(!dest.exists());
    }

    #[test]
    fn destination_without_parent_is_rejected() {
        let err = WriteOptions::new(Mode::DATA)
            .write(Path::new("/"), b"data")
            .expect_err("root has no parent");
        assert!(matches!(err, Error::NoParent { .. }), "got {err:?}");
    }

    #[test]
    fn create_dirs_makes_missing_parents() {
        let dir = tmpdir();
        let dest = dir.path().join("a/b/c/obj");
        WriteOptions::new(Mode::DATA)
            .create_dirs(true)
            .write(&dest, b"deep")
            .expect("write into created dirs");
        assert_eq!(std::fs::read(&dest).expect("read"), b"deep");
    }

    #[test]
    fn missing_parent_without_create_dirs_errors() {
        let dir = tmpdir();
        let dest = dir.path().join("nope/obj");
        let err = WriteOptions::new(Mode::DATA)
            .write(&dest, b"x")
            .expect_err("missing parent without create_dirs must error");
        assert!(matches!(err, Error::CreateTemp { .. }), "got {err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn mode_secret_applies_0o600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        WriteOptions::new(Mode::SECRET)
            .write(&dest, b"secret")
            .expect("write");
        let m = std::fs::metadata(&dest).expect("stat").permissions().mode() & 0o7777;
        assert_eq!(m, 0o600, "Mode::SECRET must apply exactly 0o600");
    }

    #[test]
    fn write_with_streams_into_the_staging_file() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        WriteOptions::new(Mode::DATA)
            .write_with(&dest, |f| {
                f.write_all(b"chunk-1;")?;
                f.write_all(b"chunk-2")
            })
            .expect("streamed write");
        assert_eq!(std::fs::read(&dest).expect("read"), b"chunk-1;chunk-2");
    }

    // the best-effort EXDEV *copy* fallback must re-assert the requested
    // mode. `std::fs::copy` carries the staging file's 0o600; without the
    // explicit re-chmod a `Mode::DATA` file would silently land at 0o600 (or a
    // secret could land wider on a different source mode) — a mode-confusion
    // regression. Lock the re-assertion on the non-atomic path.
    #[cfg(unix)]
    #[test]
    fn best_effort_copy_fallback_reasserts_requested_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        WriteOptions::new(Mode::DATA)
            .best_effort_cross_device(true)
            .write_injected(&dest, b"data", &OsSyncer, &CrossDeviceRenamer)
            .expect("best-effort fallback must publish");
        let m = std::fs::metadata(&dest).expect("stat").permissions().mode() & 0o7777;
        assert_eq!(
            m, 0o644,
            "the copy fallback must re-assert Mode::DATA (0o644), not inherit the temp's 0o600"
        );
    }

    #[cfg(unix)]
    #[test]
    fn owner_keeps_the_mode_only_when_the_file_really_has_that_owner() {
        use std::os::unix::fs::MetadataExt;
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        let own = std::fs::metadata(dir.path()).expect("stat");
        let nobody = u32::MAX; // `chown` accepts this ID and changes nothing
        for (uid, gid, mode) in [
            (own.uid(), own.gid(), 0o664),
            (nobody, own.gid(), 0o644),
            (own.uid(), nobody, 0o644),
            (nobody, nobody, 0o644),
        ] {
            for renamer in [&OsRenamer as &dyn Renamer, &CrossDeviceRenamer] {
                WriteOptions::new(Mode::custom(0o664))
                    .owner(uid, gid)
                    .best_effort_cross_device(true)
                    .write_injected(&dest, b"x", &OsSyncer, renamer)
                    .expect("write");
                let meta = std::fs::metadata(&dest).expect("stat");
                assert_eq!(meta.mode() & 0o7777, mode, "{uid}:{gid}");
                assert_eq!((meta.uid(), meta.gid()), (own.uid(), own.gid()));
            }
        }
    }

    // Without an owner the caller's mode is applied as given, special bits too.
    #[cfg(unix)]
    #[test]
    fn an_explicit_mode_is_applied_exactly_when_no_owner_is_named() {
        use std::os::unix::fs::MetadataExt;
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        WriteOptions::new(Mode::custom(0o4775))
            .write(&dest, b"x")
            .expect("write");
        let mode = std::fs::metadata(&dest).expect("stat").mode();
        assert_eq!(mode & 0o7777, 0o4775);
    }

    // A destination that cannot be unlinked is an error, not a silent skip.
    #[test]
    fn best_effort_fallback_reports_a_destination_it_cannot_replace() {
        let dir = tmpdir();
        let dest = dir.path().join("obj");
        std::fs::create_dir(&dest).expect("mkdir");
        let err = WriteOptions::new(Mode::DATA)
            .best_effort_cross_device(true)
            .write_injected(&dest, b"x", &OsSyncer, &CrossDeviceRenamer)
            .expect_err("a directory is in the way");
        let Error::Rename { source, .. } = err else {
            panic!("got {err:?}");
        };
        // The cause, not its consequence: that the name is still taken.
        assert_ne!(source.kind(), io::ErrorKind::AlreadyExists);
        assert!(dest.is_dir());
    }

    // A symlink at the destination is replaced by the fallback as it is by the
    // rename: neither the copy nor the chmod may reach the file it points to.
    #[cfg(unix)]
    #[test]
    fn best_effort_fallback_never_follows_a_symlink_at_the_destination() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir();
        let key = dir.path().join("id_ed25519");
        std::fs::write(&key, b"private key").expect("seed");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let dest = dir.path().join("config");
        std::os::unix::fs::symlink(&key, &dest).expect("symlink");

        WriteOptions::new(Mode::DATA)
            .best_effort_cross_device(true)
            .write_injected(&dest, b"config", &OsSyncer, &CrossDeviceRenamer)
            .expect("fallback");
        assert_eq!(std::fs::read(&key).expect("read"), b"private key");
        let mode = std::fs::metadata(&key).expect("stat").permissions().mode();
        assert_eq!(mode & 0o7777, 0o600, "the chmod followed the symlink");
        let published = std::fs::symlink_metadata(&dest).expect("lstat");
        assert!(published.file_type().is_file());
        assert_eq!(std::fs::read(&dest).expect("read"), b"config");
    }

    // Whoever already holds the old file (an open descriptor, a hard link) must
    // not receive the new content through it.
    #[test]
    fn best_effort_fallback_publishes_a_new_file() {
        let dir = tmpdir();
        let dest = dir.path().join("token");
        std::fs::write(&dest, b"old and public").expect("seed");
        let held = dir.path().join("held");
        std::fs::hard_link(&dest, &held).expect("hard link");

        WriteOptions::new(Mode::SECRET)
            .best_effort_cross_device(true)
            .write_injected(&dest, b"the secret", &OsSyncer, &CrossDeviceRenamer)
            .expect("fallback");
        assert_eq!(std::fs::read(&dest).expect("read"), b"the secret");
        assert_eq!(std::fs::read(&held).expect("read"), b"old and public");
    }
}
