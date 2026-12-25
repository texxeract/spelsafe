// SPDX-License-Identifier: Apache-2.0
//! The atomic, durable symlink-replace primitive (Unix only).
//!
//! `ln -sfn target link` is not atomic: it unlinks `link`, then creates the new
//! one, so a reader in between finds nothing, and a crash in between leaves
//! nothing. [`LinkOptions::link`] stages the new symlink under a unique name in
//! the link's own directory and `rename(2)`s it onto the link name, so a reader
//! sees the old target or the new one, never neither.

use std::path::Path;

use crate::inject::{OsRenamer, OsSyncer, Renamer, Syncer};
use crate::{Durability, Error, Result};

/// Builder for atomically pointing a symlink at a target.
///
/// A symlink holds no data apart from its directory entry, so its durability is
/// its parent directory's: every level above [`Durability::Lazy`] fsyncs the
/// parent once, after the rename. The default is [`Durability::Fsync`].
///
/// - The target is stored verbatim. A relative target stays relative and is
///   resolved against the link's directory, as with `symlink(2)`. It need not
///   exist.
/// - An existing symlink or file at the link path is replaced, never followed:
///   a link that points at a directory is replaced, and that directory is left
///   untouched.
/// - A real directory at the link path is refused with [`Error::Rename`]
///   (`rename(2)` will not put a non-directory over a directory).
///
/// ```
/// # fn main() -> Result<(), spelsafe_write::Error> {
/// let dir = std::env::temp_dir().join("spelsafe-write-link-doctest");
/// # std::fs::create_dir_all(&dir).ok();
/// let current = dir.join("current");
/// spelsafe_write::LinkOptions::new().link("1.2.3", &current)?;
/// assert_eq!(std::fs::read_link(&current).ok(), Some("1.2.3".into()));
/// # std::fs::remove_file(&current).ok();
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct LinkOptions {
    durability: Durability,
}

impl Default for LinkOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkOptions {
    /// Start a link replace at [`Durability::Fsync`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            durability: Durability::Fsync,
        }
    }

    /// Set the [`Durability`] level. Any level above [`Durability::Lazy`]
    /// fsyncs the parent directory; none touches the target.
    #[must_use]
    pub fn durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }

    /// Atomically make `link` a symlink to `target`. Argument order follows
    /// [`std::os::unix::fs::symlink`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`], tagged with the step that failed.
    pub fn link(&self, target: impl AsRef<Path>, link: impl AsRef<Path>) -> Result<()> {
        self.commit(target.as_ref(), link.as_ref(), &OsSyncer, &OsRenamer)
    }

    /// Like [`link`](Self::link), with an injected [`Syncer`] and [`Renamer`]
    /// for fault-injection tests.
    ///
    /// # Errors
    ///
    /// Returns [`Error`], tagged with the step that failed.
    pub fn link_injected(
        &self,
        target: impl AsRef<Path>,
        link: impl AsRef<Path>,
        syncer: &dyn Syncer,
        renamer: &dyn Renamer,
    ) -> Result<()> {
        self.commit(target.as_ref(), link.as_ref(), syncer, renamer)
    }

    fn commit(
        &self,
        target: &Path,
        link: &Path,
        syncer: &dyn Syncer,
        renamer: &dyn Renamer,
    ) -> Result<()> {
        let parent = link.parent().ok_or_else(|| Error::NoParent {
            path: link.to_path_buf(),
        })?;
        // `Path::new("foo").parent()` yields an empty path: stage in the
        // current directory instead.
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };

        // Stage beside the link so the rename stays within one directory, and
        // so within one filesystem. `make_in` retries on a name collision, so
        // concurrent callers never share a staging name. The guard removes the
        // staging link if anything below fails; `remove_file` on a symlink
        // removes the link, never its target.
        let staged = tempfile::Builder::new()
            .prefix(".spelsafe-link-")
            .make_in(parent, |path| std::os::unix::fs::symlink(target, path))
            .map_err(|source| Error::CreateLink {
                dir: parent.to_path_buf(),
                target: target.to_path_buf(),
                source,
            })?;

        // Any rename failure, EXDEV included, is reported as `Rename` with the
        // OS error intact. There is no copy fallback for a link, so the
        // `CrossDevice` remedy (`best_effort_cross_device`) does not apply.
        renamer
            .rename(staged.path(), link)
            .map_err(|source| Error::Rename {
                dest: link.to_path_buf(),
                source,
            })?;
        // After the rename the staging name no longer exists, so the guard's
        // removal on drop is a no-op.
        drop(staged);

        if !matches!(self.durability, Durability::Lazy) {
            syncer.sync_dir(parent).map_err(|source| Error::FsyncDir {
                dir: parent.to_path_buf(),
                source,
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inject::{CountingSyncer, FailingDirSyncer, FailingRenamer};
    use std::fs;
    use std::path::PathBuf;

    fn tmpdir() -> tempfile::TempDir {
        tempfile::tempdir().expect("create tempdir")
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn target_of(link: &Path) -> PathBuf {
        fs::read_link(link).expect("read_link")
    }

    #[test]
    fn creates_a_link_when_absent_and_leaves_no_staging_entry() {
        let dir = tmpdir();
        let link = dir.path().join("current");
        LinkOptions::new().link("1.0.0", &link).expect("link");
        assert_eq!(target_of(&link), PathBuf::from("1.0.0"));
        assert_eq!(entries(dir.path()), ["current"]);
    }

    #[test]
    fn replaces_a_link_and_stores_the_relative_target_verbatim() {
        let dir = tmpdir();
        let link = dir.path().join("current");
        LinkOptions::new().link("1.0.0", &link).expect("first");
        LinkOptions::new().link("../2.0.0", &link).expect("second");
        assert_eq!(target_of(&link), PathBuf::from("../2.0.0"));
        assert_eq!(entries(dir.path()), ["current"]);
    }

    #[test]
    fn replaces_a_link_to_a_directory_without_following_it() {
        let dir = tmpdir();
        fs::create_dir(dir.path().join("old")).expect("old");
        fs::write(dir.path().join("old/keep"), b"k").expect("keep");
        fs::create_dir(dir.path().join("new")).expect("new");
        let link = dir.path().join("current");
        std::os::unix::fs::symlink("old", &link).expect("seed");
        LinkOptions::new().link("new", &link).expect("relink");
        assert_eq!(target_of(&link), PathBuf::from("new"));
        assert_eq!(entries(&dir.path().join("old")), ["keep"]);
        assert!(
            !dir.path().join("new/old").exists(),
            "must not link inside the old target"
        );
    }

    #[test]
    fn replaces_a_regular_file() {
        let dir = tmpdir();
        let link = dir.path().join("current");
        fs::write(&link, b"file").expect("seed");
        LinkOptions::new().link("1.0.0", &link).expect("link");
        assert_eq!(target_of(&link), PathBuf::from("1.0.0"));
    }

    #[test]
    fn allows_a_dangling_target() {
        let dir = tmpdir();
        let link = dir.path().join("current");
        LinkOptions::new().link("missing", &link).expect("link");
        assert_eq!(target_of(&link), PathBuf::from("missing"));
        assert!(!link.exists(), "the link dangles, as symlink(2) allows");
    }

    #[test]
    fn refuses_to_replace_a_directory_and_leaves_no_staging_entry() {
        let dir = tmpdir();
        let link = dir.path().join("current");
        fs::create_dir(&link).expect("dir");
        let err = LinkOptions::new()
            .link("1.0.0", &link)
            .expect_err("a directory must be refused");
        assert!(matches!(err, Error::Rename { .. }), "got {err:?}");
        assert!(fs::symlink_metadata(&link).expect("meta").is_dir());
        assert_eq!(entries(dir.path()), ["current"]);
    }

    #[test]
    fn a_failed_rename_keeps_the_old_link_and_leaves_no_staging_entry() {
        let dir = tmpdir();
        let link = dir.path().join("current");
        LinkOptions::new().link("1.0.0", &link).expect("seed");
        let err = LinkOptions::new()
            .link_injected("2.0.0", &link, &OsSyncer, &FailingRenamer)
            .expect_err("rename failure must bubble");
        assert!(matches!(err, Error::Rename { .. }), "got {err:?}");
        assert_eq!(target_of(&link), PathBuf::from("1.0.0"));
        assert_eq!(entries(dir.path()), ["current"]);
    }

    #[test]
    fn a_missing_parent_is_create_link() {
        let dir = tmpdir();
        let link = dir.path().join("absent/current");
        let err = LinkOptions::new()
            .link("1.0.0", &link)
            .expect_err("no parent dir");
        assert!(matches!(err, Error::CreateLink { .. }), "got {err:?}");
    }

    #[test]
    fn the_root_has_no_parent() {
        let err = LinkOptions::new().link("x", "/").expect_err("root");
        assert!(matches!(err, Error::NoParent { .. }), "got {err:?}");
    }

    #[test]
    fn each_level_above_lazy_fsyncs_the_parent_once_and_never_a_file() {
        for (durability, dir_syncs) in [
            (Durability::Lazy, 0),
            (Durability::Fdatasync, 1),
            (Durability::Fsync, 1),
            (Durability::Paranoid, 1),
        ] {
            let dir = tmpdir();
            let counter = CountingSyncer::default();
            LinkOptions::new()
                .durability(durability)
                .link_injected("t", dir.path().join("l"), &counter, &OsRenamer)
                .expect("link");
            assert_eq!(counter.dir_sync_count(), dir_syncs, "{durability:?}");
            assert_eq!(counter.file_sync_count(), 0, "{durability:?}");
        }
    }

    #[test]
    fn a_failed_dir_fsync_publishes_but_signals_non_durable() {
        let dir = tmpdir();
        let link = dir.path().join("current");
        let err = LinkOptions::new()
            .link_injected("1.0.0", &link, &FailingDirSyncer, &OsRenamer)
            .expect_err("dir fsync failure must bubble");
        assert!(matches!(err, Error::FsyncDir { .. }), "got {err:?}");
        assert_eq!(target_of(&link), PathBuf::from("1.0.0"));
    }
}
