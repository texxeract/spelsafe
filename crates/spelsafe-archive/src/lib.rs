// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

//! Durable pre-write archive — retain what a file held *before* something
//! replaced it.
//!
//! A generator, formatter, or codemod that rewrites a file in place destroys
//! whatever that file held. Usually that is fine: the content is reproducible.
//! Sometimes it is not, and the discovery comes later — a committed artifact
//! carried hand-authored content nobody re-read, a codemod ran over a file it
//! should not have. This crate makes the prior content recoverable without the
//! caller having to remember to think about it.
//!
//! # Layering
//!
//! This is policy over [`spelsafe_write`], never a replacement for it. Deciding
//! WHAT to retain and WHEN is archiving; publishing the replacement atomically
//! is [`spelsafe_write`]'s job, and [`Archive::replace`] delegates to it.
//!
//! It is a separate crate rather than a feature of [`spelsafe_write`] for a reason
//! that is not stylistic: [`spelsafe_write`] writes secrets ([`Mode::SECRET`]).
//! Archiving folded into the writer would retain a second copy of every
//! credential written through it, and Cargo feature unification means a
//! `write/archive` feature could not contain that — one crate anywhere in the
//! graph enabling it would enable it for all. Retention has to be a per-call
//! decision, which makes it a separate API.
//!
//! # Secrets are opt-in, not refused
//!
//! Archiving secret-mode content is a legitimate primary use — durably
//! retaining an encrypted password database before overwriting it is exactly
//! what this crate is for. So [`Archive`] does not refuse it; it requires the
//! caller to say so once, via [`Archive::with_secrets`].
//!
//! Opting in never means opting out of the hardening. A secret-mode archive
//! gets it automatically and non-negotiably:
//!
//! - the archive root is created `0o700`, always, for every archive, and an
//!   existing root that another user owns or can write to is refused;
//! - every blob and the index are `0o600`, whatever mode the source had;
//! - [`Archive::restore`] puts the recorded mode back.
//!
//! # What restoring trusts
//!
//! The archived file may have belonged to someone else, so a restore gives back
//! access only as far as it can give back the owner it was granted by:
//!
//! - Setuid, setgid and sticky are recorded but never restored. The content may
//!   be another user's, and the restored file may be yours.
//! - The recorded owner and group are restored with the mode. When the process
//!   may not do that, or the record predates owners, the file is yours and the
//!   mode is reduced by [`Mode::without_owner`].
//! - A POSIX ACL is not archived. Its mask shows up as the file's group bits, so
//!   a file that had one is restored for its owner only. A restored file does
//!   not take the directory's default ACL either.
//! - A blob is restored only if its content still has the hash it is filed
//!   under.
//!
//! Only regular files are archived. A symlink is refused rather than followed:
//! replacing it would destroy the link with no record of it, and restoring
//! would publish the target's content under the link's name. Symlinks in the
//! directories leading to the file are followed as usual.
//!
//! # Recording
//!
//! Blobs are content-addressed by BLAKE3, so re-archiving unchanged content
//! costs one index line rather than a copy. The index is append-only JSONL
//! keyed by ABSOLUTE path — a single per-user archive then serves many
//! checkouts and worktrees without collapsing their histories together.

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::OFlags;
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use spelsafe_write::inject::{OsSyncer, Syncer};
use spelsafe_write::{Mode, WriteOptions};

/// Result alias for archive operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Permissions for the archive root and its subdirectories.
///
/// Owner-only, unconditionally. The root may hold a snapshot of anything the
/// caller archived, so it is only ever as private as its least private
/// possible member.
const ROOT_DIR_MODE: u32 = 0o700;

/// Permissions for the index. It records absolute paths of everything
/// archived, which is itself worth keeping owner-only.
const INDEX_FILE_MODE: u32 = 0o600;

/// Filename of the append-only index inside the archive root.
const INDEX_FILE: &str = "index.jsonl";

/// Directory holding content-addressed blobs inside the archive root.
const BLOBS_DIR: &str = "blobs";

/// The extended attribute that holds a file's POSIX access ACL.
const ACCESS_ACL: &str = "system.posix_acl_access";

/// The user and group a file belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Owner {
    /// Numeric user ID.
    pub uid: u32,
    /// Numeric group ID.
    pub gid: u32,
}

/// One archived version of one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Record {
    /// Absolute path the content was archived FROM.
    pub path: PathBuf,
    /// BLAKE3 of the archived bytes; also the blob's address.
    pub hash: String,
    /// Size of the archived content in bytes.
    pub size: u64,
    /// Unix permission bits the source file carried, as found. Restoring
    /// applies less; see the crate docs.
    pub mode: u32,
    /// Who owned the source file. Absent from records written before owners
    /// were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
    /// Whether a POSIX ACL was in force, which makes the group bits of `mode`
    /// its mask and not what the group could do.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acl: bool,
    /// Seconds since the Unix epoch at which the snapshot was taken.
    pub archived_at: u64,
    /// Optional caller-supplied label for what did the replacing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
}

impl Record {
    /// Options that publish a file with the access this version had, as far as
    /// that can be given back.
    fn write_options(&self) -> WriteOptions {
        let mode = Mode::custom(self.mode & if self.acl { 0o700 } else { 0o777 });
        match self.owner {
            Some(Owner { uid, gid }) => WriteOptions::new(mode).owner(uid, gid),
            None => WriteOptions::new(mode.without_owner()),
        }
    }
}

/// Why an archive operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The archive root could not be resolved or created.
    #[error("archive root {root}: {source}")]
    Root {
        /// The root that could not be prepared.
        root: PathBuf,
        /// Underlying IO failure.
        source: std::io::Error,
    },
    /// The source file could not be read for snapshotting.
    #[error("read {path} to archive it: {source}")]
    ReadSource {
        /// The file that could not be read.
        path: PathBuf,
        /// Underlying IO failure.
        source: std::io::Error,
    },
    /// The path names something other than a regular file.
    #[error("{path} is not a regular file; archive the file a symlink points to by its own path")]
    NotRegular {
        /// The symlink, directory, pipe or device.
        path: PathBuf,
    },
    /// A blob's content no longer has the hash it is filed under.
    #[error("archived version {hash} is damaged or was tampered with; nothing was restored")]
    Corrupt {
        /// The version that could not be trusted.
        hash: String,
    },
    /// The path could not be made absolute, so it could not be indexed.
    #[error("resolve {path} to an absolute path: {source}")]
    Resolve {
        /// The path that could not be resolved.
        path: PathBuf,
        /// Underlying IO failure.
        source: std::io::Error,
    },
    /// Secret-mode content was archived without opting in.
    #[error(
        "{path} has mode {mode:04o} (owner-only), which this archive is not configured to \
         retain — call Archive::with_secrets() to opt in; every blob is written 0o600"
    )]
    SecretNotOptedIn {
        /// The owner-only file that was not archived.
        path: PathBuf,
        /// The mode that triggered the refusal.
        mode: u32,
    },
    /// Writing the blob or the index failed.
    #[error("archive store: {source}")]
    Store {
        /// Underlying write failure.
        source: spelsafe_write::Error,
    },
    /// The index could not be read or appended to.
    #[error("archive index {path}: {source}")]
    Index {
        /// The index file.
        path: PathBuf,
        /// Underlying IO failure.
        source: std::io::Error,
    },
    /// A requested version is not in the archive.
    #[error("no archived version {hash} for {path}")]
    NoSuchVersion {
        /// The path whose history was searched.
        path: PathBuf,
        /// The hash that was not found.
        hash: String,
    },
    /// The application's name or the host environment gives no archive root.
    #[error(transparent)]
    Env(spelsafe_error::Error),
}

impl From<spelsafe_write::Error> for Error {
    fn from(source: spelsafe_write::Error) -> Self {
        Self::Store { source }
    }
}

impl Error {
    /// A stable, machine-matchable code. Branch on this, never on the message.
    #[cfg(feature = "spelsafe-error")]
    #[must_use]
    fn wire_code(&self) -> &str {
        match self {
            Error::Root { .. } => "ARCHIVE_ROOT",
            Error::ReadSource { .. } => "ARCHIVE_READ_SOURCE",
            Error::NotRegular { .. } => "ARCHIVE_NOT_REGULAR",
            Error::Corrupt { .. } => "ARCHIVE_CORRUPT",
            Error::Resolve { .. } => "ARCHIVE_RESOLVE",
            Error::SecretNotOptedIn { .. } => "ARCHIVE_SECRET_NOT_OPTED_IN",
            Error::Store { .. } => "ARCHIVE_STORE",
            Error::Index { .. } => "ARCHIVE_INDEX",
            Error::NoSuchVersion { .. } => "ARCHIVE_NO_SUCH_VERSION",
            Error::Env(inner) => inner.code(),
        }
    }
}

/// Bridge an archive failure into the family's unified error vocabulary,
/// preserving the step-tagged `ARCHIVE_*` code and the full message.
#[cfg(feature = "spelsafe-error")]
impl From<Error> for spelsafe_error::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Env(inner) => inner,
            other => {
                let code = other.wire_code();
                spelsafe_error::Error::External {
                    code: code.to_owned(),
                    message: other.to_string(),
                    recoverable: false,
                }
            }
        }
    }
}

/// A durable archive rooted at one directory.
///
/// Cheap to clone; [`Archive::with_secrets`] returns a distinct handle, so a
/// program that writes both ordinary and secret-mode files can hold one of
/// each and have the distinction visible at the call site.
#[derive(Debug, Clone)]
pub struct Archive {
    root: PathBuf,
    secrets: bool,
    tool: Option<String>,
}

impl Archive {
    /// Open (creating if absent) an archive at an explicit root.
    ///
    /// # Errors
    /// Returns [`Error::Root`] if the root cannot be created at owner-only
    /// permissions (`0o700`), or exists and another user owns it or can write
    /// to it: they could plant or swap what a later restore publishes.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        Self::open(root.into(), &OsSyncer)
    }

    fn open(root: PathBuf, syncer: &dyn Syncer) -> Result<Self> {
        prepare_dir(&root, syncer)?;
        prepare_dir(&root.join(BLOBS_DIR), syncer)?;
        Ok(Self {
            root,
            secrets: false,
            tool: None,
        })
    }

    /// Open the canonical per-application archive under the user's state
    /// directory.
    ///
    /// The location comes from the same XDG resolution the rest of the family
    /// uses, so archives land in one predictable place rather than wherever
    /// each caller decided. Callers that want a different root use
    /// [`Archive::new`]; there is no implicit global default.
    ///
    /// # Errors
    /// Returns [`Error::Env`] if `app` is not a single path component (it is
    /// empty, absolute, or holds a separator or `..`), or if neither the state
    /// home nor the data home can be resolved (the message names both XDG
    /// variables and `HOME`), and [`Error::Root`] if the archive directory
    /// cannot be created. Nothing is created before the root is known.
    pub fn for_app(app: &str, env: &spelsafe_env::HostEnv) -> Result<Self> {
        spelsafe_env::check_app_name(app).map_err(Error::Env)?;
        let base = env
            .resolve_first(&[spelsafe_env::BaseDir::State, spelsafe_env::BaseDir::Data])
            .map_err(Error::Env)?;
        Self::new(base.join(app).join("archive"))
    }

    /// Permit archiving owner-only (secret-mode) content.
    ///
    /// Retaining an encrypted database or a key file is a legitimate use, so
    /// this is opt-in rather than forbidden. It does not relax anything: blobs
    /// are still `0o600` and the root is still `0o700`.
    #[must_use]
    pub fn with_secrets(mut self) -> Self {
        self.secrets = true;
        self
    }

    /// Label records with the tool doing the replacing, for later forensics.
    #[must_use]
    pub fn with_tool(mut self, tool: impl Into<String>) -> Self {
        self.tool = Some(tool.into());
        self
    }

    /// The directory this archive stores into.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Snapshot whatever `path` currently holds, without modifying it.
    ///
    /// This is the entry point for procedural modifications that never go
    /// through [`spelsafe_write`] at all — an in-place `sed`, a formatter, a
    /// codemod. Returns `Ok(None)` when the file does not exist: there is
    /// nothing to lose, which is not an error.
    ///
    /// # Errors
    /// Returns [`Error::SecretNotOptedIn`] for owner-only files unless
    /// [`Archive::with_secrets`] was called, [`Error::NotRegular`] for a
    /// symlink or anything else that is not a regular file, or an IO/store
    /// error.
    pub fn snapshot(&self, path: impl AsRef<Path>) -> Result<Option<Record>> {
        let path = path.as_ref();
        match Source::read(path)? {
            Some(source) => self.store(path, &source, &OsSyncer).map(Some),
            None => Ok(None),
        }
    }

    /// Archive what `dest` holds, then atomically replace it with `data`.
    ///
    /// The snapshot happens first and a failure to archive aborts the write —
    /// proceeding would perform exactly the unrecorded destruction this crate
    /// exists to prevent.
    ///
    /// # Errors
    /// Returns [`Error::SecretNotOptedIn`] when `dest` currently holds
    /// owner-only content and secrets were not opted in, or an IO/store/write
    /// error.
    pub fn replace(
        &self,
        dest: impl AsRef<Path>,
        data: &[u8],
        options: WriteOptions,
    ) -> Result<Option<Record>> {
        let dest = dest.as_ref();
        let record = self.snapshot(dest)?;
        options.write(dest, data)?;
        Ok(record)
    }

    /// Archive what `dest` holds, then atomically replace it with `data`,
    /// keeping the access `dest` had.
    ///
    /// The new file gets the old one's owner, group and permission bits, read
    /// together with the archived content and under the same limits as a
    /// [restore](Archive::restore): no setuid, setgid or ACL, and a reduced
    /// mode when the owner cannot be kept. Whoever could read or write the old
    /// file can read or write `data`, so for content that is more private than
    /// what it replaces, name the mode with [`Archive::replace`]. A `dest` that
    /// does not exist is created with [`Mode::DATA`].
    ///
    /// # Errors
    /// As [`Archive::replace`].
    pub fn replace_in_kind(&self, dest: impl AsRef<Path>, data: &[u8]) -> Result<Option<Record>> {
        let dest = dest.as_ref();
        let record = self.snapshot(dest)?;
        match &record {
            Some(record) => publish(dest, data, record)?,
            None => WriteOptions::new(Mode::DATA).write(dest, data)?,
        }
        Ok(record)
    }

    /// Every archived version of `path`, oldest first.
    ///
    /// # Errors
    /// Returns [`Error::Index`] if the index cannot be read.
    pub fn versions(&self, path: impl AsRef<Path>) -> Result<Vec<Record>> {
        let target = absolutize(path.as_ref())?;
        Ok(self
            .read_index()?
            .into_iter()
            .filter(|r| r.path == target)
            .collect())
    }

    /// Restore a previously archived version back to its original path.
    ///
    /// The CURRENT content is snapshotted first, so restoring is itself
    /// reversible — a restore to the wrong version is not a second way to lose
    /// data.
    ///
    /// # Errors
    /// Returns [`Error::NoSuchVersion`] if `hash` is not in this path's
    /// history, [`Error::Corrupt`] if the archived content no longer matches
    /// it, or an IO/store/write error.
    pub fn restore(&self, path: impl AsRef<Path>, hash: &str) -> Result<Record> {
        let path = path.as_ref();
        let target = absolutize(path)?;
        let record = self
            .versions(path)?
            .into_iter()
            .rfind(|r| r.hash == hash)
            .ok_or_else(|| Error::NoSuchVersion {
                path: target,
                hash: hash.to_owned(),
            })?;
        let corrupt = || Error::Corrupt {
            hash: record.hash.clone(),
        };
        // Parsing the hash is what keeps a crafted index line from naming a
        // path outside the blob directory.
        let address = blake3::Hash::from_hex(&record.hash).map_err(|_| corrupt())?;
        let blob = self.blob_path(address);
        let data = match Source::read(&blob)? {
            Some(found) if blake3::hash(&found.data) == address => found.data,
            Some(_) => return Err(corrupt()),
            None => {
                return Err(Error::ReadSource {
                    path: blob,
                    source: std::io::ErrorKind::NotFound.into(),
                });
            }
        };
        let _ = self.snapshot(path)?;
        publish(path, &data, &record)?;
        Ok(record)
    }

    /// Absolute path of the blob addressing `hash`.
    fn blob_path(&self, hash: blake3::Hash) -> PathBuf {
        // Two-character fanout keeps any single directory from accumulating
        // every blob in the archive.
        let hex = hash.to_hex();
        let (prefix, rest) = hex.split_at(2);
        self.root.join(BLOBS_DIR).join(prefix).join(rest)
    }

    /// Write the blob (unless an intact one is there) and append the index
    /// entry. Both are on stable storage when this returns, with every
    /// directory entry that leads to them: the caller goes on to replace the
    /// only other copy.
    fn store(&self, path: &Path, source: &Source, syncer: &dyn Syncer) -> Result<Record> {
        let mode = source.mode;
        if is_owner_only(mode) && !self.secrets {
            return Err(Error::SecretNotOptedIn {
                path: path.to_path_buf(),
                mode,
            });
        }
        let hash = blake3::hash(&source.data);
        let blob = self.blob_path(hash);
        let intact = matches!(
            Source::read(&blob),
            Ok(Some(found)) if found.data == source.data && is_owner_only(found.mode)
        );
        if !intact {
            if let Some(parent) = blob.parent() {
                prepare_dir(parent, syncer)?;
            }
            // Owner-only whatever the source's mode was: the archive is private,
            // and one content may be shared by files of different modes.
            WriteOptions::new(Mode::SECRET).write(&blob, &source.data)?;
        }
        let record = Record {
            path: absolutize(path)?,
            hash: hash.to_hex().to_string(),
            size: source.data.len() as u64,
            mode,
            owner: Some(source.owner),
            acl: source.acl,
            archived_at: now_secs(),
            tool: self.tool.clone(),
        };
        self.append_index(&record, syncer)?;
        Ok(record)
    }

    /// Append one record to the index.
    ///
    /// A record counts once its line break is written. What a full disk or a
    /// crash left of a line is cut off, so that it cannot run into the next
    /// record and make every history in the index unreadable.
    fn append_index(&self, record: &Record, syncer: &dyn Syncer) -> Result<()> {
        let path = self.root.join(INDEX_FILE);
        let failed = |source| Error::Index {
            path: path.clone(),
            source,
        };
        let mut line =
            serde_json::to_string(record).map_err(|e| failed(std::io::Error::other(e)))?;
        line.push('\n');
        let mut file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(INDEX_FILE_MODE)
            .open(&path)
            .map_err(failed)?;
        // One writer at a time: a line that another one is still writing must
        // not be taken for a broken one. Closing the file releases the lock.
        file.lock().map_err(failed)?;
        let complete = complete_len(&file).map_err(failed)?;
        file.set_len(complete).map_err(failed)?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|source| {
                // Best effort: the next append cuts it off as well.
                let _ = file.set_len(complete);
                failed(source)
            })?;
        // The first record may have made the file.
        if complete == 0 {
            syncer.sync_dir(&self.root).map_err(failed)?;
        }
        Ok(())
    }

    /// Read every record in the index, oldest first.
    fn read_index(&self) -> Result<Vec<Record>> {
        let path = self.root.join(INDEX_FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => return Err(Error::Index { path, source }),
        };
        complete_lines(&bytes)
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.trim_ascii().is_empty())
            .map(|line| {
                serde_json::from_slice(line).map_err(|e| Error::Index {
                    path: path.clone(),
                    source: std::io::Error::other(e),
                })
            })
            .collect()
    }
}

/// `index` up to its last line break. A line without one was never finished,
/// and the append that wrote it did not report success.
fn complete_lines(index: &[u8]) -> &[u8] {
    let end = index.iter().rposition(|byte| *byte == b'\n');
    &index[..end.map_or(0, |at| at + 1)]
}

/// Length of the [`complete_lines`] of an index file. Reads one byte when the
/// last append finished, which is the ordinary case.
fn complete_len(index: &fs::File) -> std::io::Result<u64> {
    let len = index.metadata()?.len();
    let Some(last) = len.checked_sub(1) else {
        return Ok(0);
    };
    let mut byte = [0];
    index.read_exact_at(&mut byte, last)?;
    if byte == *b"\n" {
        return Ok(len);
    }
    let mut bytes = Vec::new();
    (&mut &*index).read_to_end(&mut bytes)?;
    Ok(complete_lines(&bytes).len() as u64)
}

/// A regular file's content and access, all taken from one open descriptor.
///
/// Looking the path up once per question would let whoever controls the name
/// answer each from a different file: a secret's content with a decoy's mode.
struct Source {
    data: Vec<u8>,
    mode: u32,
    owner: Owner,
    acl: bool,
}

impl Source {
    /// Read `path`, or `None` when nothing is there. Never follows a symlink at
    /// the path itself and never waits on a pipe.
    fn read(path: &Path) -> Result<Option<Self>> {
        let failed = |source| Error::ReadSource {
            path: path.to_path_buf(),
            source,
        };
        let not_regular = || Error::NotRegular {
            path: path.to_path_buf(),
        };
        let opened = fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                OFlags::NOFOLLOW
                    .union(OFlags::NONBLOCK)
                    .bits()
                    .cast_signed(),
            )
            .open(path);
        let mut file = match opened {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file()) => {
                // A symlink, a socket, or a device this process may not open.
                drop(e);
                return Err(not_regular());
            }
            Err(e) => return Err(failed(e)),
        };
        let meta = file.metadata().map_err(failed)?;
        if !meta.is_file() {
            return Err(not_regular());
        }
        let acl = has_acl(&file);
        let mut data = Vec::new();
        file.read_to_end(&mut data).map_err(failed)?;
        Ok(Some(Self {
            data,
            mode: meta.mode() & 0o7777,
            owner: Owner {
                uid: meta.uid(),
                gid: meta.gid(),
            },
            acl,
        }))
    }
}

/// Write `data` to `dest` with the access `record` had.
fn publish(dest: &Path, data: &[u8], record: &Record) -> Result<()> {
    record.write_options().write_with(dest, |staged| {
        staged.write_all(data)?;
        drop_acl(staged)
    })?;
    Ok(())
}

/// Whether a POSIX ACL is in force on `file`. A filesystem that cannot say is
/// taken to have one, which only makes a later restore stricter. Only Linux
/// keeps ACLs in an attribute, so elsewhere the answer is always no.
fn has_acl(file: &fs::File) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let found = !matches!(
        rustix::fs::fgetxattr(file, ACCESS_ACL, &mut [0u8; 0][..]),
        Err(Errno::NODATA | Errno::OPNOTSUPP)
    );
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let (found, _) = (false, file);
    found
}

/// Remove the ACL a new file inherited from its directory's default one.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn drop_acl(file: &fs::File) -> std::io::Result<()> {
    match rustix::fs::fremovexattr(file, ACCESS_ACL) {
        Ok(()) | Err(Errno::NODATA | Errno::OPNOTSUPP) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// POSIX ACLs are stored in this attribute on Linux only.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn drop_acl(_file: &fs::File) -> std::io::Result<()> {
    Ok(())
}

/// Whether a mode grants no access beyond its owner.
fn is_owner_only(mode: u32) -> bool {
    mode & 0o077 == 0
}

/// Seconds since the Unix epoch, saturating at the epoch on a clock before it.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Make `path` absolute without requiring it to exist.
///
/// The index is keyed on absolute paths so one per-user archive can serve many
/// checkouts and worktrees without merging their histories.
fn absolutize(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .map_err(|source| Error::Resolve {
            path: path.to_path_buf(),
            source,
        })
}

/// Create a directory at [`ROOT_DIR_MODE`], or check that an existing one can
/// be trusted: owned by this user or root, and writable by no one else. The
/// entry of every directory made is synced.
fn prepare_dir(dir: &Path, syncer: &dyn Syncer) -> Result<()> {
    let failed = |source| Error::Root {
        root: dir.to_path_buf(),
        source,
    };
    let missing: Vec<&Path> = dir.ancestors().take_while(|dir| !dir.exists()).collect();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(ROOT_DIR_MODE)
        .create(dir)
        .map_err(failed)?;
    for parent in missing.iter().filter_map(|made| made.parent()) {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        syncer.sync_dir(parent).map_err(failed)?;
    }
    let meta = fs::metadata(dir).map_err(failed)?;
    let trusted_owner = [0, rustix::process::geteuid().as_raw()].contains(&meta.uid());
    if meta.mode() & 0o022 != 0 || !trusted_owner {
        return Err(failed(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "writable by other users, who could change what a restore publishes",
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use super::*;
    use spelsafe_write::Durability;
    use std::sync::Mutex;

    /// Records the directories synced.
    #[derive(Default)]
    struct Synced(Mutex<Vec<PathBuf>>);

    impl Synced {
        fn take(&self) -> Vec<PathBuf> {
            std::mem::take(&mut *self.0.lock().expect("lock"))
        }
    }

    impl Syncer for Synced {
        fn sync_file(&self, _: &fs::File, _: Durability) -> std::io::Result<()> {
            Ok(())
        }

        fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
            self.0.lock().expect("lock").push(dir.to_path_buf());
            Ok(())
        }
    }

    /// A file in a directory whose own entry is lost with the power is lost
    /// as well, however well it was synced itself.
    #[test]
    fn every_directory_that_gets_a_new_entry_is_synced() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let (state, app) = (tmp.path().join("state"), tmp.path().join("state/app"));
        let syncer = Synced::default();
        let archive = Archive::open(app.clone(), &syncer).expect("open");
        assert_eq!(
            syncer.take(),
            [state, tmp.path().to_path_buf(), app.clone()],
            "the entries of app, state and blobs"
        );

        let file = tmp.path().join("f");
        fs::write(&file, "content").expect("write");
        let source = Source::read(&file).expect("read").expect("there");
        let source = Source {
            mode: 0o644,
            ..source
        };
        archive.store(&file, &source, &syncer).expect("store");
        assert_eq!(
            syncer.take(),
            [app.join(BLOBS_DIR), app],
            "the entries of the blob's directory and of the index"
        );
        archive.store(&file, &source, &syncer).expect("store");
        assert!(syncer.take().is_empty(), "nothing new");
    }
}
