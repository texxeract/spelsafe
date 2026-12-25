// SPDX-License-Identifier: Apache-2.0
//! Fd sanity checks: verify a raw file descriptor targets an object a
//! stream may be written into before a raw write bypasses Rust's normal
//! buffered/locked stdio handles.
//!
//! A process's stdout is legitimately a terminal, a pipe, a socket, or a
//! regular file: `cmd > out.txt` is the most ordinary redirect a shell does.
//! What it never legitimately is: a directory, a block device, or a type the
//! platform does not report. Those are refused under every policy.
//!
//! A writer that must never land in a file — the classic bug class being a
//! racing `dup2` that re-targets `fd 1` onto an unintentionally opened secret
//! file — opts into [`FdTargetPolicy::StreamsOnly`], which refuses regular
//! files too. A shell redirect and a `dup2` race are indistinguishable from
//! inside the process, so that strictness is a per-writer choice, not the
//! default. Implemented entirely in safe Rust via [`rustix`]'s `fstat`
//! binding; this crate is `#![forbid(unsafe_code)]`.

use std::io;

use rustix::fd::AsFd;
use rustix::fs::{FileType, fstat};

use crate::error::StreamError;

/// The class of object a checked file descriptor currently targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FdTarget {
    /// A terminal (character device) — interactive use.
    Terminal,
    /// A pipe (FIFO) — piped to or from another process.
    Pipe,
    /// A connected socket.
    Socket,
    /// A regular file — a shell redirect such as `cmd > out.txt`.
    RegularFile,
}

/// Which descriptor targets a checked write accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum FdTargetPolicy {
    /// A terminal, pipe, socket, or regular file. The default, because a
    /// shell redirect into a file is ordinary use of any command-line tool.
    #[default]
    StreamsAndFiles,
    /// A terminal, pipe, or socket only: a regular file is refused. For a
    /// writer whose output must never land in a file, so that a descriptor
    /// raced onto one by `dup2` is refused rather than written into.
    StreamsOnly,
}

/// Verify that `fd` currently targets an object `policy` accepts. `raw_fd`
/// is used only to render a precise diagnostic if the check fails; pass the
/// descriptor's real numeric value (`1` for stdout).
///
/// # Errors
///
/// [`StreamError::UnexpectedFdTarget`] if `fd` targets a directory, symlink,
/// block device or unrecognized type, or a regular file under
/// [`FdTargetPolicy::StreamsOnly`]. [`StreamError::Io`] if the underlying
/// `fstat` syscall itself fails.
pub fn verify_fd_target(
    fd: impl AsFd,
    raw_fd: i32,
    policy: FdTargetPolicy,
) -> Result<FdTarget, StreamError> {
    let stat = fstat(fd).map_err(io::Error::from)?;
    match (FileType::from_raw_mode(stat.st_mode), policy) {
        (FileType::CharacterDevice, _) => Ok(FdTarget::Terminal),
        (FileType::Fifo, _) => Ok(FdTarget::Pipe),
        (FileType::Socket, _) => Ok(FdTarget::Socket),
        (FileType::RegularFile, FdTargetPolicy::StreamsAndFiles) => Ok(FdTarget::RegularFile),
        (other, _) => Err(StreamError::UnexpectedFdTarget {
            fd: raw_fd,
            detected: format!("{other:?}"),
        }),
    }
}

/// Verify that `fd 1` (stdout) currently targets an object `policy` accepts.
///
/// The answer is about `fd 1` at this moment. A writer from
/// [`SafeBufWriter::for_stdout`](crate::writer::SafeBufWriter::for_stdout)
/// makes the same check on the descriptor it goes on to write to.
///
/// # Errors
///
/// See [`verify_fd_target`].
pub fn verify_stdout_target(policy: FdTargetPolicy) -> Result<FdTarget, StreamError> {
    verify_fd_target(rustix::stdio::stdout(), 1, policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn regular_file_is_accepted_by_default() {
        let tmp = tempfile::NamedTempFile::new().expect("create temp file");
        let target = verify_fd_target(tmp.as_file(), 1, FdTargetPolicy::default())
            .expect("a regular file is a shell redirect and must be accepted by default");
        assert_eq!(target, FdTarget::RegularFile);
    }

    #[test]
    fn regular_file_is_rejected_under_streams_only() {
        let tmp = tempfile::NamedTempFile::new().expect("create temp file");
        let err = verify_fd_target(tmp.as_file(), 1, FdTargetPolicy::StreamsOnly)
            .expect_err("regular file must be rejected under StreamsOnly");
        assert!(matches!(err, StreamError::UnexpectedFdTarget { fd: 1, .. }));
    }

    #[test]
    fn directory_is_rejected_under_every_policy() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let handle = std::fs::File::open(dir.path()).expect("open dir");
        for policy in [FdTargetPolicy::StreamsAndFiles, FdTargetPolicy::StreamsOnly] {
            let err = verify_fd_target(&handle, 1, policy)
                .expect_err("a directory is never a stream target");
            assert!(matches!(err, StreamError::UnexpectedFdTarget { fd: 1, .. }));
        }
    }

    #[test]
    fn pipe_is_accepted_under_every_policy() {
        let (_read, write) = rustix::pipe::pipe().expect("create pipe");
        for policy in [FdTargetPolicy::StreamsAndFiles, FdTargetPolicy::StreamsOnly] {
            let target = verify_fd_target(&write, 1, policy).expect("pipe must be accepted");
            assert_eq!(target, FdTarget::Pipe);
        }
    }

    #[test]
    fn socket_is_accepted_under_every_policy() {
        let (a, _b) = UnixStream::pair().expect("create socket pair");
        for policy in [FdTargetPolicy::StreamsAndFiles, FdTargetPolicy::StreamsOnly] {
            let target = verify_fd_target(&a, 1, policy).expect("socket must be accepted");
            assert_eq!(target, FdTarget::Socket);
        }
    }

    #[test]
    fn default_policy_is_streams_and_files() {
        assert_eq!(FdTargetPolicy::default(), FdTargetPolicy::StreamsAndFiles);
    }

    #[test]
    fn verify_stdout_target_does_not_panic() {
        // fd 1 under `cargo test` is typically a pipe (captured output) or a
        // regular file (`--nocapture > log`); either is a legitimate,
        // deterministic outcome. The guard must be total, not assume stdout
        // is always a terminal.
        let _ = verify_stdout_target(FdTargetPolicy::StreamsOnly);
        let _ = verify_stdout_target(FdTargetPolicy::default());
    }
}
