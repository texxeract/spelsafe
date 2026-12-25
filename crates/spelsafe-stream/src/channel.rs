// SPDX-License-Identifier: Apache-2.0
//! Dedicated output channels.
//!
//! Some output must never reach a process's stdout or stderr: recovery
//! phrases, key material, anything a parent wants to receive privately. Those
//! two streams are routinely captured (terminal scrollback, a log collector, a
//! shell that records everything a command prints), so "stdout is not a
//! terminal" is no safety property at all: a guard that only refuses a
//! terminal lets the secret through whenever stdout happens to be a pipe that
//! something is recording.
//!
//! A dedicated channel is a pipe the parent opens on purpose and hands to the
//! child by descriptor number (`--secret-fd 3` with `3>` in a shell,
//! `pass_fds` in Python). [`open_dedicated_channel`] accepts it only if all of
//! these hold, and otherwise refuses with a typed [`ChannelRefusal`] before a
//! single byte is written:
//!
//! - the number is not 0, 1 or 2;
//! - it is open, and it is a pipe: not a terminal, a file, a device or a socket;
//! - it is not the same pipe as stdin, stdout or stderr (`3>&1` is stdout under
//!   another number);
//! - something is reading it when it is opened. An anonymous pipe opens for
//!   writing whether or not it has a reader, so the reader is checked
//!   directly (`poll` reports `POLLERR` on a write end with no reader); a named
//!   FIFO with no reader is refused by the non-blocking open itself instead of
//!   blocking forever.
//!
//! The descriptor is reached through `/dev/fd/<n>`, which reopens the same pipe
//! without adopting a raw number (no `unsafe`). The opened file is checked
//! against the pipe that was classified, so a descriptor swapped between the
//! check and the open is refused too. The returned [`File`] is in blocking mode;
//! wrap it in [`SafeBufWriter`](crate::SafeBufWriter) and call
//! [`finish`](crate::SafeBufWriter::finish) so a reader that hangs up is
//! reported, not silently ignored.

use std::fmt;
use std::fs::File;
use std::io;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{FileType, Mode, OFlags, Stat, fcntl_getfl, fcntl_setfl, fstat, open, stat};
use rustix::io::Errno;

use crate::error::StreamError;

/// Why [`open_dedicated_channel`] refused a descriptor. Nothing was written to
/// it in any of these cases.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelRefusal {
    /// 0, 1 or 2: a standard stream is never a dedicated channel.
    Reserved,
    /// Negative, or not open in this process.
    NotOpen,
    /// Open, but not a pipe.
    NotAPipe {
        /// The detected file type, rendered for diagnostics.
        detected: String,
    },
    /// The same pipe as a standard stream, e.g. `3>&1`.
    AliasesStdio {
        /// The standard stream it duplicates: 0, 1 or 2.
        stdio_fd: i32,
    },
    /// A pipe nobody is reading: a write would fail with a broken pipe, or
    /// block forever on a named FIFO.
    NoReader,
    /// The descriptor named a different object when it was opened than when it
    /// was classified.
    Replaced,
}

impl fmt::Display for ChannelRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved => f.write_str("stdin, stdout and stderr are never dedicated channels"),
            Self::NotOpen => f.write_str("the descriptor is not open"),
            Self::NotAPipe { detected } => write!(f, "not a pipe ({detected})"),
            Self::AliasesStdio { stdio_fd } => {
                write!(f, "the same pipe as standard descriptor {stdio_fd}")
            }
            Self::NoReader => f.write_str("nothing is reading the pipe"),
            Self::Replaced => f.write_str("the descriptor changed while it was being opened"),
        }
    }
}

/// Open descriptor `raw_fd` as a dedicated output channel.
///
/// A dedicated channel is a pipe the parent opened for this purpose, distinct
/// from stdin, stdout and stderr, with a reader on the other end. Standard
/// streams are refused because they are routinely recorded: by a terminal's
/// scrollback, a log collector, or a shell that captures command output.
///
/// # Errors
///
/// [`StreamError::ChannelRefused`] with the [`ChannelRefusal`] that applies;
/// [`StreamError::Io`] if a `stat`, `open` or `fcntl` call fails for any other
/// reason.
pub fn open_dedicated_channel(raw_fd: i32) -> Result<File, StreamError> {
    let refuse = |reason| StreamError::ChannelRefused { fd: raw_fd, reason };
    if (0..=2).contains(&raw_fd) {
        return Err(refuse(ChannelRefusal::Reserved));
    }
    if raw_fd < 0 {
        return Err(refuse(ChannelRefusal::NotOpen));
    }
    let path = format!("/dev/fd/{raw_fd}");
    let target = match stat(path.as_str()) {
        Ok(target) => target,
        Err(Errno::NOENT | Errno::BADF) => return Err(refuse(ChannelRefusal::NotOpen)),
        Err(e) => return Err(io::Error::from(e).into()),
    };
    let kind = FileType::from_raw_mode(target.st_mode);
    if kind != FileType::Fifo {
        return Err(refuse(ChannelRefusal::NotAPipe {
            detected: format!("{kind:?}"),
        }));
    }
    let stdio = [
        (0, rustix::stdio::stdin()),
        (1, rustix::stdio::stdout()),
        (2, rustix::stdio::stderr()),
    ];
    for (stdio_fd, fd) in stdio {
        // A closed standard stream cannot be aliased, so a failed fstat is skipped.
        if fstat(fd).is_ok_and(|s| same_object(&s, &target)) {
            return Err(refuse(ChannelRefusal::AliasesStdio { stdio_fd }));
        }
    }
    let flags = OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let owned = match open(path.as_str(), flags, Mode::empty()) {
        Ok(owned) => owned,
        Err(Errno::NXIO) => return Err(refuse(ChannelRefusal::NoReader)),
        Err(Errno::NOENT | Errno::BADF) => return Err(refuse(ChannelRefusal::NotOpen)),
        Err(e) => return Err(io::Error::from(e).into()),
    };
    let opened = fstat(&owned).map_err(io::Error::from)?;
    if !same_object(&opened, &target) {
        return Err(refuse(ChannelRefusal::Replaced));
    }
    // Opening an anonymous pipe's write end succeeds with no reader at all, so
    // ask the pipe: a write end with no reader polls as POLLERR.
    let mut probe = [PollFd::new(&owned, PollFlags::OUT)];
    poll(&mut probe, 0).map_err(io::Error::from)?;
    if probe[0].revents().contains(PollFlags::ERR) {
        return Err(refuse(ChannelRefusal::NoReader));
    }
    // Non-blocking was only for the open; writes must wait for the reader.
    let mut status = fcntl_getfl(&owned).map_err(io::Error::from)?;
    status.remove(OFlags::NONBLOCK);
    fcntl_setfl(&owned, status).map_err(io::Error::from)?;
    Ok(File::from(owned))
}

const fn same_object(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}
