// SPDX-License-Identifier: Apache-2.0
//! # spelsafe-stream — EPIPE-safe, panic-free buffered stream writes
//!
//! `std::io::BufWriter` has two footguns worth naming precisely:
//!
//! 1. Its `Drop` impl best-effort-flushes on teardown and **silently
//!    discards** any error that flush produces — including a broken pipe,
//!    the single most common way a downstream consumer (`| head`, a crashed
//!    reader, a closed socket) tells you it stopped listening. Bytes vanish
//!    with no signal.
//! 2. There is no typed way to learn "every byte reached the peer" versus
//!    "the peer hung up after N bytes" short of manually managing your own
//!    buffer and `flush()` calls.
//!
//! `spelsafe-stream` exists to remove both footguns:
//!
//! - [`SafeBufWriter`] never silently discards a teardown error: the
//!   mandatory [`SafeBufWriter::finish`] teardown returns
//!   `Result<(), StreamError>`, and its [`Drop`] impl never panics — it only
//!   logs a `tracing::error!` if a caller drops the writer with unflushed
//!   bytes still buffered, which is always a caller bug (call `finish`).
//! - Every write reports a [`StreamResult`]: `Complete` states the
//!   cumulative bytes confirmed written, and — only when
//!   [`BrokenPipePolicy::TruncateGracefully`] is configured — `Truncated`
//!   states exactly how many bytes survived before the pipe broke. A broken
//!   pipe is never silently mapped to a fake `Ok(())`.
//! - [`SafeBufWriter::for_stdout`] verifies that `fd 1` targets a
//!   terminal, pipe, socket, or regular file (a shell redirect) before
//!   wrapping it, and refuses a directory, device or unknown type. A writer
//!   that must never land in a file sets [`FdTargetPolicy::StreamsOnly`],
//!   refusing rather than writing through a `dup2`-raced descriptor that now
//!   points at an unintentionally opened file.
//! - [`open_dedicated_channel`] opens a descriptor the parent handed
//!   over for output that must never reach stdout or stderr (key material,
//!   recovery phrases). It refuses 0-2, anything but a pipe, a pipe that is
//!   stdin, stdout or stderr under another number, and a pipe nobody reads,
//!   each as a typed [`ChannelRefusal`], before a byte is written.
//! - No `process::exit` calls anywhere: every failure propagates through
//!   [`StreamError`], never orphaning a caller's other in-flight resources
//!   (e.g. a `spelsafe-write` temp file).
//! - `#![forbid(unsafe_code)]` throughout; the fd sanity check
//!   ([`verify_fd_target`]) uses `rustix`'s safe, `fstat`-backed API rather
//!   than raw libc calls.
//!
//! ## Example
//!
//! ```
//! use spelsafe_stream::{SafeBufWriter, StreamOptions};
//!
//! # fn main() -> spelsafe_stream::Result<()> {
//! let mut writer = SafeBufWriter::with_options(Vec::new(), StreamOptions::new().capacity(0));
//! let result = writer.write(b"hello")?;
//! assert_eq!(result.bytes_written(), 5);
//! writer.finish()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Broken-pipe policy
//!
//! ```
//! use spelsafe_stream::{BrokenPipePolicy, SafeBufWriter, StreamOptions};
//! use std::io;
//!
//! struct BrokenAfterOneByte;
//! impl io::Write for BrokenAfterOneByte {
//!     fn write(&mut self, data: &[u8]) -> io::Result<usize> {
//!         if data.is_empty() {
//!             return Ok(0);
//!         }
//!         Err(io::Error::from(io::ErrorKind::BrokenPipe))
//!     }
//!     fn flush(&mut self) -> io::Result<()> {
//!         Ok(())
//!     }
//! }
//!
//! # fn main() -> spelsafe_stream::Result<()> {
//! let mut writer = SafeBufWriter::with_options(
//!     BrokenAfterOneByte,
//!     StreamOptions::new()
//!         .capacity(0)
//!         .broken_pipe_policy(BrokenPipePolicy::TruncateGracefully),
//! );
//! let result = writer.write(b"x")?;
//! assert!(result.is_truncated());
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

mod channel;
mod error;
mod options;
mod sanity;
mod writer;

pub use channel::{ChannelRefusal, open_dedicated_channel};
pub use error::{Result, StreamError};
pub use options::{BrokenPipePolicy, StreamOptions, StreamResult};
pub use sanity::{FdTarget, FdTargetPolicy, verify_fd_target, verify_stdout_target};
pub use writer::SafeBufWriter;

#[cfg(any(test, feature = "testing"))]
pub use writer::testing;
