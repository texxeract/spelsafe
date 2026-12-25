// SPDX-License-Identifier: Apache-2.0
//! [`SafeBufWriter`]: a buffered writer with byte-accurate broken-pipe
//! handling and a panic-free, fallible teardown.
//!
//! `std::io::BufWriter` has two footguns this type exists to fix:
//!
//! 1. Its `Drop` impl best-effort-flushes and **silently discards** any
//!    error, including a broken pipe mid-flush — real data loss with no
//!    signal.
//! 2. There is no way to distinguish "every byte reached the peer" from
//!    "the peer hung up after N bytes" without inspecting the discarded
//!    drop error.
//!
//! [`SafeBufWriter`] fixes both: every write reports a [`StreamResult`]
//! stating exactly how many bytes are confirmed written, and the mandatory
//! [`SafeBufWriter::finish`] teardown returns `Result<(), StreamError>`
//! instead of silently eating the final flush's outcome. [`Drop`] never
//! panics and never attempts I/O; it only logs a `tracing::error!` if a
//! caller drops the writer with unflushed bytes still buffered — a caller
//! bug, surfaced loudly instead of hidden.

use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::AsFd as _;

use crate::error::StreamError;
use crate::options::{BrokenPipePolicy, StreamOptions, StreamResult};
use crate::sanity;

/// A buffered [`std::io::Write`] wrapper with byte-accurate broken-pipe
/// handling ([`BrokenPipePolicy`]) and a mandatory fallible teardown
/// ([`SafeBufWriter::finish`]).
///
/// See the [crate docs](crate) for the motivation.
///
/// `SafeBufWriter` deliberately does **not** implement [`std::io::Write`]:
/// that trait can only signal a broken pipe as `Err`, which would force
/// [`BrokenPipePolicy::TruncateGracefully`] to either lie with a fake `Ok`
/// or be silently unavailable — exactly the anti-pattern this crate exists
/// to remove. Use [`SafeBufWriter::write`] instead; it returns
/// [`StreamResult`], not `io::Result<usize>`.
pub struct SafeBufWriter<W: io::Write> {
    inner: W,
    buf: Vec<u8>,
    capacity: usize,
    broken_pipe_policy: BrokenPipePolicy,
    bytes_written: usize,
    broken: Option<io::ErrorKind>,
    finished: bool,
}

impl<W: io::Write> SafeBufWriter<W> {
    /// Wrap `inner` with the default [`StreamOptions`] (8 KiB buffer,
    /// [`BrokenPipePolicy::PropagateError`]).
    #[must_use]
    pub fn new(inner: W) -> Self {
        Self::with_options(inner, StreamOptions::default())
    }

    /// Wrap `inner` with an explicit [`StreamOptions`].
    #[must_use]
    pub fn with_options(inner: W, options: StreamOptions) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(options.capacity),
            capacity: options.capacity,
            broken_pipe_policy: options.broken_pipe_policy,
            bytes_written: 0,
            broken: None,
            finished: false,
        }
    }

    /// Total bytes confirmed written to the underlying stream so far
    /// (excludes bytes still sitting in the internal buffer).
    #[must_use]
    pub const fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    /// Whether a prior operation observed a broken pipe (or any other I/O
    /// error) and latched the writer; further [`write`](Self::write) /
    /// [`flush`](Self::flush) calls short-circuit without attempting more
    /// I/O.
    #[must_use]
    pub const fn is_broken(&self) -> bool {
        self.broken.is_some()
    }

    /// Buffer `data`, flushing the internal buffer to the underlying stream
    /// once it reaches [`StreamOptions::capacity`].
    ///
    /// # Errors
    ///
    /// Returns [`StreamError::Io`] for any I/O failure other than a broken
    /// pipe under [`BrokenPipePolicy::TruncateGracefully`], which instead
    /// returns [`StreamResult::Truncated`].
    pub fn write(&mut self, data: &[u8]) -> Result<StreamResult, StreamError> {
        self.check_latch()
            .and_then(|()| {
                self.buf.extend_from_slice(data);
                if self.buf.len() < self.capacity {
                    Ok(())
                } else {
                    self.drain_buffer()
                }
            })
            .map_or_else(|e| self.policy_result(e), |()| Ok(self.complete()))
    }

    /// Force every buffered byte to the underlying stream, then flush the
    /// stream itself ([`std::io::Write::flush`]).
    ///
    /// # Errors
    ///
    /// Returns [`StreamError::Io`] for any I/O failure other than a broken
    /// pipe under [`BrokenPipePolicy::TruncateGracefully`], which instead
    /// returns [`StreamResult::Truncated`].
    pub fn flush(&mut self) -> Result<StreamResult, StreamError> {
        self.check_latch()
            .and_then(|()| self.drain_buffer())
            .and_then(|()| self.flush_inner())
            .map_or_else(|e| self.policy_result(e), |()| Ok(self.complete()))
    }

    /// The mandatory fallible teardown. Flushes every
    /// remaining buffered byte and the underlying stream, then consumes
    /// `self`. Never panics.
    ///
    /// A caller that drops a `SafeBufWriter` instead of calling `finish`
    /// loses no correctness for bytes already confirmed written, but any
    /// still-buffered bytes are discarded and [`Drop`] logs a
    /// `tracing::error!` about it — `finish` is the only way to observe or
    /// react to that outcome.
    ///
    /// # Errors
    ///
    /// Returns [`StreamError::Io`] for any I/O failure other than a broken
    /// pipe under [`BrokenPipePolicy::TruncateGracefully`], which is treated
    /// as a graceful, expected shutdown and returns `Ok(())`.
    pub fn finish(mut self) -> Result<(), StreamError> {
        self.finished = true;
        self.flush().map(|_| ())
    }

    /// Drain `self.buf` into `self.inner`, advancing `self.bytes_written`
    /// for every confirmed byte and latching `self.broken` on failure. The
    /// buffer is always emptied afterward: confirmed bytes were sent, and
    /// any unconfirmed remainder is abandoned rather than retried, exactly
    /// matching a graceful truncation.
    fn drain_buffer(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let (written, err) = write_confirmed(&mut self.inner, &self.buf);
        self.bytes_written += written;
        self.buf.clear();
        self.broken = err.as_ref().map(io::Error::kind);
        err.map_or(Ok(()), Err)
    }

    /// Flush `self.inner`'s own buffering, latching `self.broken` on
    /// failure.
    fn flush_inner(&mut self) -> io::Result<()> {
        self.inner
            .flush()
            .inspect_err(|e| self.broken = Some(e.kind()))
    }

    /// The latched failure, if there is one. Only its kind was kept: the
    /// call that met it returned the error itself.
    fn check_latch(&self) -> io::Result<()> {
        self.broken.map_or(Ok(()), |kind| Err(kind.into()))
    }

    const fn complete(&self) -> StreamResult {
        StreamResult::Complete {
            bytes_written: self.bytes_written,
        }
    }

    /// Whether `kind` should be treated as a graceful truncation under the
    /// configured [`BrokenPipePolicy`].
    fn is_graceful(&self, kind: io::ErrorKind) -> bool {
        self.broken_pipe_policy == BrokenPipePolicy::TruncateGracefully
            && kind == io::ErrorKind::BrokenPipe
    }

    fn policy_result(&self, err: io::Error) -> Result<StreamResult, StreamError> {
        let kind = err.kind();
        if self.is_graceful(kind) {
            Ok(StreamResult::Truncated {
                bytes_written: self.bytes_written,
                error_kind: kind,
            })
        } else {
            Err(StreamError::Io(err))
        }
    }
}

impl<W: io::Write> Drop for SafeBufWriter<W> {
    fn drop(&mut self) {
        if !self.finished && !self.buf.is_empty() {
            tracing::error!(
                unflushed_bytes = self.buf.len(),
                bytes_written = self.bytes_written,
                "SafeBufWriter dropped without calling finish(); buffered bytes were discarded"
            );
        }
    }
}

impl SafeBufWriter<File> {
    /// Construct a writer to the process's real stdout after verifying that
    /// `fd 1` targets an object the default
    /// [`FdTargetPolicy`](crate::FdTargetPolicy) accepts: a terminal, pipe,
    /// socket, or regular file. For the stricter
    /// [`StreamsOnly`](crate::FdTargetPolicy::StreamsOnly) use
    /// [`for_stdout_with_options`](Self::for_stdout_with_options).
    ///
    /// The writer holds a duplicate of `fd 1`, not [`std::io::stdout`]: that
    /// one keeps text without a line break in a buffer of its own, so bytes
    /// it accepted are not yet written. The duplicate is also the descriptor
    /// that was verified, whatever `fd 1` is pointed at later. What was
    /// printed before is flushed first; text printed while this writer holds
    /// buffered bytes comes out before them.
    ///
    /// # Errors
    ///
    /// See [`crate::verify_stdout_target`]; also [`StreamError::Io`] when
    /// `fd 1` cannot be flushed or duplicated.
    pub fn for_stdout() -> Result<Self, StreamError> {
        Self::for_stdout_with_options(StreamOptions::default())
    }

    /// As [`SafeBufWriter::for_stdout`], with an explicit [`StreamOptions`],
    /// whose [`fd_target_policy`](StreamOptions::fd_target_policy) decides
    /// which `fd 1` targets are accepted.
    ///
    /// # Errors
    ///
    /// See [`SafeBufWriter::for_stdout`].
    pub fn for_stdout_with_options(options: StreamOptions) -> Result<Self, StreamError> {
        let mut stdout = io::stdout();
        let own = File::from(stdout.as_fd().try_clone_to_owned()?);
        sanity::verify_fd_target(&own, 1, options.fd_target_policy)?;
        stdout.flush()?;
        Ok(Self::with_options(own, options))
    }
}

/// Write `data` to `inner`, looping through short writes and
/// [`io::ErrorKind::Interrupted`] retries. Unlike
/// [`std::io::Write::write_all`], this returns the exact number of bytes
/// confirmed written even when an error cuts the write short — the whole
/// point of [`SafeBufWriter`] over `std::io::BufWriter`.
fn write_confirmed<W: io::Write>(inner: &mut W, data: &[u8]) -> (usize, Option<io::Error>) {
    let mut written = 0usize;
    while written < data.len() {
        match inner.write(&data[written..]) {
            Ok(0) => return (written, Some(io::Error::from(io::ErrorKind::WriteZero))),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return (written, Some(e)),
        }
    }
    (written, None)
}

/// Fault-injection double for [`SafeBufWriter`]'s own unit tests and, behind
/// the `testing` feature, for downstream crates exercising
/// [`BrokenPipePolicy`] deterministically without a real OS pipe.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use std::io;

    /// An [`io::Write`] that accepts exactly `allowed` bytes total, then
    /// fails every subsequent write with [`io::ErrorKind::BrokenPipe`].
    #[derive(Debug, Clone, Copy)]
    pub struct BrokenPipeAfter {
        allowed: usize,
        written: usize,
    }

    impl BrokenPipeAfter {
        /// Accept exactly `allowed` bytes, then fail every subsequent write.
        #[must_use]
        pub const fn new(allowed: usize) -> Self {
            Self {
                allowed,
                written: 0,
            }
        }

        /// Total bytes accepted so far.
        #[must_use]
        pub const fn written(&self) -> usize {
            self.written
        }
    }

    impl io::Write for BrokenPipeAfter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.written >= self.allowed {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let take = (self.allowed - self.written).min(data.len());
            self.written += take;
            Ok(take)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::BrokenPipeAfter;
    use super::*;

    #[test]
    fn small_write_is_buffered_not_yet_confirmed() {
        let mut w = SafeBufWriter::new(Vec::new());
        let result = w.write(b"hello").expect("buffered write succeeds");
        assert_eq!(result, StreamResult::Complete { bytes_written: 0 });
        assert_eq!(w.bytes_written(), 0);
    }

    #[test]
    fn zero_capacity_confirms_immediately() {
        let mut w = SafeBufWriter::with_options(Vec::new(), StreamOptions::new().capacity(0));
        let result = w.write(b"hello").expect("immediate write succeeds");
        assert_eq!(result, StreamResult::Complete { bytes_written: 5 });
        assert_eq!(w.bytes_written(), 5);
    }

    #[test]
    fn finish_flushes_remaining_buffer_and_the_data_lands() {
        let mut sink = Vec::new();
        {
            let mut w = SafeBufWriter::new(&mut sink);
            w.write(b"hello").expect("buffered write succeeds");
            w.finish().expect("finish flushes cleanly");
        }
        assert_eq!(sink, b"hello");
    }

    #[test]
    fn explicit_flush_confirms_buffered_bytes() {
        let mut w = SafeBufWriter::new(Vec::new());
        w.write(b"hello").expect("buffered write succeeds");
        let result = w.flush().expect("flush succeeds");
        assert_eq!(result, StreamResult::Complete { bytes_written: 5 });
        assert_eq!(w.bytes_written(), 5);
    }

    #[test]
    fn propagate_error_policy_surfaces_broken_pipe_as_error() {
        let mut w =
            SafeBufWriter::with_options(BrokenPipeAfter::new(2), StreamOptions::new().capacity(0));
        w.write(b"ab").expect("first two bytes accepted");
        let err = w.write(b"c").expect_err("third byte hits the broken pipe");
        assert!(matches!(err, StreamError::Io(e) if e.kind() == io::ErrorKind::BrokenPipe));
        assert!(w.is_broken());
    }

    #[test]
    fn the_failing_call_returns_the_error_itself() {
        const ENOSPC: i32 = 28;
        struct Full;
        impl io::Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(ENOSPC))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut w = SafeBufWriter::with_options(Full, StreamOptions::new().capacity(0));
        let err = w.write(b"x").expect_err("the disk is full");
        assert!(matches!(&err, StreamError::Io(e) if e.raw_os_error() == Some(ENOSPC)));
        let latched = w.write(b"x").expect_err("latched");
        assert!(matches!(&latched, StreamError::Io(e) if e.kind() == io::ErrorKind::StorageFull));
    }

    #[test]
    fn truncate_gracefully_policy_reports_exact_byte_progress() {
        let mut w = SafeBufWriter::with_options(
            BrokenPipeAfter::new(2),
            StreamOptions::new()
                .capacity(0)
                .broken_pipe_policy(BrokenPipePolicy::TruncateGracefully),
        );
        w.write(b"ab").expect("first two bytes accepted");
        let result = w.write(b"c").expect("truncation is reported, not an error");
        assert_eq!(
            result,
            StreamResult::Truncated {
                bytes_written: 2,
                error_kind: io::ErrorKind::BrokenPipe,
            }
        );
    }

    #[test]
    fn latched_broken_state_short_circuits_further_writes() {
        let mut w = SafeBufWriter::with_options(
            BrokenPipeAfter::new(0),
            StreamOptions::new()
                .capacity(0)
                .broken_pipe_policy(BrokenPipePolicy::TruncateGracefully),
        );
        let _ = w.write(b"x");
        assert!(w.is_broken());
        // A second write must not attempt another syscall; the latch is what
        // guarantees no repeated I/O attempts once broken.
        let result = w.write(b"y").expect("still graceful under the latch");
        assert!(result.is_truncated());
    }

    /// Counts what reaches the stream; `flush` fails while `fail` is set.
    #[derive(Default)]
    struct Counting {
        writes: usize,
        fail: bool,
    }

    impl io::Write for Counting {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail {
                return Err(io::ErrorKind::StorageFull.into());
            }
            Ok(())
        }
    }

    #[test]
    fn a_failed_flush_of_the_stream_is_reported_and_stops_all_further_output() {
        let failing = Counting {
            fail: true,
            ..Counting::default()
        };
        let mut w = SafeBufWriter::with_options(failing, StreamOptions::new().capacity(0));
        w.write(b"a").expect("written");
        assert!(!w.is_broken());
        assert!(w.flush().is_err());
        assert!(w.is_broken());
        assert!(w.write(b"b").is_err());
        assert_eq!(w.inner.writes, 1);
        assert!(w.finish().is_err());
    }

    #[test]
    fn the_buffer_is_sent_when_it_reaches_the_capacity() {
        let options = StreamOptions::new().capacity(4);
        let mut w = SafeBufWriter::with_options(Counting::default(), options);
        w.write(b"abc").expect("buffered");
        assert_eq!((w.inner.writes, w.bytes_written()), (0, 0));
        w.write(b"d").expect("sent");
        assert_eq!((w.inner.writes, w.bytes_written()), (1, 4));
        w.finish().expect("finish");
    }

    #[test]
    fn finish_under_propagate_error_policy_surfaces_the_final_flush_error() {
        let mut w = SafeBufWriter::with_options(BrokenPipeAfter::new(0), StreamOptions::new());
        w.write(b"hello").expect("buffered, not yet flushed");
        let err = w.finish().expect_err("final flush hits the broken pipe");
        assert!(matches!(err, StreamError::Io(e) if e.kind() == io::ErrorKind::BrokenPipe));
    }

    #[test]
    fn finish_under_truncate_gracefully_policy_returns_ok() {
        let mut w = SafeBufWriter::with_options(
            BrokenPipeAfter::new(0),
            StreamOptions::new().broken_pipe_policy(BrokenPipePolicy::TruncateGracefully),
        );
        w.write(b"hello").expect("buffered, not yet flushed");
        w.finish()
            .expect("truncated finish is graceful, not an error");
    }

    #[test]
    fn drop_without_finish_does_not_panic_with_unflushed_bytes() {
        let mut w = SafeBufWriter::new(Vec::new());
        w.write(b"never flushed").expect("buffered write succeeds");
        drop(w); // must not panic; only logs via tracing::error!
    }

    #[test]
    fn interrupted_errors_are_retried_transparently() {
        struct FlakyThenOk {
            attempts: usize,
            sink: Vec<u8>,
        }
        impl io::Write for FlakyThenOk {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.attempts += 1;
                if self.attempts == 1 {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                self.sink.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut w = SafeBufWriter::with_options(
            FlakyThenOk {
                attempts: 0,
                sink: Vec::new(),
            },
            StreamOptions::new().capacity(0),
        );
        let result = w.write(b"retry-me").expect("interrupted write is retried");
        assert_eq!(result.bytes_written(), 8);
    }
}
