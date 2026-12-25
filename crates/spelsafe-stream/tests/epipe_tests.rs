// SPDX-License-Identifier: Apache-2.0
//! End-to-end EPIPE tests against a real OS pipe — no fault
//! injection, no subprocess: a genuine `rustix::pipe::pipe()` with its read
//! end dropped, so the write end reliably returns `ErrorKind::BrokenPipe` on
//! the next write, exactly as a real `| head` or a crashed downstream
//! consumer would produce. Rust's runtime ignores `SIGPIPE` by default, so
//! this surfaces as a normal `io::Error`, never a process-killing signal.

use std::fs::File;

use spelsafe_stream::{BrokenPipePolicy, SafeBufWriter, StreamError, StreamOptions, StreamResult};

/// Build a pipe whose read end is already closed, so the write end is
/// broken from the very first write.
fn broken_pipe_writer() -> File {
    let (read, write) = rustix::pipe::pipe().expect("create OS pipe");
    drop(read);
    File::from(write)
}

#[test]
fn propagate_error_policy_surfaces_a_real_epipe() {
    let mut writer = SafeBufWriter::with_options(
        broken_pipe_writer(),
        StreamOptions::new().capacity(0), // force an immediate real write
    );
    let err = writer
        .write(b"payload")
        .expect_err("writing to a reader-less pipe must fail");
    assert!(matches!(
        err,
        StreamError::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe
    ));
}

#[test]
fn truncate_gracefully_policy_reports_zero_bytes_written_on_first_write() {
    let mut writer = SafeBufWriter::with_options(
        broken_pipe_writer(),
        StreamOptions::new()
            .capacity(0)
            .broken_pipe_policy(BrokenPipePolicy::TruncateGracefully),
    );
    let result = writer
        .write(b"payload")
        .expect("a broken pipe is graceful under TruncateGracefully");
    assert_eq!(
        result,
        StreamResult::Truncated {
            bytes_written: 0,
            error_kind: std::io::ErrorKind::BrokenPipe,
        }
    );
}

#[test]
fn finish_under_truncate_gracefully_policy_does_not_error_on_a_real_epipe() {
    let mut writer = SafeBufWriter::with_options(
        broken_pipe_writer(),
        StreamOptions::new().broken_pipe_policy(BrokenPipePolicy::TruncateGracefully),
    );
    // Default capacity keeps this buffered; the real write only happens
    // inside `finish`.
    writer.write(b"payload").expect("buffered, not yet flushed");
    writer
        .finish()
        .expect("finish must not propagate a gracefully-truncated EPIPE");
}

#[test]
fn finish_under_propagate_error_policy_surfaces_a_real_epipe() {
    let mut writer = SafeBufWriter::new(broken_pipe_writer());
    writer.write(b"payload").expect("buffered, not yet flushed");
    let err = writer
        .finish()
        .expect_err("the default policy must surface the EPIPE from the final flush");
    assert!(matches!(
        err,
        StreamError::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe
    ));
}

#[test]
fn a_writer_that_never_writes_reports_zero_bytes_regardless_of_a_broken_peer() {
    let writer = SafeBufWriter::new(broken_pipe_writer());
    assert_eq!(writer.bytes_written(), 0);
    writer
        .finish()
        .expect("nothing was ever buffered, so finish has nothing to flush");
}

#[test]
fn writes_before_the_peer_closes_stay_confirmed_after_it_breaks() {
    let (read, write) = rustix::pipe::pipe().expect("create OS pipe");
    let read_file = File::from(read);
    let mut writer = SafeBufWriter::with_options(
        File::from(write),
        StreamOptions::new()
            .capacity(0)
            .broken_pipe_policy(BrokenPipePolicy::TruncateGracefully),
    );

    let first = writer.write(b"before-close").expect("peer is still open");
    assert!(!first.is_truncated());
    assert_eq!(first.bytes_written(), b"before-close".len());

    drop(read_file); // peer is now definitively gone

    let second = writer
        .write(b"after-close")
        .expect("a broken peer is graceful under TruncateGracefully");
    assert!(second.is_truncated());
    // Bytes confirmed before the break are never retroactively lost: the
    // cumulative total only grows, it never resets to 0 on truncation.
    assert_eq!(second.bytes_written(), first.bytes_written());
}
