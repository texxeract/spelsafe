// SPDX-License-Identifier: Apache-2.0
//! End-to-end fd-1 sanity tests against the process's real `fd 1`. The fd check reads
//! the descriptor the process actually holds, so asserting on a constructed
//! file proves nothing about `for_stdout`: this re-executes the test binary as
//! a child whose stdout is a real regular file — what `cmd > out.txt` gives a
//! process — and reads back what the child wrote.

use std::fs::File;
use std::process::{Command, Stdio};

use spelsafe_stream::{
    BrokenPipePolicy, FdTargetPolicy, SafeBufWriter, StreamError, StreamOptions, StreamResult,
};

/// Set in the child to select the policy under test.
const MODE_VAR: &str = "SPELSAFE_STREAM_STDOUT_TARGET_CHILD";
/// Written to stdout by the child.
const PAYLOAD: &[u8] = b"payload-into-a-regular-file\n";
/// Printed on stderr by the child when `for_stdout` refuses its descriptor.
const REFUSED: &str = "FD_TARGET_REFUSED";

/// The child half. Harnessed as a normal test so the binary runs it when the
/// mode variable is set; a plain `cargo test` run skips straight past it.
#[test]
fn child_mode_writes_through_for_stdout() {
    let Some(mode) = std::env::var_os(MODE_VAR) else {
        return;
    };
    let writer = match mode.to_str() {
        Some("default") => SafeBufWriter::for_stdout(),
        Some("streams-only") => SafeBufWriter::for_stdout_with_options(
            StreamOptions::new().fd_target_policy(FdTargetPolicy::StreamsOnly),
        ),
        Some("no-reader") => return write_with_no_reader(),
        other => panic!("unknown child mode {other:?}"),
    };
    let mut writer = match writer {
        Ok(writer) => writer,
        Err(StreamError::UnexpectedFdTarget { .. }) => {
            eprint!("{REFUSED}");
            std::process::exit(3);
        }
        Err(other) => panic!("unexpected error: {other}"),
    };
    writer.write(PAYLOAD).expect("write payload");
    writer.finish().expect("finish");
}

/// Written without a line break: `std::io::stdout` would keep it to itself.
const UNFINISHED_LINE: &[u8] = b"no line break";

/// The child half of `bytes_no_reader_took_are_not_called_written`.
///
/// It makes the pipe itself: the test harness prints to its stdout before
/// this runs, and stops at an error there.
fn write_with_no_reader() {
    let (reader, pipe) = std::io::pipe().expect("pipe");
    drop(reader);
    rustix::stdio::dup2_stdout(&pipe).expect("dup2");
    let mut writer = SafeBufWriter::for_stdout_with_options(
        StreamOptions::new()
            .capacity(0)
            .broken_pipe_policy(BrokenPipePolicy::TruncateGracefully),
    )
    .expect("a pipe is accepted");
    let result = writer.write(UNFINISHED_LINE).expect("graceful");
    eprintln!("{result:?}");
    std::process::exit(0);
}

#[test]
fn bytes_no_reader_took_are_not_called_written() {
    let exe = std::env::current_exe().expect("current test binary");
    let out = Command::new(exe)
        .args([
            "child_mode_writes_through_for_stdout",
            "--exact",
            "--nocapture",
            "--quiet",
        ])
        .env(MODE_VAR, "no-reader")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn child test binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let truncated = StreamResult::Truncated {
        bytes_written: 0,
        error_kind: std::io::ErrorKind::BrokenPipe,
    };
    assert_eq!(stderr.trim(), format!("{truncated:?}"));
}

/// Run the child in `mode` with stdout redirected into a fresh regular file;
/// returns the exit code, the file's bytes, and stderr.
fn run_child_into_file(mode: &str) -> (Option<i32>, Vec<u8>, String) {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("out.txt");
    let file = File::create(&path).expect("create stdout file");
    let exe = std::env::current_exe().expect("current test binary");
    let out = Command::new(exe)
        .arg("child_mode_writes_through_for_stdout")
        .arg("--exact")
        .arg("--nocapture")
        .arg("--quiet")
        .env(MODE_VAR, mode)
        .stdout(Stdio::from(file))
        .stderr(Stdio::piped())
        .output()
        .expect("spawn child test binary");
    let written = std::fs::read(&path).expect("read stdout file");
    (
        out.status.code(),
        written,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn for_stdout_writes_into_a_redirected_regular_file() {
    let (code, written, stderr) = run_child_into_file("default");
    assert_eq!(code, Some(0), "child failed: {stderr}");
    assert!(
        written.windows(PAYLOAD.len()).any(|w| w == PAYLOAD),
        "payload missing from the redirected file: {:?}",
        String::from_utf8_lossy(&written)
    );
}

#[test]
fn streams_only_refuses_a_redirected_regular_file() {
    let (code, written, stderr) = run_child_into_file("streams-only");
    assert_eq!(code, Some(3), "child must refuse; stderr was {stderr:?}");
    assert!(stderr.contains(REFUSED), "stderr was {stderr:?}");
    assert!(
        !written.windows(PAYLOAD.len()).any(|w| w == PAYLOAD),
        "payload was written despite the refusal"
    );
}
