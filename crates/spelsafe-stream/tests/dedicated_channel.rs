// SPDX-License-Identifier: Apache-2.0
//! Dedicated channels, attacked. Each vector names a way secret output
//! could reach somewhere other than the pipe a parent opened for it, and
//! asserts the exact refusal (so a removed check cannot hide behind another
//! check that happens to refuse the same descriptor). Aliasing vectors re-run
//! this test binary under `sh`, because only a child process can be given
//! `3>&1`: the parent's own stdout belongs to the test harness.

use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

use spelsafe_stream::{ChannelRefusal, SafeBufWriter, StreamError, open_dedicated_channel};

/// Set in the child to make it open descriptor 3 as a dedicated channel.
const CHILD_VAR: &str = "SPELSAFE_STREAM_DEDICATED_CHANNEL_CHILD";
/// What the child writes through the channel when it is accepted.
const PAYLOAD: &[u8] = b"dedicated-channel-payload\n";

/// Held while a test starts a child, and by a test whose verdict needs a pipe's
/// only reader to be gone: a child started in between keeps a copy of it.
fn no_child_starts() -> MutexGuard<'static, ()> {
    static STARTING: Mutex<()> = Mutex::new(());
    STARTING.lock().unwrap_or_else(PoisonError::into_inner)
}

fn refusal(fd: i32) -> ChannelRefusal {
    match open_dedicated_channel(fd) {
        Err(StreamError::ChannelRefused { fd: got, reason }) => {
            assert_eq!(got, fd, "the error names the offered descriptor");
            reason
        }
        Ok(_) => panic!("fd {fd} was accepted"),
        Err(other) => panic!("fd {fd}: unexpected error {other}"),
    }
}

#[test]
fn v1_standard_streams_are_reserved() {
    for fd in 0..3 {
        assert_eq!(refusal(fd), ChannelRefusal::Reserved);
    }
}

#[test]
fn v2_negative_and_closed_descriptors_are_not_open() {
    assert_eq!(refusal(-1), ChannelRefusal::NotOpen);
    assert_eq!(refusal(1 << 30), ChannelRefusal::NotOpen);
}

#[test]
fn v3_a_regular_file_is_not_a_pipe() {
    let file = tempfile::tempfile().expect("temp file");
    match refusal(file.as_raw_fd()) {
        ChannelRefusal::NotAPipe { detected } => assert!(detected.contains("RegularFile")),
        other => panic!("expected NotAPipe, got {other:?}"),
    }
}

#[test]
fn v4_a_device_is_not_a_pipe() {
    let null = File::options()
        .write(true)
        .open("/dev/null")
        .expect("open /dev/null");
    match refusal(null.as_raw_fd()) {
        ChannelRefusal::NotAPipe { detected } => assert!(detected.contains("CharacterDevice")),
        other => panic!("expected NotAPipe, got {other:?}"),
    }
}

#[test]
fn v5_a_pipe_nobody_reads_is_refused_at_once() {
    let _guard = no_child_starts();
    let (reader, writer) = rustix::pipe::pipe().expect("pipe");
    drop(reader);
    assert_eq!(refusal(writer.as_raw_fd()), ChannelRefusal::NoReader);
}

#[test]
fn v6_a_dedicated_pipe_carries_every_byte_with_blocking_writes() {
    let (reader, writer) = rustix::pipe::pipe().expect("pipe");
    let channel = open_dedicated_channel(writer.as_raw_fd()).expect("a real pipe is accepted");
    drop(writer);
    // Sixteen times a default pipe buffer: a channel left non-blocking fails with
    // WouldBlock as soon as the reader falls behind.
    let payload: Vec<u8> = (0..=250_u8).cycle().take(1_048_576).collect();
    let expected = payload.clone();
    let sender = std::thread::spawn(move || {
        let mut out = SafeBufWriter::new(channel);
        out.write(&payload).expect("write through the channel");
        out.finish().expect("finish the channel");
    });
    let mut got = Vec::new();
    File::from(reader)
        .read_to_end(&mut got)
        .expect("read the channel");
    sender.join().expect("sender thread");
    assert_eq!(got.len(), expected.len());
    assert!(got == expected, "bytes differ");
}

/// The child half: open descriptor 3 and report. A plain `cargo test` run
/// returns at once because the variable is unset.
#[test]
fn child_mode_opens_descriptor_three() {
    if std::env::var_os(CHILD_VAR).is_none() {
        return;
    }
    match open_dedicated_channel(3) {
        Ok(channel) => {
            let mut out = SafeBufWriter::new(channel);
            out.write(PAYLOAD).expect("write payload");
            out.finish().expect("finish");
        }
        Err(StreamError::ChannelRefused { reason, .. }) => {
            eprint!("REFUSED {reason:?}");
            std::process::exit(3);
        }
        Err(other) => panic!("unexpected error: {other}"),
    }
}

/// Re-run this binary's child test under `sh -c '<redirections>'` with stdin,
/// stdout and stderr all pipes.
fn run_child(redirections: &str) -> Output {
    let exe = std::env::current_exe().expect("current test binary");
    let script = format!(
        r#"exec "$0" child_mode_opens_descriptor_three --exact --nocapture --quiet {redirections}"#
    );
    let starting = no_child_starts();
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg(exe)
        .env(CHILD_VAR, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sh");
    // `spawn` returns once the child has replaced its image, and with it closed
    // every close-on-exec descriptor it had copied.
    drop(starting);
    // Hold stdin open until the child is done, so a `3<&0` alias is a live pipe.
    let stdin = child.stdin.take();
    let out = child.wait_with_output().expect("child output");
    drop(stdin);
    out
}

fn assert_refused_as(redirections: &str, expected: &ChannelRefusal) {
    let out = run_child(redirections);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{redirections}: {stderr}");
    assert!(
        stderr.contains(&format!("REFUSED {expected:?}")),
        "{redirections}: {stderr}"
    );
    let leaked = out.stdout.windows(PAYLOAD.len()).any(|w| w == PAYLOAD);
    assert!(!leaked, "{redirections}: the payload reached stdout");
}

#[test]
fn v7_stdout_under_another_number_is_refused() {
    assert_refused_as("3>&1", &ChannelRefusal::AliasesStdio { stdio_fd: 1 });
}

#[test]
fn v8_stderr_under_another_number_is_refused() {
    assert_refused_as("3>&2", &ChannelRefusal::AliasesStdio { stdio_fd: 2 });
}

#[test]
fn v9_stdin_under_another_number_is_refused() {
    assert_refused_as("3<&0", &ChannelRefusal::AliasesStdio { stdio_fd: 0 });
}

#[test]
fn v10_positive_control_a_separate_pipe_receives_exactly_the_payload() {
    // Descriptor 3 takes the parent's stdout pipe; the child's own stdout is /dev/null.
    let out = run_child("3>&1 1>/dev/null");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(out.stdout, PAYLOAD);
}

#[test]
fn v11_a_named_fifo_whose_reader_left_is_refused() {
    use rustix::fs::{CWD, FileType, Mode, OFlags, mknodat, open};
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("fifo");
    mknodat(
        CWD,
        path.as_path(),
        FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )
    .expect("make the fifo");
    // A named FIFO's write end opens only while a reader exists, so open one,
    // open the writer, then let the reader go.
    let flags = OFlags::NONBLOCK | OFlags::CLOEXEC;
    let _guard = no_child_starts();
    let reader = open(path.as_path(), OFlags::RDONLY | flags, Mode::empty()).expect("reader");
    let writer = open(path.as_path(), OFlags::WRONLY | flags, Mode::empty()).expect("writer");
    drop(reader);
    assert_eq!(refusal(writer.as_raw_fd()), ChannelRefusal::NoReader);
}
