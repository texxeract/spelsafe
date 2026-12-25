// SPDX-License-Identifier: Apache-2.0
//! Proves that `spelsafe::log` writes diagnostics to stderr and leaves stdout a
//! clean data channel.
//!
//! A global `tracing` subscriber can only be installed once per process, and
//! the routing question is about real file descriptors — so asserting on the
//! builder would prove nothing. This re-executes the test binary as a child
//! with stdout and stderr captured separately, has the child install the
//! logger, write a payload to stdout, and emit a log at every level, then
//! checks which stream each landed on.

use std::ffi::OsStr;
use std::io::Write as _;
use std::process::Stdio;

use spelsafe::env::HostEnv;

/// Set in the child to select the behaviour under test.
const MODE_VAR: &str = "SPELSAFE_LOG_ROUTING_CHILD";
/// Written to stdout by the child; stdout must contain exactly this.
const PAYLOAD: &str = "{\"payload\":\"stdout-must-stay-clean\"}";
/// Emitted through `tracing`; must not appear on stdout.
const LOG_NEEDLE: &str = "diagnostic-must-go-to-stderr";

/// The child half. Harnessed as a normal test so the binary runs it when the
/// mode variable is set; a plain `cargo test` run skips straight past it.
#[test]
fn child_mode_emits_payload_and_log() {
    let env = HostEnv::capture();
    let Some(mode) = env.var_os(MODE_VAR) else {
        return;
    };
    let mode = mode.to_str().expect("utf-8 child mode");

    match mode {
        "human" => install_or_exit(spelsafe::log::init(&HostEnv::capture())),
        "json" => install_or_exit(spelsafe::log::init_json(&HostEnv::capture())),
        "with" => install_or_exit(spelsafe::log::init_with("trace", false)),
        other => panic!("unknown child mode {other:?}"),
    }

    print!("{PAYLOAD}");
    std::io::stdout().flush().expect("flush stdout");

    tracing::error!(marker = LOG_NEEDLE, "error level");
    tracing::warn!(marker = LOG_NEEDLE, "warn level");
    tracing::info!(marker = LOG_NEEDLE, "info level");
    tracing::debug!(marker = LOG_NEEDLE, "debug level");
}

fn install_or_exit(result: spelsafe::Result<()>) {
    if let Err(e) = result {
        eprint!("{}", e.code());
        std::process::exit(1);
    }
}

/// Run this test binary as a child in `mode`, returning `(stdout, stderr)`.
fn run_child(mode: &str) -> (String, String) {
    let out = spawn_child(mode, Some(OsStr::new("trace")));
    assert!(
        out.status.success(),
        "child ({mode}) failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn spawn_child(mode: &str, rust_log: Option<&OsStr>) -> std::process::Output {
    let exe = std::env::current_exe().expect("current test binary");
    let mut builder = HostEnv::builder().var(MODE_VAR, mode);
    if let Some(filter) = rust_log {
        builder = builder.var("RUST_LOG", filter);
    }
    let env = builder.build().expect("hermetic snapshot");
    env.command(&exe)
        .expect("test binary is an absolute path")
        .arg("child_mode_emits_payload_and_log")
        .arg("--exact")
        .arg("--nocapture")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn child test binary")
}

fn assert_routing(mode: &str) {
    let (stdout, stderr) = run_child(mode);

    assert!(
        stdout.contains(PAYLOAD),
        "{mode}: payload missing from stdout; stdout was {stdout:?}"
    );
    assert!(
        !stdout.contains(LOG_NEEDLE),
        "{mode}: log leaked onto stdout, corrupting the data channel; \
         stdout was {stdout:?}"
    );
    assert!(
        stderr.contains(LOG_NEEDLE),
        "{mode}: log did not reach stderr; stderr was {stderr:?}"
    );
}

#[test]
fn human_logger_writes_to_stderr_not_stdout() {
    assert_routing("human");
}

#[test]
fn json_logger_writes_to_stderr_not_stdout() {
    assert_routing("json");
}

#[test]
fn explicit_filter_logger_writes_to_stderr_not_stdout() {
    assert_routing("with");
}

/// The motivating regression: a caller that discards stderr and pipes stdout
/// onward must receive a byte-exact payload. The child's stdout carries the
/// harness's own test-runner chatter too, so this checks that every non-empty
/// line other than the payload is runner output rather than a log record.
#[test]
fn stdout_stays_parseable_when_stderr_is_discarded() {
    let (stdout, _stderr) = run_child("human");

    let payload_line = stdout
        .lines()
        .find(|l| l.contains(PAYLOAD))
        .expect("payload line present on stdout");
    assert!(
        payload_line.trim().starts_with('{'),
        "payload line had log text prepended: {payload_line:?}"
    );
    assert!(
        !stdout.contains("error level")
            && !stdout.contains("warn level")
            && !stdout.contains("info level"),
        "log message bodies leaked onto stdout: {stdout:?}"
    );
}

/// The child's stderr is a pipe, not a terminal, so the human logger must write
/// plain text: an ANSI escape there is noise in every line a collector stores.
#[test]
fn human_logger_writes_no_colour_escapes_into_a_pipe() {
    for mode in ["human", "with"] {
        let (_stdout, stderr) = run_child(mode);
        assert!(
            stderr.contains(LOG_NEEDLE),
            "{mode}: log did not reach stderr; stderr was {stderr:?}"
        );
        assert!(
            !stderr.contains('\u{1b}'),
            "{mode}: colour escapes written to a non-terminal stderr: {stderr:?}"
        );
    }
}

#[test]
fn env_log_filter_from_snapshot() {
    let out = spawn_child("human", Some(OsStr::new("warn")));
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("warn level"), "warn missing: {stderr}");
    assert!(
        !stderr.contains("info level"),
        "info must be filtered out: {stderr}"
    );
}

#[test]
fn env_log_filter_defaults_to_info() {
    let out = spawn_child("human", None);
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("info level"), "info missing: {stderr}");
    assert!(
        !stderr.contains("debug level"),
        "debug must be filtered out: {stderr}"
    );
}

#[test]
fn env_log_empty_filter_is_info() {
    let out = spawn_child("human", Some(OsStr::new("")));
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("info level"), "info missing: {stderr}");
    assert!(
        !stderr.contains("debug level"),
        "empty RUST_LOG must default to info, not refuse: {stderr}"
    );
}

#[test]
fn env_log_invalid_filter_refused() {
    let out = spawn_child("human", Some(OsStr::new("=bad[")));
    assert!(
        !out.status.success(),
        "invalid filter must refuse: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("INVALID_INPUT"),
        "expected INVALID_INPUT: {stderr}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let raw = OsStr::from_bytes(b"info\xff");
        let out = spawn_child("human", Some(raw));
        assert!(
            !out.status.success(),
            "non-UTF-8 RUST_LOG must refuse: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("INVALID_INPUT"),
            "expected INVALID_INPUT for non-UTF-8: {stderr}"
        );
    }
}
