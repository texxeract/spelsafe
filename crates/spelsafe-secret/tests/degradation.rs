// SPDX-License-Identifier: Apache-2.0

//! Degradation when the kernel refuses to lock memory.
//!
//! The contract: constructing a secret never panics and never fails, the value
//! is intact, nothing is locked, and one `[spelsafe-secret WARN] mlock failed ...`
//! line per failed construction goes to stderr. An empty secret warns about
//! nothing, because there is nothing to lock.
//!
//! The only portable way to make `mlock` fail is a zero `RLIMIT_MEMLOCK`, which
//! is process-global, so the scenario runs in a child process: the parent
//! re-executes this test binary under `sh -c 'ulimit -l 0 && exec ...'` and
//! reads the child's stderr. `ulimit` keeps this file free of `unsafe`.

#![cfg(all(target_os = "linux", feature = "mlock"))]

#[path = "../../spelsafe-secret-sys/tests/support/mod.rs"]
mod support;

use std::process::Command;

use spelsafe_secret::{SecretBytes, SecretString};

const CHILD_ENV: &str = "SPELSAFE_DEGRADATION_CHILD";
const CHILD_TEST: &str = "child_constructs_secrets_under_zero_memlock";

/// Runs only inside the zero-limit child; a no-op as an ordinary test.
#[test]
fn child_constructs_secrets_under_zero_memlock() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let before = support::vmlck_kb();

    let bytes = SecretBytes::new(vec![0x5Au8; 4096]);
    let cloned = bytes.clone();
    let string = SecretString::new("s".repeat(4096));
    let cloned_string = string.clone();
    let empty_b = SecretBytes::new(Vec::new());
    let empty_s = SecretString::new("");

    assert_eq!(bytes.expose_secret(), vec![0x5Au8; 4096].as_slice());
    assert_eq!(cloned, bytes);
    assert_eq!(string.expose_secret(), "s".repeat(4096));
    assert_eq!(cloned_string, string);
    assert!(empty_b.is_empty() && empty_s.is_empty());
    assert_eq!(
        support::vmlck_kb(),
        before,
        "a refused lock must lock nothing"
    );
}

#[test]
fn refused_mlock_warns_once_per_construction_and_keeps_the_value() {
    let test = "refused_mlock_warns_once_per_construction_and_keeps_the_value";
    if std::env::var_os(CHILD_ENV).is_some() {
        return;
    }
    if support::has_cap_ipc_lock() {
        support::skip(
            test,
            "CAP_IPC_LOCK bypasses RLIMIT_MEMLOCK (run unprivileged)",
        );
        return;
    }
    let exe = std::env::current_exe().expect("current_exe");
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "ulimit -l 0 && exec \"$0\" --exact {CHILD_TEST} --nocapture"
        ))
        .arg(exe)
        .env(CHILD_ENV, "1")
        .output()
        .expect("spawn child under ulimit -l 0");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "child failed: {stderr}");

    let count = |needle: &str| stderr.matches(needle).count();
    assert_eq!(
        count("[spelsafe-secret WARN] mlock failed for SecretBytes"),
        2,
        "new + clone must each warn: {stderr}"
    );
    assert_eq!(
        count("[spelsafe-secret WARN] mlock failed for SecretString"),
        2,
        "new + clone must each warn: {stderr}"
    );
    assert!(
        stderr.contains("secret is still zeroized on drop but may be swapped to disk"),
        "the warning must state the consequence: {stderr}"
    );
    assert!(
        !stderr.contains("munlock on Secret"),
        "munlock of never-locked pages is not an error: {stderr}"
    );
}
