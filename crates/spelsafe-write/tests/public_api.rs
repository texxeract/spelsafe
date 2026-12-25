// SPDX-License-Identifier: Apache-2.0
//! Public-API integration tests.
//!
//! These exercise `spelsafe-write` exactly as a downstream crate would — through
//! the public production API only (no injected doubles). The umask tests set a
//! hostile *process* umask (via `libc`) to prove mode-immunity; they are
//! serialized and umask-restoring via [`UmaskGuard`] so they cannot interfere
//! with each other under the test harness's parallelism.

use spelsafe_write::{Mode, WriteOptions};

/// RAII guard: serialize umask-touching tests on a process-global lock and
/// restore the previous umask on drop (even across a panic).
#[cfg(unix)]
struct UmaskGuard {
    prev: libc::mode_t,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(unix)]
impl UmaskGuard {
    fn set(mask: libc::mode_t) -> Self {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let lock = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: `umask(2)` is infallible and returns the previous mask. We
        // hold `LOCK` for the lifetime of the guard, so no other umask test
        // runs concurrently.
        let prev = unsafe { libc::umask(mask) };
        Self { prev, _lock: lock }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: restore the previous umask; infallible.
        unsafe {
            libc::umask(self.prev);
        }
    }
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).expect("stat").permissions().mode() & 0o7777
}

#[test]
fn round_trip_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("config.toml");
    spelsafe_write::write(&dest, Mode::DATA, b"hello = 1\n").expect("write");
    assert_eq!(std::fs::read(&dest).expect("read"), b"hello = 1\n");
}

#[cfg(unix)]
#[test]
fn data_mode_is_immune_to_a_hostile_umask() {
    // umask 0o077 would strip group/other to yield 0o600 if it were consulted.
    let _g = UmaskGuard::set(0o077);
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("data");
    WriteOptions::new(Mode::DATA)
        .write(&dest, b"x")
        .expect("write");
    assert_eq!(
        mode_of(&dest),
        0o644,
        "Mode::DATA must be exactly 0o644 even under umask 0o077"
    );
}

#[cfg(unix)]
#[test]
fn secret_mode_is_immune_to_a_permissive_umask() {
    // umask 0o000: a naive `open(0o666)` would leave the secret group/world
    // readable. `fchmod` to 0o600 forecloses that.
    let _g = UmaskGuard::set(0o000);
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("secret");
    WriteOptions::new(Mode::SECRET)
        .write(&dest, b"token")
        .expect("write");
    assert_eq!(
        mode_of(&dest),
        0o600,
        "Mode::SECRET must be exactly 0o600 even under umask 0o000"
    );
}

#[cfg(unix)]
#[test]
fn executable_bit_preserved_on_rewrite_under_hostile_umask() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("tool");
    // A 0o755 binary already on disk.
    WriteOptions::new(Mode::EXECUTABLE)
        .write(&dest, b"v1")
        .expect("initial write");
    assert_eq!(mode_of(&dest), 0o755);
    // Rewrite it preserving its mode, under a umask that would drop the +x bit
    // for group/other if the umask were ever consulted — a regression this test guards against.
    let _g = UmaskGuard::set(0o077);
    let preserved = Mode::of(&dest).expect("read existing mode");
    WriteOptions::new(preserved)
        .write(&dest, b"v2-longer")
        .expect("rewrite");
    assert_eq!(std::fs::read(&dest).expect("read"), b"v2-longer");
    assert_eq!(
        mode_of(&dest),
        0o755,
        "the executable bit must survive a rewrite under a hostile umask"
    );
}

#[cfg(unix)]
#[test]
fn executable_mode_direct_under_hostile_umask() {
    let _g = UmaskGuard::set(0o077);
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("script");
    WriteOptions::new(Mode::EXECUTABLE)
        .write(&dest, b"#!/bin/sh\necho hi\n")
        .expect("write");
    assert_eq!(mode_of(&dest), 0o755);
}

#[test]
fn path_independence_absolute_path() {
    // The crate reads no environment and no cwd state: an absolute path behaves
    // identically regardless of CARGO_TARGET_DIR or the current directory.
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("deep").join("nested").join("file");
    assert!(dest.is_absolute());
    WriteOptions::new(Mode::DATA)
        .create_dirs(true)
        .write(&dest, b"abs")
        .expect("write");
    assert_eq!(std::fs::read(&dest).expect("read"), b"abs");
}

#[cfg(unix)]
#[test]
fn rename_replaces_symlink_rather_than_following_it() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().expect("tempdir");
    let victim = dir.path().join("victim");
    let link = dir.path().join("link");
    std::fs::write(&victim, b"original").expect("seed victim");
    symlink(&victim, &link).expect("create symlink");

    // Write to the symlink PATH.
    WriteOptions::new(Mode::SECRET)
        .write(&link, b"new")
        .expect("write");

    // `link` is now a regular file holding our bytes; the symlink's former
    // target is untouched — we replaced the name, never wrote through the link.
    assert_eq!(std::fs::read(&link).expect("read link"), b"new");
    assert_eq!(
        std::fs::read(&victim).expect("read victim"),
        b"original",
        "writing a symlink path must NOT write through to its target (TOCTOU-safe)"
    );
    let meta = std::fs::symlink_metadata(&link).expect("lstat link");
    assert!(
        !meta.file_type().is_symlink(),
        "the destination must be replaced, not remain a symlink"
    );
    assert_eq!(
        mode_of(&link),
        0o600,
        "the replaced file gets the requested mode"
    );
}
