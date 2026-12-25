// SPDX-License-Identifier: Apache-2.0

//! Shared `VmLck` measurement helpers for the swap-protection test binaries.
//!
//! Included by `spelsafe-secret-sys`'s own integration tests and, through a
//! `#[path]` module, by `spelsafe-secret`'s, so the measurement lives in one place.
//!
//! # Why the tests need a real, rising `VmLck`
//!
//! `VmLck` in `/proc/self/status` is a process-global page counter. A test that
//! only checks it did not *fall* (`after >= before`) passes against code that
//! never locks anything, so every check here demands a rise of at least the
//! number of pages that the buffer fully contains.
//!
//! # Skipping is loud, and can be forbidden
//!
//! When `RLIMIT_MEMLOCK` is too small for the probe, a test cannot measure
//! anything. It prints `SKIP` to stderr and returns. With
//! `SPELSAFE_REQUIRE_MLOCK` set (the mutation gate sets it) the same condition is a
//! hard failure, so a gate run can never be green on skipped tests.

#![allow(dead_code)]

use std::sync::{Mutex, MutexGuard, PoisonError};

use spelsafe_secret_sys::{mlock_raw, munlock_raw};

/// Serializes tests within one binary: they all read one process-global counter.
static VMLCK_LOCK: Mutex<()> = Mutex::new(());

/// Environment variable that turns a skip into a failure.
pub const REQUIRE_ENV: &str = "SPELSAFE_REQUIRE_MLOCK";

/// Take the per-binary lock; poisoning is tolerated so one failure cannot cascade.
pub fn serial() -> MutexGuard<'static, ()> {
    VMLCK_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Kernel page size in KiB (`KernelPageSize` in `/proc/self/smaps`).
pub fn page_kb() -> u64 {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
    smaps
        .lines()
        .find_map(|l| l.strip_prefix("KernelPageSize:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(4)
}

/// Size in bytes of every buffer the tests lock: four pages.
pub fn region_len() -> usize {
    usize::try_from(page_kb() * 1024 * 4).expect("region fits in usize")
}

/// The minimum rise, in KiB, that locking a [`region_len`] buffer must produce.
///
/// A four-page buffer at any alignment fully contains at least three pages, and
/// `mlock` pins every page it touches, so a correct lock raises `VmLck` by at
/// least three pages whatever the allocator did with the base address.
pub fn min_rise_kb() -> u64 {
    page_kb() * 3
}

/// Current `VmLck` in KiB. Panics when the counter is unreadable: a test that
/// cannot read it cannot pass honestly.
pub fn vmlck_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmLck:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .expect("VmLck line in /proc/self/status")
}

/// Whether the process holds `CAP_IPC_LOCK` (bit 14 of `CapEff`), which bypasses
/// `RLIMIT_MEMLOCK`.
pub fn has_cap_ipc_lock() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << 14) != 0)
}

/// Record that the calling test cannot run here. Fails when [`REQUIRE_ENV`] is
/// set, otherwise prints a `SKIP` line and lets the test return.
pub fn skip(test: &str, reason: &str) -> bool {
    assert!(
        std::env::var_os(REQUIRE_ENV).is_none(),
        "{test}: cannot run ({reason}) and {REQUIRE_ENV} forbids skipping"
    );
    eprintln!("SKIP {test}: {reason}");
    false
}

/// Probe that a [`region_len`] lock succeeds here. `true` means the caller may
/// measure; `false` means [`skip`] already reported why.
pub fn mlock_available(test: &str) -> bool {
    let probe = vec![0u8; region_len()];
    match mlock_raw(probe.as_ptr(), probe.len()) {
        Ok(()) => {
            munlock_raw(probe.as_ptr(), probe.len()).expect("munlock probe");
            true
        }
        Err(e) => skip(test, &format!("mlock of {} bytes failed: {e}", probe.len())),
    }
}

/// Assert `VmLck` rose from `before` by at least [`min_rise_kb`].
pub fn assert_rose(what: &str, before: u64, after: u64) {
    assert!(
        after >= before + min_rise_kb(),
        "{what}: VmLck must rise by >= {} KiB: before={before} after={after}",
        min_rise_kb()
    );
}
