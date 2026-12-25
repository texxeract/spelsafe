// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! Page-locking primitives for `spelsafe-secret` — `unsafe` isolated here.
//!
//! This crate exists to hold the only `unsafe` in the spelsafe-secret family so
//! that `spelsafe-secret` itself can carry `#![forbid(unsafe_code)]`.
//!
//! # Why `mlock_raw` and `munlock_raw` are sound as safe fns
//!
//! `mlock(2)` and `munlock(2)` operate on kernel page-table entries; they do
//! **not** dereference the supplied pointer in userspace. The kernel validates
//! that `[ptr, ptr+len)` names a mapped region and returns `ENOMEM` / `EINVAL`
//! for anything invalid. Passing a garbage pointer therefore produces a typed
//! `Err`, not undefined behaviour. A caller that holds no `unsafe` capability
//! cannot produce UB through these functions — they are sound as plain `fn`.
//!
//! Platform support:
//! - Unix with the `mlock` crate feature (default via `spelsafe-secret`): real
//!   `mlock(2)` / `munlock(2)` syscalls.
//! - All other platforms or when `mlock` is disabled: no-ops returning `Ok(())`.
//!
//! # Swap protection is Unix-only
//!
//! There is no `VirtualLock` / `VirtualUnlock` implementation. On Windows (and
//! wasm, and any other non-Unix target) the `mlock` feature compiles and the
//! functions below succeed *without locking anything*, so their `Ok(())` says
//! nothing about the pages. Callers that need to know must ask
//! [`lock_support`], which reports [`LockSupport::Unsupported`] there;
//! `spelsafe-secret` uses it to emit a stderr warning instead of staying silent.
//!
//! # Unsafe budget
//!
//! Three `unsafe { }` blocks — one each in `mlock_raw`, `munlock_raw` and
//! `page_size` below — all guarded by `#[allow(unsafe_code)]` on the
//! function. The unsafe is a call into libc; it does not read or write any
//! memory of the caller's.

#![deny(unsafe_code, missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use std::io;

// ── Platform capability ───────────────────────────────────────────────────

/// Whether [`mlock_raw`] actually locks pages in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockSupport {
    /// Unix with the `mlock` feature: [`mlock_raw`] issues a real `mlock(2)`.
    Supported,
    /// The `mlock` feature is on but the platform has no lock implementation
    /// (e.g. Windows): [`mlock_raw`] returns `Ok(())` and locks nothing.
    Unsupported,
    /// The `mlock` feature is off: locking was switched off on purpose.
    Disabled,
}

/// The lock capability of this build. See [`LockSupport`].
#[must_use]
pub const fn lock_support() -> LockSupport {
    if cfg!(all(unix, feature = "mlock")) {
        LockSupport::Supported
    } else if cfg!(feature = "mlock") {
        LockSupport::Unsupported
    } else {
        LockSupport::Disabled
    }
}

/// The size in bytes of the pages that [`mlock_raw`] and [`munlock_raw`] work
/// in. Always a power of two. Where [`lock_support`] is not
/// [`LockSupport::Supported`] nothing is locked, and this is a nominal value.
///
/// # Panics
///
/// If the operating system does not report a page size, which POSIX does not
/// allow for.
#[allow(unsafe_code)]
#[must_use]
pub fn page_size() -> usize {
    #[cfg(all(unix, feature = "mlock"))]
    // SAFETY: `sysconf(3)` takes an integer and touches no memory of ours.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    #[cfg(not(all(unix, feature = "mlock")))]
    let size = 4096;
    usize::try_from(size)
        .ok()
        .filter(|size| size.is_power_of_two())
        .expect("sysconf reports the page size")
}

// ── Unix + mlock feature: real syscalls ───────────────────────────────────

/// Lock the pages backing `[ptr, ptr+len)` into RAM so they cannot be swapped.
///
/// This is a safe function. `mlock(2)` does not dereference the pointer in
/// userspace; an invalid or unmapped range produces `Err`, not UB.
///
/// An empty range (`len == 0`) is a no-op returning `Ok(())`.
///
/// # Errors
///
/// Returns the OS error when `mlock(2)` fails (e.g. `RLIMIT_MEMLOCK` exhausted).
#[cfg(all(unix, feature = "mlock"))]
#[allow(unsafe_code)]
pub fn mlock_raw(ptr: *const u8, len: usize) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    // SAFETY: `mlock(2)` pins pages; it does not dereference the pointer in
    // userspace. The kernel validates [ptr, ptr+len) and returns ENOMEM for
    // unmapped ranges, so even a garbage pointer produces Err, not UB.
    let rc = unsafe { libc::mlock(ptr.cast(), len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Unlock pages previously locked with [`mlock_raw`].
///
/// Unlocking pages that were never locked is safe per `munlock(2)` semantics.
/// An empty range is a no-op returning `Ok(())`.
///
/// Locks do not nest: this unlocks every page the range touches, including one
/// shared with another locked buffer. `spelsafe-secret` counts the locks on each
/// page and calls this for the pages that are no longer needed.
///
/// Always munlock **after** zeroizing, so the kernel can reclaim zeroed pages
/// rather than plaintext.
///
/// # Errors
///
/// Returns the OS error when `munlock(2)` fails.
#[cfg(all(unix, feature = "mlock"))]
#[allow(unsafe_code)]
pub fn munlock_raw(ptr: *const u8, len: usize) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    // SAFETY: same as mlock; munlock(2) only unpins pages, no dereference.
    let rc = unsafe { libc::munlock(ptr.cast(), len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// ── All other platforms: safe no-ops ──────────────────────────────────────

/// Lock the pages backing `[ptr, ptr+len)` into RAM (no-op on this platform).
///
/// # Errors
///
/// Never fails on this platform — it always returns `Ok(())`. The fallible
/// signature is kept so callers need no `cfg` of their own.
#[cfg(not(all(unix, feature = "mlock")))]
pub const fn mlock_raw(_ptr: *const u8, _len: usize) -> io::Result<()> {
    Ok(())
}

/// Unlock pages previously locked with [`mlock_raw`] (no-op on this platform).
///
/// # Errors
///
/// Never fails on this platform — it always returns `Ok(())`. The fallible
/// signature is kept so callers need no `cfg` of their own.
#[cfg(not(all(unix, feature = "mlock")))]
pub const fn munlock_raw(_ptr: *const u8, _len: usize) -> io::Result<()> {
    Ok(())
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_support_matches_what_mlock_raw_really_does() {
        #[cfg(all(unix, feature = "mlock"))]
        assert_eq!(lock_support(), LockSupport::Supported);
        #[cfg(all(not(unix), feature = "mlock"))]
        assert_eq!(lock_support(), LockSupport::Unsupported);
        #[cfg(not(feature = "mlock"))]
        assert_eq!(lock_support(), LockSupport::Disabled);
    }

    #[test]
    fn empty_range_is_ok_noop() {
        assert!(mlock_raw(std::ptr::null(), 0).is_ok());
        assert!(munlock_raw(std::ptr::null(), 0).is_ok());
    }

    #[test]
    fn no_panic_on_single_byte() {
        let buf = [0x42u8];
        let _ = mlock_raw(buf.as_ptr(), buf.len());
        let _ = munlock_raw(buf.as_ptr(), buf.len());
    }

    // The VmLck round-trip, the unmapped-range errors and the RLIMIT_MEMLOCK
    // failure path live in `tests/vmlck.rs` and `tests/rlimit.rs`: `VmLck` and
    // `setrlimit` are process-global, so they need a test binary of their own.
    // The assertions there demand a real rise in `VmLck` (not merely "did not
    // fall") and a real error under a zero limit; see `crates/spelsafe-secret/MUTANTS.md`.
}
