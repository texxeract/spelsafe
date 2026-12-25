// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! Best-effort memory-locking helpers (defense-in-depth).
//!
//! Locking secret pages into RAM prevents them from being swapped to disk.
//! These are *best-effort*: a failure (e.g. `RLIMIT_MEMLOCK` exhausted) is
//! surfaced as a warning to stderr and as a `Result`, never silently ignored.
//!
//! Platform support:
//! - Unix with the `mlock` crate feature (default): real `mlock(2)` / `munlock(2)`.
//! - All other platforms or when `mlock` feature is disabled: no-ops that always
//!   return `Ok(())` and lock nothing.
//!
//! Swap protection is **Unix-only**. Windows `VirtualLock`/`VirtualUnlock` are
//! NOT implemented, so on Windows these free functions succeed without locking
//! anything: an `Ok(())` here does not mean the pages are pinned. Check
//! `spelsafe_secret_sys::lock_support()` if you need to know. `SecretBytes` and
//! `SecretString` warn on stderr when constructed on such a platform; these
//! free functions stay silent because they are called by the caller's own
//! policy, not on every construction.
//!
//! Move-safety constraint: `mlock` pins the PAGES that back a memory region, not
//! the Rust value. A Rust `move` copies bytes to a new address; the original
//! pages are unlocked and the new location is NOT locked. Therefore:
//! - These helpers are reliable for **heap-pinned data** (slices of a `Vec` or
//!   `String` backing buffer) where the heap address is stable across moves.
//! - They are NOT reliable for **inline stack data** (`[u8; N]` etc.) where a
//!   Rust move copies the value to a new stack slot. Callers who need stack-data
//!   locking must pin via `Box` and mlock the box contents.

use spelsafe_error::Error;

// ── Platform impl ──────────────────────────────────────────────────────────
//
// There is none here any more. The `mlock(2)`/`munlock(2)` syscalls — the only
// `unsafe` this module ever needed — live in the sibling `spelsafe-secret-sys`
// crate, which exposes them as sound *safe* functions over (ptr, len). That is
// what lets this crate carry `#![forbid(unsafe_code)]` rather than `deny`.
// `crate::pages` calls them and keeps count of which pages are still in use.
//
// Platform selection (real syscalls on Unix with the `mlock` feature, no-ops
// returning `Ok(())` everywhere else) is handled inside `spelsafe-secret-sys`;
// spelsafe-secret's own `mlock` feature simply forwards to `spelsafe-secret-sys/mlock`.

// ── Public API ─────────────────────────────────────────────────────────────

/// Lock `region`'s pages into RAM so they cannot be swapped to disk.
///
/// Best-effort defense-in-depth. An empty slice is a successful no-op.
/// Reliable for **heap-backed slices only** — see module-level caveat on
/// move safety.
///
/// # Errors
///
/// Returns [`Error::Io`] wrapping the OS error when `mlock(2)` fails
/// (e.g. `RLIMIT_MEMLOCK` budget exhausted).
pub fn mlock(region: &[u8]) -> Result<(), Error> {
    crate::pages::lock(region).map_err(Error::Io)
}

/// Release one earlier [`mlock`] of exactly this `region`.
///
/// Unlike `munlock(2)`, which unlocks whole pages whoever locked them, this
/// unlocks only the pages that no other live lock covers: neither a
/// [`SecretBytes`](crate::SecretBytes) or [`SecretString`](crate::SecretString)
/// beside the region nor a second [`mlock`] of it loses its protection.
///
/// A region that is not locked as such is left alone and returns `Ok`. That
/// includes a part of a locked region: pass the slice that was given to
/// [`mlock`]. An empty slice is a successful no-op.
///
/// Always call `munlock` AFTER zeroizing, so the kernel can page out zeroed
/// pages rather than plaintext.
///
/// # Errors
///
/// Returns [`Error::Io`] wrapping the OS error when `munlock(2)` fails.
pub fn munlock(region: &[u8]) -> Result<(), Error> {
    crate::pages::unlock(region).map_err(Error::Io)
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_region_is_ok_noop() {
        assert!(mlock(&[]).is_ok());
        assert!(munlock(&[]).is_ok());
    }

    // The VmLck positive control is in `tests/vmlck.rs`. It reads a
    // PROCESS-GLOBAL counter, so it cannot share a process with tests that
    // mlock without coordinating — and most tests in this crate do.

    // The RLIMIT_MEMLOCK failure-path control is in `spelsafe-secret-sys`: setting
    // the rlimit requires `unsafe` libc calls, which this crate forbids.

    #[test]
    fn no_panic_on_single_byte() {
        let buf = [0x42u8];
        let _ = mlock(&buf);
        let _ = munlock(&buf);
    }
}
