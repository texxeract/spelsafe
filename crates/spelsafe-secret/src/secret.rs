// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! Zeroizing, redacted, mlock-protected secret wrapper types.
//!
//! All three wrappers share one contract:
//! - zeroize their contents on drop,
//! - render as `[REDACTED]` in both [`core::fmt::Debug`] and
//!   [`core::fmt::Display`] (CWE-532: no accidental log/format leak),
//! - are deliberately **not** `Serialize`/`Deserialize` (no accidental
//!   persistence or wire leak),
//! - and expose their contents only through the explicit, greppable
//!   `.expose_secret()` accessor — there is no `Deref`/`AsRef` that would leak
//!   the inner value implicitly.
//!
//! ## mlock coverage
//!
//! `SecretBytes` and `SecretString` automatically mlock their heap-backing
//! buffer on construction (`new`, `from_slice`, `Clone`) and munlock it on
//! drop — AFTER zeroizing — so the kernel can page out zeroed bytes rather
//! than plaintext. A page that another live secret shares stays locked until
//! the last of them is dropped. mlock failure (e.g. `RLIMIT_MEMLOCK` exhausted) is
//! surfaced as a warning to stderr but never causes a panic or construction
//! failure: the primary invariant (zeroize-on-drop) is always preserved.
//!
//! `Secret<T>` does NOT automatically mlock inline data. Rust's move semantics
//! copy inline values to new stack locations, making mlock on the original
//! address unreliable: the actual runtime location of a moved `Secret<T>`
//! would not be locked. For heap-pinned `Secret<T>` (e.g.
//! `Box<Secret<[u8; 32]>>`), use the `mlock` / `munlock` free functions from
//! [`crate::mem`] directly, passing `secret.expose_secret()` as the byte
//! slice.

// `Secret<T>` carries a `T: Zeroize` bound that the `ZeroizeOnDrop` derive
// both requires (its assertion machinery) and re-states on the impls it
// generates; clippy::nursery's `trait_duplication_in_bounds` flags the
// macro's restatement. The duplication originates in the derive, not in
// hand-written bounds.
#![allow(clippy::trait_duplication_in_bounds)]

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::pages;

// ── Scrub-then-unlock ──────────────────────────────────────────────────────

/// Zero `buf`, and only then hand the zeroed region to `unlock`.
///
/// `unlock` receives the buffer at its original length, so a caller (or a
/// test) can verify that every byte is already zero at the moment the pages
/// are released. The real caller passes [`pages::unlock`]; the ordering test
/// passes a closure that inspects the bytes. The allocation is freed on return.
fn scrub_then_unlock(
    mut buf: Vec<u8>,
    unlock: impl FnOnce(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    // Zero in place first: `len` is preserved, so `unlock` still sees the region.
    buf.as_mut_slice().zeroize();
    let unlocked = unlock(&buf);
    // Also clears spare capacity, which the slice zeroize above does not reach.
    buf.zeroize();
    unlocked
}

// ── Secret<T> ─────────────────────────────────────────────────────────────

/// A wrapper holding a secret value of type `T` (any `T: Zeroize`).
///
/// Use the modality-specific [`SecretBytes`] / [`SecretString`] when wrapping
/// byte buffers or UTF-8 strings; use `Secret<T>` directly for fixed-size key
/// material such as `Secret<[u8; 32]>`.
///
/// # mlock
///
/// `Secret<T>` does **not** automatically mlock its contents. Inline values
/// can be moved to new stack addresses by Rust, making mlock on the original
/// address unreliable. For heap-pinned key material, use
/// [`crate::mlock`] and [`crate::munlock`] explicitly.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret<T: Zeroize> {
    inner: T,
}

impl<T: Zeroize> Secret<T> {
    /// Wrap `inner` as a secret.
    pub const fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Borrow the secret value. This is the only (greppable) way to read it.
    pub const fn expose_secret(&self) -> &T {
        &self.inner
    }

    /// Mutably borrow the secret value — e.g. to fill it with random bytes via
    /// [`crate::rng::fill_secret`].
    pub const fn expose_secret_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: Zeroize> From<T> for Secret<T> {
    fn from(inner: T) -> Self {
        Self::new(inner)
    }
}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self::new(self.inner.clone())
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// ── SecretBytes ────────────────────────────────────────────────────────────

/// A zeroizing, redacted, mlock-protected secret byte buffer.
///
/// Equality is constant-time (via [`crate::ct_eq`]).
///
/// The heap-backing buffer is mlocked on construction and munlocked on drop
/// (after zeroizing). mlock failure is a WARN to stderr, never a panic.
/// [`zeroize`](Zeroize::zeroize) does the same early and leaves the secret
/// empty.
pub struct SecretBytes(Secret<Vec<u8>>);

impl SecretBytes {
    /// Wrap an owned byte vector as a secret.
    ///
    /// Attempts to mlock the backing buffer; warns to stderr on failure.
    pub fn new(bytes: Vec<u8>) -> Self {
        let s = Self(Secret::new(bytes));
        crate::degrade::lock_region("SecretBytes", s.expose_secret());
        s
    }

    /// Copy a byte slice into a new mlock-protected secret buffer.
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }

    /// Borrow the secret bytes. The only (greppable) way to read them.
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret().as_slice()
    }

    /// Mutably borrow the secret bytes (e.g. to fill them with random data).
    ///
    /// # Note
    ///
    /// Returns a fixed-length `&mut [u8]` slice — the Vec cannot be grown
    /// through this accessor. Growing the Vec would reallocate to a new
    /// heap address, leaving the old mlocked pages behind and the new data
    /// unlocked.
    pub fn expose_secret_mut(&mut self) -> &mut [u8] {
        self.0.expose_secret_mut().as_mut_slice()
    }

    /// Number of secret bytes held.
    pub fn len(&self) -> usize {
        self.0.expose_secret().len()
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.0.expose_secret().is_empty()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        // new() handles mlock for the clone's new heap buffer.
        Self::new(self.expose_secret().to_vec())
    }
}

// Zeroize first, then munlock (see `scrub_then_unlock`). The order is
// required: munlock before zeroize would allow the kernel to page out
// plaintext between the two operations.
//
// The buffer is moved out of the wrapper with `mem::take` (no copy: the heap
// allocation, and therefore the locked pages, stay where they are), so this
// needs no `unsafe` and is legal under the crate's `#![forbid(unsafe_code)]`.
//
// Not derived: `Vec::zeroize` empties the vector, and with its length goes the
// only record of which pages to unlock.
impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        let buf = core::mem::take(self.0.expose_secret_mut());
        if let Err(e) = scrub_then_unlock(buf, pages::unlock) {
            crate::degrade::unlock_failed("SecretBytes", &e);
        }
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// Our Drop impl calls Zeroize::zeroize() on the inner data before returning;
// Secret<Vec<u8>>'s ZeroizeOnDrop-derived Drop then zeroizes again as a
// belt-and-suspenders guarantee. The type unconditionally zeroizes on drop.
impl ZeroizeOnDrop for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.expose_secret().ct_eq(other.expose_secret()).into()
    }
}

impl Eq for SecretBytes {}

// ── SecretString ───────────────────────────────────────────────────────────

/// A zeroizing, redacted, mlock-protected secret UTF-8 string.
///
/// Equality is constant-time (via [`crate::ct_eq`]).
///
/// The heap-backing buffer is mlocked on construction and munlocked on drop
/// (after zeroizing). mlock failure is a WARN to stderr, never a panic.
/// [`zeroize`](Zeroize::zeroize) does the same early and leaves the secret
/// empty.
pub struct SecretString(Secret<String>);

impl SecretString {
    /// Wrap a string as a secret.
    ///
    /// Attempts to mlock the backing buffer; warns to stderr on failure.
    pub fn new(value: impl Into<String>) -> Self {
        let s = Self(Secret::new(value.into()));
        crate::degrade::lock_region("SecretString", s.expose_secret().as_bytes());
        s
    }

    /// Borrow the secret string. The only (greppable) way to read it.
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret().as_str()
    }

    /// Length of the secret string in bytes.
    pub fn len(&self) -> usize {
        self.0.expose_secret().len()
    }

    /// Whether the string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.expose_secret().is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        // new() handles mlock for the clone's new heap buffer.
        Self::new(self.expose_secret().to_owned())
    }
}

// Zeroize first, then munlock. Mirrors the SecretBytes pattern.
// `String::into_bytes` reuses the same heap allocation, so the locked pages are
// the ones that get scrubbed and released.
impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        let buf = core::mem::take(self.0.expose_secret_mut()).into_bytes();
        if let Err(e) = scrub_then_unlock(buf, pages::unlock) {
            crate::degrade::unlock_failed("SecretString", &e);
        }
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// Our Drop zeroizes unconditionally; Secret<String>'s ZeroizeOnDrop provides
// a second guarantee.
impl ZeroizeOnDrop for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.expose_secret()
            .as_bytes()
            .ct_eq(other.expose_secret().as_bytes())
            .into()
    }
}

impl Eq for SecretString {}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const PLAIN: &str = "hunter2-super-secret";

    #[test]
    fn secret_debug_and_display_redact() {
        let s = Secret::new([1u8, 2, 3]);
        assert_eq!(format!("{s:?}"), "Secret([REDACTED])");
        assert_eq!(format!("{s}"), "[REDACTED]");
    }

    #[test]
    fn secret_string_never_leaks_plaintext() {
        let s = SecretString::new(PLAIN);
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert!(!format!("{s:?}").contains(PLAIN));
        assert!(!format!("{s}").contains(PLAIN));
        assert!(!format!("{s:#?}").contains(PLAIN));
        assert_eq!(s.expose_secret(), PLAIN);
    }

    #[test]
    fn secret_bytes_never_leaks_plaintext() {
        let bytes = b"raw-key-material".to_vec();
        let s = SecretBytes::from_slice(&bytes);
        assert_eq!(format!("{s:?}"), "SecretBytes([REDACTED])");
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(s.expose_secret(), bytes.as_slice());
        assert_eq!(s.len(), bytes.len());
        assert!(!s.is_empty());
    }

    #[test]
    fn expose_secret_mut_allows_fill_then_reads_back() {
        let mut s = Secret::new([0u8; 4]);
        s.expose_secret_mut().copy_from_slice(&[9, 9, 9, 9]);
        assert_eq!(s.expose_secret(), &[9u8, 9, 9, 9]);

        let mut b = SecretBytes::new(vec![0u8; 3]);
        b.expose_secret_mut().copy_from_slice(&[1, 2, 3]);
        assert_eq!(b.expose_secret(), &[1u8, 2, 3]);
    }

    #[test]
    fn non_empty_secret_string_reports_its_byte_length() {
        // 'é' is two bytes: `len` is a byte count, matching what is mlocked.
        let s = SecretString::new("h\u{e9}llo");
        assert_eq!(s.len(), 6);
        assert!(!s.is_empty());
    }

    #[test]
    fn empty_secrets_are_empty() {
        let s = SecretString::new("");
        assert!(s.is_empty());
        assert_eq!(s.len(), 0);
        let b = SecretBytes::new(Vec::new());
        assert!(b.is_empty());
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn clone_preserves_value() {
        let s = SecretString::new(PLAIN);
        let c = s.clone();
        assert_eq!(s.expose_secret(), c.expose_secret());
        assert_eq!(s, c);
        let b = SecretBytes::from_slice(b"abc");
        assert_eq!(b, b.clone());
    }

    #[test]
    fn secret_bytes_eq_is_value_based() {
        assert_eq!(
            SecretBytes::from_slice(b"abc"),
            SecretBytes::from_slice(b"abc")
        );
        assert_ne!(
            SecretBytes::from_slice(b"abc"),
            SecretBytes::from_slice(b"abd")
        );
        assert_ne!(
            SecretBytes::from_slice(b"abc"),
            SecretBytes::from_slice(b"abcd")
        );
    }

    #[test]
    fn secret_string_eq_is_value_based() {
        assert_eq!(SecretString::new("a"), SecretString::new("a"));
        assert_ne!(SecretString::new("a"), SecretString::new("b"));
        assert_ne!(SecretString::new("a"), SecretString::new("aa"));
    }

    #[test]
    fn from_impls_construct() {
        let _b: SecretBytes = vec![1u8, 2].into();
        let _s1: SecretString = String::from("x").into();
        let _s2: SecretString = "y".into();
        let _g: Secret<Vec<u8>> = vec![3u8].into();
    }

    /// A `Zeroize` proxy that records whether `zeroize()` was invoked.
    struct ZeroizeSpy(Arc<AtomicBool>);

    impl Zeroize for ZeroizeSpy {
        fn zeroize(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn secret_zeroizes_inner_on_drop() {
        let flag = Arc::new(AtomicBool::new(false));
        {
            let _guard = Secret::new(ZeroizeSpy(Arc::clone(&flag)));
            assert!(!flag.load(Ordering::SeqCst), "must not zeroize before drop");
        }
        assert!(
            flag.load(Ordering::SeqCst),
            "Secret<T> must zeroize T on drop"
        );
    }

    fn assert_zod<T: ZeroizeOnDrop>() {}

    #[test]
    fn all_wrappers_are_zeroize_on_drop() {
        assert_zod::<Secret<Vec<u8>>>();
        assert_zod::<Secret<[u8; 32]>>();
        assert_zod::<Secret<String>>();
        assert_zod::<SecretBytes>();
        assert_zod::<SecretString>();
    }

    // The VmLck positive controls are in `tests/vmlck.rs`. VmLck is a
    // PROCESS-GLOBAL counter, so a test that reads it cannot share a process
    // with tests that mlock without coordinating -- and nearly every test in
    // this crate does.

    /// Zeroize-then-munlock ordering: at the instant the unlock step runs, every
    /// byte of the region must already be zero, and the region must still have
    /// its original length (the pages being released are the ones that held the
    /// secret). `scrub_then_unlock` is the single routine both `Drop` impls
    /// use, so this pins the order for `SecretBytes` and `SecretString` alike.
    #[test]
    fn scrub_zeroes_the_region_before_unlock_runs() {
        let mut observed: Option<(usize, bool)> = None;
        let result = scrub_then_unlock(vec![0xDEu8; 32], |region| {
            observed = Some((region.len(), region.iter().all(|&b| b == 0)));
            Ok(())
        });
        assert!(result.is_ok());
        assert_eq!(
            observed,
            Some((32, true)),
            "unlock must run exactly once, over the full length, on zeroed bytes"
        );
    }

    /// An unlock failure is reported to the caller, not swallowed.
    #[test]
    fn scrub_reports_unlock_failure() {
        let err = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let result = scrub_then_unlock(vec![0xAAu8; 8], |_| Err(err));
        assert_eq!(
            result.expect_err("unlock failure must propagate").kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}
