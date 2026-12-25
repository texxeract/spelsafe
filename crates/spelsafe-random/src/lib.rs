// SPDX-License-Identifier: Apache-2.0
//! The single blessed source of cryptographically-secure randomness for the
//! `spelsafe` family — a thin, portable wrapper over [`getrandom`].
//!
//! Every crate that needs key material, nonces, or unpredictable tokens draws
//! from here rather than reaching for `getrandom`/`rand` directly, so the
//! per-target backend selection (notably the browser-wasm `wasm_js` backend) and the
//! "no deterministic source in production" invariant live in exactly one place.
//!
//! ```
//! let key: [u8; 32] = spelsafe_random::array().expect("system CSPRNG");
//! assert_eq!(key.len(), 32);
//! ```
//!
//! # Design invariants
//! - **CSPRNG only.** [`fill`], [`bytes`], and [`array()`] always draw from the OS
//!   CSPRNG ([`getrandom`]) and never fall back to a weaker source.
//! - **No userspace DRBG.** The OS backend is fast enough for key/nonce material;
//!   a reseeded userspace generator would add fork-safety and reseed-interval
//!   attack surface for no benefit.
//! - **A deterministic source can never reach production.** [`RandomSource`] is
//!   sealed, [`OsRandom`] is the only `Default`, and the public entry points are
//!   non-generic. Deterministic implementors and [`fill_with`] exist only under
//!   `cfg(test)` / the `testing` feature.
#![forbid(unsafe_code)]
#![deny(missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use spelsafe_error::{Error, Result};

mod sealed {
    pub trait Sealed {}
}

/// A source of random bytes.
///
/// Sealed: the only production implementor is [`OsRandom`]. Because no
/// downstream crate can implement this trait, a "convenient" deterministic
/// source can never be substituted for the real CSPRNG in release code.
pub trait RandomSource: sealed::Sealed {
    /// Fill `buf` entirely with random bytes, or return an error without leaving
    /// the caller to trust a partially-written buffer.
    fn fill(&self, buf: &mut [u8]) -> Result<()>;
}

/// The operating system's cryptographically-secure RNG, via [`getrandom`]:
/// `getrandom(2)` / `getentropy` on Unix, `ProcessPrng` on Windows,
/// `crypto.getRandomValues` on browser wasm, `random_get` on WASI.
///
/// Zero-sized and the only [`Default`] [`RandomSource`] — there is nothing to
/// misconfigure.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRandom;

impl sealed::Sealed for OsRandom {}

impl RandomSource for OsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<()> {
        getrandom::fill(buf).map_err(|e| {
            Error::Io(std::io::Error::other(format!(
                "system CSPRNG unavailable: {e}"
            )))
        })
    }
}

/// Fill `buf` with cryptographically-secure random bytes from the OS CSPRNG.
///
/// # Errors
/// Returns [`Error::Io`] if the operating system's entropy source is
/// unavailable (rare — typically only very early in boot on exotic platforms).
pub fn fill(buf: &mut [u8]) -> Result<()> {
    OsRandom.fill(buf)
}

/// Return `len` cryptographically-secure random bytes.
///
/// # Errors
/// See [`fill`].
pub fn bytes(len: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; len];
    fill(&mut v)?;
    Ok(v)
}

/// Return a cryptographically-secure random `[u8; N]` — the ergonomic path for
/// fixed-size key material.
///
/// # Errors
/// See [`fill`].
pub fn array<const N: usize>() -> Result<[u8; N]> {
    let mut a = [0u8; N];
    fill(&mut a)?;
    Ok(a)
}

/// Fill `buf` using an explicitly-supplied [`RandomSource`].
///
/// This is the test-injection seam and is compiled only under `cfg(test)` or the
/// `testing` feature, so a non-OS source can never be reached from release code.
#[cfg(any(test, feature = "testing"))]
pub fn fill_with<R: RandomSource>(src: &R, buf: &mut [u8]) -> Result<()> {
    src.fill(buf)
}

/// A deterministic, **non-cryptographic** [`RandomSource`] for tests.
///
/// Compiled only under `cfg(test)` / the `testing` feature. Each `fill` is a
/// pure function of the seed and the requested length (SplitMix64), so suites
/// get reproducible bytes without ever touching production randomness.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Clone, Copy)]
pub struct DeterministicRandom {
    seed: u64,
}

#[cfg(any(test, feature = "testing"))]
impl DeterministicRandom {
    /// Create a deterministic source with the given seed.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { seed }
    }
}

#[cfg(any(test, feature = "testing"))]
impl sealed::Sealed for DeterministicRandom {}

#[cfg(any(test, feature = "testing"))]
impl RandomSource for DeterministicRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<()> {
        let mut x = self.seed;
        for slot in buf.iter_mut() {
            // SplitMix64 — deterministic, test-only, never production.
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            *slot = z.to_le_bytes()[0];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_yields_entropy() {
        let mut buf = [0u8; 32];
        fill(&mut buf).expect("system CSPRNG");
        assert!(buf.iter().any(|&b| b != 0), "32 random bytes were all zero");
    }

    #[test]
    fn two_fills_differ() {
        let a: [u8; 32] = array().expect("csprng");
        let b: [u8; 32] = array().expect("csprng");
        assert_ne!(
            a, b,
            "two independent draws collided (astronomically unlikely)"
        );
    }

    #[test]
    fn bytes_and_array_have_requested_length() {
        assert_eq!(bytes(64).expect("csprng").len(), 64);
        let a: [u8; 16] = array().expect("csprng");
        assert_eq!(a.len(), 16);
    }

    #[test]
    fn empty_request_is_ok() {
        let mut empty: [u8; 0] = [];
        fill(&mut empty).expect("empty fill is a no-op");
        assert!(bytes(0).expect("csprng").is_empty());
    }

    #[test]
    fn large_buffer_is_not_uniform() {
        let buf = bytes(4096).expect("csprng");
        let first = buf[0];
        assert!(
            buf.iter().any(|&b| b != first),
            "4096 random bytes were all identical"
        );
    }

    #[test]
    fn deterministic_source_is_reproducible() {
        let src = DeterministicRandom::new(0xDEAD_BEEF);
        let mut a = [0u8; 48];
        let mut b = [0u8; 48];
        fill_with(&src, &mut a).expect("deterministic");
        fill_with(&src, &mut b).expect("deterministic");
        assert_eq!(a, b, "same seed must yield the same bytes");
    }

    #[test]
    fn deterministic_seeds_diverge() {
        let mut a = [0u8; 48];
        let mut b = [0u8; 48];
        fill_with(&DeterministicRandom::new(1), &mut a).expect("deterministic");
        fill_with(&DeterministicRandom::new(2), &mut b).expect("deterministic");
        assert_ne!(a, b, "different seeds must yield different bytes");
    }

    #[test]
    fn os_random_is_default_send_sync_copy() {
        fn assert_bounds<T: Default + Send + Sync + Copy + 'static>() {}
        assert_bounds::<OsRandom>();
        let _default = OsRandom;
    }

    // A source that always fails — proves the RandomSource error contract.
    struct FailingRandom;
    impl crate::sealed::Sealed for FailingRandom {}
    impl RandomSource for FailingRandom {
        fn fill(&self, _buf: &mut [u8]) -> Result<()> {
            Err(Error::Io(std::io::Error::other("entropy exhausted")))
        }
    }

    // a failing source must surface an error the caller can see (mapped to
    // the stable IO code), never silently hand back a trusted-looking buffer.
    #[test]
    fn a_failing_source_surfaces_a_stable_error() {
        let mut buf = [0u8; 16];
        let err = fill_with(&FailingRandom, &mut buf).expect_err("must fail");
        assert_eq!(err.code(), "IO");
    }

    // OsRandom is zero-sized — no cached buffer or counter — so it is
    // fork-safe by construction (each draw is an independent OS call; there is no
    // userspace DRBG state to duplicate across a fork and reuse).
    #[test]
    fn os_random_holds_no_state() {
        assert_eq!(std::mem::size_of::<OsRandom>(), 0);
    }

    // the test source must not degenerate on a zero seed (a naive LCG
    // would emit all-zeros; SplitMix64's additive constant prevents that).
    #[test]
    fn deterministic_seed_zero_is_not_degenerate() {
        let mut buf = [0u8; 32];
        fill_with(&DeterministicRandom::new(0), &mut buf).expect("deterministic");
        assert!(buf.iter().any(|&b| b != 0), "seed 0 produced all zeros");
        let first = buf[0];
        assert!(
            buf.iter().any(|&b| b != first),
            "seed 0 produced a constant sequence"
        );
    }
}
