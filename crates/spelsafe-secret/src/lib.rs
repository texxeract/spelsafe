// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! `spelsafe-secret` — type-based secret-hygiene primitives for the spelsafe family.
//!
//! A secret you **cannot forget** to zeroize or redact beats a lint reminding
//! you to. This turns secret handling from a discipline-based control into a
//! safe-by-construction, type-based one. It **wraps vetted crates** (`zeroize`,
//! `subtle`, [`spelsafe_random`], `argon2`) — it does **not** reinvent cryptography.
//!
//! - [`Secret`] / [`SecretBytes`] / [`SecretString`] — zeroize-on-drop, redacted
//!   `Debug`/`Display`, **not** `Serialize`, explicit `.expose_secret()`.
//!   `SecretBytes` and `SecretString` automatically mlock their heap buffers on
//!   construction (when the `mlock` feature is enabled, which is the default).
//! - [`ct_eq`] — constant-time byte comparison for MAC/signature/token checks.
//! - [`fill_secret`] / [`random_secret_bytes`] / [`random_secret_array`] —
//!   secure randomness via [`spelsafe_random`], landed straight into zeroizing buffers.
//! - [`mlock`] / [`munlock`] — free functions for callers who manage their own
//!   pinned regions (e.g. `Box<Secret<[u8; 32]>>`).
//! - [`ARGON2ID_M_COST_KIB`] & friends (+ `argon2id_params` behind the `argon2`
//!   feature) — the canonical OWASP Argon2id parameters.
//!
//! ```
//! use spelsafe_secret::{SecretString, ct_eq};
//!
//! let token = SecretString::new("hunter2");
//! assert_eq!(format!("{token:?}"), "SecretString([REDACTED])"); // never leaks
//! assert_eq!(token.expose_secret(), "hunter2");
//! assert!(ct_eq(b"abc", b"abc"));
//! ```
//!
//! # Swap protection is Unix-only
//!
//! The `mlock` feature pins secret buffers with `mlock(2)` on **Unix only**.
//! There is no `VirtualLock` implementation: on Windows (and wasm, and any
//! other non-Unix target) the feature compiles and the API is identical, but
//! nothing is locked and secret pages can be written to the pagefile or swap
//! in the clear. Zeroize-on-drop, redaction and constant-time comparison hold
//! on every platform; only swap protection does not.
//!
//! That absence is audible, not silent: constructing a [`SecretBytes`] or
//! [`SecretString`] on such a platform writes a
//! `[spelsafe-secret WARN] memory locking is not implemented on <os> ...` line to
//! stderr, once per process. On Unix the same `[spelsafe-secret WARN]` vocabulary
//! reports a lock the OS refused (e.g. `RLIMIT_MEMLOCK` exhausted). Both go
//! through one function, so there is a single place that defines the message.
//! Turning the `mlock` feature off silences both, deliberately.
//!
//! # unsafe in this crate
//!
//! There is none, and the compiler enforces it: this crate carries
//! `#![forbid(unsafe_code)]`, which no inner `#[allow]` can override.
//!
//! The page-locking syscalls that require `unsafe` live in the sibling
//! [`spelsafe-secret-sys`](spelsafe_secret_sys) crate, which exposes them as sound safe functions —
//! `mlock(2)`/`munlock(2)` operate on kernel page-table entries and never
//! dereference the supplied pointer in userspace, so an invalid range yields
//! a typed `Err` rather than undefined behaviour.
#![forbid(unsafe_code)]
#![deny(missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod compare;
mod degrade;
pub mod kdf;
pub mod mem;
mod pages;
pub mod rng;
pub mod secret;

pub use compare::ct_eq;
pub use kdf::{ARGON2ID_M_COST_KIB, ARGON2ID_OUTPUT_LEN, ARGON2ID_P_COST, ARGON2ID_T_COST};
pub use mem::{mlock, munlock};
pub use rng::{fill_secret, random_secret_array, random_secret_bytes};
pub use secret::{Secret, SecretBytes, SecretString};

#[cfg(feature = "argon2")]
pub use kdf::argon2id_params;

/// Compile-time proof of the secret-hygiene invariants: none of the wrapper
/// types may implement `Serialize`/`Deserialize` (no accidental persistence or
/// wire leak) or `Hash` (no plaintext-keyed map, no freed-heap key residue).
/// Serde is a dev-only dependency, so the published crate never links it.
#[cfg(test)]
mod guards {
    use super::{Secret, SecretBytes, SecretString};
    use static_assertions::assert_not_impl_any;

    assert_not_impl_any!(SecretString: serde::Serialize, serde::de::DeserializeOwned, core::hash::Hash);
    assert_not_impl_any!(SecretBytes: serde::Serialize, serde::de::DeserializeOwned, core::hash::Hash);
    assert_not_impl_any!(Secret<Vec<u8>>: serde::Serialize, serde::de::DeserializeOwned, core::hash::Hash);
    assert_not_impl_any!(Secret<[u8; 32]>: serde::Serialize, serde::de::DeserializeOwned, core::hash::Hash);
}
