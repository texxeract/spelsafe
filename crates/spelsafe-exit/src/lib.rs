// SPDX-License-Identifier: Apache-2.0
//! # spelsafe-exit — exit status as a returned value, not a called action
//!
//! [`std::process::exit`] has one footgun, and it is total: it terminates
//! **without running any destructor**. No `Drop`, no explicit teardown, no
//! buffered flush. Every guarantee the type system was about to enforce on the
//! way out simply does not happen, and nothing reports that it did not.
//!
//! That is not hypothetical. Picture a launcher that acquires a scoped
//! resource (a mount, a lock file, a scratch directory), spawns a child,
//! waits for it, and calls `process::exit(code)` with the child's status. The
//! guard's `release(self)` — which undoes the acquisition and removes the
//! temporary state — is never reached, so every invocation leaks the resource.
//! Adding an `impl Drop` would not help: the `process::exit` on the next line
//! skips those too.
//!
//! `spelsafe-exit` removes the footgun by inverting the operation. An exit status
//! becomes a value you **return**, so the stack unwinds normally and teardown
//! needs no gate at all:
//!
//! ```
//! use spelsafe_exit::{code, Exit};
//!
//! fn main_inner() -> Exit {
//!     // Anything holding a guard, a temp file, or a buffered writer is
//!     // dropped on the way out of this function — not skipped.
//!     Exit::from_code(code::CONFIG_ERROR)
//! }
//!
//! assert_eq!(main_inner().code(), 78);
//! ```
//!
//! ## What it adds over `std::process::ExitCode`
//!
//! Returning [`std::process::ExitCode`] from `main` already unwinds correctly.
//! But it is opaque — constructible from a `u8` and never readable back — so:
//!
//! - **It cannot be asserted on.** [`Exit::code`] reads the value, so exit
//!   behaviour is unit-testable. A function that calls `process::exit` cannot
//!   be tested at all; the harness dies with it.
//! - **It has no vocabulary.** [`code`] names the conventional values
//!   (`sysexits.h` for 64–78, `128 + N` for signals) so a call site states a
//!   reason instead of a number.
//! - **It has no error mapping.** With the `spelsafe-error` feature,
//!   `Exit::from(&spelsafe_error::Error)` reuses the existing, stable
//!   `Error::code()` classification rather than inventing a parallel one that
//!   could disagree with it.
//!
//! ## Using it from `main`
//!
//! [`Exit`] implements [`std::process::Termination`], so it can be returned
//! from `main` directly:
//!
//! ```no_run
//! use spelsafe_exit::Exit;
//!
//! fn run() -> spelsafe_exit::Exit {
//!     # Exit::SUCCESS
//!     // ... real work, with real guards in scope ...
//! }
//!
//! fn main() -> Exit {
//!     run()
//! }
//! ```
//!
//! ## Propagating a child's status
//!
//! The one legitimate reason to reach for `process::exit` is "exit with the
//! code my subprocess exited with". That is [`Exit::from_code`], and unlike
//! `process::exit` it leaves the caller's own teardown reachable:
//!
//! ```
//! use spelsafe_exit::Exit;
//!
//! # fn wait_for_child() -> u8 { 3 }
//! # fn teardown() {}
//! let status = wait_for_child();
//! teardown();                       // reachable — this is the whole point
//! let exit = Exit::from_code(status);
//! assert_eq!(exit.code(), 3);
//! ```
//!
//! ## Scope
//!
//! `spelsafe-exit` is **first-person**: it is about how *this* process terminates,
//! matching every other member of the family. Observing a *child's* exit
//! status is deliberately not covered — that is a different concern, and
//! [`Exit`] is the type such an API would return, so the door stays open.
//!
//! Nothing else in `spelsafe` may depend on this crate. Exit is the outermost
//! layer; a library that reaches for it is misusing it.
//!
//! See `docs/ADR-spelsafe-exit.md` for the full rationale.

#![forbid(unsafe_code)]
#![deny(missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod code;
mod exit;

pub use exit::Exit;
