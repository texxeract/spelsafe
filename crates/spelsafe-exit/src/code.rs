// SPDX-License-Identifier: Apache-2.0
//! Conventional exit codes, named.
//!
//! A bare `1` or `78` at a call site says nothing about why. These constants
//! are the vocabulary, so the classification is written once and read
//! everywhere.
//!
//! Values follow BSD `sysexits.h` for the 64–78 range — the only convention
//! with meaningful cross-tool agreement — plus the shell's `128 + N` for
//! termination by signal.

/// The process did what it was asked.
pub const SUCCESS: u8 = 0;

/// Unqualified failure. Correct when nothing more specific is true; prefer a
/// `sysexits` code below when something is.
pub const FAILURE: u8 = 1;

/// The command line was wrong: unknown flag, missing argument, bad arity.
///
/// `sysexits.h` `EX_USAGE`. This is 64, not 2 — 2 is a widespread habit with
/// no standard behind it, and it collides with the shell's own "misuse of a
/// shell builtin".
pub const USAGE: u8 = 64;

/// Input was present but malformed — a parse or validation failure.
///
/// `sysexits.h` `EX_DATAERR`.
pub const DATA_ERROR: u8 = 65;

/// A required input did not exist or could not be opened.
///
/// `sysexits.h` `EX_NOINPUT`.
pub const NO_INPUT: u8 = 66;

/// A service the process depends on is unavailable.
///
/// `sysexits.h` `EX_UNAVAILABLE`.
pub const UNAVAILABLE: u8 = 69;

/// An internal invariant broke — the program's own fault, not the caller's.
///
/// `sysexits.h` `EX_SOFTWARE`.
pub const SOFTWARE: u8 = 70;

/// An operating-system facility failed (fork, exec, pipe).
///
/// `sysexits.h` `EX_OSERR`.
pub const OS_ERROR: u8 = 71;

/// An I/O error against a file the process had already opened.
///
/// `sysexits.h` `EX_IOERR`.
pub const IO_ERROR: u8 = 74;

/// A temporary failure the caller may reasonably retry.
///
/// `sysexits.h` `EX_TEMPFAIL`.
pub const TEMP_FAIL: u8 = 75;

/// The operation was refused for a permission reason.
///
/// `sysexits.h` `EX_NOPERM`.
pub const NO_PERMISSION: u8 = 77;

/// Configuration was missing or malformed.
///
/// `sysexits.h` `EX_CONFIG`.
pub const CONFIG_ERROR: u8 = 78;

/// The shell's encoding of "terminated by signal N" is `128 + N`.
///
/// Use [`crate::Exit::from_signal`] rather than adding by hand: it rejects
/// signal numbers that would overflow the 8-bit status.
pub const SIGNAL_BASE: u8 = 128;

/// Terminated by `SIGINT` — a user pressing Ctrl-C. `128 + 2`.
pub const SIGINT: u8 = 130;

/// Terminated by `SIGTERM` — the default `kill`. `128 + 15`.
pub const SIGTERM: u8 = 143;
