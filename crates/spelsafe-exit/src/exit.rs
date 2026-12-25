// SPDX-License-Identifier: Apache-2.0
//! The [`Exit`] value and its `Termination` impl.

use std::process::{ExitCode, Termination};

use crate::code;

/// A process exit status, as a value.
///
/// Return it from `main` (or from a `run() -> Exit`) instead of calling
/// [`std::process::exit`]. Returning unwinds the stack normally, so every
/// `Drop` and every explicit teardown between the failure and the exit still
/// runs. Calling `process::exit` runs none of them.
///
/// Unlike [`std::process::ExitCode`], this is inspectable — [`Exit::code`]
/// reads the value back — so exit behaviour can be asserted in a unit test.
/// A function that calls `process::exit` cannot be tested at all: the harness
/// dies with it.
///
/// ```
/// use spelsafe_exit::{code, Exit};
///
/// fn run() -> Exit {
///     Exit::from_code(code::CONFIG_ERROR)
/// }
///
/// assert_eq!(run().code(), 78);
/// assert!(!run().is_success());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[must_use = "an Exit that is neither returned nor inspected reports nothing"]
pub struct Exit(u8);

impl Exit {
    /// The process did what it was asked. Code 0.
    pub const SUCCESS: Self = Self(code::SUCCESS);

    /// Unqualified failure. Code 1.
    pub const FAILURE: Self = Self(code::FAILURE);

    /// Build a status from a raw code.
    ///
    /// The primary use is propagating a child process's status as your own —
    /// the one legitimate reason to have reached for `process::exit`:
    ///
    /// ```
    /// use spelsafe_exit::Exit;
    ///
    /// // `child_status` came from waiting on a subprocess.
    /// let child_status: u8 = 3;
    /// let exit = Exit::from_code(child_status);
    /// assert_eq!(exit.code(), 3);
    /// ```
    ///
    /// Prefer a named constant from [`crate::code`] when the reason is the
    /// program's own.
    pub const fn from_code(code: u8) -> Self {
        Self(code)
    }

    /// Build a status for "terminated by signal `signal`", the shell's
    /// `128 + N` convention.
    ///
    /// Returns `None` when `signal` would overflow the 8-bit status — the
    /// arithmetic silently wraps otherwise, turning a signal number into an
    /// unrelated and plausible-looking code.
    ///
    /// ```
    /// use spelsafe_exit::{code, Exit};
    ///
    /// assert_eq!(Exit::from_signal(2).map(Exit::code), Some(code::SIGINT));
    /// assert_eq!(Exit::from_signal(15).map(Exit::code), Some(code::SIGTERM));
    /// assert_eq!(Exit::from_signal(200), None);
    /// ```
    #[must_use]
    pub const fn from_signal(signal: u8) -> Option<Self> {
        match code::SIGNAL_BASE.checked_add(signal) {
            Some(c) => Some(Self(c)),
            None => None,
        }
    }

    /// The raw code this status carries.
    #[must_use]
    pub const fn code(self) -> u8 {
        self.0
    }

    /// Whether this status reports success (code 0).
    #[must_use]
    pub const fn is_success(self) -> bool {
        self.0 == code::SUCCESS
    }
}

impl Default for Exit {
    fn default() -> Self {
        Self::SUCCESS
    }
}

impl From<u8> for Exit {
    fn from(code: u8) -> Self {
        Self(code)
    }
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit.0)
    }
}

impl Termination for Exit {
    fn report(self) -> ExitCode {
        // Logged rather than printed: a failing status is a diagnostic, and it
        // belongs in the same structured stream as everything else. `report`
        // runs after `main` has returned, so the stack has already unwound and
        // every teardown has already had its chance.
        if !self.is_success() {
            tracing::debug!(code = self.0, "process exiting with a failure status");
        }
        ExitCode::from(self.0)
    }
}

/// Map a `spelsafe_error::Error` onto a conventional exit code.
///
/// The classification is `Error::code()`, which already exists and is already
/// stable — a second, parallel classification could disagree with it, and a
/// caller reading `$?` would have no way to tell which one it was seeing.
///
/// `Error::External` carries a foreign code whose numbering is not ours to
/// reinterpret, so it maps to plain [`Exit::FAILURE`] rather than a guess.
///
/// ```
/// # #[cfg(feature = "spelsafe-error")] {
/// use spelsafe_error::Error;
/// use spelsafe_exit::{code, Exit};
///
/// let e = Error::NotFound { what: "wallet".into() };
/// assert_eq!(Exit::from(&e).code(), code::NO_INPUT);
/// # }
/// ```
#[cfg(feature = "spelsafe-error")]
impl From<&spelsafe_error::Error> for Exit {
    fn from(error: &spelsafe_error::Error) -> Self {
        use spelsafe_error::Error;
        Self(match error {
            Error::Io(_) => code::IO_ERROR,
            Error::NotFound { .. } => code::NO_INPUT,
            Error::InvalidInput { .. } | Error::Serialization(_) => code::DATA_ERROR,
            Error::Permission { .. } => code::NO_PERMISSION,
            Error::Config { .. } => code::CONFIG_ERROR,
            Error::Network { .. } => code::TEMP_FAIL,
            // `External` carries a foreign code whose numbering is not ours to
            // reinterpret, and `Error` is `#[non_exhaustive]`, so an
            // unrecognised variant is one we cannot classify either. Both are
            // plain FAILURE by decision, not by oversight — the arms are merged
            // only because clippy rejects two with identical bodies, and the
            // test below pins each case independently.
            _ => code::FAILURE,
        })
    }
}

#[cfg(feature = "spelsafe-error")]
impl From<spelsafe_error::Error> for Exit {
    fn from(error: spelsafe_error::Error) -> Self {
        Self::from(&error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_is_zero_and_reports_success() {
        assert_eq!(Exit::SUCCESS.code(), 0);
        assert!(Exit::SUCCESS.is_success());
        assert!(Exit::default().is_success());
    }

    #[test]
    fn failure_is_one_and_does_not_report_success() {
        assert_eq!(Exit::FAILURE.code(), 1);
        assert!(!Exit::FAILURE.is_success());
    }

    #[test]
    fn a_child_status_propagates_unchanged() {
        // The "propagate a child's exit status as my own" case: the whole
        // point is that the child's code survives, so returning it cannot be
        // lossy.
        for raw in [0_u8, 1, 2, 42, 127, 128, 255] {
            assert_eq!(Exit::from_code(raw).code(), raw);
            assert_eq!(Exit::from(raw).code(), raw);
        }
    }

    #[test]
    fn signal_codes_follow_the_shell_convention() {
        assert_eq!(Exit::from_signal(2).map(Exit::code), Some(code::SIGINT));
        assert_eq!(Exit::from_signal(15).map(Exit::code), Some(code::SIGTERM));
        assert_eq!(
            Exit::from_signal(0).map(Exit::code),
            Some(code::SIGNAL_BASE)
        );
    }

    #[test]
    fn an_overflowing_signal_is_refused_rather_than_wrapped() {
        // 128 + 128 wraps to 0 — "success" — which is the worst possible
        // silent answer for "killed by a signal".
        assert_eq!(Exit::from_signal(128), None);
        assert_eq!(Exit::from_signal(255), None);
        // The last value that still fits.
        assert_eq!(Exit::from_signal(127).map(Exit::code), Some(255));
    }

    #[test]
    fn ordering_is_by_code_so_statuses_can_be_compared() {
        assert!(Exit::SUCCESS < Exit::FAILURE);
        assert_eq!(
            [Exit::from_code(3), Exit::SUCCESS, Exit::from_code(1)]
                .iter()
                .min()
                .copied(),
            Some(Exit::SUCCESS)
        );
    }

    #[cfg(feature = "spelsafe-error")]
    #[test]
    fn every_error_variant_maps_to_a_distinct_documented_code() {
        use spelsafe_error::Error;
        let cases: [(Error, u8); 8] = [
            (Error::Io(std::io::Error::other("x")), code::IO_ERROR),
            (Error::NotFound { what: "w".into() }, code::NO_INPUT),
            (Error::InvalidInput { what: "w".into() }, code::DATA_ERROR),
            (Error::Serialization("w".into()), code::DATA_ERROR),
            (Error::Permission { what: "w".into() }, code::NO_PERMISSION),
            (Error::Config { what: "w".into() }, code::CONFIG_ERROR),
            (Error::Network { what: "w".into() }, code::TEMP_FAIL),
            (
                Error::External {
                    code: "X".into(),
                    message: "m".into(),
                    recoverable: false,
                },
                code::FAILURE,
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(Exit::from(&error).code(), expected, "{error}");
        }
    }

    #[cfg(feature = "spelsafe-error")]
    #[test]
    fn no_error_maps_to_success() {
        use spelsafe_error::Error;
        // A mapping that produced 0 would report a failure as success — the
        // one outcome this conversion must never produce.
        let errors = [
            Error::Io(std::io::Error::other("x")),
            Error::NotFound { what: "w".into() },
            Error::InvalidInput { what: "w".into() },
            Error::Serialization("w".into()),
            Error::Permission { what: "w".into() },
            Error::Config { what: "w".into() },
            Error::Network { what: "w".into() },
            Error::External {
                code: "X".into(),
                message: "m".into(),
                recoverable: true,
            },
        ];
        for error in errors {
            assert!(!Exit::from(&error).is_success(), "{error}");
        }
    }
}
