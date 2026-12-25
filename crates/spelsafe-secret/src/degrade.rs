// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! The one place where swap protection degrades, and the one message vocabulary.
//!
//! `SecretBytes` / `SecretString` lock their heap buffer on construction. That
//! can go wrong in three ways, and every one of them must be *audible*:
//!
//! - the OS refuses the lock (`RLIMIT_MEMLOCK` exhausted) -> [`Degradation::LockFailed`],
//! - the OS refuses the unlock on drop -> [`Degradation::UnlockFailed`],
//! - the platform has no lock implementation at all (everything that is not
//!   Unix, e.g. Windows) -> [`Degradation::Unsupported`].
//!
//! All three are rendered by [`degrade`], so the tag, the wording and the
//! output mechanism (a line on stderr) change in exactly one place.
//!
//! The platform decision is a *value* ([`LockSupport`]) handed to
//! [`lock_or_degrade`], not a `cfg!` buried inside it. That is what lets a
//! Linux unit test drive the "unsupported platform" arm and assert the exact
//! warning text, instead of that branch only ever being compiled on Windows.

use std::fmt::Display;
use std::io::{self, Write};
use std::sync::Once;

use spelsafe_secret_sys::LockSupport;

/// Prefix on every degradation line, so operators can grep one string.
const TAG: &str = "[spelsafe-secret WARN]";

/// What went wrong with swap protection.
pub(crate) enum Degradation<'a> {
    /// The OS refused to lock the buffer of the named secret type.
    LockFailed {
        what: &'static str,
        cause: &'a dyn Display,
    },
    /// The OS refused to unlock the buffer of the named secret type on drop.
    UnlockFailed {
        what: &'static str,
        cause: &'a dyn Display,
    },
    /// This platform has no lock implementation; nothing was attempted.
    Unsupported { os: &'a str },
}

/// Render `d` as one line on `sink`. The single shared degradation function.
///
/// A failed write to `sink` is ignored: degradation reporting must never turn
/// into a panic or a construction failure (zeroize-on-drop is the invariant
/// that always holds).
pub(crate) fn degrade(sink: &mut dyn Write, d: &Degradation<'_>) {
    let _ = match d {
        Degradation::LockFailed { what, cause } => writeln!(
            sink,
            "{TAG} mlock failed for {what} ({cause}); \
            secret is still zeroized on drop but may be swapped to disk"
        ),
        Degradation::UnlockFailed { what, cause } => {
            writeln!(sink, "{TAG} munlock on {what} drop: {cause}")
        }
        Degradation::Unsupported { os } => writeln!(
            sink,
            "{TAG} memory locking is not implemented on {os} (swap protection is Unix-only); \
            SecretBytes and SecretString are still zeroized on drop but may be swapped to disk"
        ),
    };
}

/// Lock `region` if the platform can, otherwise degrade audibly.
///
/// - [`LockSupport::Supported`]: attempt the lock; a failure goes through [`degrade`].
/// - [`LockSupport::Unsupported`]: nothing can be attempted; emit one
///   [`Degradation::Unsupported`] line, at most once per `unsupported_once`
///   (the condition is a static property of the platform, so repeating it on
///   every construction would only bury the signal).
/// - [`LockSupport::Disabled`]: the `mlock` feature was switched off on purpose;
///   stay silent.
///
/// An empty region locks nothing and never warns.
pub(crate) fn lock_or_degrade(
    what: &'static str,
    region: &[u8],
    support: LockSupport,
    sink: &mut dyn Write,
    unsupported_once: &Once,
) {
    if region.is_empty() {
        return;
    }
    match support {
        LockSupport::Supported => {
            if let Err(e) = crate::mem::mlock(region) {
                degrade(sink, &Degradation::LockFailed { what, cause: &e });
            }
        }
        LockSupport::Unsupported => unsupported_once.call_once(|| {
            degrade(
                sink,
                &Degradation::Unsupported {
                    os: std::env::consts::OS,
                },
            );
        }),
        LockSupport::Disabled => {}
    }
}

/// Production entry point: lock a freshly built secret's buffer, warning on stderr.
pub(crate) fn lock_region(what: &'static str, region: &[u8]) {
    static UNSUPPORTED_ONCE: Once = Once::new();
    lock_or_degrade(
        what,
        region,
        spelsafe_secret_sys::lock_support(),
        &mut io::stderr(),
        &UNSUPPORTED_ONCE,
    );
}

/// Production entry point: report a failed unlock on drop on stderr.
pub(crate) fn unlock_failed(what: &'static str, cause: &dyn Display) {
    degrade(
        &mut io::stderr(),
        &Degradation::UnlockFailed { what, cause },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(buf: Vec<u8>) -> String {
        String::from_utf8(buf).expect("degradation output is UTF-8")
    }

    #[test]
    fn unsupported_arm_warns_with_platform_and_unix_only_notice() {
        let mut out = Vec::new();
        let once = Once::new();
        lock_or_degrade(
            "SecretBytes",
            b"secret",
            LockSupport::Unsupported,
            &mut out,
            &once,
        );
        let out = text(out);
        assert!(out.starts_with("[spelsafe-secret WARN] "), "{out:?}");
        assert!(
            out.contains("memory locking is not implemented on"),
            "{out:?}"
        );
        assert!(out.contains(std::env::consts::OS), "{out:?}");
        assert!(out.contains("Unix-only"), "{out:?}");
        assert!(out.contains("may be swapped to disk"), "{out:?}");
        assert!(out.ends_with('\n'), "one line per warning: {out:?}");
        assert_eq!(out.lines().count(), 1, "{out:?}");
    }

    #[test]
    fn unsupported_arm_warns_once_per_once() {
        let mut out = Vec::new();
        let once = Once::new();
        for _ in 0..3 {
            lock_or_degrade(
                "SecretString",
                b"secret",
                LockSupport::Unsupported,
                &mut out,
                &once,
            );
        }
        assert_eq!(text(out).lines().count(), 1);
    }

    #[test]
    fn unsupported_arm_skips_empty_region() {
        let mut out = Vec::new();
        lock_or_degrade(
            "SecretBytes",
            &[],
            LockSupport::Unsupported,
            &mut out,
            &Once::new(),
        );
        assert!(out.is_empty(), "{:?}", text(out));
    }

    #[test]
    fn disabled_feature_is_a_silent_opt_out() {
        let mut out = Vec::new();
        lock_or_degrade(
            "SecretBytes",
            b"secret",
            LockSupport::Disabled,
            &mut out,
            &Once::new(),
        );
        assert!(out.is_empty(), "{:?}", text(out));
    }

    #[test]
    fn supported_arm_never_reports_unsupported() {
        let mut out = Vec::new();
        lock_or_degrade(
            "SecretBytes",
            &[0x42; 64],
            LockSupport::Supported,
            &mut out,
            &Once::new(),
        );
        // Silent on success; under a restrictive RLIMIT_MEMLOCK it is the
        // lock-failed line. It must never be the unsupported-platform line.
        let out = text(out);
        assert!(
            out.is_empty()
                || out.starts_with("[spelsafe-secret WARN] mlock failed for SecretBytes ("),
            "{out:?}"
        );
    }

    #[test]
    fn lock_failed_keeps_the_established_wording() {
        let mut out = Vec::new();
        degrade(
            &mut out,
            &Degradation::LockFailed {
                what: "SecretBytes",
                cause: &"Cannot allocate memory (os error 12)",
            },
        );
        assert_eq!(
            text(out),
            "[spelsafe-secret WARN] mlock failed for SecretBytes (Cannot allocate memory (os error 12)); \
            secret is still zeroized on drop but may be swapped to disk\n"
        );
    }

    #[test]
    fn unlock_failed_keeps_the_established_wording() {
        let mut out = Vec::new();
        degrade(
            &mut out,
            &Degradation::UnlockFailed {
                what: "SecretString",
                cause: &"Invalid argument (os error 22)",
            },
        );
        assert_eq!(
            text(out),
            "[spelsafe-secret WARN] munlock on SecretString drop: Invalid argument (os error 22)\n"
        );
    }

    /// Runs only inside the child spawned by
    /// `unlock_failed_reaches_the_real_stderr`; a no-op as an ordinary test.
    #[test]
    fn child_reports_an_unlock_failure() {
        if std::env::var_os("SPELSAFE_DEGRADE_UNIT_CHILD").is_some() {
            unlock_failed("SecretBytes", &"Invalid argument (os error 22)");
        }
    }

    /// `unlock_failed` writes to the process's real stderr, which the test harness
    /// does not capture, so the line is read from a child process.
    #[test]
    fn unlock_failed_reaches_the_real_stderr() {
        if std::env::var_os("SPELSAFE_DEGRADE_UNIT_CHILD").is_some() {
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
            .args(["--exact", "degrade::tests::child_reports_an_unlock_failure"])
            .env("SPELSAFE_DEGRADE_UNIT_CHILD", "1")
            .output()
            .expect("spawn child");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "[spelsafe-secret WARN] munlock on SecretBytes drop: Invalid argument (os error 22)\n"
        );
    }

    #[test]
    fn a_failing_sink_does_not_panic() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("sink closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        degrade(&mut Broken, &Degradation::Unsupported { os: "windows" });
    }
}
