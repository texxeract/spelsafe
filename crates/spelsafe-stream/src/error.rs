// SPDX-License-Identifier: Apache-2.0
//! Typed errors for `spelsafe-stream`.
//!
//! `spelsafe-stream` never returns `String` or `Box<dyn Error>`, and it never
//! references a nonexistent `spelsafe_error::Error` variant. It defines its own
//! [`StreamError`] and, behind the `spelsafe-error` feature, bridges it into the
//! family's unified [`spelsafe_error::Error`] vocabulary as an
//! [`External`](spelsafe_error::Error::External) error carrying the stable
//! `STREAM_WRITE_FAILED` machine code — matching the bridge pattern
//! established by `spelsafe-write`.

use std::io;

/// The crate `Result` alias: `spelsafe_stream::Result<T>` is
/// `Result<T, StreamError>`.
pub type Result<T> = std::result::Result<T, StreamError>;

/// Errors produced by [`crate::writer::SafeBufWriter`] and the fd sanity
/// checks ([`crate::verify_fd_target`]).
///
/// A broken pipe under
/// [`BrokenPipePolicy::TruncateGracefully`](crate::options::BrokenPipePolicy::TruncateGracefully)
/// is **not** an error — it surfaces as
/// [`StreamResult::Truncated`](crate::options::StreamResult::Truncated)
/// instead. This type covers every other failure: a broken pipe under the
/// default
/// [`PropagateError`](crate::options::BrokenPipePolicy::PropagateError)
/// policy, any non-broken-pipe I/O failure, and a rejected fd sanity check.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StreamError {
    /// An underlying I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),

    /// A checked file descriptor (`fd 1` in practice — see
    /// [`crate::verify_fd_target`]) targets an object its
    /// [`crate::FdTargetPolicy`] does not accept immediately before a raw
    /// stdio write — refused rather than silently written into.
    #[error("fd {fd} targets an unexpected object ({detected}); refusing raw stdio write")]
    UnexpectedFdTarget {
        /// The raw file descriptor that was checked.
        fd: i32,
        /// The detected (rejected) file type, rendered for diagnostics.
        detected: String,
    },

    /// A descriptor offered as a dedicated channel failed
    /// [`crate::open_dedicated_channel`]'s checks. Nothing was written
    /// to it.
    #[error("fd {fd} refused as a dedicated channel: {reason}")]
    ChannelRefused {
        /// The raw file descriptor that was offered.
        fd: i32,
        /// Which check refused it.
        reason: crate::channel::ChannelRefusal,
    },
}

impl StreamError {
    /// Whether the caller may reasonably retry the operation that produced
    /// this error. Conservative: only [`io::ErrorKind::Interrupted`],
    /// [`io::ErrorKind::TimedOut`], and [`io::ErrorKind::WouldBlock`] are
    /// retryable, matching the family's `spelsafe_error::Error::Io` policy. A
    /// rejected fd target is never retryable — the caller must investigate,
    /// not retry.
    #[must_use]
    pub fn recoverable(&self) -> bool {
        match self {
            Self::Io(e) => matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            Self::UnexpectedFdTarget { .. } | Self::ChannelRefused { .. } => false,
        }
    }
}

/// Bridge a [`spelsafe-stream`](crate) failure into the family's unified error
/// vocabulary as an [`External`](spelsafe_error::Error::External) error carrying
/// the stable `STREAM_WRITE_FAILED` machine code and the full rendered
/// message — never flattened onto a generic `Io` that would lose which
/// class of failure occurred.
#[cfg(feature = "spelsafe-error")]
impl From<StreamError> for spelsafe_error::Error {
    fn from(e: StreamError) -> Self {
        let recoverable = e.recoverable();
        Self::External {
            code: "STREAM_WRITE_FAILED".to_owned(),
            message: e.to_string(),
            recoverable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_wraps_and_displays_source() {
        let io_err = io::Error::new(io::ErrorKind::BrokenPipe, "peer closed");
        let err: StreamError = io_err.into();
        assert!(err.to_string().contains("peer closed"));
    }

    #[test]
    fn unexpected_fd_target_displays_fd_and_detected_type() {
        let err = StreamError::UnexpectedFdTarget {
            fd: 1,
            detected: "RegularFile".to_owned(),
        };
        let msg = err.to_string();
        assert!(msg.contains('1'));
        assert!(msg.contains("RegularFile"));
    }

    #[test]
    fn recoverable_io_policy_matches_family_convention() {
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::TimedOut,
            io::ErrorKind::WouldBlock,
        ] {
            let err: StreamError = io::Error::from(kind).into();
            assert!(err.recoverable(), "{kind:?} should be recoverable");
        }
        for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::PermissionDenied] {
            let err: StreamError = io::Error::from(kind).into();
            assert!(!err.recoverable(), "{kind:?} must not be recoverable");
        }
    }

    #[test]
    fn unexpected_fd_target_is_never_recoverable() {
        let err = StreamError::UnexpectedFdTarget {
            fd: 1,
            detected: "Directory".to_owned(),
        };
        assert!(!err.recoverable());
    }

    #[test]
    fn error_is_send_sync_static() {
        fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<StreamError>();
        assert_send_sync_static::<Result<()>>();
    }
}

#[cfg(all(test, feature = "spelsafe-error"))]
mod bridge_tests {
    use super::*;

    #[test]
    fn bridge_uses_stable_code_and_preserves_message() {
        let err = StreamError::UnexpectedFdTarget {
            fd: 1,
            detected: "RegularFile".to_owned(),
        };
        let original = err.to_string();
        let mapped: spelsafe_error::Error = err.into();
        assert_eq!(mapped.code(), "STREAM_WRITE_FAILED");
        assert!(mapped.to_string().contains(&original));
    }

    #[test]
    fn bridge_marks_broken_pipe_non_recoverable() {
        let err: StreamError = io::Error::from(io::ErrorKind::BrokenPipe).into();
        let mapped: spelsafe_error::Error = err.into();
        assert!(!mapped.recoverable());
    }

    #[test]
    fn bridge_marks_interrupted_recoverable() {
        let err: StreamError = io::Error::from(io::ErrorKind::Interrupted).into();
        let mapped: spelsafe_error::Error = err.into();
        assert!(mapped.recoverable());
    }
}
