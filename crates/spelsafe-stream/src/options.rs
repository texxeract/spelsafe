// SPDX-License-Identifier: Apache-2.0
//! Broken-pipe policy, the [`StreamResult`] outcome type, and the
//! [`StreamOptions`] builder that configures a
//! [`SafeBufWriter`](crate::writer::SafeBufWriter).

use std::io;

use crate::sanity::FdTargetPolicy;

/// The internal buffer size used when [`StreamOptions::capacity`] is not
/// overridden — matches [`std::io::BufWriter`]'s default.
const DEFAULT_CAPACITY: usize = 8 * 1024;

/// How a [`SafeBufWriter`](crate::writer::SafeBufWriter) reacts when the
/// underlying stream reports [`std::io::ErrorKind::BrokenPipe`].
///
/// This policy governs **only** broken-pipe conditions. Every other I/O
/// error always propagates as [`crate::error::StreamError::Io`], regardless
/// of policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BrokenPipePolicy {
    /// Treat a broken pipe as a fatal error: propagate
    /// [`crate::error::StreamError::Io`] unchanged. This is the default —
    /// silently accepting data loss is never the default behavior.
    #[default]
    PropagateError,
    /// Treat a broken pipe as an expected, benign shutdown (e.g. the
    /// downstream end of a `| head` pipeline exited early): stop writing and
    /// report [`StreamResult::Truncated`] with the exact confirmed byte
    /// count instead of propagating an error.
    TruncateGracefully,
}

/// The outcome of a [`SafeBufWriter`](crate::writer::SafeBufWriter) write or
/// flush operation.
///
/// Replaces the anti-pattern of silently mapping a broken pipe to a fake
/// `Ok(())` — every successful return states exactly how many bytes are
/// confirmed written to the underlying stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamResult {
    /// Every byte handed to the writer so far has been accepted (buffered or
    /// confirmed written) with no broken-pipe interruption.
    Complete {
        /// Total bytes confirmed written to the underlying stream so far.
        bytes_written: usize,
    },
    /// Writing stopped early because the downstream reader closed its end
    /// (`BrokenPipe`) and [`BrokenPipePolicy::TruncateGracefully`] was in
    /// effect.
    Truncated {
        /// Total bytes confirmed written to the underlying stream before the
        /// pipe broke. Exact — every byte accounted for reached the OS.
        bytes_written: usize,
        /// The I/O error kind that caused the truncation (always
        /// [`std::io::ErrorKind::BrokenPipe`] in practice, but the writer
        /// does not assume that at the type level).
        error_kind: io::ErrorKind,
    },
}

impl StreamResult {
    /// The total bytes confirmed written to the underlying stream, whether
    /// [`Complete`](StreamResult::Complete) or
    /// [`Truncated`](StreamResult::Truncated).
    #[must_use]
    pub const fn bytes_written(self) -> usize {
        match self {
            Self::Complete { bytes_written } | Self::Truncated { bytes_written, .. } => {
                bytes_written
            }
        }
    }

    /// Whether this outcome represents a graceful truncation rather than a
    /// full completion.
    #[must_use]
    pub const fn is_truncated(self) -> bool {
        matches!(self, Self::Truncated { .. })
    }
}

/// Builder configuring a [`SafeBufWriter`](crate::writer::SafeBufWriter).
#[derive(Debug, Clone, Copy)]
pub struct StreamOptions {
    pub(crate) broken_pipe_policy: BrokenPipePolicy,
    pub(crate) capacity: usize,
    pub(crate) fd_target_policy: FdTargetPolicy,
}

impl Default for StreamOptions {
    fn default() -> Self {
        Self {
            broken_pipe_policy: BrokenPipePolicy::default(),
            capacity: DEFAULT_CAPACITY,
            fd_target_policy: FdTargetPolicy::default(),
        }
    }
}

impl StreamOptions {
    /// Start from the defaults: [`BrokenPipePolicy::PropagateError`] and an
    /// 8 KiB internal buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the [`BrokenPipePolicy`].
    #[must_use]
    pub const fn broken_pipe_policy(mut self, policy: BrokenPipePolicy) -> Self {
        self.broken_pipe_policy = policy;
        self
    }

    /// Set the internal buffer capacity, in bytes. A capacity of `0`
    /// disables buffering: every
    /// [`write`](crate::writer::SafeBufWriter::write) call attempts to drain
    /// immediately.
    #[must_use]
    pub const fn capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// Set the [`FdTargetPolicy`] that
    /// [`for_stdout_with_options`](crate::writer::SafeBufWriter::for_stdout_with_options)
    /// checks `fd 1` against. Writers built around any other `Write` ignore it.
    #[must_use]
    pub const fn fd_target_policy(mut self, policy: FdTargetPolicy) -> Self {
        self.fd_target_policy = policy;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_propagate_error() {
        assert_eq!(
            BrokenPipePolicy::default(),
            BrokenPipePolicy::PropagateError
        );
    }

    #[test]
    fn default_options_use_8kib_capacity_and_propagate_policy() {
        let opts = StreamOptions::default();
        assert_eq!(opts.capacity, 8 * 1024);
        assert_eq!(opts.broken_pipe_policy, BrokenPipePolicy::PropagateError);
        assert_eq!(opts.fd_target_policy, FdTargetPolicy::StreamsAndFiles);
    }

    #[test]
    fn fd_target_policy_builder_sets_the_policy() {
        let opts = StreamOptions::new().fd_target_policy(FdTargetPolicy::StreamsOnly);
        assert_eq!(opts.fd_target_policy, FdTargetPolicy::StreamsOnly);
    }

    #[test]
    fn builder_overrides_capacity_and_policy() {
        let opts = StreamOptions::new()
            .capacity(64)
            .broken_pipe_policy(BrokenPipePolicy::TruncateGracefully);
        assert_eq!(opts.capacity, 64);
        assert_eq!(
            opts.broken_pipe_policy,
            BrokenPipePolicy::TruncateGracefully
        );
    }

    #[test]
    fn stream_result_bytes_written_is_accessible_for_both_variants() {
        let complete = StreamResult::Complete { bytes_written: 10 };
        let truncated = StreamResult::Truncated {
            bytes_written: 3,
            error_kind: io::ErrorKind::BrokenPipe,
        };
        assert_eq!(complete.bytes_written(), 10);
        assert_eq!(truncated.bytes_written(), 3);
    }

    #[test]
    fn stream_result_is_truncated_is_accurate() {
        assert!(!StreamResult::Complete { bytes_written: 0 }.is_truncated());
        assert!(
            StreamResult::Truncated {
                bytes_written: 0,
                error_kind: io::ErrorKind::BrokenPipe,
            }
            .is_truncated()
        );
    }
}
