// SPDX-License-Identifier: Apache-2.0
//! Typed errors and an FFI/JNI/IPC-safe wire envelope — the shared error
//! vocabulary of the `spelsafe` crate family.
//!
//! Typed error handling: libraries never return
//! `String` or `Box<dyn Error>`, and errors that cross an FFI/JNI/IPC boundary
//! travel as a typed JSON envelope with a stable machine `code` — never matched
//! by string content.
//!
//! ```
//! use spelsafe_error::{Error, WireError};
//!
//! let e = Error::NotFound { what: "wallet".into() };
//! assert_eq!(e.code(), "NOT_FOUND");
//! let wire = WireError::from(&e);
//! assert_eq!(wire.code, "NOT_FOUND");
//! assert!(!wire.recoverable);
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs, rust_2018_idioms, unreachable_pub)]

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use serde::{Deserialize, Serialize};

/// The base error type for crates in the `spelsafe` family.
///
/// Wrap it in a crate-specific `thiserror` enum with `#[from]` when you need
/// domain variants; use it directly for the common cases. Every variant maps to
/// a stable [`Error::code`] so callers branch on the code, never the message.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An underlying I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// A required resource was not found.
    #[error("not found: {what}")]
    NotFound {
        /// What was being looked for.
        what: String,
    },

    /// Caller-supplied input was invalid.
    #[error("invalid input: {what}")]
    InvalidInput {
        /// What was wrong with the input.
        what: String,
    },

    /// The operation was refused for a permission/authorization reason.
    #[error("permission denied: {what}")]
    Permission {
        /// What was denied.
        what: String,
    },

    /// Configuration was missing or malformed.
    #[error("configuration error: {what}")]
    Config {
        /// What was wrong with the configuration.
        what: String,
    },

    /// A (de)serialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// A network / remote-service failure.
    #[error("network error: {what}")]
    Network {
        /// What failed.
        what: String,
    },

    /// An error raised by an external system, carrying its own machine code.
    #[error("external error [{code}]: {message}")]
    External {
        /// The external system's stable code.
        code: String,
        /// Human-readable detail.
        message: String,
        /// Whether the caller may reasonably retry.
        recoverable: bool,
    },
}

/// The crate `Result` alias: `spelsafe_error::Result<T>` is `Result<T, Error>`.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// A stable, machine-matchable code for this error. Branch on this, never on
    /// the rendered message.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Error::Io(_) => "IO",
            Error::NotFound { .. } => "NOT_FOUND",
            Error::InvalidInput { .. } => "INVALID_INPUT",
            Error::Permission { .. } => "PERMISSION",
            Error::Config { .. } => "CONFIG",
            Error::Serialization(_) => "SERIALIZATION",
            Error::Network { .. } => "NETWORK",
            Error::External { code, .. } => code,
        }
    }

    /// Whether the caller may reasonably retry the operation.
    #[must_use]
    pub fn recoverable(&self) -> bool {
        match self {
            Error::Io(e) => matches!(
                e.kind(),
                std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
            ),
            Error::Network { .. } => true,
            Error::External { recoverable, .. } => *recoverable,
            Error::NotFound { .. }
            | Error::InvalidInput { .. }
            | Error::Permission { .. }
            | Error::Config { .. }
            | Error::Serialization(_) => false,
        }
    }
}

/// The FFI/JNI/IPC-safe error envelope: a typed, `serde`-serializable value that
/// carries a stable machine `code` across a language boundary.
///
/// Serialize this to JSON at an FFI boundary (`{"code","message","recoverable"}`)
/// and match on `code` on the far side — never on `message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireError {
    /// Stable machine code (e.g. `"NOT_FOUND"`, `"PERMISSION"`).
    pub code: String,
    /// Human-readable detail (for logs / display — never matched on).
    pub message: String,
    /// Whether the caller may reasonably retry.
    pub recoverable: bool,
}

impl WireError {
    /// Construct a wire error explicitly.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>, recoverable: bool) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            recoverable,
        }
    }
}

impl From<&Error> for WireError {
    fn from(e: &Error) -> Self {
        Self {
            code: e.code().to_owned(),
            message: e.to_string(),
            recoverable: e.recoverable(),
        }
    }
}

impl From<Error> for WireError {
    fn from(e: Error) -> Self {
        Self::from(&e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Locks the stable-code contract: these strings are exported to Python
    // (module constants), TypeScript (`codes()`), and pinned in the parity
    // oracle's fixtures. A rename here is a cross-language breaking change.
    #[test]
    fn every_variant_has_a_stable_code() {
        assert_eq!(
            Error::Io(std::io::Error::from(std::io::ErrorKind::Other)).code(),
            "IO"
        );
        assert_eq!(Error::NotFound { what: "x".into() }.code(), "NOT_FOUND");
        assert_eq!(
            Error::InvalidInput { what: "x".into() }.code(),
            "INVALID_INPUT"
        );
        assert_eq!(Error::Permission { what: "x".into() }.code(), "PERMISSION");
        assert_eq!(Error::Config { what: "x".into() }.code(), "CONFIG");
        assert_eq!(Error::Serialization("x".into()).code(), "SERIALIZATION");
        assert_eq!(Error::Network { what: "x".into() }.code(), "NETWORK");
        assert_eq!(
            Error::External {
                code: "CUSTOM".into(),
                message: "m".into(),
                recoverable: true,
            }
            .code(),
            "CUSTOM"
        );
    }

    #[test]
    fn recoverability_is_sane() {
        assert!(!Error::NotFound { what: "x".into() }.recoverable());
        assert!(!Error::InvalidInput { what: "x".into() }.recoverable());
        assert!(!Error::Permission { what: "x".into() }.recoverable());
        assert!(!Error::Config { what: "x".into() }.recoverable());
        assert!(!Error::Serialization("x".into()).recoverable());
        assert!(Error::Network { what: "dns".into() }.recoverable());
        assert!(Error::Io(std::io::Error::from(std::io::ErrorKind::TimedOut)).recoverable());
        assert!(!Error::Io(std::io::Error::from(std::io::ErrorKind::NotFound)).recoverable());
    }

    #[test]
    fn external_recoverable_flag_is_honored() {
        assert!(
            Error::External {
                code: "E".into(),
                message: "m".into(),
                recoverable: true,
            }
            .recoverable()
        );
        assert!(
            !Error::External {
                code: "E".into(),
                message: "m".into(),
                recoverable: false,
            }
            .recoverable()
        );
    }

    #[test]
    fn wire_error_roundtrips_through_json() {
        let e = Error::Permission {
            what: "vault".into(),
        };
        let wire = WireError::from(&e);
        assert_eq!(wire.code, "PERMISSION");
        assert!(!wire.recoverable);
        let json = serde_json::to_string(&wire).expect("serialize");
        let back: WireError = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, wire);
    }

    #[test]
    fn external_code_passes_through_to_wire() {
        let e = Error::External {
            code: "VAULT_LOCKED".into(),
            message: "vault sealed".into(),
            recoverable: true,
        };
        let wire = WireError::from(e);
        assert_eq!(wire.code, "VAULT_LOCKED");
        assert!(wire.recoverable);
    }

    // ── Adversarial hardening ───────────────────────────────────────────

    // an envelope carrying unexpected fields is corruption or a
    // confusion/smuggling attempt and must be REJECTED, not silently accepted
    // by a tolerant reader.
    #[test]
    fn wire_error_rejects_unknown_fields() {
        let hostile = r#"{"code":"IO","message":"x","recoverable":false,"injected":"evil"}"#;
        let parsed: std::result::Result<WireError, _> = serde_json::from_str(hostile);
        assert!(
            parsed.is_err(),
            "WireError must reject envelopes carrying unknown fields"
        );
    }

    // the on-wire shape is a cross-language contract (Rust ≡ Python ≡ TS)
    // pinned by the parity oracle. Lock the exact field set, names, and order so
    // a rename or reorder is caught here rather than at a language boundary.
    #[test]
    fn wire_error_json_shape_is_canonical() {
        let wire = WireError::new("PERMISSION", "denied", true);
        let json = serde_json::to_string(&wire).expect("serialize");
        assert_eq!(
            json,
            r#"{"code":"PERMISSION","message":"denied","recoverable":true}"#
        );
        let value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        let keys: Vec<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["code", "message", "recoverable"]);
    }

    // hostile string content in code/message must roundtrip losslessly —
    // quotes, newlines, tab, NUL, an RTL override, a combining/non-BMP emoji,
    // and a script tag. No truncation, no lossy replacement.
    #[test]
    fn wire_error_roundtrips_hostile_strings() {
        let nasty = "\"';\n\t\0\u{202E}drowssap\u{202C}🔐<script>";
        let wire = WireError::new(nasty, nasty, true);
        let json = serde_json::to_string(&wire).expect("serialize");
        let back: WireError = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, wire);
        assert_eq!(back.code, nasty);
        assert_eq!(back.message, nasty);
    }

    // recoverable() is a retry hint callers act on. Lock the conservative
    // policy (only Interrupted/TimedOut/WouldBlock retry) so a silent
    // reclassification of an io error — in either direction — is caught.
    #[test]
    fn recoverable_io_policy_is_locked() {
        use std::io::ErrorKind::{
            AlreadyExists, ConnectionRefused, ConnectionReset, Interrupted, InvalidData, NotFound,
            PermissionDenied, TimedOut, UnexpectedEof, WouldBlock,
        };
        for kind in [Interrupted, TimedOut, WouldBlock] {
            assert!(
                Error::Io(std::io::Error::from(kind)).recoverable(),
                "{kind:?} should be recoverable"
            );
        }
        for kind in [
            NotFound,
            PermissionDenied,
            ConnectionRefused,
            ConnectionReset,
            AlreadyExists,
            InvalidData,
            UnexpectedEof,
        ] {
            assert!(
                !Error::Io(std::io::Error::from(kind)).recoverable(),
                "{kind:?} must NOT be recoverable under the conservative policy"
            );
        }
    }

    // code(), recoverable(), Display, and the WireError conversion are
    // total — no variant, including adversarial External content (empty code,
    // an RTL-override message), may panic.
    #[test]
    fn accessors_are_total_across_all_variants() {
        let variants = [
            Error::Io(std::io::Error::from(std::io::ErrorKind::Other)),
            Error::NotFound {
                what: String::new(),
            },
            Error::InvalidInput {
                what: "\u{0}".into(),
            },
            Error::Permission { what: "x".into() },
            Error::Config { what: "x".into() },
            Error::Serialization(String::new()),
            Error::Network { what: "x".into() },
            Error::External {
                code: String::new(),
                message: "\u{202E}".into(),
                recoverable: true,
            },
        ];
        for e in variants {
            let _ = e.code();
            let _ = e.recoverable();
            let _ = e.to_string();
            let _ = WireError::from(&e);
        }
    }

    // a base error type is used across threads and `.await` points; it
    // must be Send + Sync + 'static or it poisons every downstream signature.
    #[test]
    fn error_and_wire_are_send_sync_static() {
        fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<Error>();
        assert_send_sync_static::<WireError>();
        assert_send_sync_static::<Result<()>>();
    }

    // the Display strings are observable API (logs, `{}`). Lock their
    // exact shape so a template edit is deliberate, not accidental.
    #[test]
    fn display_messages_are_locked() {
        assert_eq!(
            Error::NotFound {
                what: "wallet".into()
            }
            .to_string(),
            "not found: wallet"
        );
        assert_eq!(
            Error::InvalidInput {
                what: "port".into()
            }
            .to_string(),
            "invalid input: port"
        );
        assert_eq!(
            Error::Permission {
                what: "vault".into()
            }
            .to_string(),
            "permission denied: vault"
        );
        assert_eq!(
            Error::Config {
                what: "toml".into()
            }
            .to_string(),
            "configuration error: toml"
        );
        assert_eq!(
            Error::Serialization("bad".into()).to_string(),
            "serialization error: bad"
        );
        assert_eq!(
            Error::Network { what: "dns".into() }.to_string(),
            "network error: dns"
        );
        assert_eq!(
            Error::External {
                code: "VAULT".into(),
                message: "sealed".into(),
                recoverable: false,
            }
            .to_string(),
            "external error [VAULT]: sealed"
        );
    }

    // the #[from] io conversion must preserve the underlying cause so
    // callers can inspect it via std::error::Error::source (no context loss).
    #[test]
    fn io_conversion_preserves_source() {
        use std::error::Error as _;
        let io = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let e: Error = io.into();
        assert_eq!(e.code(), "IO");
        let src = e.source().expect("io error exposes its source");
        assert_eq!(src.to_string(), "denied");
    }

    // the recoverable flag must survive the wire roundtrip in both
    // polarities — a dropped flag would silently change caller retry logic.
    #[test]
    fn recoverable_flag_survives_wire_roundtrip() {
        for recoverable in [true, false] {
            let wire = WireError::new("NETWORK", "timeout", recoverable);
            let json = serde_json::to_string(&wire).expect("serialize");
            let back: WireError = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back.recoverable, recoverable);
        }
    }
}
