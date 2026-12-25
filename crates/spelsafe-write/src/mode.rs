// SPDX-License-Identifier: Apache-2.0
//! Intent-named Unix permission modes, set umask-immune by [`WriteOptions`].
//!
//! [`WriteOptions`]: crate::WriteOptions

use std::path::Path;

/// A Unix permission mode — the low 12 bits (`0o7777`, i.e. setuid/setgid/
/// sticky plus rwx-for-owner/group/other).
///
/// [`WriteOptions`](crate::WriteOptions) applies the mode with `fchmod` on the
/// staged file descriptor **before** the atomic rename, so the process umask
/// can never strip or widen it. Construct one by *intent* — [`SECRET`],
/// [`DATA`], [`EXECUTABLE`] — copy an existing file's mode with [`of`] (the
/// "preserve on rewrite" fix), or escape to [`custom`].
///
/// [`SECRET`]: Mode::SECRET
/// [`DATA`]: Mode::DATA
/// [`EXECUTABLE`]: Mode::EXECUTABLE
/// [`of`]: Mode::of
/// [`custom`]: Mode::custom
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mode(u32);

impl Mode {
    /// Owner read+write only (`0o600`). Use for secrets, tokens, private keys.
    pub const SECRET: Mode = Mode(0o600);

    /// Owner read+write, group and other read-only (`0o644`). Use for config
    /// and data files.
    pub const DATA: Mode = Mode(0o644);

    /// Owner read+write+execute, group and other read+execute (`0o755`). Use
    /// for binaries and scripts.
    pub const EXECUTABLE: Mode = Mode(0o755);

    /// Construct a custom mode. Only the permission bits (`& 0o7777`) are
    /// retained; any higher (file-type) bits are masked off.
    #[must_use]
    pub const fn custom(bits: u32) -> Mode {
        Mode(bits & 0o7777)
    }

    /// Copy the current permission mode of an existing file — "preserve on
    /// rewrite". Read `path`'s mode now and hand it back so an atomic rewrite
    /// keeps the `rwx` bits the file already had. This is the fix for the
    /// dropped-executable-bit bug class: rewrite a `0o755` binary with
    /// `Mode::of(&binary)?` and it stays `0o755`.
    ///
    /// Setuid, setgid and sticky are **not** copied. A rewrite creates a new
    /// file that belongs to the writer, so a setuid bit taken from a file
    /// someone else planted at `path` would run the writer's content as the
    /// writer. Ask for those bits by name with [`Mode::custom`].
    ///
    /// On non-Unix platforms there is no mode concept; this still `stat`s
    /// `path` (so a missing file surfaces an error) but returns [`Mode::DATA`].
    ///
    /// # Errors
    ///
    /// Any IO error from `stat`ing `path` (e.g. it does not exist).
    pub fn of(path: impl AsRef<Path>) -> std::io::Result<Mode> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(path)?;
            Ok(Mode(meta.permissions().mode() & 0o777))
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::metadata(path)?;
            Ok(Mode::DATA)
        }
    }

    /// What is left of this mode when the file it was read from had an owner
    /// and group that the new file does not have.
    ///
    /// The owner keeps its bits. Group and other each keep only what both had,
    /// and never write: the old group's permission must not pass to whatever
    /// group the new file has, and a member of the old group now counts as
    /// "other". Setuid, setgid and sticky are dropped.
    #[must_use]
    pub const fn without_owner(self) -> Mode {
        let shared = (self.0 >> 3) & self.0 & 0o5;
        // One octal digit each for the group and for other.
        Mode((self.0 & 0o700) + shared * 0o11)
    }

    /// The raw permission bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `custom` must retain only the low 12 permission bits. Higher
    // (file-type) bits — e.g. `S_IFREG` (`0o100000`) — must be masked off, or a
    // caller could smuggle a bogus `st_mode` through to the `fchmod` step.
    #[test]
    fn custom_masks_off_file_type_bits() {
        assert_eq!(Mode::custom(0o170777).bits(), 0o0777);
        assert_eq!(Mode::custom(0o100644).bits(), 0o0644);
        assert_eq!(Mode::custom(0o7777).bits(), 0o7777);
        assert_eq!(Mode::custom(0o600).bits(), 0o600);
    }

    #[test]
    fn intent_constants_are_exact() {
        assert_eq!(Mode::SECRET.bits(), 0o600);
        assert_eq!(Mode::DATA.bits(), 0o644);
        assert_eq!(Mode::EXECUTABLE.bits(), 0o755);
    }

    #[test]
    fn without_owner_keeps_only_what_group_and_other_shared() {
        for (mode, left) in [
            (0o600, 0o600),
            (0o640, 0o600),
            (0o604, 0o600),
            (0o644, 0o644),
            (0o664, 0o644),
            (0o666, 0o644),
            (0o755, 0o755),
            (0o751, 0o711),
            (0o777, 0o755),
            (0o7755, 0o755),
        ] {
            assert_eq!(Mode::custom(mode).without_owner().bits(), left, "{mode:o}");
        }
    }

    // `of` must fail loud when the path does not exist. Silently returning
    // a default would reintroduce the dropped-mode bug class it exists to fix.
    #[test]
    fn of_nonexistent_path_is_err() {
        let err = Mode::of("/nonexistent/spelsafe-write/definitely/not/here")
            .expect_err("stat of a missing path must be an error");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn of_reads_existing_mode_verbatim() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("f");
        std::fs::write(&p, b"x").expect("seed");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        assert_eq!(
            Mode::of(&p).expect("of").bits(),
            0o640,
            "of() must read back exactly the file's permission bits"
        );
    }

    // The rewritten file belongs to the writer, so a setuid bit copied from a
    // file someone else planted would run the writer's content as the writer.
    #[cfg(unix)]
    #[test]
    fn of_drops_setuid_setgid_and_sticky() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("f");
        std::fs::write(&p, b"x").expect("seed");
        for special in [0o4755, 0o2755, 0o1755, 0o7755] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(special)).expect("chmod");
            assert_eq!(Mode::of(&p).expect("of").bits(), 0o755, "{special:o}");
        }
    }
}
