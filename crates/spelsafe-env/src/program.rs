// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::HostEnv;

impl HostEnv {
    /// Absolute directories on `PATH`, in order.
    ///
    /// Splits on the platform path separator and drops empty and relative
    /// entries. Relative entries are the cwd-injection vector; they never
    /// participate in resolution.
    #[must_use]
    pub fn path_dirs(&self) -> Vec<PathBuf> {
        let Some(path) = self.var_os("PATH") else {
            return Vec::new();
        };
        std::env::split_paths(path)
            .filter(|p| p.is_absolute())
            .collect()
    }

    /// First absolute `PATH` entry that names an executable `name`.
    ///
    /// Returns `None` when `name` is empty or contains `/`. On Unix the
    /// file must be regular with `mode & 0o111 != 0` (symlinks followed).
    /// On other targets a regular file is enough, so `wasm32` still
    /// compiles.
    #[must_use]
    pub fn find_program(&self, name: impl AsRef<OsStr>) -> Option<PathBuf> {
        let name = name.as_ref();
        if name.is_empty() || name.as_encoded_bytes().contains(&b'/') {
            return None;
        }
        for dir in self.path_dirs() {
            let candidate = dir.join(name);
            if is_runnable(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    /// Build a [`Command`] for `program` whose child sees exactly this snapshot.
    ///
    /// A program containing `/` is used as given. Otherwise it must resolve
    /// through [`Self::find_program`]. The command is `Command::new(resolved)`,
    /// `.env_clear()`, `.envs(snapshot)`, and on Unix `arg0(program)`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::NotFound`] when `program` is empty or a bare
    /// name that does not resolve on this snapshot's absolute `PATH`. The
    /// message names the program.
    pub fn command(&self, program: impl AsRef<OsStr>) -> io::Result<Command> {
        let program = program.as_ref();
        let resolved = if program.as_encoded_bytes().contains(&b'/') {
            PathBuf::from(program)
        } else {
            self.find_program(program).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("program not found: {}", Path::new(program).display()),
                )
            })?
        };
        let mut cmd = Command::new(&resolved);
        cmd.env_clear();
        cmd.envs(self.iter().map(|(k, v)| (k.as_os_str(), v.as_os_str())));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.arg0(program);
        }
        Ok(cmd)
    }
}

fn is_runnable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
