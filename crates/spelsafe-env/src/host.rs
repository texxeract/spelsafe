// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use crate::{Why, unresolved};

/// Which XDG base directory [`HostEnv::resolve_first`] should consult.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BaseDir {
    /// `$XDG_CONFIG_HOME`, or `$HOME/.config`.
    Config,
    /// `$XDG_DATA_HOME`, or `$HOME/.local/share`.
    Data,
    /// `$XDG_CACHE_HOME`, or `$HOME/.cache`.
    Cache,
    /// `$XDG_STATE_HOME`, or `$HOME/.local/state`.
    State,
    /// `$XDG_RUNTIME_DIR` only. There is no `$HOME` default.
    Runtime,
}

impl BaseDir {
    const fn xdg_var(self) -> &'static str {
        match self {
            Self::Config => "XDG_CONFIG_HOME",
            Self::Data => "XDG_DATA_HOME",
            Self::Cache => "XDG_CACHE_HOME",
            Self::State => "XDG_STATE_HOME",
            Self::Runtime => "XDG_RUNTIME_DIR",
        }
    }

    const fn home_suffix(self) -> Option<&'static str> {
        match self {
            Self::Config => Some(".config"),
            Self::Data => Some(".local/share"),
            Self::Cache => Some(".cache"),
            Self::State => Some(".local/state"),
            Self::Runtime => None,
        }
    }
}

/// Immutable snapshot of process environment variables.
///
/// Construct with [`HostEnv::capture`] in `main`, or [`HostEnv::builder`] in
/// tests. There is no `Default`: an empty snapshot is `builder().build()`.
#[derive(Clone, PartialEq, Eq)]
pub struct HostEnv {
    vars: Arc<BTreeMap<OsString, OsString>>,
}

impl fmt::Debug for HostEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_names("HostEnv", &self.vars, f)
    }
}

impl HostEnv {
    /// Snapshot the current process environment.
    ///
    /// This is the sole process-environment read in the `spelsafe` family. The
    /// first occurrence of a name wins, matching glibc `getenv`.
    #[must_use]
    pub fn capture() -> Self {
        from_pairs(std::env::vars_os())
    }

    /// Start an empty builder. No process variables are seeded.
    #[must_use]
    pub fn builder() -> HostEnvBuilder {
        HostEnvBuilder::default()
    }

    /// Look up `name`. An empty value is `Some("")`, not `None`.
    #[must_use]
    pub fn var_os(&self, name: impl AsRef<OsStr>) -> Option<&OsStr> {
        self.vars.get(name.as_ref()).map(OsString::as_os_str)
    }

    /// Look up `name` and return it only when it is a non-empty absolute path.
    ///
    /// Empty, unset, and relative values yield `None`.
    #[must_use]
    pub fn absolute_var(&self, name: impl AsRef<OsStr>) -> Option<PathBuf> {
        classify(self.var_os(name)).ok()
    }

    /// Absolute `HOME`. Empty and relative values are refused.
    ///
    /// # Errors
    ///
    /// Returns [`crate::HOME_UNRESOLVED`] when `HOME` is unset, empty, or not
    /// absolute. There is no passwd fallback.
    pub fn home(&self) -> spelsafe_error::Result<PathBuf> {
        classify(self.var_os("HOME")).map_err(|why| unresolved(&[("HOME", why)]))
    }

    /// Read an override directory variable such as `LEGACYAPP_CACHE`.
    ///
    /// Returns `Ok(None)` when `name` is unset and `Ok(Some(path))` when it
    /// is a non-empty absolute path (used byte-exact). Unlike the XDG
    /// variables, a set-but-unusable override is never skipped: the caller
    /// asked for a specific place, so silently using another would write
    /// data somewhere unintended.
    ///
    /// # Errors
    ///
    /// Returns [`crate::HOME_UNRESOLVED`] when `name` is set but empty or not
    /// absolute. The message names the variable and the reason, never the
    /// value.
    pub fn override_dir(&self, name: &str) -> spelsafe_error::Result<Option<PathBuf>> {
        match classify(self.var_os(name)) {
            Ok(path) => Ok(Some(path)),
            Err(Why::Unset) => Ok(None),
            Err(why) => Err(unresolved(&[(name, why)])),
        }
    }

    /// Absolute `XDG_CONFIG_HOME`, or `home()/.config`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::HOME_UNRESOLVED`] when the XDG variable is not an
    /// absolute path and `HOME` is also unusable.
    pub fn config_home(&self) -> spelsafe_error::Result<PathBuf> {
        self.resolve_first(&[BaseDir::Config])
    }

    /// Absolute `XDG_DATA_HOME`, or `home()/.local/share`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::HOME_UNRESOLVED`] when the XDG variable is not an
    /// absolute path and `HOME` is also unusable.
    pub fn data_home(&self) -> spelsafe_error::Result<PathBuf> {
        self.resolve_first(&[BaseDir::Data])
    }

    /// Absolute `XDG_CACHE_HOME`, or `home()/.cache`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::HOME_UNRESOLVED`] when the XDG variable is not an
    /// absolute path and `HOME` is also unusable.
    pub fn cache_home(&self) -> spelsafe_error::Result<PathBuf> {
        self.resolve_first(&[BaseDir::Cache])
    }

    /// Absolute `XDG_STATE_HOME`, or `home()/.local/state`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::HOME_UNRESOLVED`] when the XDG variable is not an
    /// absolute path and `HOME` is also unusable.
    pub fn state_home(&self) -> spelsafe_error::Result<PathBuf> {
        self.resolve_first(&[BaseDir::State])
    }

    /// Absolute `XDG_RUNTIME_DIR` only. There is no `HOME` default.
    ///
    /// # Errors
    ///
    /// Returns [`crate::HOME_UNRESOLVED`] when `XDG_RUNTIME_DIR` is unset,
    /// empty, or not absolute.
    pub fn runtime_dir(&self) -> spelsafe_error::Result<PathBuf> {
        self.resolve_first(&[BaseDir::Runtime])
    }

    /// First resolvable directory in `order`.
    ///
    /// Each entry uses the same rules as the matching accessor: an absolute
    /// XDG value, else the `HOME` default (`Runtime` has none).
    ///
    /// # Errors
    ///
    /// Returns [`spelsafe_error::Error::InvalidInput`] when `order` is empty.
    /// Returns [`crate::HOME_UNRESOLVED`] when no entry resolves. The message
    /// lists each consulted XDG variable in `order`, then `HOME` once when any
    /// entry has a `HOME` default, each with its reason, then the remedy;
    /// values are never echoed.
    pub fn resolve_first(&self, order: &[BaseDir]) -> spelsafe_error::Result<PathBuf> {
        if order.is_empty() {
            return Err(invalid("resolve_first order is empty"));
        }

        let mut chain: Vec<(&'static str, Why)> = Vec::with_capacity(order.len() + 1);
        let mut home_why = None;
        for dir in order {
            let var = dir.xdg_var();
            match classify(self.var_os(var)) {
                Ok(path) => return Ok(path),
                Err(why) => chain.push((var, why)),
            }
            if let Some(suffix) = dir.home_suffix() {
                match classify(self.var_os("HOME")) {
                    Ok(home) => return Ok(home.join(suffix)),
                    Err(why) => home_why = Some(why),
                }
            }
        }

        if let Some(why) = home_why {
            chain.push(("HOME", why));
        }
        Err(unresolved(&chain))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&OsString, &OsString)> {
        self.vars.iter()
    }
}

/// Classify a directory variable: absolute path, or why it cannot be used.
fn classify(value: Option<&OsStr>) -> Result<PathBuf, Why> {
    match value {
        None => Err(Why::Unset),
        Some(v) if v.is_empty() => Err(Why::Empty),
        Some(v) => {
            let path = PathBuf::from(v);
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(Why::NotAbsolute)
            }
        }
    }
}

/// Build a snapshot from `(name, value)` pairs. The first occurrence of a
/// name wins.
fn from_pairs(it: impl IntoIterator<Item = (OsString, OsString)>) -> HostEnv {
    let mut vars = BTreeMap::new();
    for (name, value) in it {
        vars.entry(name).or_insert(value);
    }
    HostEnv {
        vars: Arc::new(vars),
    }
}

fn fmt_names(
    type_name: &str,
    vars: &BTreeMap<OsString, OsString>,
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    let names: Vec<&OsString> = vars.keys().collect();
    f.debug_struct(type_name).field("names", &names).finish()
}

/// Accumulates environment pairs for a [`HostEnv`].
///
/// Starts empty: it never seeds from the process. [`HostEnvBuilder::build`]
/// refuses a name that is empty or contains `=` or NUL, and a value that
/// contains NUL.
#[derive(Clone, Default)]
pub struct HostEnvBuilder {
    vars: BTreeMap<OsString, OsString>,
}

impl fmt::Debug for HostEnvBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_names("HostEnvBuilder", &self.vars, f)
    }
}

impl HostEnvBuilder {
    /// Set `name` to `value`. A later call with the same name overwrites.
    #[must_use]
    pub fn var(mut self, name: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.vars.insert(name.into(), value.into());
        self
    }

    /// Freeze the pairs into a [`HostEnv`].
    ///
    /// # Errors
    ///
    /// Returns [`spelsafe_error::Error::InvalidInput`] when a name is empty or
    /// contains `=` or NUL, or a value contains NUL.
    pub fn build(self) -> spelsafe_error::Result<HostEnv> {
        for (name, value) in &self.vars {
            let name_bytes = name.as_encoded_bytes();
            if name_bytes.is_empty() {
                return Err(invalid("environment variable name is empty"));
            }
            if name_bytes.contains(&0) {
                return Err(invalid("environment variable name contains NUL"));
            }
            if name_bytes.contains(&b'=') {
                return Err(invalid("environment variable name contains '='"));
            }
            if value.as_encoded_bytes().contains(&0) {
                return Err(invalid("environment variable value contains NUL"));
            }
        }
        Ok(HostEnv {
            vars: Arc::new(self.vars),
        })
    }
}

fn invalid(what: impl Into<String>) -> spelsafe_error::Error {
    spelsafe_error::Error::InvalidInput { what: what.into() }
}

#[cfg(test)]
mod tests {
    use super::from_pairs;
    use std::ffi::{OsStr, OsString};

    #[test]
    fn env_from_pairs_first_occurrence_wins() {
        let env = from_pairs([
            (OsString::from("HOME"), OsString::from("/first")),
            (OsString::from("HOME"), OsString::from("/second")),
        ]);
        assert_eq!(env.var_os("HOME"), Some(OsStr::new("/first")));
    }
}
