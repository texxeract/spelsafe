// SPDX-License-Identifier: Apache-2.0
//! App-scoped, XDG-correct filesystem paths — so a path is never a literal
//! string in your code.
//!
//! The rule this module serves: no source file outside a paths module should
//! contain a path literal. [`AppPaths`] is that module for the
//! common directories; a project layers its named files on top.
//!
//! Resolution is lazy and per accessor: a binary that never asks for its
//! runtime dir does not fail because the runtime dir is unresolvable. Every
//! accessor first checks that the app name is exactly one normal path
//! component.
//!
//! ```
//! use spelsafe::env::HostEnv;
//! use spelsafe::paths::AppPaths;
//!
//! # fn demo() -> spelsafe::Result<()> {
//! let env = HostEnv::builder().var("HOME", "/home/u").build()?;
//! let p = AppPaths::new("myapp", &env);
//! let db = p.data_dir()?.join("myapp.db");
//! let conf = p.config_dir()?.join("settings.toml");
//! # let _ = (db, conf);
//! # Ok(())
//! # }
//! ```
//!
//! # Environment overrides
//!
//! Every [`AppPaths`] honours per-app variables read from the injected
//! [`HostEnv`] (never from the process). The variable prefix `<APP>` is the
//! app name with ASCII letters uppercased and every other character, one for
//! one, replaced by `_`: `legacyapp` is `LEGACYAPP`, `my-app.v2` is `MY_APP_V2`.
//! Two names that differ only in such characters (`a-b`, `a_b`) share a prefix.
//! [`AppPaths::env_prefix`] returns it.
//!
//! | variable | pins |
//! |---|---|
//! | `<APP>_HOME` | the root; each directory lives beneath it |
//! | `<APP>_CONFIG` | the config directory, used as given |
//! | `<APP>_DATA` | the data directory, used as given |
//! | `<APP>_CACHE` | the cache directory, used as given |
//! | `<APP>_STATE` | the state directory, used as given |
//! | `<APP>_RUNTIME` | the runtime directory, used as given |
//! | `<APP>_LOG_DIR` | the log directory (not `<APP>_LOG`, which usually holds a filter) |
//!
//! Precedence, first hit wins, evaluated per accessor:
//!
//! 1. `<APP>_<DIR>` (or `<APP>_LOG_DIR`), the directory itself
//! 2. `<APP>_HOME`, the directory beneath it
//! 3. the root passed to [`AppPaths::with_root`], the directory beneath it
//! 4. the XDG base directory plus the app name
//!
//! An override that is set but empty or relative is refused with
//! [`crate::env::HOME_UNRESOLVED`], exactly as an unusable `HOME` is. It is
//! not skipped, because falling through would put data somewhere the caller
//! did not ask for. Because resolution is per accessor, a bad `<APP>_HOME`
//! does not break an accessor that a valid `<APP>_CACHE` already answers.
//! [`AppPaths::without_env_overrides`] turns all of this off for an app
//! whose environment already uses one of these names.
//!
//! # Adopting spelsafe in an app with an existing layout
//!
//! An app whose on-disk layout is part of its contract (`~/.legacyapp/cache`,
//! `~/.legacyapp/config.toml`, an `$LEGACYAPP_CACHE` override) cannot use XDG
//! paths. Give [`AppPaths::with_root`] the contractual root, derived from the
//! snapshot's `HOME`, and map the layout with [`AppPaths::with_subdir`]:
//!
//! ```
//! use spelsafe::env::HostEnv;
//! use spelsafe::paths::{AppDir, AppPaths};
//!
//! # fn demo() -> spelsafe::Result<()> {
//! let env = HostEnv::builder().var("HOME", "/home/u").build()?;
//! let p = AppPaths::with_root("legacyapp", &env, env.home()?.join(".legacyapp"))?
//!     .with_subdir(AppDir::Config, "")?; // config.toml sits at the root
//!
//! assert_eq!(p.cache_dir()?, std::path::Path::new("/home/u/.legacyapp/cache"));
//! assert_eq!(p.config_dir()?, std::path::Path::new("/home/u/.legacyapp"));
//! // App-specific directories spelsafe has no accessor for hang off the root.
//! let renders = p.root_dir()?.map(|r| r.join("renders"));
//! assert_eq!(renders.as_deref(), Some(std::path::Path::new("/home/u/.legacyapp/renders")));
//!
//! // `LEGACYAPP_CACHE` pins the cache directory with no further code.
//! let env = HostEnv::builder()
//!     .var("HOME", "/home/u")
//!     .var("LEGACYAPP_CACHE", "/mnt/fast/cache")
//!     .build()?;
//! let p = AppPaths::with_root("legacyapp", &env, env.home()?.join(".legacyapp"))?;
//! assert_eq!(p.cache_dir()?, std::path::Path::new("/mnt/fast/cache"));
//! # Ok(())
//! # }
//! # demo().unwrap();
//! ```
//!
//! Differences from a hand-rolled `HOME` join, all deliberate: an unset or
//! relative `HOME` is `HOME_UNRESOLVED` instead of silently becoming `.`, and
//! an empty or relative override is refused instead of used as given.

use std::path::{Component, Path, PathBuf};

use crate::env::{BaseDir, HostEnv, check_app_name};
use crate::error::{Error, Result};

/// One of the five base directories an app resolves, and the unit that a
/// per-directory override variable and a root-relative subdirectory name.
///
/// The log directory is not a member: it is always derived from the state
/// directory (`state_dir()/logs`) unless `<APP>_LOG_DIR` pins it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppDir {
    /// [`AppPaths::config_dir`].
    Config,
    /// [`AppPaths::data_dir`].
    Data,
    /// [`AppPaths::cache_dir`].
    Cache,
    /// [`AppPaths::state_dir`].
    State,
    /// [`AppPaths::runtime_dir`].
    Runtime,
}

impl AppDir {
    const COUNT: usize = 5;

    const fn index(self) -> usize {
        match self {
            Self::Config => 0,
            Self::Data => 1,
            Self::Cache => 2,
            Self::State => 3,
            Self::Runtime => 4,
        }
    }

    /// Suffix of the per-directory override variable: `<APP>_<SUFFIX>`.
    const fn env_suffix(self) -> &'static str {
        match self {
            Self::Config => "CONFIG",
            Self::Data => "DATA",
            Self::Cache => "CACHE",
            Self::State => "STATE",
            Self::Runtime => "RUNTIME",
        }
    }

    /// Subdirectory beneath a root unless [`AppPaths::with_subdir`] changes it.
    const fn default_subdir(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Data => "data",
            Self::Cache => "cache",
            Self::State => "state",
            Self::Runtime => "run",
        }
    }
}

/// Suffix of the log-directory override variable: `<APP>_LOG_DIR`. It is not
/// `<APP>_LOG` because that name conventionally carries a log filter.
const LOG_DIR_ENV_SUFFIX: &str = "LOG_DIR";

/// Suffix of the root override variable: `<APP>_HOME`.
const HOME_ENV_SUFFIX: &str = "HOME";

/// Resolves the standard per-application directories (config, data, cache,
/// state, runtime, log) for a named app from an injected [`HostEnv`]. Cheap
/// to construct and clone.
///
/// Each accessor resolves in this precedence order (first hit wins):
///
/// 1. the per-directory variable `<APP>_<DIR>` (`<APP>_CACHE`, ...,
///    `<APP>_LOG_DIR`), used as the directory itself;
/// 2. the root variable `<APP>_HOME`, with the directory beneath it;
/// 3. the root given to [`AppPaths::with_root`], with the directory beneath it;
/// 4. the XDG base directory, with the app name appended.
///
/// See the [module docs](self) for the name mapping and the adoption guide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    app: String,
    env: HostEnv,
    root: Option<PathBuf>,
    subdirs: [Option<PathBuf>; AppDir::COUNT],
    env_overrides: bool,
}

impl AppPaths {
    /// Create a resolver for `app` (e.g. `"myapp"`, `"mytool"`) using `env`.
    ///
    /// Directories come from the XDG bases unless a `<APP>_HOME` or
    /// per-directory override variable is set in `env`; pass
    /// [`AppPaths::without_env_overrides`] to ignore those variables.
    ///
    /// The app name is not checked here. Each accessor refuses a name that is
    /// not exactly one [`Component::Normal`].
    #[must_use]
    pub fn new(app: impl Into<String>, env: &HostEnv) -> Self {
        Self {
            app: app.into(),
            env: env.clone(),
            root: None,
            subdirs: [None, None, None, None, None],
            env_overrides: true,
        }
    }

    /// Create a resolver whose directories live beneath `root` instead of the
    /// XDG bases, for an app whose on-disk layout is fixed (`~/.legacyapp`).
    ///
    /// `root` is typically `env.home()?.join(".<app>")`, so the `HOME` read
    /// stays in the snapshot. Beneath it: `config/`, `data/`, `cache/`,
    /// `state/`, `run/`, and `state/logs/`; [`AppPaths::with_subdir`] renames
    /// any of the five. The environment overrides still outrank `root`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when `root` is empty or relative.
    pub fn with_root(
        app: impl Into<String>,
        env: &HostEnv,
        root: impl Into<PathBuf>,
    ) -> Result<Self> {
        let root = root.into();
        if !root.is_absolute() {
            return Err(Error::InvalidInput {
                what: "root is not an absolute path".to_owned(),
            });
        }
        let mut paths = Self::new(app, env);
        paths.root = Some(root);
        Ok(paths)
    }

    /// Place `dir` at `rel` beneath the root instead of its default
    /// subdirectory. An empty or `.` path puts the directory at the root
    /// itself (a legacy `~/.app/config.toml` has `Config` at the root).
    ///
    /// Applies whenever a root is in effect, whether from
    /// [`AppPaths::with_root`] or `<APP>_HOME`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when `rel` is absolute or holds a `..`
    /// or prefix component.
    pub fn with_subdir(mut self, dir: AppDir, rel: impl AsRef<Path>) -> Result<Self> {
        let rel = rel.as_ref();
        let mut clean = PathBuf::new();
        for component in rel.components() {
            match component {
                Component::Normal(part) => clean.push(part),
                Component::CurDir => {}
                _ => {
                    return Err(Error::InvalidInput {
                        what: "subdirectory is not a plain relative path".to_owned(),
                    });
                }
            }
        }
        self.subdirs[dir.index()] = Some(clean);
        Ok(self)
    }

    /// Ignore `<APP>_HOME` and the per-directory variables entirely, so only
    /// the [`AppPaths::with_root`] root or the XDG bases apply. For an app
    /// that already uses one of those names for something else.
    #[must_use]
    pub fn without_env_overrides(mut self) -> Self {
        self.env_overrides = false;
        self
    }

    /// The override-variable prefix for this app: the name uppercased, with
    /// every character that is not an ASCII letter or digit replaced by `_`
    /// (one `_` per character). `legacyapp` is `LEGACYAPP`, `my-app.v2` is
    /// `MY_APP_V2`. Distinct names can collide (`a-b` and `a_b`).
    #[must_use]
    pub fn env_prefix(&self) -> String {
        self.app
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect()
    }

    /// Name of the root override variable: `<APP>_HOME`.
    #[must_use]
    pub fn home_var(&self) -> String {
        format!("{}_{HOME_ENV_SUFFIX}", self.env_prefix())
    }

    /// Name of the per-directory override variable: `<APP>_CONFIG`,
    /// `<APP>_DATA`, `<APP>_CACHE`, `<APP>_STATE` or `<APP>_RUNTIME`.
    #[must_use]
    pub fn dir_var(&self, dir: AppDir) -> String {
        format!("{}_{}", self.env_prefix(), dir.env_suffix())
    }

    /// Name of the log-directory override variable: `<APP>_LOG_DIR`.
    #[must_use]
    pub fn log_dir_var(&self) -> String {
        format!("{}_{LOG_DIR_ENV_SUFFIX}", self.env_prefix())
    }

    /// The root every directory resolves beneath, when one is in effect:
    /// `<APP>_HOME` if set, else the [`AppPaths::with_root`] root, else
    /// `None` (pure XDG). Use it to place app-specific directories that spelsafe
    /// has no accessor for (`root_dir()?.join("renders")`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the app name is not a single
    /// normal path component, or [`crate::env::HOME_UNRESOLVED`] when
    /// `<APP>_HOME` is set but empty or not absolute.
    pub fn root_dir(&self) -> Result<Option<PathBuf>> {
        self.require_app()?;
        match self.env_override(&self.home_var())? {
            Some(root) => Ok(Some(root)),
            None => Ok(self.root.clone()),
        }
    }

    /// The application name this resolver is scoped to.
    #[must_use]
    pub fn app_name(&self) -> &str {
        &self.app
    }

    /// Per-user configuration directory (`$XDG_CONFIG_HOME/<app>` by default;
    /// see [`AppPaths`] for the override precedence).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the app name is not a single
    /// normal path component, or [`crate::env::HOME_UNRESOLVED`] when the
    /// config home cannot be resolved.
    pub fn config_dir(&self) -> Result<PathBuf> {
        self.resolve(AppDir::Config)
    }

    /// Per-user data directory (`$XDG_DATA_HOME/<app>` by default; see
    /// [`AppPaths`] for the override precedence).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the app name is not a single
    /// normal path component, or [`crate::env::HOME_UNRESOLVED`] when the
    /// data home cannot be resolved.
    pub fn data_dir(&self) -> Result<PathBuf> {
        self.resolve(AppDir::Data)
    }

    /// Per-user cache directory (`$XDG_CACHE_HOME/<app>` by default; see
    /// [`AppPaths`] for the override precedence).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the app name is not a single
    /// normal path component, or [`crate::env::HOME_UNRESOLVED`] when the
    /// cache home cannot be resolved.
    pub fn cache_dir(&self) -> Result<PathBuf> {
        self.resolve(AppDir::Cache)
    }

    /// Per-user state directory (`$XDG_STATE_HOME/<app>` by default) — logs,
    /// history. See [`AppPaths`] for the override precedence.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the app name is not a single
    /// normal path component, or [`crate::env::HOME_UNRESOLVED`] when the
    /// state home cannot be resolved.
    pub fn state_dir(&self) -> Result<PathBuf> {
        self.resolve(AppDir::State)
    }

    /// Per-user runtime directory (`$XDG_RUNTIME_DIR/<app>` by default),
    /// falling back to the cache directory when the runtime dir is
    /// unresolvable. Beneath a root there is no fallback: it is `<root>/run`.
    /// See [`AppPaths`] for the override precedence.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the app name is not a single
    /// normal path component, or [`crate::env::HOME_UNRESOLVED`] when neither
    /// the runtime dir nor the cache home can be resolved.
    pub fn runtime_dir(&self) -> Result<PathBuf> {
        self.resolve(AppDir::Runtime)
    }

    /// Conventional log directory (`state_dir()/logs`), unless `<APP>_LOG_DIR`
    /// pins it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the app name is not a single
    /// normal path component, or [`crate::env::HOME_UNRESOLVED`] when the
    /// state home cannot be resolved.
    pub fn log_dir(&self) -> Result<PathBuf> {
        self.require_app()?;
        if let Some(dir) = self.env_override(&self.log_dir_var())? {
            return Ok(dir);
        }
        Ok(self.state_dir()?.join("logs"))
    }

    /// Create `dir` (and its parents) if absent, returning it. Use to
    /// materialize any of the resolved directories before writing into them.
    ///
    /// # Errors
    /// Returns [`crate::Error::Io`] if the directory cannot be created.
    pub fn ensure(dir: impl AsRef<Path>) -> Result<PathBuf> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        Ok(dir.to_path_buf())
    }

    /// An override variable's directory, or `None` when it is unset or the
    /// overrides are switched off. A set-but-unusable value is an error.
    fn env_override(&self, var: &str) -> Result<Option<PathBuf>> {
        if self.env_overrides {
            self.env.override_dir(var)
        } else {
            Ok(None)
        }
    }

    /// Resolve one base directory by the documented precedence.
    fn resolve(&self, dir: AppDir) -> Result<PathBuf> {
        self.require_app()?;
        if let Some(pinned) = self.env_override(&self.dir_var(dir))? {
            return Ok(pinned);
        }
        if let Some(root) = self.root_dir()? {
            let rel = self.subdirs[dir.index()]
                .as_deref()
                .unwrap_or_else(|| Path::new(dir.default_subdir()));
            // `join("")` would append a trailing separator, so a directory
            // placed at the root itself is the root, byte for byte.
            return Ok(if rel.as_os_str().is_empty() {
                root
            } else {
                root.join(rel)
            });
        }
        let base = match dir {
            AppDir::Config => self.env.config_home()?,
            AppDir::Data => self.env.data_home()?,
            AppDir::Cache => self.env.cache_home()?,
            AppDir::State => self.env.state_home()?,
            AppDir::Runtime => self
                .env
                .resolve_first(&[BaseDir::Runtime, BaseDir::Cache])?,
        };
        Ok(base.join(&self.app))
    }

    fn require_app(&self) -> Result<()> {
        check_app_name(&self.app)
    }
}
