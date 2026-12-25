// SPDX-License-Identifier: Apache-2.0
//! # spelsafe — Strings, Paths, Errors, Logging, in Python
//!
//! PyO3 bindings for the [`spelsafe`](../spelsafe) core crate. Python consumers import
//! the SAME centralized S/P/E/L concerns the Rust and TS/JS sides use — there is
//! one source of truth for the error envelope, the string interpolation, the
//! XDG path resolution, and the logging setup, rather than three re-implementations
//! that drift.
//!
//! | Concern | Python surface |
//! |---------|----------------|
//! | **E**rrors  | [`PyWireError`] (`WireError`), [`PySpelsafeError`] (`SpelsafeError`), the stable code constants (`spelsafe.NOT_FOUND`, …) |
//! | **S**trings | [`render`], [`PyCatalog`] (`Catalog`) |
//! | **P**aths   | [`PyAppPaths`] (`AppPaths`) |
//! | **L**ogging | [`init`], [`init_json`], [`init_with`] |
//! | Redaction   | [`redact_secrets`], [`redact_text`], their `_with_hits` forms, [`PyHit`] (`Hit`), [`PyFingerprinter`] (`Fingerprinter`) |
//!
//! Every value routed across the boundary is produced by the core crate, so the
//! Python `WireError.code`, the rendered strings, and the resolved paths are
//! byte-for-byte what Rust produces for the same inputs.

use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use std::collections::HashMap;

// Alias the core crate: the `#[pymodule]` function below is named `spelsafe`, so the
// bare path `spelsafe` would resolve ambiguously inside this crate. `spelsafe_core`
// always names the dependency — the single source of truth.
use ::spelsafe as spelsafe_core;

// ── Errors ───────────────────────────────────────────────────────────

/// The FFI-safe error envelope: a typed value carrying a stable machine `code`,
/// a human `message`, and a `recoverable` flag. Mirror of the Rust
/// [`spelsafe::error::WireError`]. Immutable; compare by value.
///
/// Branch on `code` (matched against the `spelsafe.NOT_FOUND`-style constants),
/// never on `message`.
#[pyclass(
    name = "WireError",
    frozen,
    eq,
    skip_from_py_object,
    module = "spelsafe"
)]
#[derive(Clone, PartialEq, Eq)]
struct PyWireError {
    inner: spelsafe_core::WireError,
}

#[pymethods]
impl PyWireError {
    /// Construct an envelope explicitly. `recoverable` defaults to `False`.
    #[new]
    #[pyo3(signature = (code, message, recoverable = false))]
    fn new(code: String, message: String, recoverable: bool) -> Self {
        Self {
            inner: spelsafe_core::WireError::new(code, message, recoverable),
        }
    }

    /// Stable machine code (e.g. `"NOT_FOUND"`). Match on this.
    #[getter]
    fn code(&self) -> &str {
        &self.inner.code
    }

    /// Human-readable detail — for logs/display, never matched on.
    #[getter]
    fn message(&self) -> &str {
        &self.inner.message
    }

    /// Whether the caller may reasonably retry.
    #[getter]
    fn recoverable(&self) -> bool {
        self.inner.recoverable
    }

    /// Serialize to the identical JSON envelope Rust emits:
    /// `{"code": ..., "message": ..., "recoverable": ...}`.
    fn to_json(&self, py: Python<'_>) -> PyResult<String> {
        serde_json::to_string(&self.inner)
            .map_err(|e| serialization_error(py, format!("WireError serialize failed: {e}")))
    }

    /// Parse a JSON envelope produced by Rust, Python, or TS into a `WireError`.
    ///
    /// Raises `SpelsafeError(code="SERIALIZATION")` on malformed input.
    #[staticmethod]
    fn from_json(py: Python<'_>, data: &str) -> PyResult<Self> {
        match serde_json::from_str::<spelsafe_core::WireError>(data) {
            Ok(inner) => Ok(Self { inner }),
            Err(e) => Err(serialization_error(
                py,
                format!("WireError parse failed: {e}"),
            )),
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "WireError(code={:?}, message={:?}, recoverable={})",
            self.inner.code,
            self.inner.message,
            pybool(self.inner.recoverable),
        )
    }
}

/// The Python exception carrying a wire envelope across the boundary. A typed
/// error: callers `except spelsafe.SpelsafeError as e` and branch on `e.code`.
///
/// Fields `code` / `message` / `recoverable` are the envelope; `wire` returns
/// the same data as a [`WireError`](PyWireError).
#[pyclass(name = "SpelsafeError", extends = PyException, module = "spelsafe")]
struct PySpelsafeError {
    #[pyo3(get)]
    code: String,
    #[pyo3(get)]
    message: String,
    #[pyo3(get)]
    recoverable: bool,
}

#[pymethods]
impl PySpelsafeError {
    #[new]
    #[pyo3(signature = (code, message = String::new(), recoverable = false))]
    fn new(code: String, message: String, recoverable: bool) -> Self {
        Self {
            code,
            message,
            recoverable,
        }
    }

    /// The carried envelope as a [`WireError`](PyWireError).
    #[getter]
    fn wire(&self) -> PyWireError {
        PyWireError {
            inner: spelsafe_core::WireError::new(
                self.code.clone(),
                self.message.clone(),
                self.recoverable,
            ),
        }
    }

    fn __str__(&self) -> String {
        format!("[{}] {}", self.code, self.message)
    }

    fn __repr__(&self) -> String {
        format!(
            "SpelsafeError(code={:?}, message={:?}, recoverable={})",
            self.code,
            self.message,
            pybool(self.recoverable),
        )
    }
}

/// Build a `SpelsafeError` `PyErr` from any core [`spelsafe::error::Error`], preserving
/// its stable `code` and `recoverable` flag. This is the single boundary mapping
/// from a Rust error to a Python exception.
fn spelsafe_error(py: Python<'_>, err: &spelsafe_core::Error) -> PyErr {
    raise_wire(py, spelsafe_core::WireError::from(err))
}

/// Build a `SpelsafeError` `PyErr` for a serialization failure with a stable code.
fn serialization_error(py: Python<'_>, message: String) -> PyErr {
    raise_wire(
        py,
        spelsafe_core::WireError::new("SERIALIZATION", message, false),
    )
}

/// Turn a wire envelope into a raised `SpelsafeError`, preserving typed fields. If
/// allocating the exception instance fails, that allocation `PyErr` is returned
/// as-is (no panic, no unwrap).
fn raise_wire(py: Python<'_>, wire: spelsafe_core::WireError) -> PyErr {
    match Py::new(
        py,
        PySpelsafeError {
            code: wire.code,
            message: wire.message,
            recoverable: wire.recoverable,
        },
    ) {
        Ok(instance) => PyErr::from_value(instance.into_bound(py).into_any()),
        Err(alloc_err) => alloc_err,
    }
}

// ── Strings ──────────────────────────────────────────────────────────

/// Render `template`, substituting each `{name}` placeholder from `args`.
///
/// A missing argument is left visible (`"Hi {name}"`), never silently dropped;
/// `{{` / `}}` are literal braces. Identical to the Rust and TS `render`.
#[pyfunction]
#[pyo3(signature = (template, args = None))]
fn render(template: &str, args: Option<HashMap<String, String>>) -> String {
    let map = args.unwrap_or_default();
    let pairs: Vec<(&str, &str)> = map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    spelsafe_core::strings::render(template, &pairs)
}

/// A named message catalog — the i18n seam. Backed by a `dict` of
/// `{key: template}`; `get` renders a key's template with args, and a missing
/// key yields the visible `"[missing:<key>]"` marker (identical to Rust).
#[pyclass(name = "Catalog", module = "spelsafe")]
struct PyCatalog {
    entries: HashMap<String, String>,
}

impl spelsafe_core::strings::Catalog for PyCatalog {
    fn template(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }
}

#[pymethods]
impl PyCatalog {
    /// Build a catalog from a `dict` of `{key: template}` (empty if omitted).
    #[new]
    #[pyo3(signature = (entries = None))]
    fn new(entries: Option<HashMap<String, String>>) -> Self {
        Self {
            entries: entries.unwrap_or_default(),
        }
    }

    /// The raw template for `key`, or `None` if the catalog has no such key.
    fn template(&self, key: &str) -> Option<String> {
        self.entries.get(key).cloned()
    }

    /// Render `key`'s template with `args`. Missing key → `"[missing:<key>]"`.
    /// Delegates to the core `Catalog` trait so the semantics are shared.
    #[pyo3(signature = (key, args = None))]
    fn get(&self, key: &str, args: Option<HashMap<String, String>>) -> String {
        let map = args.unwrap_or_default();
        let pairs: Vec<(&str, &str)> = map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        <Self as spelsafe_core::strings::Catalog>::get(self, key, &pairs)
    }

    /// Insert or replace a `key`'s template.
    fn set(&mut self, key: String, template: String) {
        self.entries.insert(key, template);
    }

    fn __len__(&self) -> usize {
        self.entries.len()
    }

    fn __contains__(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }
}

// ── Paths ────────────────────────────────────────────────────────────

/// App-scoped, XDG-correct directories — so a path is never a literal string.
/// Returns `pathlib`-friendly strings (`pathlib.Path(p.data_dir())`). Identical
/// resolution to the Rust `AppPaths`, including its `<APP>_HOME` and
/// `<APP>_CACHE`-style environment overrides (an empty or relative override
/// raises `HOME_UNRESOLVED`). The root-based constructor is not bound yet.
/// Accessors raise `SpelsafeError` when the
/// snapshot cannot resolve a directory or the app name is not a single path
/// component.
#[pyclass(name = "AppPaths", module = "spelsafe")]
struct PyAppPaths {
    inner: spelsafe_core::paths::AppPaths,
}

#[pymethods]
impl PyAppPaths {
    /// Create a resolver scoped to `app_name` (e.g. `"myapp"`).
    ///
    /// Captures the Python process environment once; accessors then resolve
    /// against that snapshot.
    #[new]
    fn new(app_name: &str) -> Self {
        let env = spelsafe_core::env::HostEnv::capture();
        Self {
            inner: spelsafe_core::paths::AppPaths::new(app_name, &env),
        }
    }

    /// The application name this resolver is scoped to.
    #[getter]
    fn app_name(&self) -> &str {
        self.inner.app_name()
    }

    /// Per-user configuration directory (`$XDG_CONFIG_HOME/<app>`).
    ///
    /// Raises `SpelsafeError` with code `HOME_UNRESOLVED` or `INVALID_INPUT`.
    fn config_dir(&self, py: Python<'_>) -> PyResult<String> {
        match self.inner.config_dir() {
            Ok(p) => Ok(path_string(&p)),
            Err(e) => Err(spelsafe_error(py, &e)),
        }
    }

    /// Per-user data directory (`$XDG_DATA_HOME/<app>`).
    ///
    /// Raises `SpelsafeError` with code `HOME_UNRESOLVED` or `INVALID_INPUT`.
    fn data_dir(&self, py: Python<'_>) -> PyResult<String> {
        match self.inner.data_dir() {
            Ok(p) => Ok(path_string(&p)),
            Err(e) => Err(spelsafe_error(py, &e)),
        }
    }

    /// Per-user cache directory (`$XDG_CACHE_HOME/<app>`).
    ///
    /// Raises `SpelsafeError` with code `HOME_UNRESOLVED` or `INVALID_INPUT`.
    fn cache_dir(&self, py: Python<'_>) -> PyResult<String> {
        match self.inner.cache_dir() {
            Ok(p) => Ok(path_string(&p)),
            Err(e) => Err(spelsafe_error(py, &e)),
        }
    }

    /// Per-user state directory (`$XDG_STATE_HOME/<app>`).
    ///
    /// Raises `SpelsafeError` with code `HOME_UNRESOLVED` or `INVALID_INPUT`.
    fn state_dir(&self, py: Python<'_>) -> PyResult<String> {
        match self.inner.state_dir() {
            Ok(p) => Ok(path_string(&p)),
            Err(e) => Err(spelsafe_error(py, &e)),
        }
    }

    /// Per-user runtime directory (`$XDG_RUNTIME_DIR/<app>`, else the cache dir).
    ///
    /// Raises `SpelsafeError` with code `HOME_UNRESOLVED` or `INVALID_INPUT`.
    fn runtime_dir(&self, py: Python<'_>) -> PyResult<String> {
        match self.inner.runtime_dir() {
            Ok(p) => Ok(path_string(&p)),
            Err(e) => Err(spelsafe_error(py, &e)),
        }
    }

    /// Conventional log directory (`state_dir()/logs`).
    ///
    /// Raises `SpelsafeError` with code `HOME_UNRESOLVED` or `INVALID_INPUT`.
    fn log_dir(&self, py: Python<'_>) -> PyResult<String> {
        match self.inner.log_dir() {
            Ok(p) => Ok(path_string(&p)),
            Err(e) => Err(spelsafe_error(py, &e)),
        }
    }

    /// Create `dir` (and parents) if absent, returning it. Raises
    /// `SpelsafeError(code="IO")` if the directory cannot be created.
    #[staticmethod]
    fn ensure(py: Python<'_>, dir: &str) -> PyResult<String> {
        match spelsafe_core::paths::AppPaths::ensure(dir) {
            Ok(made) => Ok(path_string(&made)),
            Err(e) => Err(spelsafe_error(py, &e)),
        }
    }

    fn __repr__(&self) -> String {
        format!("AppPaths(app_name={:?})", self.inner.app_name())
    }
}

// ── Logging ──────────────────────────────────────────────────────────

/// Install spelsafe's human-readable structured `tracing` subscriber for the
/// process (level from `RUST_LOG`, default `info`). Call once at startup;
/// Rust-side `tracing` events (from spelsafe and any Rust libraries built on it) are
/// emitted to stderr. Raises `SpelsafeError(code="INVALID_INPUT")` if `RUST_LOG` is
/// not UTF-8 or not a valid filter, or `SpelsafeError(code="CONFIG")` if already
/// initialized.
#[pyfunction]
fn init(py: Python<'_>) -> PyResult<()> {
    let env = spelsafe_core::env::HostEnv::capture();
    spelsafe_core::log::init(&env).map_err(|e| spelsafe_error(py, &e))
}

/// Like [`init`], but emits JSON-lines for machine ingestion. Raises
/// `SpelsafeError(code="INVALID_INPUT")` if `RUST_LOG` is not UTF-8 or not a valid
/// filter, or `SpelsafeError(code="CONFIG")` if already initialized.
#[pyfunction]
fn init_json(py: Python<'_>) -> PyResult<()> {
    let env = spelsafe_core::env::HostEnv::capture();
    spelsafe_core::log::init_json(&env).map_err(|e| spelsafe_error(py, &e))
}

/// Install the logger with an explicit filter directive (e.g.
/// `"info,myapp=debug"`), choosing JSON or human output. Raises
/// `SpelsafeError(code="INVALID_INPUT")` for a bad filter, or
/// `SpelsafeError(code="CONFIG")` if a subscriber is already installed.
#[pyfunction]
#[pyo3(signature = (directives, json = false))]
fn init_with(py: Python<'_>, directives: &str, json: bool) -> PyResult<()> {
    spelsafe_core::log::init_with(directives, json).map_err(|e| spelsafe_error(py, &e))
}

// ── helpers ──────────────────────────────────────────────────────────

/// Render a `PathBuf` as a `pathlib`-friendly string (lossy only for the rare
/// non-UTF-8 path component, which cannot round-trip through a Python `str`).
fn path_string(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Python's `True`/`False` spelling for `__repr__` output.
fn pybool(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

/// The stable machine code for a representative construction of each built-in
/// [`spelsafe::error::Error`] variant — derived from `Error::code()`, never
/// re-typed, so the Python constants can never drift from the Rust source.
fn stable_codes() -> [(&'static str, String); 7] {
    use spelsafe_core::Error;
    let io = Error::Io(std::io::Error::from(std::io::ErrorKind::TimedOut));
    [
        ("IO", io.code().to_owned()),
        (
            "NOT_FOUND",
            Error::NotFound {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
        (
            "INVALID_INPUT",
            Error::InvalidInput {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
        (
            "PERMISSION",
            Error::Permission {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
        (
            "CONFIG",
            Error::Config {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
        (
            "SERIALIZATION",
            Error::Serialization(String::new()).code().to_owned(),
        ),
        (
            "NETWORK",
            Error::Network {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
    ]
}

// ── Redaction ────────────────────────────────────────────────────────

/// One redaction: the pattern-table row that fired and the keyed fingerprint
/// (lowercase hex HMAC-SHA256) of the span it removed. Mirror of the Rust
/// `spelsafe::redact::Hit`. Never carries the secret itself. Immutable; compare
/// and hash by value.
#[pyclass(name = "Hit", frozen, eq, hash, module = "spelsafe")]
#[derive(PartialEq, Eq, Hash)]
struct PyHit {
    inner: spelsafe_core::redact::Hit,
}

#[pymethods]
impl PyHit {
    /// The table row's stable name (`bearer_token`, `secret_assignment`, ...).
    #[getter]
    fn rule(&self) -> &'static str {
        self.inner.rule()
    }

    /// Lowercase hex HMAC-SHA256 of the removed span under the fingerprint key.
    #[getter]
    fn fingerprint(&self) -> &str {
        self.inner.fingerprint()
    }

    fn __repr__(&self) -> String {
        format!(
            "Hit(rule={:?}, fingerprint={:?})",
            self.inner.rule(),
            self.inner.fingerprint()
        )
    }
}

fn py_hits(hits: Vec<spelsafe_core::redact::Hit>) -> Vec<PyHit> {
    hits.into_iter().map(|inner| PyHit { inner }).collect()
}

/// Computes hit fingerprints under the fingerprint key. There is no
/// constructor without a key: build one with `Fingerprinter.from_environ`
/// (the key read from an environment variable) or `Fingerprinter.from_hex`.
#[pyclass(name = "Fingerprinter", frozen, module = "spelsafe")]
struct PyFingerprinter {
    inner: spelsafe_core::redact::Fingerprinter,
}

#[pymethods]
impl PyFingerprinter {
    /// A fingerprinter from the key's stored form, 64 hex digits. Raises
    /// `SpelsafeError` (`INVALID_INPUT`) otherwise; the message never holds the key.
    #[staticmethod]
    fn from_hex(py: Python<'_>, key_hex: &str) -> PyResult<Self> {
        match spelsafe_core::redact::FingerprintKey::from_hex(key_hex) {
            Ok(key) => Ok(Self {
                inner: spelsafe_core::redact::Fingerprinter::new(&key),
            }),
            Err(e) => Err(spelsafe_error(py, &e)),
        }
    }

    /// A fingerprinter from the environment variable `var`, which is removed
    /// from `os.environ` first so child processes never inherit the key.
    /// Raises `SpelsafeError` (`NOT_FOUND`) when it is unset.
    #[staticmethod]
    fn from_environ(py: Python<'_>, var: &str) -> PyResult<Self> {
        let environ = py.import("os")?.getattr("environ")?;
        let value = environ.call_method1("pop", (var, py.None()))?;
        if value.is_none() {
            let err = spelsafe_core::Error::NotFound {
                what: format!("environment variable {var}"),
            };
            return Err(spelsafe_error(py, &err));
        }
        let key_hex: String = value.extract()?;
        Self::from_hex(py, &key_hex)
    }

    /// Lowercase hex HMAC-SHA256 of `span` under this fingerprinter's key.
    fn fingerprint(&self, span: &str) -> String {
        self.inner.fingerprint(span)
    }

    fn __repr__(&self) -> &'static str {
        "Fingerprinter(..)"
    }
}

/// The user-path snapshot for the `redact_text*` functions, read from the
/// process environment at call time (so `os.environ` changes apply).
fn user_paths() -> spelsafe_core::redact::UserPathEnv {
    spelsafe_core::redact::UserPathEnv::from_env(&spelsafe_core::env::HostEnv::capture())
}

/// Redact every secret shape the pattern table knows in `text`.
#[pyfunction]
fn redact_secrets(py: Python<'_>, text: &str) -> String {
    py.detach(|| spelsafe_core::redact::redact_secrets(text).into_owned())
}

/// `redact_secrets`, also returning the list of `Hit`s it made, in table
/// order, fingerprinted by `fingerprinter`. The text is identical to
/// `redact_secrets(text)`.
#[pyfunction]
fn redact_secrets_with_hits(
    py: Python<'_>,
    text: &str,
    fingerprinter: &PyFingerprinter,
) -> (String, Vec<PyHit>) {
    let fp = &fingerprinter.inner;
    let (out, hits) = py.detach(|| spelsafe_core::redact::redact_secrets_with_hits(text, fp));
    (out.into_owned(), py_hits(hits))
}

/// Redact secrets, then fold the user's home directory and user name in
/// paths (`/home/alice/x` becomes `~/x`).
#[pyfunction]
fn redact_text(py: Python<'_>, text: &str) -> String {
    let paths = user_paths();
    py.detach(|| spelsafe_core::redact::redact_text(text, &paths).into_owned())
}

/// `redact_text`, also returning the secret `Hit`s (path folding reports
/// none), fingerprinted by `fingerprinter`.
#[pyfunction]
fn redact_text_with_hits(
    py: Python<'_>,
    text: &str,
    fingerprinter: &PyFingerprinter,
) -> (String, Vec<PyHit>) {
    let paths = user_paths();
    let fp = &fingerprinter.inner;
    let (out, hits) = py.detach(|| spelsafe_core::redact::redact_text_with_hits(text, &paths, fp));
    (out.into_owned(), py_hits(hits))
}

// ── module init ──────────────────────────────────────────────────────

/// The `spelsafe` Python module.
#[pymodule]
fn spelsafe(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;

    // Errors
    m.add_class::<PyWireError>()?;
    m.add_class::<PySpelsafeError>()?;
    // Stable code constants, derived from the core `Error::code()`.
    let mut all_codes: Vec<String> = Vec::new();
    for (name, code) in stable_codes() {
        m.add(name, code.as_str())?;
        all_codes.push(code);
    }
    m.add("CODES", all_codes)?;

    // Strings
    m.add_function(wrap_pyfunction!(render, m)?)?;
    m.add_class::<PyCatalog>()?;

    // Paths
    m.add_class::<PyAppPaths>()?;

    // Logging
    m.add_function(wrap_pyfunction!(init, m)?)?;
    m.add_function(wrap_pyfunction!(init_json, m)?)?;
    m.add_function(wrap_pyfunction!(init_with, m)?)?;

    // Redaction
    m.add_class::<PyHit>()?;
    m.add_class::<PyFingerprinter>()?;
    m.add_function(wrap_pyfunction!(redact_secrets, m)?)?;
    m.add_function(wrap_pyfunction!(redact_secrets_with_hits, m)?)?;
    m.add_function(wrap_pyfunction!(redact_text, m)?)?;
    m.add_function(wrap_pyfunction!(redact_text_with_hits, m)?)?;

    Ok(())
}
