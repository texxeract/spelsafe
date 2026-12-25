# spelsafe

**S**trings, **P**aths, **E**rrors and **L**ogging: the four things every project ends up
writing again, centralized in one import, with optional parts that make each one safe.
Stop hand-rolling path literals, scattered string constants, `String`/`Box<dyn Error>`
returns, and `tracing` setup in every project.

```toml
[dependencies]
spelsafe = "0.1"
tracing = "0.1"
```

The package called `spel` on crates.io is an unrelated spell checker.

```rust,no_run
use spelsafe::prelude::*;

fn main() -> spelsafe::Result<()> {
    let env = HostEnv::capture();                    // once, at process start
    spelsafe::log::init(&env)?;                      // structured tracing, RUST_LOG filter

    let paths = AppPaths::new("myapp", &env);       // XDG-correct, app-scoped
    let db = AppPaths::ensure(paths.data_dir()?)?.join("myapp.db");

    let msg = spelsafe::strings::render(             // named interpolation, no silent drops
        "Alarm set for {time}", &[("time", "7:00 AM")]);
    tracing::info!(%msg, ?db, "ready");
    Ok(())
}
```

## What is in it

`env` stands under all four letters: it reads the process environment once, and paths, logging
and child programs use that copy. The core is always there. Each optional part is a crate of
its own behind a feature that is off by default:
`spelsafe = { version = "0.1", features = ["write", "redact"] }`.

| | Core | Optional parts that make it safe |
|---|------|----------------------------------|
| **S**trings | `spelsafe::strings` | `redact`, `secret`, `argon2`, `random` |
| **P**aths   | `spelsafe::paths`   | `write`, `archive` |
| **E**rrors  | `spelsafe::error`   | `exit` |
| **L**ogging | `spelsafe::log`     | `stream`, and `redact` before anything is logged |

### Core

| Module | What you get |
|--------|--------------|
| `spelsafe::env`     | `HostEnv` — capture the process environment once, inject it everywhere else. Directory lookups, `RUST_LOG`, and child processes all read this snapshot. |
| `spelsafe::strings` | `render("{name}", &[(…)])` — named-placeholder interpolation that leaves a **missing argument visible** instead of silently blank. `Catalog` / `StaticCatalog` are the i18n seam (swap the catalog to swap the language). |
| `spelsafe::paths`   | `AppPaths` — `config_dir()`, `data_dir()`, `cache_dir()`, `state_dir()`, `runtime_dir()`, `log_dir()`, all app-scoped and XDG-correct, plus `ensure()`. A path is never a literal string again. |
| `spelsafe::error`   | `Error` (typed base, stable `code()` + `recoverable()`), `Result<T>`, and `WireError` — a `serde` envelope (`{code, message, recoverable}`) for FFI / JNI / IPC boundaries. Branch on the code, never the message. |
| `spelsafe::log`     | `init(&env)` / `init_json(&env)` / `init_with()` — one-line structured `tracing` setup with a `RUST_LOG` filter from the snapshot. |

### Optional parts

| Feature | Module | What it adds |
|---------|--------|--------------|
| `redact`  | `spelsafe::redact`  | Removes secrets from text, URLs and JSON strings before they are logged or sent |
| `secret`  | `spelsafe::secret`  | Wrappers for secrets: zeroed on drop, locked in memory where the system allows it, never printed |
| `argon2`  | `spelsafe::secret`  | Argon2id parameters (implies `secret`) |
| `random`  | `spelsafe::random`  | Random bytes from the operating system |
| `write`   | `spelsafe::write`   | Atomic file writes: temp file, fsync, rename, with the permissions named by intent |
| `archive` | `spelsafe::archive` | Keeps what a file held before it is replaced; content-addressed and restorable (implies `write`) |
| `exit`    | `spelsafe::exit`    | An exit status returned from `main`, so cleanup still runs |
| `stream`  | `spelsafe::stream`  | Buffered output that reports a closed pipe instead of panicking |
| `full`    |                 | All of the above except `argon2` |

`write-testing` adds the fault injectors of `spelsafe-write` for a consumer's tests.

## Requirements

- Rust 1.93 or newer.
- Linux is where the test suite runs. `archive` and `stream` (and so `full`)
  build on Unix only. The other parts also build for Windows and WebAssembly,
  where nothing is locked in memory and Unix permissions do not apply.

## Known limits

- **Redaction is a safety net.** It finds secrets by their shape or by a name
  and a `=` or `:` in front of them. A bare password in prose, one behind a
  one-letter flag (`-u user:pw`), in an XML element or in an SQL statement, or a
  token format the table does not know goes through. The module documentation of
  `spelsafe-redact` lists what is found, what is not and where the scrubber removes
  too much.
- **Redaction takes 16 MiB at a time.** Longer input is cut there, never passed
  on unread. Work grows with the length; the slowest input found took 0.2 s per
  MiB on a server core. Split large streams into records first.
- **Atomic writes need one filesystem.** The temp file sits beside the
  destination, whose directory must be writable; a rename across filesystems is
  an error, not a silent copy.
- **A killed writer leaves its temp file.** The destination still holds the old
  content or the new one, but a `.tmp…` file with some or all of the new
  content stays beside it, and nothing removes it later.
- **The archive only grows.** Nothing prunes it. It knows a file by the absolute
  path it was given: `/a/b` and `/a/c/../b` have separate histories. A damaged
  line in the middle of its index is an error for every path.

## Why it exists

A sound codebase centralizes these concerns: no path literals, no
scattered user-facing strings, typed errors, structured logging, and an
injected host environment. Left to each project, that is
five modules of boilerplate re-implemented N times — and N places to get the
umask, the error envelope, or the tracing filter subtly wrong. `spelsafe` is that
boilerplate, written once. A project imports it and layers only its *own* named
files, messages, and domain error variants on top.

Because the primitive is shared, a fix to it fixes every consumer — and a bug in it
would surface everywhere, which is exactly the pressure that keeps it correct.

## Environment

Capture the host environment once in `main` with `HostEnv::capture()` and pass
that snapshot into `AppPaths`, `log::init`, and any child you spawn. Tests
build a snapshot with `HostEnv::builder().var(..).build()?` instead of mutating
the process.

- **HOME must be absolute.** An unset, empty, or relative `HOME` is
  `HOME_UNRESOLVED`. There is no passwd / `getpwuid` fallback.
- **XDG values are honoured only when absolute.** Empty counts as unset. A
  relative `XDG_*_HOME` is ignored and the `HOME` default is used.
- **Runtime falls back to cache.** `HostEnv::runtime_dir` requires an absolute
  `XDG_RUNTIME_DIR`. `AppPaths::runtime_dir` uses `HostEnv::resolve_first`
  over runtime then cache, so a missing runtime dir lands in the cache dir.
  If neither resolves, one `HOME_UNRESOLVED` error names `XDG_RUNTIME_DIR`,
  `XDG_CACHE_HOME`, and `HOME`.
- **Per-app overrides are refused, never skipped.** `AppPaths` reads
  `<APP>_HOME` (a root) and `<APP>_CONFIG`, `_DATA`, `_CACHE`, `_STATE`,
  `_RUNTIME`, `_LOG_DIR` (one directory each) from the snapshot. `<APP>` is the
  app name uppercased with every non-alphanumeric character replaced by `_`.
  Precedence: per-directory variable, then `<APP>_HOME`, then the
  `AppPaths::with_root` root, then XDG. A set-but-empty or relative override is
  `HOME_UNRESOLVED`. `without_env_overrides()` opts out.
- **Children get exactly the snapshot.** `HostEnv::command` clears the child
  environment and installs the captured pairs. The process environment is not
  overlaid.
- **Programs resolve only on absolute PATH entries.** Relative and empty `PATH`
  entries are dropped (they are a cwd-injection vector). A bare name must name
  a regular file with the executable bit set (Unix). A name containing `/` is
  used as given.
- **RUST_LOG comes from the snapshot.** Absent or empty yields `info`. A
  non-UTF-8 or unparseable value is `INVALID_INPUT`.

## Adopting spelsafe in an app with an existing layout

An app whose on-disk layout is contractual (for example `~/.legacyapp/cache`,
`~/.legacyapp/config.toml`, with an `$LEGACYAPP_CACHE` override) uses a root
instead of the XDG bases:

```rust,no_run
use spelsafe::env::HostEnv;
use spelsafe::paths::{AppDir, AppPaths};

fn main() -> spelsafe::Result<()> {
    let env = HostEnv::capture();
    let paths = AppPaths::with_root("legacyapp", &env, env.home()?.join(".legacyapp"))?
        .with_subdir(AppDir::Config, "")?;      // config.toml at the root
    let cache = paths.cache_dir()?;             // $LEGACYAPP_CACHE, else ~/.legacyapp/cache
    let renders = paths.root_dir()?.map(|r| r.join("renders"));
    println!("{} {renders:?}", cache.display());
    Ok(())
}
```

Beneath a root the defaults are `config/`, `data/`, `cache/`, `state/`, `run/`
and `state/logs/`; `with_subdir` renames any of the five, and an empty path
puts one at the root itself. The environment overrides above still win over
the code root, so `LEGACYAPP_HOME` relocates the whole tree and
`LEGACYAPP_CACHE` just the cache. Unlike a hand-rolled `HOME` join, an unset or
relative `HOME` and an empty or relative override are errors, not `.`.

## Language bindings — one source of truth across Rust, Python, and TS/JS

The core is centralized once *in Rust* and surfaced to Python and
TypeScript through thin binding crates, so Python and TS consumers import the
**same** error envelope, string interpolation, and (for Python) path/logging
logic instead of re-implementing them and drifting.

| Crate | Target | Surface | Build |
|-------|--------|---------|-------|
| [`spelsafe-py`](spelsafe-py) | Python (PyO3 wheel) | full **S/P/E/L** | `maturin build -m spelsafe-py/Cargo.toml` |
| [`spelsafe-wasm`](spelsafe-wasm) | TS/JS (WebAssembly) | **Errors + Strings** (paths/logging omitted — no browser FS) | `wasm-pack build spelsafe-wasm` |

Both are **excluded from the Cargo workspace** so each builds offline against the
core crate via `path = ".."`; the core crate's public API stays byte-stable.

```python
# Python (spelsafe-py)
import spelsafe
spelsafe.render("Alarm set for {time}", {"time": "7 AM"})    # "Alarm set for 7 AM"
w = spelsafe.WireError.from_json(response_json)               # the identical Rust envelope
if w.code == spelsafe.NOT_FOUND: ...                          # branch on the code
data = spelsafe.AppPaths("myapp").data_dir()                # XDG-correct path string
```

```ts
// TypeScript (spelsafe-wasm)
import { WireError, render, codes } from "spelsafe-wasm";
render("Alarm set for {time}", { time: "7 AM" });         // "Alarm set for 7 AM"
const w = WireError.fromJson(responseBody);               // the identical Rust envelope
if (w.code === codes().NOT_FOUND) { /* branch on the code */ }
```

### Parity guarantee

`spelsafe-parity` generates `parity/fixtures.json` from the Rust core (the oracle);
the Rust, Python, and TS/JS suites all assert against that one file, so the same
inputs produce the **same `WireError.code`, the same JSON envelope, and the same
rendered string** in every language — including the adversarial vectors (missing
placeholder stays loud, unknown-code round-trip, non-ASCII, traversal `app_name`
refused with `INVALID_INPUT` in Rust and Python alike). Regenerate with
`cargo run -p spelsafe-parity`; the `spelsafe-parity` oracle test fails if any
language would drift.

## Redaction and hit fingerprints

`spelsafe::redact` (feature `redact`; the `spelsafe-redact` crate) is the one secret
scrubber for the whole family. `redact_secrets_with_hits` and `redact_text_with_hits` (Rust and
Python) also return one `Hit` per redaction: the pattern row's name and a
fingerprint of the removed span, never the value.

- **Fingerprints are keyed.** A fingerprint is HMAC-SHA256 under the fingerprint
  key. An unkeyed hash of a PIN or a short password can be reversed by trying
  every candidate. A keyed one cannot without the key. A `Fingerprinter` can
  only be built from a key, and there is no default.
- **The key comes from a secret store you choose** (64 hex digits). Have your
  secret manager or process supervisor place it in an environment variable of
  the consumer, then build the fingerprinter with
  `spelsafe.Fingerprinter.from_environ(<var>)` (Python, which also removes the
  variable from `os.environ`) or `FingerprintKey::from_hex` (Rust). Never pass
  the key in argv.
- **One key, one fingerprint per secret.** Under one key the same secret has the
  same fingerprint in a Bearer header, an assignment or a CLI flag, so findings
  correlate across sources.
- **Rotation re-fingerprints from source.** Fingerprints are derived values, so a
  rotated key changes every one of them. After a rotation, recompute the stored
  fingerprints from the source records. A fingerprint made under the old key is
  never compared with one made under the new key.

## License

Licensed under the Apache License, Version 2.0 (see `LICENSE` and `NOTICE`).
`crates/spelsafe-redact` is derived from Apache-2.0 upstream code; its attribution
is in `crates/spelsafe-redact/NOTICE`.
