<!-- SPDX-License-Identifier: Apache-2.0 -->
# spelsafe for Python

PyO3 bindings for [`spelsafe`](..) — **S**trings, **P**aths, **E**rrors, **L**ogging,
the four cross-cutting concerns every project ends up re-implementing. Python
consumers import the **same Rust source of truth** the Rust and TS/JS surfaces
use, instead of re-implementing path resolution, string interpolation, and the
error envelope three times (where they drift).

Deliberately **excluded from the `spelsafe` Cargo workspace** so the wheel builds
standalone/offline from a clean environment, depending on the core crate via
`path = ".."`.

## Build

```bash
# Develop mode — builds + installs into the active virtualenv
uv venv .venv
uv pip install --python .venv maturin pytest
VIRTUAL_ENV=.venv .venv/bin/maturin develop -m spelsafe-py/Cargo.toml

# OR a distributable wheel
.venv/bin/maturin build --release -m spelsafe-py/Cargo.toml   # -> spelsafe-py/target/wheels/spelsafe-*.whl
```

## Use from Python

```python
import spelsafe

# ── Errors: typed, coded envelope; branch on .code, never message ──
try:
    spelsafe.AppPaths.ensure("/proc/nonexistent/x")   # raises on failure
except spelsafe.SpelsafeError as e:
    if e.code == spelsafe.IO:                          # stable machine code
        ...
    envelope = e.wire                              # a WireError(code, message, recoverable)

w = spelsafe.WireError("NOT_FOUND", "not found: wallet", recoverable=False)
assert w.to_json() == '{"code":"NOT_FOUND","message":"not found: wallet","recoverable":false}'
assert spelsafe.WireError.from_json(w.to_json()) == w  # the identical envelope Rust emits

# ── Strings: named interpolation that can't silently drop an arg ──
assert spelsafe.render("Alarm set for {time}", {"time": "7 AM"}) == "Alarm set for 7 AM"
assert spelsafe.render("Hi {name}", {}) == "Hi {name}"      # missing arg stays loud
cat = spelsafe.Catalog({"greeting": "Hello, {who}!"})       # the i18n seam
assert cat.get("greeting", {"who": "world"}) == "Hello, world!"

# ── Paths: XDG-correct, app-scoped, pathlib-friendly strings ──
import pathlib
p = spelsafe.AppPaths("myapp")
db = pathlib.Path(p.data_dir()) / "myapp.db"          # never a literal path
# accessors raise SpelsafeError(code="HOME_UNRESOLVED") when HOME/XDG cannot
# resolve, or SpelsafeError(code="INVALID_INPUT") when app_name is not a single
# path component (e.g. "../etc").

# ── Logging: one-line structured tracing setup ──
spelsafe.init()          # human-readable; RUST_LOG filter, default "info"
# spelsafe.init_json()   # JSON lines for machine ingestion
```

## Stable error codes

`spelsafe.IO`, `spelsafe.NOT_FOUND`, `spelsafe.INVALID_INPUT`, `spelsafe.PERMISSION`,
`spelsafe.CONFIG`, `spelsafe.SERIALIZATION`, `spelsafe.NETWORK` (and the full set in
`spelsafe.CODES`). Each constant is **derived at module-init from the core Rust
`Error::code()`** — it can never drift from the Rust source.

## Logging scope

`init()` / `init_json()` / `init_with()` install spelsafe's Rust-side `tracing`
subscriber for the process (level from `RUST_LOG`). Rust `tracing` events — from
spelsafe and any Rust library built on it — are emitted to stderr. This is the
documented thin bridge; forwarding Rust records into Python's `logging` module
(via `pyo3-log`) is a compatible future enhancement and is deliberately not
faked here.

## Parity guarantee

`tests/test_parity.py` proves the Python surface produces the **same
`WireError.code`, the same rendered strings, and the same path components** as
the Rust oracle (`spelsafe/tests/public_api.rs`) for identical inputs — including
the adversarial vectors: missing placeholder (stays loud), unknown-code
round-trip, non-ASCII strings, and traversal-shaped `app_name` (raises
`INVALID_INPUT` on every accessor, identically to Rust). Run:

```bash
VIRTUAL_ENV=.venv .venv/bin/maturin develop -m spelsafe-py/Cargo.toml
.venv/bin/python -m pytest spelsafe-py/tests -q
```

## License

Licensed under the Apache License, Version 2.0 (see `LICENSE` and `NOTICE`).
