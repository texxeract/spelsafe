<!-- SPDX-License-Identifier: Apache-2.0 -->
# spelsafe for TypeScript and JavaScript, via WebAssembly

wasm-bindgen bindings for [`spelsafe`](..) — the cross-language **error envelope**
and **named-placeholder string interpolation** (the **S** and **E** of
S/P/E/L). A TS/JS frontend receives the *identical* typed error envelope Rust
and Python emit, and renders strings with the *same* semantics — one Rust source
of truth instead of a hand-maintained TS re-implementation that drifts from the
backend.

Deliberately **excluded from the `spelsafe` Cargo workspace** so it builds
standalone against the core crate via `path = ".."`. The core's native-only
paths/logging code is dead-code-eliminated from the final `.wasm` (≈128 KB).

## Build

```bash
# Bundle-friendly (webpack/vite/rollup), emits spelsafe_wasm.d.ts:
wasm-pack build spelsafe-wasm --target bundler

# Browser ESM:            --target web
# Node / test harness:    --target nodejs
```

Every target emits TypeScript declarations (`pkg/spelsafe_wasm.d.ts`).

## Use from TypeScript

```ts
import init, { WireError, Catalog, render, codes } from "spelsafe-wasm"; // web/bundler
// (nodejs target: `const { WireError, ... } = require("spelsafe-wasm");`)

// ── Errors: the same typed, coded envelope Rust and Python emit ──
const C = codes();                       // { IO, NOT_FOUND, INVALID_INPUT, ... }
const w = new WireError("NOT_FOUND", "not found: wallet", false);
w.toJson();   // '{"code":"NOT_FOUND","message":"not found: wallet","recoverable":false}'
const back = WireError.fromJson(w.toJson());   // lossless round-trip
if (back.code === C.NOT_FOUND) { /* branch on code, never message */ }

// receive an envelope emitted by the Rust/Python backend:
const fromBackend = WireError.fromJson(responseBodyString);

// ── Strings: named interpolation that can't silently drop an arg ──
render("Alarm set for {time}", { time: "7 AM" });  // "Alarm set for 7 AM"
render("Hi {name}", {});                            // "Hi {name}"  (stays loud)
const cat = new Catalog({ greeting: "Hello, {who}!" });
cat.get("greeting", { who: "world" });              // "Hello, world!"
```

## Scope: what is intentionally omitted

| Concern | wasm status | Why |
|---|---|---|
| **Errors** | ✅ `WireError`, `codes()` | The high-value one — TS gets the identical envelope Rust emits. |
| **Strings** | ✅ `render`, `Catalog` | Pure, runtime-agnostic; renders identically everywhere. |
| **Paths** | ❌ omitted | XDG filesystem paths have no meaning in a browser. This crate does **not** fake a filesystem; use the native/Python `AppPaths` on the server side. |
| **Logging** | ❌ omitted | Structured `tracing` setup is a native/server concern; a browser uses `console`. No stub is exported. |

## Stable error codes

`codes()` returns a plain object
`{ IO, NOT_FOUND, INVALID_INPUT, PERMISSION, CONFIG, SERIALIZATION, NETWORK }`
whose values are **derived from the core Rust `Error::code()`** at call time — so
they can never drift from the Rust source.

## Parity guarantee

`tests/parity.test.cjs` proves the TS/JS surface produces the **same
`WireError.code`, the same JSON envelope, and the same rendered strings** as the
Rust oracle (`spelsafe/tests/public_api.rs`) for identical inputs — including the
adversarial vectors: missing placeholder (stays loud), unknown-code round-trip,
and non-ASCII strings. Run:

```bash
wasm-pack build spelsafe-wasm --target nodejs
node --test spelsafe-wasm/tests/parity.test.cjs
```

## License

Licensed under the Apache License, Version 2.0 (see `LICENSE` and `NOTICE`).
