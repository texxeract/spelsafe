// SPDX-License-Identifier: Apache-2.0
//! # spelsafe — the cross-language error envelope + string interpolation, in TS/JS
//!
//! wasm-bindgen bindings for the [`spelsafe`](../spelsafe) core crate. A TS/JS frontend
//! receives the IDENTICAL typed error envelope Rust emits and renders strings
//! with the SAME named-placeholder semantics — one source of truth across Rust,
//! Python, and TypeScript, rather than a hand-maintained TS re-implementation
//! that drifts from the backend.
//!
//! Surface (the primitives that make sense in a browser/JS runtime):
//! - **Errors** — [`WireError`] (`{code, message, recoverable}`) with `toJson` /
//!   `fromJson` / `toObject`, and [`codes`] (the stable machine codes, derived
//!   from the core `Error::code()`).
//! - **Strings** — [`render`] and [`Catalog`].
//!
//! Deliberately omitted (documented in the README): **Paths** (XDG filesystem
//! paths have no meaning in a browser — this crate does NOT fake a filesystem)
//! and **Logging** (structured `tracing` setup is a native/server concern; a
//! browser uses the console). The core's paths/logging code is dead-code-
//! eliminated from the final `.wasm`.

use std::collections::HashMap;

use serde::Serialize;
use wasm_bindgen::prelude::*;

use ::spelsafe as spelsafe_core;

// ── Errors ───────────────────────────────────────────────────────────

/// The FFI-safe error envelope: a typed value carrying a stable machine `code`,
/// a human `message`, and a `recoverable` flag — the identical shape Rust and
/// Python emit. Branch on `code` (compared to the [`codes`] constants), never
/// on `message`.
#[wasm_bindgen]
pub struct WireError {
    inner: spelsafe_core::WireError,
}

#[wasm_bindgen]
impl WireError {
    /// Construct an envelope explicitly.
    #[wasm_bindgen(constructor)]
    pub fn new(code: String, message: String, recoverable: bool) -> WireError {
        WireError {
            inner: spelsafe_core::WireError::new(code, message, recoverable),
        }
    }

    /// Stable machine code (e.g. `"NOT_FOUND"`).
    #[wasm_bindgen(getter)]
    pub fn code(&self) -> String {
        self.inner.code.clone()
    }

    /// Human-readable detail — for logs/display, never matched on.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.inner.message.clone()
    }

    /// Whether the caller may reasonably retry.
    #[wasm_bindgen(getter)]
    pub fn recoverable(&self) -> bool {
        self.inner.recoverable
    }

    /// Serialize to the compact JSON envelope Rust and Python emit:
    /// `{"code":...,"message":...,"recoverable":...}`.
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> Result<String, JsError> {
        serde_json::to_string(&self.inner)
            .map_err(|e| JsError::new(&format!("SERIALIZATION: WireError serialize failed: {e}")))
    }

    /// Parse a JSON envelope produced by Rust, Python, or TS. Throws on
    /// malformed input.
    #[wasm_bindgen(js_name = fromJson)]
    pub fn from_json(data: &str) -> Result<WireError, JsError> {
        serde_json::from_str::<spelsafe_core::WireError>(data)
            .map(|inner| WireError { inner })
            .map_err(|e| JsError::new(&format!("SERIALIZATION: WireError parse failed: {e}")))
    }

    /// The envelope as a plain JS object `{ code, message, recoverable }`.
    #[wasm_bindgen(js_name = toObject)]
    pub fn to_object(&self) -> Result<JsValue, JsError> {
        serde_wasm_bindgen::to_value(&self.inner).map_err(|e| JsError::new(&e.to_string()))
    }
}

/// The stable machine codes as a frozen-shape JS object
/// `{ IO, NOT_FOUND, INVALID_INPUT, PERMISSION, CONFIG, SERIALIZATION, NETWORK }`.
/// Values are derived at call time from the core `Error::code()`, so they can
/// never drift from the Rust source.
#[wasm_bindgen]
pub fn codes() -> Result<JsValue, JsError> {
    let map: HashMap<&'static str, String> = stable_codes().into_iter().collect();
    // Serialize the map as a plain JS object (not a JS `Map`).
    let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
    map.serialize(&serializer)
        .map_err(|e| JsError::new(&e.to_string()))
}

// ── Strings ──────────────────────────────────────────────────────────

/// Render `template`, substituting each `{name}` placeholder from `args` (a
/// `Record<string, string>`). A missing argument stays visible (`"Hi {name}"`),
/// never silently dropped; `{{` / `}}` are literal braces. Identical to the Rust
/// and Python `render`. Throws if `args` is not an object of string→string.
#[wasm_bindgen]
pub fn render(template: &str, args: JsValue) -> Result<String, JsError> {
    let map = args_to_map(args)?;
    let pairs: Vec<(&str, &str)> = map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    Ok(spelsafe_core::strings::render(template, &pairs))
}

/// A named message catalog — the i18n seam. Backed by a `Record<string, string>`
/// of `{ key: template }`; `get` renders a key's template with args, and a
/// missing key yields the visible `"[missing:<key>]"` marker (identical to Rust).
#[wasm_bindgen]
pub struct Catalog {
    entries: HashMap<String, String>,
}

impl spelsafe_core::strings::Catalog for Catalog {
    fn template(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }
}

#[wasm_bindgen]
impl Catalog {
    /// Build a catalog from a `Record<string, string>` of `{ key: template }`
    /// (empty if omitted). Throws if the argument is not string→string.
    #[wasm_bindgen(constructor)]
    pub fn new(entries: JsValue) -> Result<Catalog, JsError> {
        Ok(Catalog {
            entries: args_to_map(entries)?,
        })
    }

    /// Render `key`'s template with `args`. Missing key → `"[missing:<key>]"`.
    /// Delegates to the core `Catalog` trait so the semantics are shared.
    pub fn get(&self, key: &str, args: JsValue) -> Result<String, JsError> {
        let map = args_to_map(args)?;
        let pairs: Vec<(&str, &str)> = map.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        Ok(<Self as spelsafe_core::strings::Catalog>::get(
            self, key, &pairs,
        ))
    }

    /// The raw template for `key`, or `undefined` if the catalog has no such key.
    pub fn template(&self, key: &str) -> Option<String> {
        self.entries.get(key).cloned()
    }

    /// Insert or replace a `key`'s template.
    pub fn set(&mut self, key: String, template: String) {
        self.entries.insert(key, template);
    }

    /// Number of templates in the catalog.
    #[wasm_bindgen(getter)]
    pub fn size(&self) -> usize {
        self.entries.len()
    }

    /// Whether the catalog defines `key`.
    pub fn has(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }
}

// ── helpers ──────────────────────────────────────────────────────────

/// Deserialize a JS `Record<string, string>` (or `null`/`undefined` → empty)
/// into a Rust map. Throws a typed `INVALID_INPUT` error on a non-conforming
/// value rather than silently coercing it.
fn args_to_map(args: JsValue) -> Result<HashMap<String, String>, JsError> {
    if args.is_undefined() || args.is_null() {
        return Ok(HashMap::new());
    }
    serde_wasm_bindgen::from_value(args).map_err(|e| {
        JsError::new(&format!(
            "INVALID_INPUT: expected an object of string to string: {e}"
        ))
    })
}

/// The stable machine code for a representative construction of each built-in
/// [`spelsafe::error::Error`] variant — derived from `Error::code()`, never
/// re-typed, so the JS constants can never drift from the Rust source.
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
