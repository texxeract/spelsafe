// SPDX-License-Identifier: Apache-2.0
//! The canonical cross-language parity fixtures for spelsafe.
//!
//! [`generate`] builds the fixture set by calling the core `spelsafe` crate — so
//! every `expected` value and every `json` envelope in `parity/fixtures.json` is
//! literally what Rust produces. The Python (`spelsafe-py`) and TS/JS (`spelsafe-wasm`)
//! parity suites load that same file and assert they produce identical outputs,
//! which is the Rust≡Python≡TS matrix. The [`tests`](../tests/oracle.rs) drift
//! guard asserts the committed file still equals live core output.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use ::spelsafe as spelsafe_core;

/// The full fixture set. `BTreeMap` everywhere keeps the emitted JSON
/// deterministic (sorted keys) so regeneration produces a stable diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fixtures {
    /// The stable machine codes, derived from the core `Error::code()`.
    pub codes: BTreeMap<String, String>,
    /// `render(template, args)` cases and their Rust-computed output.
    pub render: Vec<RenderCase>,
    /// `WireError` envelopes and their Rust-computed JSON string.
    pub wire_errors: Vec<WireCase>,
    /// A single catalog and the Rust-computed result of each lookup.
    pub catalog: CatalogFixture,
    /// `redact_secrets(input)` cases and their Rust-computed output.
    pub redact: Vec<RedactCase>,
}

/// One `redact_secrets` case: the text plus what Rust left of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactCase {
    /// The text passed to `redact_secrets`.
    pub input: String,
    /// The scrubbed result Rust produced.
    pub expected: String,
    /// A human note on which property this case pins.
    pub note: String,
}

/// One `render` case: inputs plus the string Rust produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderCase {
    /// The template passed to `render`.
    pub template: String,
    /// The named arguments.
    pub args: BTreeMap<String, String>,
    /// The rendered result Rust produced.
    pub expected: String,
    /// A human note on which property this case pins.
    pub note: String,
}

/// One `WireError` case: inputs plus the JSON envelope Rust serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireCase {
    /// The stable machine code.
    pub code: String,
    /// The human message.
    pub message: String,
    /// Whether the caller may retry.
    pub recoverable: bool,
    /// The compact JSON envelope Rust's serde produces.
    pub json: String,
}

/// A catalog fixture: the entries plus the result of each lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogFixture {
    /// The `{key: template}` entries the catalog is built from.
    pub entries: BTreeMap<String, String>,
    /// The lookup cases and their Rust-computed results.
    pub cases: Vec<CatalogCase>,
}

/// One catalog lookup case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCase {
    /// The key looked up.
    pub key: String,
    /// The render arguments.
    pub args: BTreeMap<String, String>,
    /// The result Rust produced (including the `[missing:<key>]` marker).
    pub expected: String,
}

/// Build the fixture set from the core crate. Fallible only because serializing
/// a `WireError` returns a `Result`; in practice it never fails for this type.
///
/// # Errors
/// Propagates a [`serde_json::Error`] if a `WireError` cannot be serialized.
pub fn generate() -> Result<Fixtures, serde_json::Error> {
    Ok(Fixtures {
        codes: stable_codes(),
        render: render_cases(),
        wire_errors: wire_cases()?,
        catalog: catalog_fixture(),
        redact: redact_cases(),
    })
}

/// The seven stable codes, each derived from a representative core `Error`.
fn stable_codes() -> BTreeMap<String, String> {
    use spelsafe_core::Error;
    let io = Error::Io(std::io::Error::from(std::io::ErrorKind::TimedOut));
    [
        ("IO".to_owned(), io.code().to_owned()),
        (
            "NOT_FOUND".to_owned(),
            Error::NotFound {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
        (
            "INVALID_INPUT".to_owned(),
            Error::InvalidInput {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
        (
            "PERMISSION".to_owned(),
            Error::Permission {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
        (
            "CONFIG".to_owned(),
            Error::Config {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
        (
            "SERIALIZATION".to_owned(),
            Error::Serialization(String::new()).code().to_owned(),
        ),
        (
            "NETWORK".to_owned(),
            Error::Network {
                what: String::new(),
            }
            .code()
            .to_owned(),
        ),
    ]
    .into_iter()
    .collect()
}

/// The canonical `render` inputs (with the adversarial vectors) → Rust output.
fn render_cases() -> Vec<RenderCase> {
    // Constructor closure so each case's Rust output is computed by the core
    // `render` right here — no complex intermediate slice type.
    let case = |template: &str, args: &[(&str, &str)], note: &str| RenderCase {
        template: template.to_owned(),
        args: to_map(args),
        expected: spelsafe_core::strings::render(template, args),
        note: note.to_owned(),
    };
    vec![
        case(
            "Alarm set for {time}",
            &[("time", "7:00 AM")],
            "substitutes a named placeholder",
        ),
        case("Hi {name}", &[], "missing arg stays loud, never dropped"),
        case(
            "v{ ver }",
            &[("ver", "1")],
            "whitespace in the placeholder is tolerated",
        ),
        case("{{x}} {y}", &[("y", "z")], "{{ and }} are literal braces"),
        case("a{b", &[], "an unbalanced brace is preserved"),
        case(
            "café {drink}",
            &[("drink", "☕")],
            "non-ASCII template + arg render byte-exactly",
        ),
        case(
            "{greet}, {who}",
            &[("greet", "こんにちは"), ("who", "世界")],
            "multi-byte multi-arg render",
        ),
    ]
}

/// The canonical `redact_secrets` inputs, one per way a secret can be written
/// down → Rust output.
fn redact_cases() -> Vec<RedactCase> {
    let case = |input: &str, note: &str| RedactCase {
        input: input.to_owned(),
        expected: spelsafe_core::redact::redact_secrets(input).into_owned(),
        note: note.to_owned(),
    };
    vec![
        case("nothing secret here", "clean text is unchanged"),
        case(
            "https://h.example/cb?code=c0de&page=2&token=t0ken",
            "every secret pair of a query goes, the others stay",
        ),
        case(
            "https://h.example/#/route?code=c0de",
            "the query of a hash route is a query",
        ),
        case(
            "https://h.example/r?next=https%3A%2F%2Fi.example%2F%3Ftoken%3Dt0ken",
            "a URL inside a query value is followed",
        ),
        case(
            "https://o'brien:hunter2@h.example/",
            "userinfo may hold an apostrophe",
        ),
        case("SECRET_KEY=hunter2", "a secret word need not end the key"),
        case(
            "password='it''s a secret' user=bob",
            "a quoted value runs to its own closing quote",
        ),
        case(
            r#"{"password":12345678,"port":8080}"#,
            "a number under a secret key is a secret",
        ),
        case(
            r#"{"body":"{\"password\":\"hunter2\"}"}"#,
            "JSON inside a JSON string is still JSON",
        ),
        case(
            "Cookie: sid=hunter2; theme=dark",
            "a cookie header goes whole",
        ),
        case(
            "['mysql', '--password', 'hunter2', '-h', 'db']",
            "an argument list printed as a list",
        ),
        case("mysql --password -x9", "a value may start with a dash"),
        case(
            "pass\u{ad}word\u{1f512} café",
            "non-ASCII text is byte-exact",
        ),
    ]
}

/// The canonical `WireError` inputs (including a foreign/unknown code) → JSON.
fn wire_cases() -> Result<Vec<WireCase>, serde_json::Error> {
    let inputs: &[(&str, &str, bool)] = &[
        ("NOT_FOUND", "not found: wallet", false),
        ("INVALID_INPUT", "invalid input: bad phone", false),
        ("NETWORK", "network error: dns", true),
        ("PERMISSION", "permission denied: vault", false),
        // a foreign code (e.g. from an External error) must round-trip unchanged.
        ("RATE_LIMIT", "slow down", true),
    ];
    inputs
        .iter()
        .map(|(code, message, recoverable)| {
            let wire = spelsafe_core::WireError::new(*code, *message, *recoverable);
            Ok(WireCase {
                code: (*code).to_owned(),
                message: (*message).to_owned(),
                recoverable: *recoverable,
                json: serde_json::to_string(&wire)?,
            })
        })
        .collect()
}

/// The canonical catalog and its lookup cases → Rust output.
fn catalog_fixture() -> CatalogFixture {
    use spelsafe_core::strings::Catalog as _;
    let catalog = spelsafe_core::strings::StaticCatalog(EN_CATALOG);
    // Constructor closure so each lookup runs through the real core `Catalog`.
    let case = |key: &str, args: &[(&str, &str)]| CatalogCase {
        key: key.to_owned(),
        args: to_map(args),
        expected: catalog.get(key, args),
    };
    CatalogFixture {
        entries: to_map(EN_CATALOG),
        cases: vec![
            case("greeting", &[("who", "world")]),
            case("bye", &[]),
            case("missing", &[]),
        ],
    }
}

/// The static backing for the catalog fixture — a `&'static` mirror of
/// `catalog_fixture`'s `entries`, so lookups run through the real core
/// `StaticCatalog`/`Catalog` machinery rather than a re-implementation.
static EN_CATALOG: &[(&str, &str)] = &[("greeting", "Hello, {who}!"), ("bye", "Goodbye")];

/// Collect `(key, value)` string pairs into a sorted map.
fn to_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}
