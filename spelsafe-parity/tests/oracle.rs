// SPDX-License-Identifier: Apache-2.0
//! Drift guard: the committed `parity/fixtures.json` must equal what the live
//! core crate produces right now. If this fails, the fixtures are stale — run
//! `cargo run -p spelsafe-parity` to regenerate — and the Python/TS parity suites
//! would otherwise be asserting against outdated Rust output.

use spelsafe_parity::{Fixtures, generate};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../parity/fixtures.json");

#[test]
fn committed_fixtures_match_live_core_output() {
    let raw = std::fs::read_to_string(FIXTURES).expect("read parity/fixtures.json");
    let committed: Fixtures =
        serde_json::from_str(&raw).expect("parse parity/fixtures.json as Fixtures");
    let live = generate().expect("generate live fixtures from core");
    assert_eq!(
        committed, live,
        "parity/fixtures.json is stale — run `cargo run -p spelsafe-parity` to regenerate"
    );
}

#[test]
fn every_expected_value_is_actually_produced_by_core() {
    // Independent of the committed file: prove `generate()` really routes each
    // case through the core crate (so the fixtures are Rust's own output, not a
    // transcription). Re-derive a representative value per section from core.
    let live = generate().expect("generate");

    // codes: the NOT_FOUND slot equals the core Error::code().
    let not_found = spelsafe::Error::NotFound {
        what: String::new(),
    };
    assert_eq!(
        live.codes.get("NOT_FOUND").map(String::as_str),
        Some(not_found.code())
    );

    // render: the "loud missing arg" case really stays loud.
    let loud = live
        .render
        .iter()
        .find(|c| c.template == "Hi {name}")
        .expect("loud case present");
    assert_eq!(loud.expected, spelsafe::strings::render("Hi {name}", &[]));

    // wire_errors: the foreign code round-trips through a real WireError.
    let foreign = live
        .wire_errors
        .iter()
        .find(|c| c.code == "RATE_LIMIT")
        .expect("foreign-code case present");
    let rebuilt: spelsafe::WireError =
        serde_json::from_str(&foreign.json).expect("re-parse the fixture JSON");
    assert_eq!(rebuilt.code, "RATE_LIMIT");

    // redact: every case but the clean ones really removes something, so a
    // binding that returns its input cannot pass.
    for case in &live.redact {
        let clean = case.note.contains("unchanged") || case.note.contains("byte-exact");
        assert_eq!(case.input == case.expected, clean, "{}", case.note);
        assert!(!case.expected.contains("hunter2"), "{}", case.note);
    }
}
