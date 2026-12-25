// SPDX-License-Identifier: Apache-2.0
//! Public-API integration tests exercising all four concerns.

use std::path::Path;

use spelsafe::env::HostEnv;
use spelsafe::error::{Error, WireError};
use spelsafe::paths::AppPaths;
use spelsafe::strings::{Catalog, StaticCatalog, render};

#[test]
fn paths_are_app_scoped() {
    let env = HostEnv::builder()
        .var("HOME", "/home/u")
        .build()
        .expect("snapshot");
    let p = AppPaths::new("spelsafe-demo", &env);
    assert_eq!(p.app_name(), "spelsafe-demo");
    for dir in [
        p.config_dir().expect("config"),
        p.data_dir().expect("data"),
        p.cache_dir().expect("cache"),
        p.state_dir().expect("state"),
        p.runtime_dir().expect("runtime"),
    ] {
        assert!(
            dir.ends_with("spelsafe-demo"),
            "{dir:?} should be scoped to the app"
        );
    }
    assert!(p.log_dir().expect("log").ends_with("logs"));
}

#[test]
fn ensure_creates_the_directory() {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join("spelsafe_ensure/nested/deep");
    let made = AppPaths::ensure(&base).expect("create dir");
    assert!(made.is_dir());
    // idempotent
    assert!(AppPaths::ensure(&base).is_ok());
}

#[test]
fn error_codes_are_stable_and_recoverability_is_sane() {
    assert_eq!(Error::NotFound { what: "x".into() }.code(), "NOT_FOUND");
    assert_eq!(Error::Permission { what: "x".into() }.code(), "PERMISSION");
    assert!(!Error::NotFound { what: "x".into() }.recoverable());
    assert!(Error::Network { what: "dns".into() }.recoverable());
    assert!(
        Error::External {
            code: "RATE_LIMIT".into(),
            message: "slow down".into(),
            recoverable: true,
        }
        .recoverable()
    );
    // external code passes through
    assert_eq!(
        Error::External {
            code: "RATE_LIMIT".into(),
            message: String::new(),
            recoverable: true,
        }
        .code(),
        "RATE_LIMIT"
    );
}

#[test]
fn wire_error_round_trips_as_json() {
    let e = Error::InvalidInput {
        what: "bad phone".into(),
    };
    let wire = WireError::from(&e);
    assert_eq!(wire.code, "INVALID_INPUT");
    assert!(!wire.recoverable);
    let json = serde_json::to_string(&wire).expect("serialize");
    let back: WireError = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(wire, back);
    // matched by code, never by message
    assert!(json.contains("\"code\":\"INVALID_INPUT\""));
}

#[test]
fn io_error_maps_through() {
    let io = std::io::Error::new(std::io::ErrorKind::TimedOut, "boom");
    let e: Error = io.into();
    assert_eq!(e.code(), "IO");
    assert!(e.recoverable(), "timeouts are retryable");
}

#[test]
fn named_interpolation_substitutes_and_stays_loud() {
    assert_eq!(
        render("Alarm set for {time}", &[("time", "7:00 AM")]),
        "Alarm set for 7:00 AM"
    );
    // missing arg stays visible
    assert_eq!(render("Hi {name}", &[]), "Hi {name}");
    // whitespace in the placeholder is tolerated
    assert_eq!(render("v{ ver }", &[("ver", "1")]), "v1");
    // literal braces
    assert_eq!(render("{{x}} {y}", &[("y", "z")]), "{x} z");
    // unbalanced brace is preserved, not dropped
    assert_eq!(render("a{b", &[]), "a{b");
}

#[test]
fn static_catalog_is_the_i18n_seam() {
    static EN: &[(&str, &str)] = &[("greeting", "Hello, {who}!"), ("bye", "Goodbye")];
    let cat = StaticCatalog(EN);
    assert_eq!(cat.get("greeting", &[("who", "world")]), "Hello, world!");
    assert_eq!(cat.get("bye", &[]), "Goodbye");
    assert_eq!(cat.get("missing", &[]), "[missing:missing]");
}

#[test]
fn logging_init_never_panics_and_second_call_errors() {
    // The first global init in this process succeeds; subsequent calls are
    // refused with an error rather than a panic.
    let env = HostEnv::builder().build().expect("empty snapshot");
    let _ = spelsafe::log::init(&env);
    assert!(spelsafe::log::init(&env).is_err());
    assert!(spelsafe::log::init_with("info,myapp=debug", true).is_err());
    // an invalid filter (bad level) is rejected as InvalidInput — the filter is
    // parsed before any global install is attempted.
    assert_eq!(
        spelsafe::log::init_with("foo=notalevel", false)
            .unwrap_err()
            .code(),
        "INVALID_INPUT"
    );
}
