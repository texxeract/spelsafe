// SPDX-License-Identifier: Apache-2.0

//! [`spelsafe_env::HostEnv::override_dir`]: a caller-named directory variable is
//! absent, usable, or refused, and a refusal is never silently skipped.

use std::path::PathBuf;

use spelsafe_env::{HOME_UNRESOLVED, HostEnv};

fn snap(pairs: &[(&str, &str)]) -> HostEnv {
    let mut builder = HostEnv::builder();
    for (name, value) in pairs {
        builder = builder.var(*name, *value);
    }
    builder.build().expect("valid snapshot")
}

#[test]
fn override_dir_unset_is_none() {
    let env = snap(&[("HOME", "/home/u")]);
    assert_eq!(env.override_dir("APP_CACHE").expect("unset"), None);
}

#[test]
fn override_dir_absolute_is_used_byte_exact() {
    let env = snap(&[("APP_CACHE", "/mnt/c//d/")]);
    let got = env
        .override_dir("APP_CACHE")
        .expect("absolute")
        .expect("set");
    assert_eq!(got.as_os_str(), "/mnt/c//d/");
    assert_eq!(got, PathBuf::from("/mnt/c//d/"));
}

#[test]
fn override_dir_empty_and_relative_are_refused_with_the_home_code() {
    for (value, reason) in [
        ("", "empty"),
        ("rel", "not absolute"),
        ("./x", "not absolute"),
    ] {
        let env = snap(&[("APP_CACHE", value)]);
        let err = env.override_dir("APP_CACHE").expect_err(value);
        assert_eq!(err.code(), HOME_UNRESOLVED, "{value:?}");
        assert!(!err.recoverable());
        assert_eq!(
            err.to_string(),
            format!(
                "external error [HOME_UNRESOLVED]: APP_CACHE {reason}; set an absolute APP_CACHE"
            ),
        );
    }
}

#[test]
fn override_dir_error_matches_the_home_refusal_shape() {
    let home = snap(&[("HOME", "rel")]).home().expect_err("home");
    let over = snap(&[("APP_HOME", "rel")])
        .override_dir("APP_HOME")
        .expect_err("override");
    assert_eq!(home.code(), over.code());
    assert_eq!(
        home.to_string(),
        "external error [HOME_UNRESOLVED]: HOME not absolute; set an absolute HOME"
    );
    assert_eq!(
        over.to_string(),
        "external error [HOME_UNRESOLVED]: APP_HOME not absolute; set an absolute APP_HOME"
    );
}

#[test]
fn override_dir_is_exact_name_match() {
    let env = snap(&[("APP_CACHE", "/a")]);
    assert_eq!(env.override_dir("app_cache").expect("case"), None);
    assert_eq!(env.override_dir("APP_CACH").expect("prefix"), None);
}
