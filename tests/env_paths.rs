// SPDX-License-Identifier: Apache-2.0

//! [`spelsafe::paths::AppPaths`] resolution against an injected [`spelsafe::env::HostEnv`].

use std::path::PathBuf;

use spelsafe::env::{HOME_UNRESOLVED, HostEnv};
use spelsafe::paths::AppPaths;

fn snap(pairs: &[(&str, &str)]) -> HostEnv {
    let mut builder = HostEnv::builder();
    for (name, value) in pairs {
        builder = builder.var(*name, *value);
    }
    builder.build().expect("valid snapshot")
}

#[test]
fn env_app_paths_refuse_without_home_or_xdg() {
    let env = snap(&[]);
    let p = AppPaths::new("demo", &env);
    for (name, result) in [
        ("config", p.config_dir()),
        ("data", p.data_dir()),
        ("cache", p.cache_dir()),
        ("state", p.state_dir()),
        ("runtime", p.runtime_dir()),
        ("log", p.log_dir()),
    ] {
        let err = result.expect_err(name);
        assert_eq!(err.code(), HOME_UNRESOLVED, "{name}");
        assert!(
            !err.to_string().contains(".config/demo"),
            "{name} leaked a relative fallback: {err}"
        );
    }
}

#[test]
fn env_app_paths_absolute_xdg_wins() {
    let env = snap(&[
        ("HOME", "/home/u"),
        ("XDG_CONFIG_HOME", "/cfg"),
        ("XDG_DATA_HOME", "/data"),
        ("XDG_CACHE_HOME", "/cache"),
        ("XDG_STATE_HOME", "/state"),
        ("XDG_RUNTIME_DIR", "/run"),
    ]);
    let p = AppPaths::new("demo", &env);
    assert_eq!(p.config_dir().expect("config"), PathBuf::from("/cfg/demo"));
    assert_eq!(p.data_dir().expect("data"), PathBuf::from("/data/demo"));
    assert_eq!(p.cache_dir().expect("cache"), PathBuf::from("/cache/demo"));
    assert_eq!(p.state_dir().expect("state"), PathBuf::from("/state/demo"));
    assert_eq!(
        p.runtime_dir().expect("runtime"),
        PathBuf::from("/run/demo")
    );
}

#[test]
fn env_app_paths_relative_xdg_ignored() {
    let env = snap(&[
        ("HOME", "/home/u"),
        ("XDG_CONFIG_HOME", "rel-config"),
        ("XDG_DATA_HOME", "rel-data"),
        ("XDG_CACHE_HOME", "rel-cache"),
        ("XDG_STATE_HOME", "rel-state"),
        ("XDG_RUNTIME_DIR", "rel-run"),
    ]);
    let p = AppPaths::new("demo", &env);
    assert_eq!(
        p.config_dir().expect("config"),
        PathBuf::from("/home/u/.config/demo")
    );
    assert_eq!(
        p.data_dir().expect("data"),
        PathBuf::from("/home/u/.local/share/demo")
    );
    assert_eq!(
        p.cache_dir().expect("cache"),
        PathBuf::from("/home/u/.cache/demo")
    );
    assert_eq!(
        p.state_dir().expect("state"),
        PathBuf::from("/home/u/.local/state/demo")
    );
    // Relative runtime is ignored; AppPaths falls back to cache.
    assert_eq!(
        p.runtime_dir().expect("runtime"),
        PathBuf::from("/home/u/.cache/demo")
    );
}

#[test]
fn env_app_paths_scoped_and_absolute() {
    let env = snap(&[("HOME", "/home/u")]);
    let p = AppPaths::new("spelsafe-demo", &env);
    for dir in [
        p.config_dir().expect("config"),
        p.data_dir().expect("data"),
        p.cache_dir().expect("cache"),
        p.state_dir().expect("state"),
        p.runtime_dir().expect("runtime"),
    ] {
        assert!(dir.is_absolute(), "{dir:?} must be absolute");
        assert!(
            dir.ends_with("spelsafe-demo"),
            "{dir:?} should be scoped to the app"
        );
    }
}

#[test]
fn env_app_paths_runtime_falls_back_to_cache() {
    let env = snap(&[("HOME", "/home/u"), ("XDG_CACHE_HOME", "/cache")]);
    let p = AppPaths::new("demo", &env);
    assert_eq!(
        p.runtime_dir().expect("runtime"),
        p.cache_dir().expect("cache")
    );
    assert_eq!(
        p.runtime_dir().expect("runtime"),
        PathBuf::from("/cache/demo")
    );
}

#[test]
fn env_app_paths_log_dir_under_state() {
    let env = snap(&[("HOME", "/home/u")]);
    let p = AppPaths::new("demo", &env);
    assert_eq!(
        p.log_dir().expect("log"),
        p.state_dir().expect("state").join("logs")
    );
}

#[test]
fn env_app_paths_refuse_non_component_app() {
    // Absolute HOME and XDG_RUNTIME_DIR so every directory would resolve; a
    // mutant that drops the app-name check from any accessor fails here.
    let env = snap(&[("HOME", "/home/u"), ("XDG_RUNTIME_DIR", "/run")]);
    for name in ["", "..", "a/b", "/etc"] {
        let p = AppPaths::new(name, &env);
        for (label, result) in [
            ("config_dir", p.config_dir()),
            ("data_dir", p.data_dir()),
            ("cache_dir", p.cache_dir()),
            ("state_dir", p.state_dir()),
            ("runtime_dir", p.runtime_dir()),
            ("log_dir", p.log_dir()),
        ] {
            let err = result.expect_err(name);
            assert_eq!(err.code(), "INVALID_INPUT", "{name:?} {label}");
        }
    }
}

#[test]
fn env_app_paths_runtime_refusal_names_runtime_and_cache() {
    let env = snap(&[]);
    let err = AppPaths::new("demo", &env)
        .runtime_dir()
        .expect_err("neither runtime nor cache");
    assert_eq!(err.code(), HOME_UNRESOLVED);
    assert_eq!(
        err.to_string(),
        "external error [HOME_UNRESOLVED]: XDG_RUNTIME_DIR unset; XDG_CACHE_HOME unset; \
         HOME unset; set an absolute XDG_RUNTIME_DIR, XDG_CACHE_HOME or HOME"
    );
}
