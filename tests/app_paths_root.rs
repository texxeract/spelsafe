// SPDX-License-Identifier: Apache-2.0

//! Root-based resolution and per-app environment overrides of
//! [`spelsafe::paths::AppPaths`]: the precedence order, the refusal of unusable
//! overrides, and the LegacyApp `cache_root()` acceptance proof.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use spelsafe::env::{HOME_UNRESOLVED, HostEnv};
use spelsafe::paths::{AppDir, AppPaths};

fn snap(pairs: &[(&str, &str)]) -> HostEnv {
    let mut builder = HostEnv::builder();
    for (name, value) in pairs {
        builder = builder.var(*name, *value);
    }
    builder.build().expect("valid snapshot")
}

fn rooted(app: &str, env: &HostEnv, root: &str) -> AppPaths {
    AppPaths::with_root(app, env, root).expect("absolute root")
}

#[test]
fn root_every_accessor_resolves_beneath_the_root() {
    // XDG values are present and must be ignored once a root is in effect.
    let env = snap(&[
        ("HOME", "/home/u"),
        ("XDG_CONFIG_HOME", "/xdg/cfg"),
        ("XDG_DATA_HOME", "/xdg/data"),
        ("XDG_CACHE_HOME", "/xdg/cache"),
        ("XDG_STATE_HOME", "/xdg/state"),
        ("XDG_RUNTIME_DIR", "/xdg/run"),
    ]);
    let p = rooted("demo", &env, "/srv/demo");
    for (label, got, want) in [
        ("config", p.config_dir(), "/srv/demo/config"),
        ("data", p.data_dir(), "/srv/demo/data"),
        ("cache", p.cache_dir(), "/srv/demo/cache"),
        ("state", p.state_dir(), "/srv/demo/state"),
        ("runtime", p.runtime_dir(), "/srv/demo/run"),
        ("log", p.log_dir(), "/srv/demo/state/logs"),
    ] {
        assert_eq!(got.expect(label), PathBuf::from(want), "{label}");
    }
    assert_eq!(
        p.root_dir().expect("root"),
        Some(PathBuf::from("/srv/demo"))
    );
}

#[test]
fn root_needs_no_home_or_xdg() {
    // A rooted resolver never consults HOME/XDG, so an empty snapshot works.
    let p = rooted("demo", &snap(&[]), "/srv/demo");
    assert_eq!(p.cache_dir().expect("cache"), Path::new("/srv/demo/cache"));
    assert_eq!(
        p.runtime_dir().expect("runtime"),
        Path::new("/srv/demo/run")
    );
}

#[test]
fn root_constructor_refuses_relative_and_empty_roots() {
    let env = snap(&[("HOME", "/home/u")]);
    for bad in ["", ".", "rel/dir", "~/.demo"] {
        let err = AppPaths::with_root("demo", &env, bad).expect_err(bad);
        assert_eq!(err.code(), "INVALID_INPUT", "{bad:?}");
    }
}

#[test]
fn subdir_renames_one_directory_and_leaves_the_rest() {
    let p = rooted("demo", &snap(&[]), "/srv/demo")
        .with_subdir(AppDir::Data, "projects/live")
        .expect("subdir");
    assert_eq!(
        p.data_dir().expect("data"),
        Path::new("/srv/demo/projects/live")
    );
    assert_eq!(p.cache_dir().expect("cache"), Path::new("/srv/demo/cache"));
}

#[test]
fn subdir_empty_or_dot_places_the_directory_at_the_root_byte_exact() {
    for rel in ["", ".", "./"] {
        let p = rooted("demo", &snap(&[]), "/srv/demo")
            .with_subdir(AppDir::Config, rel)
            .expect("subdir");
        let got = p.config_dir().expect("config");
        // `join("")` would add a trailing separator; the root must stay as given.
        assert_eq!(got.as_os_str(), "/srv/demo", "{rel:?}");
    }
}

#[test]
fn subdir_refuses_escapes() {
    for bad in ["..", "a/../b", "/abs", "../up"] {
        let err = rooted("demo", &snap(&[]), "/srv/demo")
            .with_subdir(AppDir::Cache, bad)
            .expect_err(bad);
        assert_eq!(err.code(), "INVALID_INPUT", "{bad:?}");
    }
}

#[test]
fn prefix_maps_uppercase_and_non_alphanumerics_to_underscore() {
    let env = snap(&[]);
    for (app, prefix) in [
        ("legacyapp", "LEGACYAPP"),
        ("LegacyApp", "LEGACYAPP"),
        ("my-app", "MY_APP"),
        ("my.app v2", "MY_APP_V2"),
        ("a_b", "A_B"),
        ("a-b", "A_B"),
        ("app9", "APP9"),
        // One underscore per character, not per byte.
        ("caf\u{e9}", "CAF_"),
    ] {
        assert_eq!(AppPaths::new(app, &env).env_prefix(), prefix, "{app:?}");
    }
    let p = AppPaths::new("my-app", &env);
    assert_eq!(p.home_var(), "MY_APP_HOME");
    assert_eq!(p.log_dir_var(), "MY_APP_LOG_DIR");
    for (dir, var) in [
        (AppDir::Config, "MY_APP_CONFIG"),
        (AppDir::Data, "MY_APP_DATA"),
        (AppDir::Cache, "MY_APP_CACHE"),
        (AppDir::State, "MY_APP_STATE"),
        (AppDir::Runtime, "MY_APP_RUNTIME"),
    ] {
        assert_eq!(p.dir_var(dir), var);
    }
}

#[test]
fn prefix_drives_the_variables_that_are_actually_read() {
    let env = snap(&[("MY_APP_CACHE", "/pinned"), ("HOME", "/home/u")]);
    let p = AppPaths::new("my-app", &env);
    assert_eq!(p.cache_dir().expect("cache"), Path::new("/pinned"));
}

#[test]
fn precedence_per_dir_then_home_var_then_root_then_xdg() {
    let base = [
        ("HOME", "/home/u"),
        ("XDG_CACHE_HOME", "/xdg/cache"),
        ("DEMO_HOME", "/env/home"),
        ("DEMO_CACHE", "/env/cache"),
    ];

    // 1. The per-directory variable beats everything.
    let p = rooted("demo", &snap(&base), "/code/root");
    assert_eq!(p.cache_dir().expect("1"), Path::new("/env/cache"));

    // 2. Without it, `<APP>_HOME` beats the code root.
    let no_dir: Vec<_> = base
        .iter()
        .copied()
        .filter(|(k, _)| *k != "DEMO_CACHE")
        .collect();
    let p = rooted("demo", &snap(&no_dir), "/code/root");
    assert_eq!(p.cache_dir().expect("2"), Path::new("/env/home/cache"));

    // 3. Without `<APP>_HOME`, the code root beats XDG.
    let no_home: Vec<_> = no_dir
        .iter()
        .copied()
        .filter(|(k, _)| *k != "DEMO_HOME")
        .collect();
    let p = rooted("demo", &snap(&no_home), "/code/root");
    assert_eq!(p.cache_dir().expect("3"), Path::new("/code/root/cache"));

    // 4. Without any root, XDG.
    let p = AppPaths::new("demo", &snap(&no_home));
    assert_eq!(p.cache_dir().expect("4"), Path::new("/xdg/cache/demo"));
}

#[test]
fn precedence_holds_in_xdg_mode_too() {
    let env = snap(&[("HOME", "/home/u"), ("DEMO_HOME", "/env/home")]);
    let p = AppPaths::new("demo", &env);
    assert_eq!(p.data_dir().expect("data"), Path::new("/env/home/data"));
    assert_eq!(
        p.root_dir().expect("root"),
        Some(PathBuf::from("/env/home"))
    );
}

#[test]
fn xdg_mode_without_overrides_has_no_root() {
    let p = AppPaths::new("demo", &snap(&[("HOME", "/home/u")]));
    assert_eq!(p.root_dir().expect("root"), None);
    assert_eq!(
        p.cache_dir().expect("cache"),
        Path::new("/home/u/.cache/demo")
    );
}

#[test]
fn per_dir_override_is_used_verbatim() {
    // No app name appended, no subdirectory, no normalisation.
    let env = snap(&[
        ("DEMO_STATE", "/pinned/state/"),
        ("DEMO_RUNTIME", "/pinned/run"),
    ]);
    let p = rooted("demo", &env, "/code/root");
    assert_eq!(p.state_dir().expect("state").as_os_str(), "/pinned/state/");
    assert_eq!(p.runtime_dir().expect("runtime"), Path::new("/pinned/run"));
}

#[test]
fn log_dir_follows_state_unless_its_own_variable_pins_it() {
    let env = snap(&[("DEMO_STATE", "/pinned/state")]);
    let p = rooted("demo", &env, "/code/root");
    assert_eq!(p.log_dir().expect("log"), Path::new("/pinned/state/logs"));

    let env = snap(&[
        ("DEMO_STATE", "/pinned/state"),
        ("DEMO_LOG_DIR", "/var/log/demo"),
    ]);
    let p = rooted("demo", &env, "/code/root");
    assert_eq!(p.log_dir().expect("log"), Path::new("/var/log/demo"));

    // `DEMO_LOG` carries a filter by convention and is never read as a path.
    let env = snap(&[("DEMO_LOG", "debug")]);
    let p = rooted("demo", &env, "/code/root");
    assert_eq!(
        p.log_dir().expect("log"),
        Path::new("/code/root/state/logs")
    );
}

#[test]
fn runtime_beneath_a_root_does_not_fall_back_to_xdg() {
    let env = snap(&[("XDG_RUNTIME_DIR", "/xdg/run"), ("HOME", "/home/u")]);
    let p = rooted("demo", &env, "/code/root");
    assert_eq!(
        p.runtime_dir().expect("runtime"),
        Path::new("/code/root/run")
    );
}

#[test]
fn unusable_overrides_are_refused_not_skipped() {
    // A valid XDG base and a valid code root are both available, so a
    // fall-through implementation would succeed and hide the bad override.
    let valid = [("HOME", "/home/u"), ("XDG_CACHE_HOME", "/xdg/cache")];
    for (var, value, reason) in [
        ("DEMO_CACHE", "", "empty"),
        ("DEMO_CACHE", "relative/dir", "not absolute"),
        ("DEMO_CACHE", ".", "not absolute"),
        ("DEMO_HOME", "", "empty"),
        ("DEMO_HOME", "relative/dir", "not absolute"),
    ] {
        let mut pairs = valid.to_vec();
        pairs.push((var, value));
        let env = snap(&pairs);
        for p in [
            AppPaths::new("demo", &env),
            rooted("demo", &env, "/code/root"),
        ] {
            let err = p.cache_dir().expect_err(var);
            assert_eq!(err.code(), HOME_UNRESOLVED, "{var}={value:?}");
            assert_eq!(
                err.to_string(),
                format!("external error [HOME_UNRESOLVED]: {var} {reason}; set an absolute {var}"),
            );
            assert!(
                !err.to_string().contains("relative/dir"),
                "value leaked: {err}"
            );
        }
    }
}

#[test]
fn unusable_log_and_state_overrides_are_refused() {
    for var in [
        "DEMO_LOG_DIR",
        "DEMO_STATE",
        "DEMO_CONFIG",
        "DEMO_DATA",
        "DEMO_RUNTIME",
    ] {
        let env = snap(&[("HOME", "/home/u"), (var, "rel")]);
        let p = AppPaths::new("demo", &env);
        let hit = match var {
            "DEMO_LOG_DIR" => p.log_dir(),
            "DEMO_STATE" => p.state_dir(),
            "DEMO_CONFIG" => p.config_dir(),
            "DEMO_DATA" => p.data_dir(),
            _ => p.runtime_dir(),
        };
        let err = hit.expect_err(var);
        assert_eq!(err.code(), HOME_UNRESOLVED, "{var}");
        assert!(err.to_string().contains(var), "{err}");
    }
}

#[test]
fn bad_override_is_scoped_to_the_accessors_that_consult_it() {
    // A bad `DEMO_HOME` does not break an accessor a valid `DEMO_CACHE` answers.
    let env = snap(&[("DEMO_HOME", "rel"), ("DEMO_CACHE", "/pinned/cache")]);
    let p = AppPaths::new("demo", &env);
    assert_eq!(p.cache_dir().expect("cache"), Path::new("/pinned/cache"));
    assert_eq!(p.data_dir().expect_err("data").code(), HOME_UNRESOLVED);
    assert_eq!(p.root_dir().expect_err("root").code(), HOME_UNRESOLVED);

    // A bad `DEMO_CACHE` breaks only the cache directory.
    let env = snap(&[("DEMO_CACHE", "rel")]);
    let p = rooted("demo", &env, "/code/root");
    assert_eq!(p.cache_dir().expect_err("cache").code(), HOME_UNRESOLVED);
    assert_eq!(p.data_dir().expect("data"), Path::new("/code/root/data"));
}

#[test]
fn without_env_overrides_ignores_every_override_variable() {
    let env = snap(&[
        ("HOME", "/home/u"),
        ("DEMO_HOME", "relative"),
        ("DEMO_CACHE", ""),
        ("DEMO_LOG_DIR", "x"),
    ]);
    let p = AppPaths::new("demo", &env).without_env_overrides();
    assert_eq!(
        p.cache_dir().expect("cache"),
        Path::new("/home/u/.cache/demo")
    );
    assert_eq!(
        p.log_dir().expect("log"),
        Path::new("/home/u/.local/state/demo/logs")
    );
    assert_eq!(p.root_dir().expect("root"), None);

    let p = rooted("demo", &env, "/code/root").without_env_overrides();
    assert_eq!(p.cache_dir().expect("cache"), Path::new("/code/root/cache"));
}

#[test]
fn invalid_app_name_is_refused_before_any_override_is_read() {
    let env = snap(&[
        ("HOME", "/home/u"),
        ("___HOME", "/x"),
        ("__HOME", "/x"),
        ("_HOME", "/x"),
    ]);
    for name in ["", "..", "a/b", "/etc"] {
        let p = rooted(name, &env, "/code/root");
        assert_eq!(
            p.root_dir().expect_err(name).code(),
            "INVALID_INPUT",
            "{name:?}"
        );
        assert_eq!(
            p.cache_dir().expect_err(name).code(),
            "INVALID_INPUT",
            "{name:?}"
        );
        assert_eq!(
            p.log_dir().expect_err(name).code(),
            "INVALID_INPUT",
            "{name:?}"
        );
    }
}

// --- LegacyApp acceptance ------------------------------------------------

/// A typical hand-rolled `cache_root()` of an app with a fixed on-disk layout,
/// kept verbatim apart from reading `env` instead of `std::env`:
///
/// ```text
/// /// Cache root: `$LEGACYAPP_CACHE` or `~/.legacyapp/cache`. Never /tmp.
/// pub fn cache_root() -> PathBuf {
///     if let Ok(dir) = std::env::var("LEGACYAPP_CACHE") {
///         return PathBuf::from(dir);
///     }
///     let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
///     Path::new(&home).join(".legacyapp").join("cache")
/// }
/// ```
fn legacyapp_cache_root(env: &HostEnv) -> PathBuf {
    if let Some(dir) = env.var_os("LEGACYAPP_CACHE") {
        return PathBuf::from(dir);
    }
    let home = env
        .var_os("HOME")
        .map_or_else(|| OsString::from("."), OsString::from);
    Path::new(&home).join(".legacyapp").join("cache")
}

/// The same path expressed as spelsafe calls. No `std::env`, no `HOME` join.
fn legacyapp_cache_via_spelsafe(env: &HostEnv) -> spelsafe::Result<PathBuf> {
    AppPaths::with_root("legacyapp", env, env.home()?.join(".legacyapp"))?.cache_dir()
}

#[test]
fn legacyapp_cache_root_is_byte_identical_through_spelsafe() {
    let homes = ["/home/u", "/home/u/", "/root", "/", "/home/u//x"];
    let overrides = [
        None,
        Some("/mnt/fast/cache"),
        Some("/mnt/fast/cache/"),
        Some("/a//b/../c"),
    ];
    let mut cases = 0;
    for home in homes {
        for over in overrides {
            let mut pairs = vec![("HOME", home)];
            if let Some(over) = over {
                pairs.push(("LEGACYAPP_CACHE", over));
            }
            let env = snap(&pairs);
            let want = legacyapp_cache_root(&env);
            let got = legacyapp_cache_via_spelsafe(&env).expect("resolvable");
            assert_eq!(
                got.as_os_str(),
                want.as_os_str(),
                "HOME={home:?} override={over:?}"
            );
            cases += 1;
        }
    }
    assert_eq!(cases, homes.len() * overrides.len());
}

#[cfg(unix)]
#[test]
fn legacyapp_cache_root_is_byte_identical_for_non_utf8_paths() {
    use std::os::unix::ffi::OsStringExt;

    // The LegacyApp original reads `std::env::var`, which treats a non-UTF-8
    // value as unset. The reference above uses `var_os`, so this test pins
    // spelsafe's byte-exact behaviour against the `var_os` reading, not the
    // original's (latent) skip of such a value.
    let home = OsString::from_vec(b"/home/\xff\xfe".to_vec());
    let over = OsString::from_vec(b"/mnt/\xc3\x28".to_vec());
    for pairs in [
        vec![("HOME", home.clone())],
        vec![("HOME", home.clone()), ("LEGACYAPP_CACHE", over.clone())],
    ] {
        let mut builder = HostEnv::builder();
        for (name, value) in pairs {
            builder = builder.var(name, value);
        }
        let env = builder.build().expect("snapshot");
        let got = legacyapp_cache_via_spelsafe(&env).expect("resolvable");
        assert_eq!(got.as_os_str(), legacyapp_cache_root(&env).as_os_str());
    }
}

#[test]
fn legacyapp_cache_root_override_wins_over_every_other_source() {
    let env = snap(&[
        ("HOME", "/home/u"),
        ("XDG_CACHE_HOME", "/xdg/cache"),
        ("LEGACYAPP_HOME", "/opt/legacyapp"),
        ("LEGACYAPP_CACHE", "/mnt/fast/cache"),
    ]);
    assert_eq!(
        legacyapp_cache_via_spelsafe(&env).expect("cache"),
        Path::new("/mnt/fast/cache")
    );
}

#[test]
fn legacyapp_cache_root_never_lands_in_tmp_or_xdg() {
    let env = snap(&[
        ("HOME", "/home/u"),
        ("XDG_CACHE_HOME", "/xdg/cache"),
        ("TMPDIR", "/tmp"),
    ]);
    let got = legacyapp_cache_via_spelsafe(&env).expect("cache");
    assert_eq!(got, Path::new("/home/u/.legacyapp/cache"));
    assert!(!got.starts_with("/tmp") && !got.starts_with("/xdg"));
}

#[test]
fn legacyapp_cache_root_documented_divergences_are_refusals() {
    // Inputs where the hand-rolled function produced a relative path. spelsafe
    // refuses them instead, which is the point of the absolute-path rule.
    for pairs in [
        vec![("HOME", "/home/u"), ("LEGACYAPP_CACHE", "")],
        vec![("HOME", "/home/u"), ("LEGACYAPP_CACHE", "cache")],
        vec![("HOME", "relative")],
        vec![("HOME", "")],
        vec![],
    ] {
        let env = snap(&pairs);
        assert!(!legacyapp_cache_root(&env).is_absolute(), "{pairs:?}");
        let err = legacyapp_cache_via_spelsafe(&env).expect_err("refused");
        assert_eq!(err.code(), HOME_UNRESOLVED, "{pairs:?}");
    }
}
