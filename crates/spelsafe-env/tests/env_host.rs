// SPDX-License-Identifier: Apache-2.0

//! Public-API invariants for [`spelsafe_env::HostEnv`].

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

use spelsafe_env::{BaseDir, HOME_UNRESOLVED, HostEnv};
use spelsafe_error::WireError;

fn snap(pairs: &[(&str, &str)]) -> HostEnv {
    let mut builder = HostEnv::builder();
    for (name, value) in pairs {
        builder = builder.var(*name, *value);
    }
    builder.build().expect("valid snapshot")
}

fn assert_unresolved(err: &spelsafe_error::Error, inner: &str) {
    assert_eq!(err.code(), HOME_UNRESOLVED);
    assert!(!err.recoverable());
    assert_eq!(
        err.to_string(),
        format!("external error [{HOME_UNRESOLVED}]: {inner}")
    );
}

#[test]
fn env_home_refused_when_unset() {
    let err = snap(&[]).home().expect_err("HOME unset");
    assert_unresolved(&err, "HOME unset; set an absolute HOME");
}

#[test]
fn env_home_refused_when_empty() {
    let err = snap(&[("HOME", "")]).home().expect_err("HOME empty");
    assert_unresolved(&err, "HOME empty; set an absolute HOME");
}

#[test]
fn env_home_refused_when_relative() {
    let err = snap(&[("HOME", "rel-home")])
        .home()
        .expect_err("HOME relative");
    assert_unresolved(&err, "HOME not absolute; set an absolute HOME");
}

#[test]
fn env_xdg_absolute_wins_over_home() {
    let env = snap(&[
        ("HOME", "/home/u"),
        ("XDG_CONFIG_HOME", "/cfg"),
        ("XDG_DATA_HOME", "/data"),
        ("XDG_CACHE_HOME", "/cache"),
        ("XDG_STATE_HOME", "/state"),
        ("XDG_RUNTIME_DIR", "/run"),
    ]);
    assert_eq!(env.config_home().expect("config"), PathBuf::from("/cfg"));
    assert_eq!(env.data_home().expect("data"), PathBuf::from("/data"));
    assert_eq!(env.cache_home().expect("cache"), PathBuf::from("/cache"));
    assert_eq!(env.state_home().expect("state"), PathBuf::from("/state"));
    assert_eq!(env.runtime_dir().expect("runtime"), PathBuf::from("/run"));
}

#[test]
fn env_xdg_relative_ignored() {
    let env = snap(&[("HOME", "/home/u"), ("XDG_CONFIG_HOME", "rel-config")]);
    assert_eq!(
        env.config_home().expect("fallback"),
        PathBuf::from("/home/u/.config")
    );
}

#[test]
fn env_xdg_absolute_without_home_accepted() {
    let env = snap(&[("XDG_CONFIG_HOME", "/cfg")]);
    assert_eq!(env.config_home().expect("xdg only"), PathBuf::from("/cfg"));
    env.home().expect_err("HOME still required for home()");
}

#[test]
fn env_base_dir_defaults_under_home() {
    let env = snap(&[("HOME", "/home/u")]);
    let cases = [
        (
            env.config_home().expect("config"),
            PathBuf::from("/home/u/.config"),
        ),
        (
            env.data_home().expect("data"),
            PathBuf::from("/home/u/.local/share"),
        ),
        (
            env.cache_home().expect("cache"),
            PathBuf::from("/home/u/.cache"),
        ),
        (
            env.state_home().expect("state"),
            PathBuf::from("/home/u/.local/state"),
        ),
    ];
    for (got, want) in cases {
        assert_eq!(got, want);
    }
}

#[test]
fn env_runtime_dir_has_no_home_default() {
    let err = snap(&[("HOME", "/home/u")])
        .runtime_dir()
        .expect_err("no runtime default");
    assert_unresolved(
        &err,
        "XDG_RUNTIME_DIR unset; set an absolute XDG_RUNTIME_DIR",
    );
}

#[test]
fn env_error_code_is_stable_and_unrecoverable() {
    let err = snap(&[]).home().expect_err("unset");
    assert_eq!(err.code(), HOME_UNRESOLVED);
    assert!(!err.recoverable());
    let wire = WireError::from(&err);
    assert_eq!(wire.code, HOME_UNRESOLVED);
    assert!(!wire.recoverable);
    assert!(wire.message.contains("HOME unset"));
}

#[test]
fn env_error_names_variables_and_remedy_not_values() {
    let err = snap(&[("HOME", "rel-s3cr3t")])
        .config_home()
        .expect_err("relative HOME");
    assert_unresolved(
        &err,
        "XDG_CONFIG_HOME unset; HOME not absolute; set an absolute XDG_CONFIG_HOME or HOME",
    );
    assert!(
        !err.to_string().contains("rel-s3cr3t"),
        "error echoed a value: {err}"
    );
}

#[test]
fn env_resolve_first_first_resolvable_wins() {
    let both = snap(&[("XDG_STATE_HOME", "/state"), ("XDG_DATA_HOME", "/data")]);
    assert_eq!(
        both.resolve_first(&[BaseDir::State, BaseDir::Data])
            .expect("state"),
        PathBuf::from("/state")
    );

    let second = snap(&[("XDG_CACHE_HOME", "/cache")]);
    assert_eq!(
        second
            .resolve_first(&[BaseDir::Runtime, BaseDir::Cache])
            .expect("cache"),
        PathBuf::from("/cache")
    );

    let via_home = snap(&[("HOME", "/home/u"), ("XDG_DATA_HOME", "/data")]);
    assert_eq!(
        via_home
            .resolve_first(&[BaseDir::State, BaseDir::Data])
            .expect("state via HOME"),
        PathBuf::from("/home/u/.local/state")
    );
}

#[test]
fn env_resolve_first_empty_order_is_invalid_input() {
    let err = snap(&[]).resolve_first(&[]).expect_err("empty order");
    assert_eq!(err.code(), "INVALID_INPUT");
}

#[test]
fn env_resolve_first_all_fail_lists_each_xdg_then_home_once() {
    let err = snap(&[])
        .resolve_first(&[BaseDir::State, BaseDir::Data])
        .expect_err("all fail");
    assert_unresolved(
        &err,
        "XDG_STATE_HOME unset; XDG_DATA_HOME unset; HOME unset; \
         set an absolute XDG_STATE_HOME, XDG_DATA_HOME or HOME",
    );
}

#[test]
fn env_builder_starts_empty() {
    let env = HostEnv::builder().build().expect("empty builder");
    assert!(env.var_os("HOME").is_none());
    assert!(env.var_os("PATH").is_none());
    assert_eq!(format!("{env:?}"), "HostEnv { names: [] }");
}

#[test]
fn env_builder_refuses_bad_names_and_nul_values() {
    let empty = HostEnv::builder()
        .var("", "x")
        .build()
        .expect_err("empty name");
    assert_eq!(empty.code(), "INVALID_INPUT");

    let eq = HostEnv::builder()
        .var("FOO=BAR", "x")
        .build()
        .expect_err("equals in name");
    assert_eq!(eq.code(), "INVALID_INPUT");

    let nul_name = HostEnv::builder()
        .var("FOO\0BAR", "x")
        .build()
        .expect_err("NUL in name");
    assert_eq!(nul_name.code(), "INVALID_INPUT");

    let nul_value = HostEnv::builder()
        .var("FOO", "x\0y")
        .build()
        .expect_err("NUL in value");
    assert_eq!(nul_value.code(), "INVALID_INPUT");
}

#[cfg(target_os = "linux")]
#[test]
fn env_capture_matches_proc_environ() {
    use std::collections::BTreeMap;
    use std::os::unix::ffi::OsStringExt as _;

    let captured = HostEnv::capture();
    let bytes = std::fs::read("/proc/self/environ").expect("read environ");
    let mut expected: BTreeMap<OsString, OsString> = BTreeMap::new();
    for entry in bytes.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(eq) = entry.iter().position(|b| *b == b'=') else {
            continue;
        };
        let name = OsString::from_vec(entry[..eq].to_vec());
        let value = OsString::from_vec(entry[eq + 1..].to_vec());
        expected.entry(name).or_insert(value);
    }
    for (name, value) in &expected {
        assert_eq!(
            captured.var_os(name),
            Some(value.as_os_str()),
            "capture missed {name:?}"
        );
    }
    let dbg = format!("{captured:?}");
    for name in expected.keys() {
        if let Some(text) = name.to_str() {
            assert!(dbg.contains(text), "Debug names omitted {text:?}: {dbg}");
        }
    }
}

#[test]
fn env_debug_prints_names_not_values() {
    let env = snap(&[("HOME", "/secret/home"), ("TOKEN", "s3cret-value")]);
    let dbg = format!("{env:?}");
    assert!(dbg.contains("HOME"), "{dbg}");
    assert!(dbg.contains("TOKEN"), "{dbg}");
    assert!(!dbg.contains("/secret/home"), "Debug leaked HOME: {dbg}");
    assert!(!dbg.contains("s3cret-value"), "Debug leaked TOKEN: {dbg}");
    let builder_dbg = format!(
        "{:?}",
        HostEnv::builder()
            .var("HOME", "/secret/home")
            .var("TOKEN", "s3cret-value")
    );
    assert!(
        !builder_dbg.contains("/secret/home") && !builder_dbg.contains("s3cret-value"),
        "builder Debug leaked a value: {builder_dbg}"
    );
}

#[cfg(unix)]
#[test]
fn env_values_round_trip_byte_exact() {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    let home = OsString::from_vec(b"/tmp/h\xff ".to_vec());
    let env = HostEnv::builder()
        .var("HOME", home.clone())
        .build()
        .expect("snapshot");
    assert_eq!(
        env.home().expect("home").as_os_str().as_bytes(),
        home.as_bytes()
    );

    let out = env
        .command("/bin/sh")
        .expect("absolute sh")
        .arg("-c")
        .arg("printf %s \"$HOME\"")
        .output()
        .expect("spawn sh");
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"/tmp/h\xff ");
}

#[test]
fn env_path_dirs_keep_only_absolute_in_order() {
    let env = snap(&[("PATH", ":rel:/a::/b")]);
    assert_eq!(
        env.path_dirs(),
        vec![PathBuf::from("/a"), PathBuf::from("/b")]
    );
}

#[cfg(unix)]
#[test]
fn env_find_program_requires_exec_bit() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().expect("temp dir");
    let noexec = tmp.path().join("bin1");
    let yesexec = tmp.path().join("bin2");
    fs::create_dir(&noexec).expect("mkdir noexec");
    fs::create_dir(&yesexec).expect("mkdir yesexec");
    let shadowed = noexec.join("tool");
    let real = yesexec.join("tool");
    fs::write(&shadowed, b"#!/bin/sh\n").expect("write shadowed");
    fs::write(&real, b"#!/bin/sh\n").expect("write real");
    fs::set_permissions(&shadowed, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).expect("chmod 755");

    let env = HostEnv::builder()
        .var(
            "PATH",
            format!("{}:{}", noexec.display(), yesexec.display()),
        )
        .build()
        .expect("snapshot");
    assert_eq!(env.find_program("tool"), Some(real));
}

#[cfg(unix)]
#[test]
fn env_find_program_first_match_wins() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().expect("temp dir");
    let first = tmp.path().join("first");
    let second = tmp.path().join("second");
    fs::create_dir(&first).expect("mkdir first");
    fs::create_dir(&second).expect("mkdir second");
    let a = first.join("tool");
    let b = second.join("tool");
    fs::write(&a, b"#!/bin/sh\n").expect("write first");
    fs::write(&b, b"#!/bin/sh\n").expect("write second");
    fs::set_permissions(&a, fs::Permissions::from_mode(0o755)).expect("chmod first");
    fs::set_permissions(&b, fs::Permissions::from_mode(0o755)).expect("chmod second");

    let env = HostEnv::builder()
        .var("PATH", format!("{}:{}", first.display(), second.display()))
        .build()
        .expect("snapshot");
    assert_eq!(env.find_program("tool"), Some(a));
}

#[test]
fn env_find_program_refuses_slash_and_empty_names() {
    let env = snap(&[("PATH", "/bin:/usr/bin")]);
    assert_eq!(env.find_program(""), None);
    assert_eq!(env.find_program("a/b"), None);
    assert_eq!(env.find_program("/bin/sh"), None);
}

#[test]
fn env_command_child_sees_exactly_snapshot() {
    assert!(
        HostEnv::capture().var_os("HOME").is_some(),
        "process HOME must be set so this test cannot pass vacuously"
    );
    let env = HostEnv::builder()
        .var("PATH", "/bin:/usr/bin")
        .build()
        .expect("snapshot");
    let out = env
        .command("sh")
        .expect("sh on PATH")
        .arg("-c")
        .arg("printf %s \"${HOME-unset}\"")
        .output()
        .expect("spawn sh");
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"unset");
}

#[test]
fn env_command_without_path_is_not_found() {
    let env = HostEnv::builder().build().expect("empty");
    let err = env.command("sh").expect_err("bare name needs PATH");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(
        err.to_string().contains("sh"),
        "NotFound must name the program: {err}"
    );
    let empty = env.command("").expect_err("empty program");
    assert_eq!(empty.kind(), io::ErrorKind::NotFound);
}

#[test]
fn env_command_absolute_program_needs_no_path() {
    let env = HostEnv::builder().build().expect("empty");
    let out = env
        .command("/bin/sh")
        .expect("absolute sh")
        .arg("-c")
        .arg("printf ok")
        .output()
        .expect("spawn sh");
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"ok");
}

#[cfg(target_os = "linux")]
#[test]
fn env_command_preserves_arg0() {
    let env = snap(&[("PATH", "/bin:/usr/bin")]);
    let out = env
        .command("sh")
        .expect("sh on PATH")
        .arg("-c")
        .arg("cat /proc/$$/cmdline")
        .output()
        .expect("spawn sh");
    assert!(
        out.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.starts_with(b"sh\0"),
        "argv0 was not preserved: {:?}",
        out.stdout
    );
}

#[test]
fn env_parallel_snapshots_isolated() {
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for i in 0..8 {
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let home = format!("/home/u{i}");
            let env = HostEnv::builder()
                .var("HOME", &home)
                .build()
                .expect("snapshot");
            barrier.wait();
            assert_eq!(env.home().expect("home").as_os_str(), OsStr::new(&home));
        }));
    }
    for handle in handles {
        handle.join().expect("thread");
    }
}

#[test]
fn an_app_name_is_exactly_one_path_component() {
    for name in ["app", "my.app", "..app", "app name"] {
        assert!(spelsafe_env::check_app_name(name).is_ok(), "{name:?}");
    }
    for name in ["", ".", "..", "/", "/app", "app/", "app/.", "./app", "a/b"] {
        let refused = spelsafe_env::check_app_name(name).expect_err(name);
        assert_eq!(refused.code(), "INVALID_INPUT", "{name:?}");
    }
}

#[test]
fn env_host_env_is_send_sync_clone() {
    fn assert_bounds<T: Send + Sync + Clone>() {}
    assert_bounds::<HostEnv>();
    assert_bounds::<spelsafe_env::HostEnvBuilder>();
}
