// SPDX-License-Identifier: Apache-2.0

//! Behaviour this crate promises, exercised through the public API only.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use spelsafe_archive::{Archive, Error};
use spelsafe_write::{Mode, WriteOptions};

fn mode_of(path: &Path) -> u32 {
    #[allow(clippy::expect_used)]
    let meta = fs::metadata(path).expect("stat the file under test");
    meta.permissions().mode() & 0o7777
}

#[allow(clippy::expect_used)]
fn archive_in(dir: &Path) -> Archive {
    Archive::new(dir.join("archive")).expect("open an archive under a temp dir")
}

#[test]
#[allow(clippy::expect_used)]
fn replace_retains_the_prior_content_and_publishes_the_new() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path());
    let target = tmp.path().join("generated.css");
    fs::write(&target, b"the hand-authored original").expect("seed the target");

    let record = archive
        .replace(&target, b"regenerated", WriteOptions::new(Mode::DATA))
        .expect("replace succeeds")
        .expect("an existing file yields a record");

    assert_eq!(fs::read(&target).expect("read target"), b"regenerated");
    assert_eq!(record.size, "the hand-authored original".len() as u64);

    let restored = archive.restore(&target, &record.hash).expect("restore");
    assert_eq!(restored.hash, record.hash);
    assert_eq!(
        fs::read(&target).expect("read target"),
        b"the hand-authored original"
    );
}

#[test]
#[allow(clippy::expect_used)]
fn restoring_archives_the_current_content_first() {
    // Otherwise restore is itself an unrecorded destructive act — a second way
    // to lose data, inside the tool built to prevent losing data.
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path());
    let target = tmp.path().join("f.txt");

    fs::write(&target, b"v1").expect("seed");
    let v1 = archive
        .replace(&target, b"v2", WriteOptions::new(Mode::DATA))
        .expect("replace")
        .expect("record");

    archive.restore(&target, &v1.hash).expect("restore to v1");

    let hashes: Vec<String> = archive
        .versions(&target)
        .expect("versions")
        .into_iter()
        .map(|r| r.hash)
        .collect();
    assert_eq!(hashes.len(), 2, "v2 must be archived by the restore itself");
    assert_ne!(hashes[0], hashes[1]);
}

#[test]
#[allow(clippy::expect_used)]
fn a_missing_file_is_not_an_error() {
    // There is nothing to lose, which is not a failure — otherwise first-run
    // generation would need a special case at every call site.
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path());
    let target = tmp.path().join("does-not-exist");

    assert!(archive.snapshot(&target).expect("snapshot").is_none());
    let record = archive
        .replace(&target, b"first", WriteOptions::new(Mode::DATA))
        .expect("replace a nonexistent target");
    assert!(record.is_none());
    assert_eq!(fs::read(&target).expect("read"), b"first");
}

#[test]
#[allow(clippy::expect_used)]
fn secret_content_is_refused_until_opted_in() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path());
    let secret = tmp.path().join("vault.kdbx");
    WriteOptions::new(Mode::SECRET)
        .write(&secret, b"encrypted database")
        .expect("seed a secret-mode file");

    let err = archive
        .snapshot(&secret)
        .expect_err("owner-only content must not be retained silently");
    match err {
        Error::SecretNotOptedIn { mode, .. } => assert_eq!(mode, 0o600),
        other => panic!("wrong error: {other:?}"),
    }
}

#[test]
#[allow(clippy::expect_used)]
fn opting_in_archives_secrets_without_widening_them() {
    // The opt-in is the whole point: backing up an encrypted database before
    // overwriting it is a legitimate primary use. What it must NOT do is
    // launder a 0o600 file into a world-readable blob.
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path()).with_secrets();
    let secret = tmp.path().join("vault.kdbx");
    WriteOptions::new(Mode::SECRET)
        .write(&secret, b"encrypted database")
        .expect("seed");

    let record = archive
        .snapshot(&secret)
        .expect("snapshot")
        .expect("record");
    assert_eq!(record.mode, 0o600);

    let blob = find_blob(archive.root(), &record.hash);
    assert_eq!(
        mode_of(&blob),
        0o600,
        "a secret-mode source must not land as a world-readable blob"
    );
}

#[test]
#[allow(clippy::expect_used)]
fn the_archive_root_and_index_are_owner_only() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path());
    let target = tmp.path().join("f.txt");
    fs::write(&target, b"x").expect("seed");
    let _ = archive.snapshot(&target).expect("snapshot");

    assert_eq!(mode_of(archive.root()), 0o700);
    assert_eq!(mode_of(&archive.root().join("index.jsonl")), 0o600);
}

#[test]
#[allow(clippy::expect_used)]
fn restore_puts_the_recorded_mode_back() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path()).with_secrets();
    let target = tmp.path().join("key.pem");
    WriteOptions::new(Mode::SECRET)
        .write(&target, b"private")
        .expect("seed");

    let record = archive
        .replace(&target, b"replaced", WriteOptions::new(Mode::DATA))
        .expect("replace")
        .expect("record");
    assert_eq!(mode_of(&target), 0o644, "the replacement widened it");

    archive.restore(&target, &record.hash).expect("restore");
    assert_eq!(
        mode_of(&target),
        0o600,
        "restoring a secret must not leave it world-readable"
    );
}

#[test]
#[allow(clippy::expect_used)]
fn identical_content_dedupes_but_still_records_history() {
    // Regenerating an unchanged file should cost an index line, not a copy —
    // otherwise routine regeneration grows the archive without bound and the
    // archive gets turned off.
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path());
    let target = tmp.path().join("f.txt");
    fs::write(&target, b"same").expect("seed");

    let a = archive.snapshot(&target).expect("first").expect("record");
    let b = archive.snapshot(&target).expect("second").expect("record");

    assert_eq!(a.hash, b.hash);
    assert_eq!(archive.versions(&target).expect("versions").len(), 2);
    assert_eq!(count_blobs(archive.root()), 1, "content stored once");
}

#[test]
#[allow(clippy::expect_used)]
fn history_is_keyed_on_absolute_path() {
    // A per-user archive serves many checkouts and worktrees. If two of them
    // hold the same relative path, their histories must not merge.
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path());
    let one = tmp.path().join("wt1");
    let two = tmp.path().join("wt2");
    fs::create_dir_all(&one).expect("mkdir");
    fs::create_dir_all(&two).expect("mkdir");
    fs::write(one.join("tokens.css"), b"from worktree one").expect("seed");
    fs::write(two.join("tokens.css"), b"from worktree two").expect("seed");

    let _ = archive.snapshot(one.join("tokens.css")).expect("snapshot");
    let _ = archive.snapshot(two.join("tokens.css")).expect("snapshot");

    assert_eq!(
        archive.versions(one.join("tokens.css")).expect("v").len(),
        1
    );
    assert_eq!(
        archive.versions(two.join("tokens.css")).expect("v").len(),
        1
    );
}

#[test]
#[allow(clippy::expect_used)]
fn an_unknown_version_is_refused_rather_than_guessed() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let archive = archive_in(tmp.path());
    let target = tmp.path().join("f.txt");
    fs::write(&target, b"x").expect("seed");
    let _ = archive.snapshot(&target).expect("snapshot");

    match archive.restore(&target, "0".repeat(64).as_str()) {
        Err(Error::NoSuchVersion { .. }) => {}
        other => panic!("expected NoSuchVersion, got {other:?}"),
    }
    assert_eq!(fs::read(&target).expect("read"), b"x", "target untouched");
}

#[allow(clippy::expect_used)]
fn find_blob(root: &Path, hash: &str) -> std::path::PathBuf {
    let (prefix, rest) = hash.split_at(2);
    let path = root.join("blobs").join(prefix).join(rest);
    assert!(path.is_file(), "blob {hash} missing at {}", path.display());
    path
}

#[allow(clippy::expect_used)]
fn count_blobs(root: &Path) -> usize {
    let mut n = 0;
    let blobs = root.join("blobs");
    for prefix in fs::read_dir(&blobs).expect("read blobs dir") {
        let prefix = prefix.expect("dir entry");
        if prefix.path().is_dir() {
            n += fs::read_dir(prefix.path())
                .expect("read fanout dir")
                .count();
        }
    }
    n
}

#[test]
fn env_archive_root_under_state_home() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let state = tmp.path().join("state");
    let data = tmp.path().join("data");
    let env = spelsafe_env::HostEnv::builder()
        .var("XDG_STATE_HOME", state.as_os_str())
        .var("XDG_DATA_HOME", data.as_os_str())
        .build()
        .expect("snapshot");
    let archive = Archive::for_app("demo", &env).expect("for_app");
    assert_eq!(archive.root(), state.join("demo").join("archive"));
    assert!(archive.root().is_dir());
    assert!(!data.join("demo").exists());
}

#[test]
fn an_app_name_cannot_lead_out_of_the_state_directory() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let state = tmp.path().join("state");
    let elsewhere = tmp.path().join("elsewhere");
    let env = spelsafe_env::HostEnv::builder()
        .var("XDG_STATE_HOME", state.as_os_str())
        .build()
        .expect("snapshot");
    let absolute = elsewhere.to_str().expect("utf-8");
    for name in ["../elsewhere", absolute, "", ".", "..", "a/b"] {
        match Archive::for_app(name, &env) {
            Err(Error::Env(inner)) => assert_eq!(inner.code(), "INVALID_INPUT", "{name:?}"),
            other => panic!("{name:?} gave {other:?}"),
        }
    }
    assert!(!state.exists() && !elsewhere.exists(), "nothing is created");
}

#[test]
fn env_archive_refuses_without_home_and_creates_nothing() {
    let env = spelsafe_env::HostEnv::builder().build().expect("empty");
    let err =
        Archive::for_app("spelsafe-archive-env-probe", &env).expect_err("stripped env must refuse");
    match err {
        Error::Env(inner) => {
            assert_eq!(inner.code(), spelsafe_env::HOME_UNRESOLVED);
            assert!(!inner.recoverable());
            assert_eq!(
                inner.to_string(),
                "external error [HOME_UNRESOLVED]: XDG_STATE_HOME unset; XDG_DATA_HOME unset; \
                 HOME unset; set an absolute XDG_STATE_HOME, XDG_DATA_HOME or HOME"
            );
        }
        other => panic!("expected Error::Env, got {other:?}"),
    }
    assert!(
        !std::path::Path::new("spelsafe-archive-env-probe").exists(),
        "for_app must resolve the root before creating anything"
    );
}
