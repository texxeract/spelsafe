// SPDX-License-Identifier: Apache-2.0

//! Attacks on what the archive trusts: the source's permission bits and owner,
//! the path it is asked to read, and its own files on disk.

#![allow(clippy::expect_used)]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use spelsafe_archive::{Archive, Error, Record};
use spelsafe_write::{Mode, WriteOptions};

/// The value `chown` reads as "leave unchanged", so no file can have it.
const IMPOSSIBLE_ID: u32 = u32::MAX;

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("stat").mode() & 0o7777
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn seed(path: &Path, data: &[u8], mode: u32) {
    fs::write(path, data).expect("seed");
    chmod(path, mode);
}

fn utf8(path: &Path) -> &str {
    path.to_str().expect("temp paths are UTF-8")
}

struct Bench {
    dir: tempfile::TempDir,
    archive: Archive,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let archive = Archive::new(dir.path().join("archive"))
            .expect("open")
            .with_secrets();
        Self { dir, archive }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn blob(&self, hash: &str) -> PathBuf {
        self.archive
            .root()
            .join("blobs")
            .join(&hash[..2])
            .join(&hash[2..])
    }

    /// Snapshot `target`, then overwrite it with something harmless.
    fn archive_then_replace(&self, target: &Path) -> Record {
        self.archive
            .replace(target, b"replacement", WriteOptions::new(Mode::DATA))
            .expect("replace")
            .expect("record")
    }

    /// Rewrite the index through `edit`, one JSON record at a time.
    fn edit_index(&self, edit: impl Fn(&mut serde_json::Value)) {
        let index = self.archive.root().join("index.jsonl");
        let text = fs::read_to_string(&index).expect("read index");
        let mut out = String::new();
        for line in text.lines() {
            let mut record = serde_json::from_str(line).expect("json");
            edit(&mut record);
            out.push_str(&record.to_string());
            out.push('\n');
        }
        fs::write(&index, out).expect("write index");
    }
}

// --- permission bits taken from the source -------------------------------

#[test]
fn restore_never_publishes_setuid_setgid_or_sticky() {
    for special in [0o4755, 0o2755, 0o1755, 0o7755] {
        let bench = Bench::new();
        let target = bench.path("helper");
        seed(&target, b"payload", special);
        let record = bench.archive_then_replace(&target);
        bench
            .archive
            .restore(&target, &record.hash)
            .expect("restore");
        assert_eq!(mode_of(&target), 0o755, "source mode {special:04o}");
    }
}

#[test]
fn a_blob_is_owner_only_whatever_the_source_mode_was() {
    for mode in [0o4755, 0o666, 0o644, 0o400] {
        let bench = Bench::new();
        let target = bench.path("f");
        seed(&target, b"content", mode);
        let record = bench.archive.snapshot(&target).expect("ok").expect("some");
        assert_eq!(mode_of(&bench.blob(&record.hash)), 0o600, "{mode:04o}");
    }
}

#[test]
fn a_blob_left_readable_is_tightened_when_its_content_is_archived_again() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"content", 0o600);
    let record = bench.archive.snapshot(&target).expect("ok").expect("some");
    let blob = bench.blob(&record.hash);
    chmod(&blob, 0o644);
    let _ = bench.archive.snapshot(&target).expect("ok");
    assert_eq!(mode_of(&blob), 0o600);
}

#[test]
fn an_ordinary_mode_is_restored_exactly_for_the_same_owner() {
    for mode in [0o600, 0o640, 0o664, 0o750, 0o666, 0o604] {
        let bench = Bench::new();
        let target = bench.path("f");
        seed(&target, b"content", mode);
        let before = fs::metadata(&target).expect("stat");
        let record = bench.archive_then_replace(&target);
        bench
            .archive
            .restore(&target, &record.hash)
            .expect("restore");
        let after = fs::metadata(&target).expect("stat");
        assert_eq!(mode_of(&target), mode);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
    }
}

#[test]
fn a_file_whose_owner_cannot_be_restored_loses_group_access_and_shared_write() {
    for (recorded, restored) in [
        (0o640, 0o600),
        (0o664, 0o644),
        (0o666, 0o644),
        (0o777, 0o755),
        (0o604, 0o600),
        (0o4755, 0o755),
    ] {
        let bench = Bench::new();
        let target = bench.path("f");
        seed(&target, b"content", recorded);
        let record = bench.archive_then_replace(&target);
        bench.edit_index(|r| {
            r["owner"] = serde_json::json!({"uid": IMPOSSIBLE_ID, "gid": IMPOSSIBLE_ID});
        });
        bench
            .archive
            .restore(&target, &record.hash)
            .expect("restore");
        assert_eq!(mode_of(&target), restored, "recorded {recorded:04o}");
    }
}

#[test]
fn a_record_without_an_owner_is_restored_as_if_the_owner_were_lost() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"content", 0o660);
    let record = bench.archive_then_replace(&target);
    bench.edit_index(|r| {
        r.as_object_mut().expect("object").remove("owner");
    });
    bench
        .archive
        .restore(&target, &record.hash)
        .expect("restore");
    assert_eq!(mode_of(&target), 0o600);
}

// --- POSIX ACLs ----------------------------------------------------------

#[cfg(target_os = "linux")]
mod acl {
    use super::*;

    const ACCESS: &str = "system.posix_acl_access";
    const DEFAULT: &str = "system.posix_acl_default";

    /// `user::rw- user:12345:rw- group::--- mask::rw- other::---`.
    fn granting_a_stranger() -> Vec<u8> {
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (0x01u16, 6u16, u32::MAX),
            (0x02, 6, 12_345),
            (0x04, 0, u32::MAX),
            (0x10, 6, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        acl
    }

    fn set(path: &Path, name: &str) {
        rustix::fs::setxattr(
            path,
            name,
            &granting_a_stranger(),
            rustix::fs::XattrFlags::empty(),
        )
        .expect("the test filesystem must support POSIX ACLs");
    }

    fn has_acl(path: &Path) -> bool {
        rustix::fs::getxattr(path, ACCESS, &mut [0u8; 256][..]).is_ok()
    }

    #[test]
    fn the_mask_of_an_acl_is_not_restored_as_group_permission() {
        let bench = Bench::new();
        let target = bench.path("f");
        seed(&target, b"content", 0o600);
        set(&target, ACCESS);
        assert_eq!(mode_of(&target), 0o660, "the mask shows as group bits");
        let record = bench.archive_then_replace(&target);
        bench
            .archive
            .restore(&target, &record.hash)
            .expect("restore");
        assert_eq!(mode_of(&target), 0o600);
        assert!(!has_acl(&target));
    }

    #[test]
    fn a_restored_file_does_not_inherit_the_directorys_default_acl() {
        let bench = Bench::new();
        let dir = bench.path("shared");
        fs::create_dir(&dir).expect("mkdir");
        let target = dir.join("f");
        seed(&target, b"content", 0o640);
        let record = bench.archive_then_replace(&target);
        set(&dir, DEFAULT);
        bench
            .archive
            .restore(&target, &record.hash)
            .expect("restore");
        assert!(!has_acl(&target), "a stranger can read the restored file");
        assert_eq!(mode_of(&target), 0o640);
    }
}

// --- the path being archived ---------------------------------------------

#[test]
fn a_symlink_is_not_archived_as_the_file_it_points_to() {
    let bench = Bench::new();
    let secret = bench.path("id_ed25519");
    seed(&secret, b"private key", 0o600);
    let link = bench.path("x");
    symlink(&secret, &link).expect("symlink");

    let err = bench.archive.snapshot(&link).expect_err("must refuse");
    assert!(err.to_string().contains("not a regular file"), "{err}");
    bench
        .archive
        .replace(&link, b"new", WriteOptions::new(Mode::DATA))
        .expect_err("replace would drop the link unrecorded");
    let kind = fs::symlink_metadata(&link).expect("lstat").file_type();
    assert!(kind.is_symlink());
    assert!(bench.archive.versions(&link).expect("versions").is_empty());
}

#[test]
fn a_dangling_symlink_is_refused_rather_than_called_missing() {
    let bench = Bench::new();
    let link = bench.path("x");
    symlink(bench.path("nowhere"), &link).expect("symlink");
    assert!(bench.archive.snapshot(&link).is_err());
}

#[test]
fn a_fifo_is_refused_without_blocking() {
    let bench = Bench::new();
    let fifo = bench.path("pipe");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success());
    let (tx, rx) = mpsc::channel();
    let archive = bench.archive.clone();
    std::thread::spawn(move || tx.send(archive.snapshot(&fifo).is_err()));
    let refused = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("snapshot blocked on a FIFO");
    assert!(refused);
}

#[test]
fn a_directory_is_refused() {
    let bench = Bench::new();
    let err = bench
        .archive
        .snapshot(bench.dir.path())
        .expect_err("a directory has no content to archive");
    assert!(err.to_string().contains("not a regular file"), "{err}");
}

/// Content and mode must come from one file even while the name is being moved
/// between a secret and a public decoy.
#[test]
fn content_and_mode_are_read_from_one_file() {
    let bench = Bench::new();
    let target = bench.path("x");
    seed(&target, b"decoy", 0o644);
    let stop = Arc::new(AtomicBool::new(false));
    let flipper = {
        let (stop, target, dir) = (stop.clone(), target.clone(), bench.dir.path().to_owned());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                for (name, data, mode) in [
                    ("s", &b"the secret"[..], 0o600),
                    ("d", &b"decoy"[..], 0o644),
                ] {
                    let staged = dir.join(name);
                    seed(&staged, data, mode);
                    fs::rename(&staged, &target).expect("flip");
                }
            }
        })
    };
    for _ in 0..1500 {
        let _ = bench.archive.snapshot(&target).expect("snapshot");
    }
    stop.store(true, Ordering::Relaxed);
    flipper.join().expect("join");

    let secret_size = "the secret".len() as u64;
    let mut secrets = 0;
    for record in bench.archive.versions(&target).expect("versions") {
        let want = if record.size == secret_size {
            secrets += 1;
            0o600
        } else {
            0o644
        };
        assert_eq!(record.mode, want, "mode read from a different file");
    }
    assert!(secrets > 0, "the secret was never seen: nothing was tested");
}

// --- the archive's own files ---------------------------------------------

#[test]
fn a_tampered_blob_is_not_restored() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"original", 0o644);
    let record = bench.archive_then_replace(&target);
    fs::write(bench.blob(&record.hash), b"tampered").expect("tamper");

    let err = bench
        .archive
        .restore(&target, &record.hash)
        .expect_err("the content no longer matches its address");
    assert!(err.to_string().contains(&record.hash), "{err}");
    assert_eq!(fs::read(&target).expect("read"), b"replacement");
}

#[test]
fn a_blob_replaced_by_a_symlink_is_not_followed() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"original", 0o644);
    let record = bench.archive_then_replace(&target);
    let blob = bench.blob(&record.hash);
    let elsewhere = bench.path("elsewhere");
    fs::rename(&blob, &elsewhere).expect("move");
    symlink(&elsewhere, &blob).expect("symlink");
    assert!(bench.archive.restore(&target, &record.hash).is_err());
}

#[test]
fn archiving_content_again_repairs_its_damaged_blob() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"original", 0o644);
    let record = bench.archive.snapshot(&target).expect("ok").expect("some");
    fs::write(bench.blob(&record.hash), b"").expect("truncate");

    let record = bench.archive_then_replace(&target);
    bench
        .archive
        .restore(&target, &record.hash)
        .expect("restore");
    assert_eq!(fs::read(&target).expect("read"), b"original");
}

#[test]
fn a_crafted_index_hash_neither_escapes_the_archive_nor_panics() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"original", 0o644);
    seed(&bench.path("outside"), b"outside", 0o644);
    let _ = bench.archive.snapshot(&target).expect("ok");
    for crafted in ["../../../outside", "..", "a\u{20ac}", "", "zz"] {
        bench.edit_index(|r| r["hash"] = crafted.into());
        assert!(
            bench.archive.restore(&target, crafted).is_err(),
            "{crafted:?}"
        );
        assert_eq!(fs::read(&target).expect("read"), b"original");
    }
}

#[test]
fn an_archive_directory_others_can_write_is_refused() {
    for mode in [0o777, 0o770, 0o1777, 0o720, 0o702] {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("archive");
        fs::create_dir(&root).expect("mkdir");
        chmod(&root, mode);
        let err = Archive::new(&root).expect_err("a stranger could plant records");
        assert!(err.to_string().contains("writable"), "{err}");
    }
}

#[test]
fn an_existing_blob_directory_others_can_write_is_refused() {
    let bench = Bench::new();
    chmod(&bench.archive.root().join("blobs"), 0o777);
    assert!(Archive::new(bench.archive.root()).is_err());
}

#[test]
fn an_existing_archive_only_its_owner_can_write_is_opened() {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().join("archive");
    fs::create_dir(&root).expect("mkdir");
    chmod(&root, 0o755);
    Archive::new(&root).expect("readable but not writable by others");
}

// --- what a failure and a record say -------------------------------------

#[test]
fn an_index_that_cannot_be_read_is_not_an_empty_history() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"original", 0o644);
    let _ = bench.archive.snapshot(&target).expect("ok");
    let index = bench.archive.root().join("index.jsonl");
    fs::remove_file(&index).expect("remove");
    fs::create_dir(&index).expect("mkdir");
    let err = bench.archive.versions(&target).expect_err("unreadable");
    assert!(matches!(err, Error::Index { .. }), "{err:?}");
}

// A full disk or a crash can stop an append anywhere in its line. The files
// archived before and after it must stay restorable.
#[test]
fn an_index_line_that_was_cut_off_costs_no_other_record() {
    let bench = Bench::new();
    let (first, second) = (bench.path("first"), bench.path("\u{e9}"));
    seed(&first, b"one", 0o644);
    seed(&second, b"two", 0o644);
    let one = bench.archive.snapshot(&first).expect("ok").expect("record");
    let index = bench.archive.root().join("index.jsonl");
    let whole = fs::read(&index).expect("read index");
    let _ = bench.archive.snapshot(&second).expect("ok");
    let both = fs::read(&index).expect("read index");

    // Every length the second line can have been cut to, inside the
    // two-byte letter of its path as well.
    for cut in whole.len()..both.len() {
        fs::write(&index, &both[..cut]).expect("cut");
        assert_eq!(
            bench.archive.versions(&first).expect("readable"),
            std::slice::from_ref(&one),
            "cut at {cut}"
        );
        assert!(
            bench
                .archive
                .versions(&second)
                .expect("readable")
                .is_empty()
        );
        let two = bench
            .archive
            .snapshot(&second)
            .expect("ok")
            .expect("record");
        assert_eq!(
            bench.archive.versions(&second).expect("readable"),
            [two],
            "cut at {cut}"
        );
        let text = fs::read(&index).expect("read index");
        assert!(text.starts_with(&whole), "cut at {cut}");
        assert_eq!(text.iter().filter(|byte| **byte == b'\n').count(), 2);
    }
}

#[test]
fn appends_from_many_threads_lose_no_record() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"content", 0o644);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..8 {
                    let _ = bench.archive.snapshot(&target).expect("ok");
                }
            });
        }
    });
    assert_eq!(bench.archive.versions(&target).expect("readable").len(), 64);
}

#[test]
fn a_source_that_cannot_be_opened_is_not_called_irregular() {
    let bench = Bench::new();
    let file = bench.path("f");
    seed(&file, b"content", 0o644);
    let err = bench
        .archive
        .snapshot(file.join("child"))
        .expect_err("a file has no children");
    assert!(matches!(err, Error::ReadSource { .. }), "{err:?}");
}

#[test]
fn a_record_carries_the_time_it_was_taken() {
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
    };
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"content", 0o644);
    let before = now();
    let record = bench.archive.snapshot(&target).expect("ok").expect("some");
    assert!((before..=now()).contains(&record.archived_at));
}

#[cfg(feature = "spelsafe-error")]
#[test]
fn a_failure_keeps_its_own_code_in_the_shared_error() {
    let code = |err: Error| match spelsafe_error::Error::from(err) {
        spelsafe_error::Error::External { code, .. } => code,
        other => format!("{other:?}"),
    };
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"original", 0o644);
    let record = bench.archive_then_replace(&target);

    let directory = bench.archive.snapshot(bench.dir.path());
    assert_eq!(code(directory.expect_err("dir")), "ARCHIVE_NOT_REGULAR");
    let unknown = bench.archive.restore(&target, &"0".repeat(64));
    assert_eq!(
        code(unknown.expect_err("unknown")),
        "ARCHIVE_NO_SUCH_VERSION"
    );
    fs::write(bench.blob(&record.hash), b"tampered").expect("tamper");
    let tampered = bench.archive.restore(&target, &record.hash);
    assert_eq!(code(tampered.expect_err("tampered")), "ARCHIVE_CORRUPT");
}

// --- the command line ----------------------------------------------------

fn cli(bench: &Bench, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_spelsafe-archive"))
        .args(args)
        .arg("--root")
        .arg(bench.archive.root())
        .arg("--secrets")
        .output()
        .expect("run")
}

fn cli_replace(bench: &Bench, dest: &Path, extra: &[&str]) {
    let content = bench.path("content");
    fs::write(&content, b"new build").expect("write");
    let mut args = vec!["replace", utf8(dest), utf8(&content)];
    args.extend(extra);
    let out = cli(bench, &args);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(fs::read(dest).expect("read"), b"new build");
}

#[test]
fn cli_snapshot_versions_and_restore_do_what_they_report() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"original", 0o640);

    let taken = cli(&bench, &["snapshot", utf8(&target)]);
    assert!(taken.status.success(), "{taken:?}");
    let records = bench.archive.versions(&target).expect("versions");
    assert_eq!(records.len(), 1);
    let line = format!("{}  8 bytes  mode=0640", records[0].hash);
    assert!(String::from_utf8_lossy(&taken.stdout).contains(&line));

    let listed = cli(&bench, &["versions", utf8(&target)]);
    assert!(listed.status.success(), "{listed:?}");
    assert!(String::from_utf8_lossy(&listed.stdout).contains(&line));

    fs::write(&target, b"damaged").expect("damage");
    let restored = cli(&bench, &["restore", utf8(&target), &records[0].hash]);
    assert!(restored.status.success(), "{restored:?}");
    assert_eq!(fs::read(&target).expect("read"), b"original");
}

#[test]
fn cli_refuses_a_misspelsafet_flag_instead_of_archiving_nothing() {
    let bench = Bench::new();
    let target = bench.path("f");
    seed(&target, b"original", 0o644);
    let out = cli(&bench, &["snapshot", "--secret", utf8(&target)]);
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown flag \"--secret\""));
}

#[test]
fn cli_refuses_an_operand_it_would_drop() {
    let bench = Bench::new();
    let (first, second) = (bench.path("a"), bench.path("b"));
    seed(&first, b"a", 0o644);
    seed(&second, b"b", 0o644);
    for args in [
        &["snapshot", utf8(&first), utf8(&second)][..],
        &["versions", utf8(&first), utf8(&second)],
        &["root", utf8(&first)],
        &["snapshot", utf8(&first), "--mode", "secret"],
        &["snapshot"],
        &["archive", utf8(&first)],
    ] {
        let out = cli(&bench, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
    }
    assert!(bench.archive.versions(&first).expect("versions").is_empty());
}

#[test]
fn cli_ends_quietly_when_its_reader_has_seen_enough() {
    let bench = Bench::new();
    let (reader, stdout) = std::io::pipe().expect("pipe");
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_spelsafe-archive"))
        .args(["root", "--root"])
        .arg(bench.archive.root())
        .stdout(stdout)
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
}

#[test]
#[cfg(target_os = "linux")]
fn cli_fails_when_its_report_cannot_be_written() {
    let bench = Bench::new();
    let full = fs::File::options().write(true).open("/dev/full");
    let out = Command::new(env!("CARGO_BIN_EXE_spelsafe-archive"))
        .args(["root", "--root"])
        .arg(bench.archive.root())
        .stdout(full.expect("/dev/full"))
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("run");
    assert!(!out.status.success(), "{out:?}");
    assert!(!out.stderr.is_empty(), "{out:?}");
}

#[test]
fn cli_replace_does_not_copy_setuid_from_the_destination() {
    let bench = Bench::new();
    let dest = bench.path("tool");
    seed(&dest, b"old", 0o4755);
    cli_replace(&bench, &dest, &[]);
    assert_eq!(mode_of(&dest), 0o755);
}

#[test]
fn cli_replace_keeps_the_destinations_ordinary_mode() {
    let bench = Bench::new();
    let dest = bench.path("tool");
    for mode in [0o640, 0o600, 0o755] {
        seed(&dest, b"old", mode);
        cli_replace(&bench, &dest, &[]);
        assert_eq!(mode_of(&dest), mode);
    }
}

#[test]
fn cli_replace_writes_a_new_file_as_data_and_honours_an_explicit_mode() {
    let bench = Bench::new();
    let dest = bench.path("fresh");
    cli_replace(&bench, &dest, &[]);
    assert_eq!(mode_of(&dest), 0o644);
    cli_replace(&bench, &dest, &["--mode", "secret"]);
    assert_eq!(mode_of(&dest), 0o600);
}
