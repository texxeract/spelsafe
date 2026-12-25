// SPDX-License-Identifier: Apache-2.0
//! Attack suite for the home directory and username folding.
//!
//! Each test names an account, or a spelling of its path, that used to come
//! out of the scrubber readable. Everything goes through the public API.

use spelsafe_redact::{UserPathEnv, redact_text, redact_user_paths};
use std::borrow::Cow;

fn env(pairs: &[(&str, &str)]) -> UserPathEnv {
    UserPathEnv::from_lookup(&|var| {
        pairs
            .iter()
            .find(|(name, _)| *name == var)
            .map(|(_, value)| (*value).to_owned())
    })
}

#[track_caller]
fn assert_folds(paths: &UserPathEnv, input: &str, want: &str) {
    let out = redact_user_paths(input, paths);
    assert_eq!(out, want, "input {input:?}");
    assert_eq!(
        redact_user_paths(&out, paths),
        want,
        "not a fixed point for {input:?}"
    );
}

#[track_caller]
fn assert_untouched(paths: &UserPathEnv, input: &str) {
    let out = redact_user_paths(input, paths);
    assert_eq!(out, input);
    assert!(matches!(out, Cow::Borrowed(_)), "allocated for {input:?}");
}

// ---- account names that are not one plain word ------------------------

#[test]
fn a_windows_name_with_a_space_folds_in_every_spelling_of_the_profile() {
    let paths = env(&[
        ("USERPROFILE", r"C:\Users\John Smith"),
        ("USERNAME", "John Smith"),
    ]);
    for (input, want) in [
        (r#"File "C:\Users\John Smith\a.py""#, r#"File "~\a.py""#),
        (r#"File "c:\Users\John Smith\a.py""#, r#"File "~\a.py""#),
        (r"c:\users\john smith\a.py", r"~\a.py"),
        ("C:/Users/John Smith/proj", "~/proj"),
        ("/c/Users/John Smith/proj", "~/proj"),
        ("/mnt/c/Users/John Smith/proj", "~/proj"),
        ("/cygdrive/c/Users/John Smith/proj", "~/proj"),
        (r#"{"cwd":"C:\\Users\\John Smith\\x"}"#, r#"{"cwd":"~\\x"}"#),
        ("file:///C:/Users/John%20Smith/a.ts", "file:///~/a.ts"),
        ("file:///c%3A/Users/John%20Smith/a.ts", "file:///~/a.ts"),
        ("cwd=C%3A%5CUsers%5CJohn%20Smith%5Cx", "cwd=~%5Cx"),
        (r"D:\backup\John Smith\x", r"D:\backup\<user>\x"),
        (r"C:\Users\John Smith", "~"),
    ] {
        assert_folds(&paths, input, want);
    }
    for input in [r"C:\Users\John Smithson\x", "mail from John Smith today"] {
        assert_untouched(&paths, input);
    }
}

#[test]
fn a_qualified_name_folds_whole_and_as_its_account_part() {
    let paths = env(&[
        ("HOME", "/home/alice@corp.example.com"),
        ("USER", "alice@corp.example.com"),
    ]);
    for (input, want) in [
        (
            "/scratch/alice@corp.example.com/run.log",
            "/scratch/<user>/run.log",
        ),
        ("/scratch/alice%40corp.example.com/x", "/scratch/<user>/x"),
        ("/scratch/alice/run.log", "/scratch/<user>/run.log"),
        ("/home/alice@corp.example.com/x", "~/x"),
    ] {
        assert_folds(&paths, input, want);
    }
    let paths = env(&[("USERNAME", r"CORP\alice")]);
    assert_folds(&paths, r"D:\work\alice\x", r"D:\work\<user>\x");
}

#[test]
fn a_name_with_an_apostrophe_folds() {
    let paths = env(&[("HOME", "/Users/O'Brien"), ("USER", "O'Brien")]);
    assert_folds(&paths, "/data/O'Brien/x", "/data/<user>/x");
    assert_folds(&paths, "/data/O%27Brien/x", "/data/<user>/x");
    assert_folds(&paths, "'/Users/O'Brien'", "'~'");
}

#[test]
fn a_name_of_pattern_characters_is_taken_literally() {
    let paths = env(&[("USER", "a.b+c(d")]);
    assert_folds(&paths, "/srv/a.b+c(d/x", "/srv/<user>/x");
    assert_untouched(&paths, "/srv/aXbbc(d/x");
}

#[test]
fn a_non_ascii_name_folds_encoded_and_in_either_case() {
    let paths = env(&[("USER", "José")]);
    assert_folds(&paths, "/srv/José/x", "/srv/<user>/x");
    assert_folds(&paths, "/srv/JOSÉ/x", "/srv/<user>/x");
    assert_folds(&paths, "/srv/jos%C3%A9/x", "/srv/<user>/x");
}

#[test]
fn a_one_or_two_letter_name_folds_under_a_user_directory_only() {
    let paths = env(&[("HOME", "/data/homes/bo"), ("USER", "bo")]);
    for (input, want) in [
        ("/home/bo/x", "/home/<user>/x"),
        (r"C:\Users\bo\x", r"C:\Users\<user>\x"),
        ("/Users/bo: denied", "/Users/<user>: denied"),
        ("%2Fhome%2Fbo%2Fx", "%2Fhome%2F<user>%2Fx"),
    ] {
        assert_folds(&paths, input, want);
    }
    for input in ["/srv/bo/x", "/home/bob/x", "/myhome/bo/x", "bo/x"] {
        assert_untouched(&paths, input);
    }
}

// ---- spellings ----------------------------------------------------------

/// Two accounts that differ in case are both known, whichever comes first.
#[test]
fn names_differing_in_case_both_fold() {
    for (username, user) in [("Alice", "alice"), ("alice", "Alice")] {
        let paths = env(&[("USERNAME", username), ("USER", user)]);
        assert_folds(&paths, "/home/alice/x", "/home/<user>/x");
        assert_folds(&paths, "/home/Alice/x", "/home/<user>/x");
    }
}

#[test]
fn both_home_variables_are_folded() {
    let paths = env(&[
        ("HOME", "/opt/shell/profile-7"),
        ("USERPROFILE", r"E:\profiles\seven"),
    ]);
    assert_folds(&paths, "/opt/shell/profile-7/x", "~/x");
    assert_folds(&paths, r"E:\profiles\seven\x", r"~\x");
    // One home starts with the other.
    let paths = env(&[("HOME", "/srv/app"), ("USERPROFILE", "/srv/app.old")]);
    assert_folds(&paths, "/srv/app.old/x /srv/app/y", "~/x ~/y");
}

/// The shell may spell the drive its own way in the variable itself.
#[test]
fn a_home_set_in_any_drive_spelling_folds_the_others() {
    for home in [r"C:\Users\Ann", "/c/Users/Ann", "/C:/Users/Ann"] {
        let paths = env(&[("HOME", home)]);
        for input in [r"C:\Users\Ann\x", r"c:\users\ann\x"] {
            assert_folds(&paths, input, r"~\x");
        }
        assert_folds(&paths, "/mnt/c/Users/Ann/x", "~/x");
    }
    // Only a directory at the root can stand for a drive.
    let paths = env(&[("HOME", "c/work")]);
    assert_folds(&paths, "c/work/x", "~/x");
}

/// With the home known and no name set, the directory names the account.
#[test]
fn the_home_directory_names_the_account_when_no_variable_does() {
    let paths = env(&[("HOME", "/home/alice")]);
    assert_folds(&paths, "/scratch/alice/x", "/scratch/<user>/x");
    let paths = env(&[("HOME", "/var/lib/postgres")]);
    assert_untouched(&paths, "/etc/postgres/x");
}

#[test]
fn an_encoded_separator_bounds_a_name() {
    let paths = env(&[("HOME", "/home/alice"), ("USER", "alice")]);
    for (input, want) in [
        ("?f=%2Fscratch%2Falice%2Fx", "?f=%2Fscratch%2F<user>%2Fx"),
        ("?f=%2fhome%2falice%2fx", "?f=~%2fx"),
        ("file:///home/alice/x", "file://~/x"),
    ] {
        assert_folds(&paths, input, want);
    }
}

#[test]
fn a_longer_name_that_contains_the_account_is_another_segment() {
    let paths = env(&[("HOME", "/home/alice"), ("USER", "alice")]);
    for input in [
        "/home/alice_2/x",
        "/home/alice-old/x",
        "/srv/not_alice/x",
        "/srv/not-alice/x",
        "/srv/not.alice/x",
        // A percent sign that escapes nothing.
        "/srv/5%zzalice/x",
    ] {
        assert_untouched(&paths, input);
    }
}

// ---- the backstop, with nothing known -----------------------------------

#[test]
fn the_backstop_takes_a_whole_name_with_spaces() {
    let paths = UserPathEnv::default();
    for (input, want) in [
        (r"C:\Users\John Smith\x", r"C:\Users\<user>\x"),
        (r"c:\users\john smith\x", r"c:\users\<user>\x"),
        ("c:/users/john smith/x", "c:/users/<user>/x"),
        (r"C:\\Users\\John Smith\\x", r"C:\\Users\\<user>\\x"),
        ("/Users/O'Brien/x", "/Users/<user>/x"),
        ("/home/alice@corp.example.com/x", "/home/<user>/x"),
        ("cp /home/alice /tmp/x", "cp /home/<user> /tmp/x"),
        ("cp '/home/alice' '/tmp/x'", "cp '/home/<user>' '/tmp/x'"),
    ] {
        assert_folds(&paths, input, want);
    }
    for input in ["/users/123/profile", "/api/homes/4/x", "/home/ x/y"] {
        assert_untouched(&paths, input);
    }
}

// ---- cost ---------------------------------------------------------------

/// Many near misses, each rejected by its boundary, must stay linear.
#[test]
fn near_misses_stay_linear() {
    let paths = env(&[("HOME", "/home/alice"), ("USER", "alice")]);
    let text = "/home/alicealice".repeat(60_000);
    let start = std::time::Instant::now();
    assert_untouched(&paths, &text);
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn secrets_and_paths_are_both_scrubbed() {
    let paths = env(&[("USERPROFILE", r"C:\Users\John Smith")]);
    assert_eq!(
        redact_text(r"token=abc at c:\users\john smith\x", &paths),
        r"token=[REDACTED_SECRET] at ~\x"
    );
}
