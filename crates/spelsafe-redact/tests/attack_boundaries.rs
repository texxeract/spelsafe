// SPDX-License-Identifier: Apache-2.0
//! Attack suite for what stands in front of a secret: escapes and colour
//! codes that end in a letter, text without spaces, and YAML blocks that put
//! the value on the lines behind its key.

use spelsafe_redact::redact_secrets;
use std::borrow::Cow;

/// Joins fragments at runtime, so that no complete fake token stands in the
/// source text for a secret scanner to find.
fn fx(parts: &[&str]) -> String {
    parts.concat()
}

#[track_caller]
fn assert_scrubs_to(input: &str, want: &str) {
    let out = redact_secrets(input);
    assert_eq!(out, want, "input was {input:?}");
    assert_eq!(redact_secrets(&out), want, "not stable: {input:?}");
}

#[track_caller]
fn assert_untouched(input: &str) {
    let out = redact_secrets(input);
    assert!(matches!(out, Cow::Borrowed(_)), "{input:?} became {out:?}");
}

/// What a log writes in front of a token without a word boundary.
const IN_FRONT: [&str; 12] = [
    "\\n",
    "\\r\\n",
    "\\t",
    "\\x0a",
    "\\u000a",
    "\\u{a}",
    "%20",
    "\u{1b}[32m",
    "\u{1b}[m",
    "\\u001b[1;32m",
    "\\033[0m",
    "令牌",
];

#[test]
fn a_token_behind_an_escape_is_redacted() {
    let b16 = "Q7Z2M9K4T1V8X3B6";
    let b36 = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";
    let tokens = [
        fx(&["gh", "p_", b36]),
        fx(&["github", "_pat_", b36]),
        fx(&["s", "k-", b36]),
        fx(&["AK", "IA", b16]),
        fx(&["glp", "at-", b36]),
        fx(&["xox", "b-", b36]),
        fx(&["AI", "za", &b36[..35]]),
        fx(&["np", "m_", b36]),
        fx(&["ey", "J", &b36[..12], ".", &b36[..12], ".", b36]),
    ];
    for token in &tokens {
        for front in IN_FRONT {
            assert_scrubs_to(
                &format!("log {front}{token} end"),
                &format!("log {front}[REDACTED_SECRET] end"),
            );
        }
    }
}

#[test]
fn a_header_behind_an_escape_is_redacted() {
    for front in IN_FRONT {
        assert_scrubs_to(
            &format!("{front}Bearer aB3dE5fG7hJ9kL1mN3pQ"),
            &format!("{front}Bearer [REDACTED_SECRET]"),
        );
        assert_scrubs_to(
            &format!("{front}Authorization: Basic dXNlcjpwdw=="),
            &format!("{front}Authorization: Basic [REDACTED_SECRET]"),
        );
        assert_scrubs_to(
            &format!("{front}Cookie: sid=x9y8z7"),
            &format!("{front}Cookie: [REDACTED_SECRET]"),
        );
    }
}

#[test]
fn a_flag_or_key_behind_an_escape_is_redacted() {
    for front in IN_FRONT {
        for key in ["--password ", "password=", "db_password: "] {
            assert_scrubs_to(
                &format!("{front}{key}x9y8z7w6"),
                &format!("{front}{key}[REDACTED_SECRET]"),
            );
        }
    }
}

#[test]
fn url_userinfo_behind_other_scripts_is_removed() {
    assert_scrubs_to("见ftp://u:pw@host.example/x", "见ftp://host.example/x");
}

/// `tracing-subscriber` writes a field as italic name, dimmed `=`, value.
#[test]
fn colour_codes_around_a_separator_do_not_hide_the_value() {
    for esc in ["\u{1b}", "\\u001b", "\\x1b", "\\033", "\\e"] {
        let key = format!("{esc}[3mpassword{esc}[0m");
        let equals = format!("{esc}[2m={esc}[0m");
        assert_scrubs_to(
            &format!("{key}{equals}x9y8z7w6"),
            &format!("{key}{equals}[REDACTED_SECRET]"),
        );
        assert_scrubs_to(
            &format!("{key}{equals}\"x9y8 z7w6\" {esc}[3mn{esc}[0m=1"),
            &format!("{key}{equals}\"[REDACTED_SECRET]\" {esc}[3mn{esc}[0m=1"),
        );
        // Coloured JSON, as `jq` prints it.
        let member = format!("{esc}[34;1m\"token\"{esc}[0m: {esc}[32m");
        assert_scrubs_to(
            &format!("{member}\"x9y8\"{esc}[0m"),
            &format!("{member}\"[REDACTED_SECRET]\"{esc}[0m"),
        );
        let header = format!("{esc}[1mCookie{esc}[0m: {esc}[33m");
        assert_scrubs_to(
            &format!("{header}a=b"),
            &format!("{header}[REDACTED_SECRET]"),
        );
    }
}

#[test]
fn a_yaml_block_goes_with_its_header() {
    for (input, want) in [
        (
            "password: |\n  x9y8\n  z7w6\nuser: bob\n",
            "password: [REDACTED_SECRET]\nuser: bob\n",
        ),
        (
            "a:\n  token: >-\n    x9y8\n\n    z7w6\n\n  user: bob",
            "a:\n  token: [REDACTED_SECRET]\n\n  user: bob",
        ),
        (
            "- \"secret\": |2+ # note\r\n    x9y8\r\n  user: bob",
            "- \"secret\": [REDACTED_SECRET]\r\n  user: bob",
        ),
        (
            "INFO     api_key: |\n  x9y8",
            "INFO     api_key: [REDACTED_SECRET]",
        ),
        (
            "cookie: |\n  sid=x9y8\nuser: bob",
            "cookie: [REDACTED_SECRET]\nuser: bob",
        ),
        // A document inside a JSON string.
        (
            r#"{"y":"a: 1\n  token: |\n    x9\"y8\n    z7\n  b: 2\n"}"#,
            r#"{"y":"a: 1\n  token: [REDACTED_SECRET]\n  b: 2\n"}"#,
        ),
        (
            r#"{"y":"token: |\n  x9y8","b":2}"#,
            r#"{"y":"token: [REDACTED_SECRET]","b":2}"#,
        ),
    ] {
        assert_scrubs_to(input, want);
    }
}

#[test]
fn a_block_marker_with_no_block_is_a_value() {
    assert_scrubs_to(
        "token: |\nuser: bob",
        "token: [REDACTED_SECRET]\nuser: bob",
    );
    assert_scrubs_to(
        "  token: >\n  user: bob",
        "  token: [REDACTED_SECRET]\n  user: bob",
    );
}

#[test]
fn words_that_only_hold_a_prefix_are_kept() {
    assert_untouched("[msk-cluster-production-eu-west]");
    assert_untouched("a_sk_buff_alloc_with_frags_and_more");
    assert_untouched("usage--token x9y8z7w6");
    assert_untouched("\\disk-usage-report-for-the-quarter");
}
