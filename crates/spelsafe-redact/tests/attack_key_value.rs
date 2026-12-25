// SPDX-License-Identifier: Apache-2.0
//! Attack suite for `key = value` text and JSON values.
//!
//! Each test names a key spelling or a value shape that used to carry a
//! secret past the scrubber. Everything goes through the public API.

use spelsafe_redact::redact_secrets;
use std::borrow::Cow;

/// `input` becomes exactly `want`, and a second pass changes nothing.
#[track_caller]
fn assert_becomes(input: &str, want: &str) {
    let out = redact_secrets(input);
    assert_eq!(out, want, "input {input:?}");
    assert!(
        matches!(redact_secrets(&out), Cow::Borrowed(_)),
        "not a fixed point: {out:?}"
    );
}

#[track_caller]
fn assert_untouched(input: &str) {
    let out = redact_secrets(input);
    assert_eq!(out, input, "mangled clean input");
    assert!(matches!(out, Cow::Borrowed(_)), "allocated for {input:?}");
}

/// Key names that used to pass because the secret word does not end them,
/// or is not one of the listed words.
const SUFFIXED_KEYS: &[&str] = &[
    "SECRET_KEY",
    "secretKey",
    "secret-key",
    "AWS_SECRET_KEY",
    "MINIO_SECRET_KEY",
    "SECRET_KEY_BASE",
    "password_confirmation",
    "passwordConfirmation",
    "confirm_password",
    "password1",
    "password_2",
    "PASSWORD_OLD",
    "token_value",
    "secret_b64",
    "ENCRYPTION_KEY",
    "signing_key",
    "MASTER_KEY",
    "AccountKey",
    "secret_id",
    "DB_PASS",
    "smtp_pwd",
];

/// Names that contain a secret word but describe something else.
const BENIGN_KEYS: &[&str] = &[
    "token_count",
    "tokens",
    "max_tokens",
    "tokenizer",
    "token_type",
    "token_url",
    "keyword",
    "password_hint",
    "password_policy",
    "secret_name",
    "bypass",
    "compass",
    "PWD",
    "OLDPWD",
    "public_key",
    "primary_key",
    "monkey",
];

// ---- key names -----------------------------------------------------

#[test]
fn suffixed_secret_keys_are_redacted_in_text() {
    for key in SUFFIXED_KEYS {
        assert_becomes(
            &format!("{key}=s3cr3tvalue1"),
            &format!("{key}=[REDACTED_SECRET]"),
        );
        assert_becomes(
            &format!("x=1&{key}=v4lu3&y=2"),
            &format!("x=1&{key}=[REDACTED_SECRET]&y=2"),
        );
    }
}

#[cfg(feature = "json")]
#[test]
fn suffixed_secret_keys_are_redacted_in_json() {
    for key in SUFFIXED_KEYS {
        let mut value = serde_json::json!({ *key: "v4lu3" });
        spelsafe_redact::redact_json_string_values(&mut value);
        assert_eq!(value[*key], "[REDACTED_SECRET]", "{key}");
    }
}

#[cfg(feature = "json")]
#[test]
fn a_secret_word_after_any_prefix_is_a_json_key() {
    for key in ["$password", "user:password", "db password", "пароль.token"]
    {
        let mut value = serde_json::json!({ key: "v4lu3" });
        spelsafe_redact::redact_json_string_values(&mut value);
        assert_eq!(value[key], "[REDACTED_SECRET]", "{key}");
    }
}

#[test]
fn benign_names_with_a_secret_word_survive_in_text() {
    for key in BENIGN_KEYS {
        assert_untouched(&format!("{key}=abcdefghij1"));
        assert_untouched(&format!("\"{key}\": \"abcdefghij1\""));
    }
}

#[cfg(feature = "json")]
#[test]
fn benign_names_with_a_secret_word_survive_in_json() {
    for key in BENIGN_KEYS {
        let mut value = serde_json::json!({ *key: 4096 });
        spelsafe_redact::redact_json_string_values(&mut value);
        assert_eq!(value[*key], 4096, "{key}");
    }
}

// ---- short values --------------------------------------------------

#[test]
fn a_short_value_is_redacted() {
    for (input, want) in [
        (
            r#"{"user":"bob","password":"pw1"}"#,
            r#"{"user":"bob","password":"[REDACTED_SECRET]"}"#,
        ),
        ("password: \"1\"", "password: \"[REDACTED_SECRET]\""),
        (
            "--password=pw1 --host db",
            "--password=[REDACTED_SECRET] --host db",
        ),
        ("PGPASSWORD=pw1", "PGPASSWORD=[REDACTED_SECRET]"),
        ("token=t", "token=[REDACTED_SECRET]"),
        ("api_key: k1", "api_key: [REDACTED_SECRET]"),
        ("(token=abc)", "(token=[REDACTED_SECRET]"),
        ("password=1234", "password=[REDACTED_SECRET]"),
        ("password=pw&b=2", "password=[REDACTED_SECRET]"),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn an_empty_or_null_value_is_not_a_secret() {
    for clean in [
        "password=",
        "password=\"\"",
        "password='', user='bob'",
        "{\"password\":\"\",\"user\":\"bob\"}",
        "{\"password\":null}",
        "password = None",
        "token=nil",
        "f(token=)",
        "token=; next",
        "token = ",
        "a=1&password=&b=2",
    ] {
        assert_untouched(clean);
    }
}

// ---- quotes and escapes --------------------------------------------

#[test]
fn the_other_quote_kind_does_not_end_a_quoted_value() {
    for (input, want) in [
        (
            r#"{"password":"it's me","u":1}"#,
            r#"{"password":"[REDACTED_SECRET]","u":1}"#,
        ),
        (
            r#"password='say "hi" now' u=1"#,
            "password='[REDACTED_SECRET]' u=1",
        ),
        (
            r#"{"password":"hunter2hunter2'tail"}"#,
            r#"{"password":"[REDACTED_SECRET]"}"#,
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn an_escaped_quote_does_not_end_a_quoted_value() {
    for (input, want) in [
        (
            r#"{"password":"a\"bcdefgh","u":1}"#,
            r#"{"password":"[REDACTED_SECRET]","u":1}"#,
        ),
        (
            r#"{"password":"ends in \\","u":1}"#,
            r#"{"password":"[REDACTED_SECRET]","u":1}"#,
        ),
        // YAML, SQL and CSV double the quote.
        ("password: 'it''s me'", "password: '[REDACTED_SECRET]'"),
        // Shells close, escape and reopen.
        (
            r#"password='it'"'"'s me' u=1"#,
            "password='[REDACTED_SECRET]' u=1",
        ),
        (
            r"password='it'\''s me' u=1",
            "password='[REDACTED_SECRET]' u=1",
        ),
        (
            "password=\"ab\"cd u=1",
            "password=\"[REDACTED_SECRET]\" u=1",
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn json_inside_a_json_string_is_scrubbed() {
    for (input, want) in [
        (
            r#"{"body":"{\"password\":\"pw1\",\"u\":1}"}"#,
            r#"{"body":"{\"password\":\"[REDACTED_SECRET]\",\"u\":1}"}"#,
        ),
        (
            r#""{\"password\":\"a\\\"b c\",\"u\":1}""#,
            r#""{\"password\":\"[REDACTED_SECRET]\",\"u\":1}""#,
        ),
        (
            r#""{\"password\":\"a\\\\\",\"u\":1}""#,
            r#""{\"password\":\"[REDACTED_SECRET]\",\"u\":1}""#,
        ),
        (
            r#"{"cmd":"token=abc","u":1}"#,
            r#"{"cmd":"token=[REDACTED_SECRET]","u":1}"#,
        ),
        (
            r#""{\"cmd\":\"token=abc\",\"u\":1}""#,
            r#""{\"cmd\":\"token=[REDACTED_SECRET]\",\"u\":1}""#,
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn an_unclosed_inner_string_ends_where_the_string_around_it_does() {
    assert_becomes(
        r#"msg="{\"password\": \"hunter2 and more" next"#,
        r#"msg="{\"password\": \"[REDACTED_SECRET]" next"#,
    );
    assert_becomes(
        r#""{\\\"password\\\": \\\"hunter2 and more\" next"#,
        r#""{\\\"password\\\": \\\"[REDACTED_SECRET]\" next"#,
    );
}

#[test]
fn an_unclosed_quote_takes_the_rest_of_the_line() {
    assert_becomes(
        "password=\"correct horse batt\nnext line",
        "password=\"[REDACTED_SECRET]\nnext line",
    );
    assert_becomes("password='", "password='");
}

#[test]
fn a_quoted_value_may_span_lines() {
    assert_becomes(
        "SECRET_KEY=\"line one\nline two\"\nU=1",
        "SECRET_KEY=\"[REDACTED_SECRET]\"\nU=1",
    );
}

#[test]
fn a_quote_inside_a_bare_value_is_part_of_it() {
    assert_becomes("password=hun\"ter2 u=1", "password=[REDACTED_SECRET] u=1");
    assert_becomes("token=abc'def u=1", "token=[REDACTED_SECRET] u=1");
    // An open bracket reaches to the end of its line and no further.
    assert_becomes(
        "token=fn(abc\ndef\nghi) u=1",
        "token=[REDACTED_SECRET]\ndef\nghi) u=1",
    );
    // A quoted part keeps its spaces, as in a shell word.
    assert_becomes("token=ab\"c d\"ef u=1", "token=[REDACTED_SECRET] u=1");
    // A quote that closes the text around the pair is not.
    assert_becomes(
        "['token=abc', 'u=1']",
        "['token=[REDACTED_SECRET]', 'u=1']",
    );
}

// ---- separators and literals ---------------------------------------

#[test]
fn every_assignment_operator_is_recognised() {
    for op in ["=", ": ", " = ", " := ", "=>", " => ", ":", " == "] {
        assert_becomes(
            &format!("secret{op}\"s3\""),
            &format!("secret{op}\"[REDACTED_SECRET]\""),
        );
    }
    assert_becomes(
        "$cfg['password'] => 'pw1'",
        "$cfg['password'] => '[REDACTED_SECRET]'",
    );
}

#[test]
fn a_json_scalar_under_a_secret_key_is_redacted_in_text() {
    for (input, want) in [
        (
            r#"{"password":1234,"u":5}"#,
            r#"{"password":"[REDACTED_SECRET]","u":5}"#,
        ),
        (r#"{"token":true}"#, r#"{"token":"[REDACTED_SECRET]"}"#),
        (
            r"{'pin_token': 12 }",
            r"{'pin_token': '[REDACTED_SECRET]' }",
        ),
        (
            r#"{"tok\"en":1,"secret":-1.5e3}"#,
            r#"{"tok\"en":1,"secret":"[REDACTED_SECRET]"}"#,
        ),
        (
            r#"{"password":["a","b]"],"u":{"x":1}}"#,
            r#"{"password":"[REDACTED_SECRET]","u":{"x":1}}"#,
        ),
        (
            "{\"secret\": {\n  \"v\": [1]\n }, \"u\": 1}",
            "{\"secret\": \"[REDACTED_SECRET]\", \"u\": 1}",
        ),
        // Cut off before the bracket closes.
        (
            r#"{"secret":{"v":"abc","w"#,
            r#"{"secret":"[REDACTED_SECRET]""#,
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn text_that_is_not_json_is_redacted_whole() {
    for value in [
        "ab,cdefghij",
        "ab]cdefghij",
        "ab}cdefghij",
        "ab'cdefghij",
        "ab\"cdefghij",
        "1234,5678",
        "1234}x",
        "true,x",
        "-1.5.2",
        "String(\"pw1\")",
        "Some(\"two words\")",
        "Some(String(\"a, b\"))",
    ] {
        assert_becomes(
            &format!("\"password\": {value}\nuser: bob"),
            "\"password\": [REDACTED_SECRET]\nuser: bob",
        );
    }
    assert_becomes(
        "\"password\": correct horse battery\nuser: bob",
        "\"password\": [REDACTED_SECRET]\nuser: bob",
    );
    assert_becomes(
        "\"password\":\n  pw1\nuser: bob",
        "\"password\":\n  [REDACTED_SECRET]\nuser: bob",
    );
    assert_becomes(
        r#"Object {"password": String("pw1"), "user": String("bob")}"#,
        r#"Object {"password": [REDACTED_SECRET] "user": String("bob")}"#,
    );
}

#[test]
fn a_literal_ends_where_its_document_goes_on() {
    for rest in [
        "",
        " ",
        ",",
        "}",
        "]",
        ",\"u\":1}",
        "},{\"u\":1}",
        "}]",
        "}\"",
        "}\\\"",
        ", 'u': 1}",
        "}\n",
    ] {
        for literal in ["1", "-1.5e3", "true", "False"] {
            assert_becomes(
                &format!("\"password\":{literal}{rest}"),
                &format!("\"password\":\"[REDACTED_SECRET]\"{rest}"),
            );
        }
        for null in ["null", "None"] {
            assert_untouched(&format!("\"password\":{null}{rest}"));
        }
    }
}

#[test]
fn a_quote_that_does_not_end_the_outer_string_is_the_value() {
    for (input, secret) in [
        ("docker run -e \"DB_PASSWORD=\"hunter2\"\" img", "hunter2"),
        ("'password='hunter2''", "hunter2"),
        ("'password='&hunter2''", "hunter2"),
        ("\"token=\")hunter2\"\"", "hunter2"),
        ("`token=`hunter2``", "hunter2"),
    ] {
        let out = redact_secrets(input);
        assert!(!out.contains(secret), "leaked: {out:?}");
        assert!(matches!(redact_secrets(&out), Cow::Borrowed(_)), "{out:?}");
    }
    for clean in [
        "'token=', 'x'",
        "f('token=')",
        "[\"token=\",\"x\"]",
        "\"token=\"",
        "{\"a\":\"token=\"}",
        "\"{\\\"a\\\":\"token=\"\\n",
    ] {
        assert_untouched(clean);
    }
}

#[test]
fn the_other_half_of_a_credential_pair_is_redacted() {
    let id = ["AKIA", "ABCDEFGHIJKLMNOP"].concat();
    let secret = ["wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"].concat();
    for joint in [":", "=", "::", ": ", " = ", ":\""] {
        let out =
            redact_secrets(&format!("x {id}{joint}{secret} y")).into_owned();
        assert!(!out.contains("wJalr"), "{joint:?} leaked: {out:?}");
        assert!(!out.contains("EXAMPLE"), "{joint:?} leaked: {out:?}");
    }
    assert_becomes(
        &format!("curl --user {id}:pw1 -v"),
        "curl --user [REDACTED_SECRET]:[REDACTED_SECRET] -v",
    );
    assert_becomes(
        &format!("{id}: hunter22 x"),
        "[REDACTED_SECRET]: [REDACTED_SECRET] x",
    );
}

#[test]
fn prose_after_a_removed_secret_survives() {
    for clean in [
        "user [REDACTED_SECRET]: unauthorized, retrying",
        "[REDACTED_SECRET]: 403 Forbidden",
        "[REDACTED_SECRET]: (expired)",
        "[REDACTED_SECRET]:",
        "[REDACTED_SECRET]: [REDACTED_SECRET]",
        "[REDACTED_SECRET]:[REDACTED_SECRET]",
        "[REDACTED_SECRET]:\n  at main",
    ] {
        assert_untouched(clean);
    }
}

#[test]
fn a_quoted_key_behind_a_query_mark_is_an_object_key() {
    for mark in ["?", "&", "a=1&", "&amp;"] {
        for value in ["ab&cd", "&ab", "&b=ab", "ab&b=cd"] {
            let input = format!("{mark}token\": {value} x");
            let want = format!("{mark}token\": [REDACTED_SECRET] x");
            assert_becomes(&input, &want);
        }
    }
}

#[test]
fn text_joined_to_an_escaped_string_belongs_to_it() {
    for value in [r#"\"ab"cd"#, r#"\"ab\"cd"#, r#"\\\"ab\"cd"#] {
        for key in ["\"token\":", "\"--token\": ", "token="] {
            let out = redact_secrets(&format!("{key}{value} x")).into_owned();
            assert!(!out.contains("ab") && !out.contains("cd"), "{out}");
            assert_eq!(redact_secrets(&out), out);
        }
    }
    let nested = r#"{"log":"{\"token\":\"ab\",\"u\":\"cd\"}"}"#;
    assert_becomes(nested, &nested.replace("ab", "[REDACTED_SECRET]"));
}

#[test]
fn a_quote_behind_31_backslashes_still_closes() {
    let quote = |escapes: usize| "\\".repeat(escapes) + "\"";
    let deepest = format!("token={q}ab{q} x", q = quote(31));
    let out = redact_secrets(&deepest).into_owned();
    assert!(!out.contains("ab") && out.ends_with(" x"), "{out}");
    let deeper = format!("token={q}ab{q} x", q = quote(32));
    let out = redact_secrets(&deeper).into_owned();
    assert!(!out.contains("ab") && !out.contains(" x"), "{out}");
}

/// A mark inside an idiom that one search steps over (`""`, `"'`, `"\"`) is
/// read by a search that starts between its parts, so a failed search does
/// not speak for it. Inputs found by a differential fuzzer. Their outputs are
/// not fixed points (a second pass redacts more), so one pass is checked.
#[test]
fn a_mark_inside_a_quote_idiom_is_read_by_the_next_search() {
    for (input, want) in [
        // Behind the same mark.
        (
            "--pw \"\\'\n --pw \"\\\"\"token=",
            "--pw \"[REDACTED_SECRET]\n --pw \"[REDACTED_SECRET]\"",
        ),
        // Behind the other quote.
        (
            " ffffffff\" \"token\":\"\\'axyz\ntoken=\"\\\"\"bc",
            " ffffffff\" \"token\":\"[REDACTED_SECRET]\ntoken=\"[REDACTED_SECRET]\"",
        ),
        (
            "=fffffffftoken='\n\"token\":'\\''--pw bc",
            "=fffffffftoken='\n\"token\":'[REDACTED_SECRET]'--pw [REDACTED_SECRET]",
        ),
        // Behind the same mark and one backslash.
        (
            "affffffff\"\\\"\"'xyz\\\"\\\"\"token\":\"xyz--pw token=token=\n\
             token=\"\"\"\\\"\"\\'",
            "affffffff\"\\\"\"'xyz\\\"\\\"\"token\":\"[REDACTED_SECRET]\n\
             token=\"[REDACTED_SECRET]\"\\'",
        ),
    ] {
        assert_eq!(redact_secrets(input), want, "input {input:?}");
    }
}

#[test]
fn a_failed_quote_search_says_nothing_about_other_text() {
    for (input, want) in [
        // Another line, after a search for the same quote failed.
        (
            "token=a\"b\\\"c\ntoken=d\"e f\"g hello world",
            "token=[REDACTED_SECRET]\ntoken=[REDACTED_SECRET] hello world",
        ),
        // The same text, after a search for another quote failed.
        ("token=a'b\\'c\"d e\"f g", "token=[REDACTED_SECRET] g"),
        // Strings of other lengths in the other line: where the failed
        // search ends is measured in bytes left, so every length lands at
        // another place relative to what it read.
        (
            "token=a\"b\\\"c\ntoken=d\"e fffffffffffffffff\"g hello",
            "token=[REDACTED_SECRET]\ntoken=[REDACTED_SECRET] hello",
        ),
        (
            "token=a\"b\\\"c\ntoken=d\"e ffffffffff\"g hello",
            "token=[REDACTED_SECRET]\ntoken=[REDACTED_SECRET] hello",
        ),
        (
            "\\'--pw --pw --pw a\\\"=bc\\\"\n--pw  xyza\\\"bc--pw ffffffff\"--pw = ",
            "\\'--pw --pw --pw [REDACTED_SECRET]\\\"\n--pw  [REDACTED_SECRET] = ",
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn a_literal_followed_by_a_quote_and_a_word_is_not_complete() {
    let out = redact_secrets("{\"token\":1'cd x").into_owned();
    assert!(!out.contains("cd") && out.ends_with(" x"), "{out}");
}

#[test]
fn text_joined_to_a_complete_value_belongs_to_it() {
    for value in [
        "[ab)cdefgh",
        "{ab}cdefgh",
        "[1, 2]cdefgh",
        "''ab''cdefgh;",
        "`ab`cdefgh",
    ] {
        for (key, u) in [("\"password\": ", "\nu: 1"), ("token=", " u")] {
            let out = redact_secrets(&format!("{key}{value}{u}")).into_owned();
            assert!(!out.contains("cdefgh"), "leaked: {out:?}");
            assert!(out.ends_with(u), "{out:?}");
        }
    }
}

#[test]
fn a_quote_before_a_value_does_not_close_the_outer_string() {
    for value in ["`ab9cdefgh`", "\\ab9cdefgh", " ab9cdefgh", "'ab9cdefgh'"] {
        let out = redact_secrets(&format!("\"token=\"{value} u")).into_owned();
        assert!(!out.contains("ab9cdefgh"), "leaked: {out:?}");
    }
    for clean in [
        "x \"token=\" + value",
        "x \"token=\" unchanged",
        "'\"token=\"' is empty",
        "`'token='`",
    ] {
        assert_untouched(clean);
    }
}

#[test]
fn a_placeholder_does_not_shield_what_is_joined_to_it() {
    assert_becomes(
        "password=\"[REDACTED_SECRET] tail\" u=1",
        "password=\"[REDACTED_SECRET]\" u=1",
    );
    assert_becomes(
        "token=[REDACTED_SECRET]`tail u=1",
        "token=[REDACTED_SECRET] u=1",
    );
    // A pair after a URL placeholder is only the word up to a space or `&`.
    for joined in ["redacted&abcdefgh x=1", "redacted&abcdefgh&x=1 y"] {
        let out = redact_secrets(&format!("token={joined}")).into_owned();
        assert!(!out.contains("abcdefgh"), "{out}");
    }
    for clean in [
        "token=\"[REDACTED_SECRET]\"",
        "token=\"Bearer [REDACTED_SECRET]\" u",
        "password='[REDACTED_SECRET]''",
        "{\"a\":\"token=[REDACTED_SECRET]\\r\\nu\"}",
        "{\"a\":\"token=[REDACTED_SECRET]\\nu\"}",
    ] {
        assert_untouched(clean);
    }
}

#[test]
fn quotes_in_a_word_are_paired_by_kind() {
    assert_becomes("token=a\"b'c d'e u=1", "token=[REDACTED_SECRET] u=1");
}

#[test]
fn many_unclosed_values_stay_linear() {
    for unit in [
        "\"token\":[",
        "\"token\":{\"",
        "token=\"",
        "token='",
        "token=\\\"",
        "password=a ",
        "token=",
        "token: \n",
    ] {
        let _ = redact_secrets(&unit.repeat(200_000));
    }
}

// ---- several words -------------------------------------------------

#[test]
fn an_unquoted_passphrase_is_redacted_whole() {
    for (input, want) in [
        (
            "password=correct horse battery staple",
            "password=[REDACTED_SECRET]",
        ),
        (
            "passphrase: correct horse battery staple\nuser: bob",
            "passphrase: [REDACTED_SECRET]\nuser: bob",
        ),
        (
            "password=correct horse user=bob",
            "password=[REDACTED_SECRET] user=bob",
        ),
        (
            "password=correct horse \"user\": 1",
            "password=[REDACTED_SECRET] \"user\": 1",
        ),
        (
            "x password=correct horse --host db",
            "x password=[REDACTED_SECRET] --host db",
        ),
        (
            "'password=correct horse', 'u'",
            "'password=[REDACTED_SECRET]', 'u'",
        ),
        // Only a password can hold spaces.
        ("token=abc next word", "token=[REDACTED_SECRET] next word"),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn a_value_on_the_next_line_needs_eight_characters() {
    assert_becomes(
        "password:\n  hunter2hunter2 x\n",
        "password:\n  [REDACTED_SECRET] x\n",
    );
    assert_becomes(
        "password:\n  \"pw1\"\n",
        "password:\n  \"[REDACTED_SECRET]\"\n",
    );
    assert_becomes("password:\n12345678\n", "password:\n[REDACTED_SECRET]\n");
    assert_untouched("password:\n1234567\n");
    assert_untouched("Enter password:\nlogin ok\n");
}

#[test]
fn a_secret_another_row_removed_is_left_readable() {
    assert_untouched("token: Bearer [REDACTED_SECRET]");
    assert_untouched("token=[REDACTED_SECRET], next");
    assert_untouched("(token=[REDACTED_SECRET]) next");
    assert_untouched("user [REDACTED_SECRET]: access denied");
    // Only a scheme name may stand before a placeholder.
    assert_becomes(
        "token: hunter2 [REDACTED_SECRET]",
        "token: [REDACTED_SECRET] [REDACTED_SECRET]",
    );
    // Only part of the value matched the other row.
    let aws = ["AKIA", "ABCDEFGHIJKLMNOP"].concat();
    assert_becomes(
        &format!("password={aws}-tail u=1"),
        "password=[REDACTED_SECRET] u=1",
    );
}

// ---- JSON values ---------------------------------------------------

#[cfg(feature = "json")]
#[test]
fn numbers_and_booleans_under_a_secret_key_are_redacted() {
    let mut value = serde_json::json!({
        "pin_token": 1234,
        "password": [0.5, true, null, "", {"v": 7}],
        "port": 5432,
        "ok": true,
    });
    spelsafe_redact::redact_json_string_values(&mut value);
    let gone = "[REDACTED_SECRET]";
    assert_eq!(
        value,
        serde_json::json!({
            "pin_token": gone,
            "password": [gone, gone, null, "", {"v": gone}],
            "port": 5432,
            "ok": true,
        })
    );
}

#[track_caller]
fn assert_all_gone(input: &str, secrets: &[&str]) {
    let out = redact_secrets(input);
    for secret in secrets {
        assert!(
            !out.contains(secret),
            "leaked {secret:?}\n in={:?}\nout={:?}",
            &input[input.len().saturating_sub(200)..],
            &out[out.len().saturating_sub(200)..]
        );
    }
}

/// A percent-encoded pair in free text is decoded, and its secret goes,
/// with or without raw `=`, `&` or `?` around it.
#[test]
fn an_encoded_pair_in_free_text_is_redacted() {
    for input in [
        "api_key%3DSEKRIT%20token:xyz",
        "api_key%3DSEKRIT",
        "sent api_key%3dSEKRIT to the server",
        "x%26password%3DSEKRIT%26y%3D1",
        "data=api_key%3DSEKRIT",
        "data=api_key%3DSEKRIT more",
    ] {
        assert_all_gone(input, &["SEKRIT"]);
    }
    for clean in ["width%3D100", "a%3Db c", "q=a%3Db", "100%3D"] {
        assert_untouched(clean);
    }
}

/// A flag whose value looks like a flag keeps it, and that flag is read as
/// one of its own.
#[test]
fn a_secret_flag_behind_a_kept_flag_is_read() {
    for input in [
        "tool --password --token hunter2",
        "tool --password --token=hunter2",
        "tool -p --api-key hunter2",
    ] {
        assert_all_gone(input, &["hunter2"]);
    }
}

/// `Pwd` and `Password` in an ADO.NET or ODBC connection string.
#[test]
fn a_connection_string_password_is_redacted() {
    for input in [
        "Server=db;Uid=sa;Pwd=hunter2;",
        "Server=db;User Id=sa;Password=hunter2;",
        "Driver={x};Server=db;UID=sa;PWD=hunter2",
        "conn: Server=db;Uid=sa;Pwd=hunter2; timeout=5",
    ] {
        assert_all_gone(input, &["hunter2"]);
    }
}

/// A connection-string password holds every `;` that no `key=` follows, and
/// ends at a line break.
#[test]
fn a_connection_string_password_runs_to_the_next_pair() {
    for (input, want) in [
        (
            "Server=db;Pwd=ab;cd;Encrypt=True",
            "Server=db;Pwd=[REDACTED_SECRET];Encrypt=True",
        ),
        (
            "Server=db;Pwd=ab\nnext line",
            "Server=db;Pwd=[REDACTED_SECRET]\nnext line",
        ),
    ] {
        assert_becomes(input, want);
    }
}

/// A match that starts with a wide space (`\u{3000}`, three bytes) moves the
/// scan on by that one character, not further, and so never past the end
/// of the text.
#[test]
fn a_match_that_starts_with_a_wide_space_skips_no_text() {
    let pad = "x".repeat(100);
    assert_becomes(
        &format!("{pad}\u{3000}pwd=a;b=1"),
        &format!("{pad}\u{3000}pwd=[REDACTED_SECRET];b=1"),
    );
}

/// A key inside the value of the key before it still names a value of its
/// own: the phrase of a password joined to a token by a comma goes too.
#[test]
fn a_key_joined_to_the_value_before_it_keeps_its_whole_value() {
    for input in [
        "token=abc,password=correct horse battery",
        "token=abc;password=correct horse battery",
        "api_key=abc,passphrase=correct horse battery",
    ] {
        assert_all_gone(input, &["abc", "correct", "horse", "battery"]);
    }
    // The value cut off at the `,` is taken by the key behind it.
    for input in [
        "password=ab,token=cd",
        "password=ab;token=cd",
        "token=ab,secret:cd",
        "--token ab,password=cd",
        "pass=x token=ab,api_key=cd",
    ] {
        assert_all_gone(input, &["ab", "cd"]);
    }
}

/// Inputs the differential fuzzer found: a key with punctuation in front
/// still names its value for the later rows, and a connection-string value
/// goes whole in one pass.
#[test]
fn fuzzer_found_values_go_in_one_pass() {
    for input in [
        "(password=&b=Qq7Zk9Wm>Xv3Tr8Np)'",
        "(DB_PASSWORD:&b=Qq7Zk9Wm`Xv3Tr8Np",
        "(cookie=&b=Qq7Zk9WmString(\"Xv3Tr8Np]",
        "(api_key:&b=Qq7Zk9WmSome(\"Xv3Tr8Np\"",
        "a=1;pwd={Qq7Zk9Wm}Xv3Tr8Np,\")",
        "a=1;pwd=(Some(\"Qq7Zk9Wm;Xv3Tr8Np[&b=2",
        "a=1;pwd=>;Qq7Zk9Wm,Xv3Tr8Np&b=2",
    ] {
        assert_all_gone(input, &["Qq7Zk9Wm", "Xv3Tr8Np"]);
        let out = redact_secrets(input);
        assert!(
            matches!(redact_secrets(&out), Cow::Borrowed(_)),
            "not a fixed point: {out:?}"
        );
    }
}

/// Input over the limit is cut at a line break. A quoted value whose
/// closing quote lies past the cut still loses every line kept of it.
#[test]
fn a_quoted_value_cut_by_the_input_limit_loses_every_kept_line() {
    let head = "password=\"first\nSEKRIT2\nSEKRIT3\n";
    let filler =
        "z\n".repeat((spelsafe_redact::MAX_INPUT_BYTES - head.len() - 64) / 2);
    let input = format!("{filler}{head}{}\"\n", "y".repeat(4096));
    assert!(input.len() > spelsafe_redact::MAX_INPUT_BYTES);
    assert_all_gone(&input, &["first", "SEKRIT2", "SEKRIT3"]);
    // The same value under the limit.
    let small = format!("{head}{}\"\n", "y".repeat(16));
    assert_all_gone(&small, &["first", "SEKRIT2", "SEKRIT3"]);
}
