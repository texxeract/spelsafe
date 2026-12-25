// SPDX-License-Identifier: Apache-2.0
//! Attack suite for HTTP headers and command lines.
//!
//! Each test names a way a header dump or a printed argument vector used to
//! carry a credential past the scrubber. Everything goes through the public
//! API.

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

// ---- header lines --------------------------------------------------

#[test]
fn every_credential_header_loses_its_whole_value() {
    for name in [
        "Authorization",
        "Cookie",
        "Proxy-Authorization",
        "Set-Cookie",
        "cookie",
        "HTTP_COOKIE",
        "HTTP_AUTHORIZATION",
        "X-Forwarded-Authorization",
    ] {
        for value in ["s1d", "a=b; sid=s1d; c=d", "Digest user=\"x\", r=\"y\""]
        {
            assert_becomes(
                &format!("> {name}: {value}\r\nHost: a.example"),
                &format!("> {name}: [REDACTED_SECRET]\r\nHost: a.example"),
            );
        }
    }
}

#[test]
fn every_authorization_scheme_is_redacted() {
    for value in [
        "Bot t0k3n",
        "SSWS 00abc",
        "ApiKey abc:def",
        "Bearer short",
        "Negotiate YII=",
        "t0k3n",
        "AWS4-HMAC-SHA256 Credential=x/y, SignedHeaders=host, Signature=ab",
        "Digest username=\"u\", nonce=\"\", response=\"r3sp\"",
    ] {
        assert_becomes(
            &format!("Authorization: {value}"),
            "Authorization: [REDACTED_SECRET]",
        );
    }
}

#[test]
fn a_known_scheme_stays_readable() {
    assert_untouched("Authorization: Bearer [REDACTED_SECRET]");
    assert_untouched("Authorization: Basic [REDACTED_SECRET] next words");
    assert_untouched("{'Authorization': 'Token [REDACTED_SECRET]', 'n': 1}");
    let basic = ["Authorization: Basic ", "YTpi"].concat();
    assert_becomes(&basic, "Authorization: Basic [REDACTED_SECRET]");
}

#[test]
fn a_cookie_another_row_touched_is_still_redacted_whole() {
    let key = ["AKIA", "ABCDEFGHIJKLMNOP"].concat();
    assert_becomes(
        &format!("Cookie: {key}; sid=s1d"),
        "Cookie: [REDACTED_SECRET]",
    );
    assert_becomes("Cookie: token=abc; sid=s1d", "Cookie: [REDACTED_SECRET]");
}

#[test]
fn a_header_inside_quotes_ends_at_the_quote() {
    for (input, want) in [
        (
            "curl -H 'Cookie: sid=s1d; b=c' https://a.example/",
            "curl -H 'Cookie: [REDACTED_SECRET]' https://a.example/",
        ),
        (
            "curl -H \"Cookie: a='b c'; d=e\" -v",
            "curl -H \"Cookie: [REDACTED_SECRET]\" -v",
        ),
        // The inner string is stepped over, so its quote of the outer kind
        // does not end the header.
        (
            "curl -H 'Cookie: a=\"it' s\"; sid=s1d' -v",
            "curl -H 'Cookie: [REDACTED_SECRET]' -v",
        ),
        (
            "curl -H 'Cookie: \"it' s\"; sid=s1d' -v",
            "curl -H 'Cookie: [REDACTED_SECRET]' -v",
        ),
        (
            r#"{"line":"Cookie: a=\"b c\"; sid=s1d","n":1}"#,
            r#"{"line":"Cookie: [REDACTED_SECRET]","n":1}"#,
        ),
        ("Cookie: it's=1; sid=s1d", "Cookie: [REDACTED_SECRET]"),
        ("Cookie: a=\"unclosed; sid=s1d", "Cookie: [REDACTED_SECRET]"),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn a_structured_cookie_does_not_end_the_header() {
    for value in [
        r#"prefs={"theme":"dark"}; sid=s1d"#,
        r#"ids=["a","b"]; sid=s1d"#,
        "prefs={'a':'b'}; sid=s1d",
        r#"a=b"c"; sid=s1d"#,
        "a=b'c', sid=s1d",
        r#"a=b\"c\"; sid=s1d"#,
    ] {
        assert_becomes(
            &format!("Cookie: {value}\nHost: h"),
            "Cookie: [REDACTED_SECRET]\nHost: h",
        );
        assert_becomes(
            &format!("it's x\nd'or b'x' Cookie: {value}"),
            "it's x\nd'or b'x' Cookie: [REDACTED_SECRET]",
        );
    }
    for (input, want) in [
        (
            r#"curl -H 'Cookie: p={"t":"d"}; sid=s1d' https://a.example/"#,
            "curl -H 'Cookie: [REDACTED_SECRET]' https://a.example/",
        ),
        (
            r#"{"line":"x Cookie: a=b\"c\"; sid=s1d","n":1}"#,
            r#"{"line":"x Cookie: [REDACTED_SECRET]","n":1}"#,
        ),
        (
            r#""{\"line\":\"Cookie: a='b'; sid=s1d\",\"n\":1}""#,
            r#""{\"line\":\"Cookie: [REDACTED_SECRET]\",\"n\":1}""#,
        ),
        (
            "[b'GET /', b'Cookie: a=1; b=2', b'Host: h']",
            "[b'GET /', b'Cookie: [REDACTED_SECRET]', b'Host: h']",
        ),
        (
            "I can't: curl -H 'Cookie: sid=s1d' -v",
            "I can't: curl -H 'Cookie: [REDACTED_SECRET]' -v",
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn an_unquoted_value_under_a_quoted_header_name_is_whole() {
    for (input, want) in [
        (
            "\"cookie\": a=1, b=2; sid=s1d\nhost: h",
            "\"cookie\": [REDACTED_SECRET]\nhost: h",
        ),
        (
            r#"{"authorization": Sensitive, "host": "h"}"#,
            r#"{"authorization": "[REDACTED_SECRET]", "host": "h"}"#,
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn what_is_joined_to_removed_credentials_is_redacted() {
    let id = "abcdefghijklmnopqrst";
    for (input, want) in [
        (
            format!("Authorization: Bearer {id}:s3cr3t"),
            "Authorization: [REDACTED_SECRET]",
        ),
        (
            "Authorization: Basic user:pw1".to_owned(),
            "Authorization: [REDACTED_SECRET]",
        ),
        (
            "Authorization: Token ab&cd".to_owned(),
            "Authorization: [REDACTED_SECRET]",
        ),
        (
            "Authorization: Token ab,cd".to_owned(),
            "Authorization: [REDACTED_SECRET]",
        ),
        (
            format!("x Bearer {id}:pw1 y"),
            "x Bearer [REDACTED_SECRET]:[REDACTED_SECRET] y",
        ),
    ] {
        assert_becomes(&input, want);
    }
}

#[test]
fn headers_in_maps_and_lists_are_redacted() {
    for (input, want) in [
        (
            r#"{"cookie":"sid=s1d","n":1}"#,
            r#"{"cookie":"[REDACTED_SECRET]","n":1}"#,
        ),
        (
            "{'Cookie': 'sid=s1d', 'n': 1}",
            "{'Cookie': '[REDACTED_SECRET]', 'n': 1}",
        ),
        (
            r#"{"Set-Cookie":["a=1","sid=s1d"],"n":1}"#,
            r#"{"Set-Cookie":"[REDACTED_SECRET]","n":1}"#,
        ),
        (
            "[('cookie', 'sid=s1d'), ('n', '1')]",
            "[('cookie', '[REDACTED_SECRET]'), ('n', '1')]",
        ),
        (
            "[(b'cookie', b'sid=s1d'), (b'n', b'1')]",
            "[(b'cookie', b'[REDACTED_SECRET]'), (b'n', b'1')]",
        ),
        (
            r#"["Host","a.example","Cookie","sid=s1d"]"#,
            r#"["Host","a.example","Cookie","[REDACTED_SECRET]"]"#,
        ),
        (
            "{\"Authorization\":\n  \"t0k3n\"}",
            "{\"Authorization\":\n  \"[REDACTED_SECRET]\"}",
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn text_about_headers_survives() {
    for clean in [
        "Basic authentication required",
        "the Cookie header, if sent, wins",
        "Cookie:\r\nHost: a.example",
        "Cookie: ",
        "vary on [\"Cookie\", \"Authorization\"]",
        "\"cookie\":\"\"",
        "\"cookie\":null",
        "https://a.example/?cookie=redacted&b=2",
        "cookiejar: x",
    ] {
        assert_untouched(clean);
    }
}

// ---- argument vectors ----------------------------------------------

#[test]
fn an_argument_list_is_scrubbed() {
    for (input, want) in [
        (
            "['mysql', '--password', 'pw1', '-h']",
            "['mysql', '--password', '[REDACTED_SECRET]', '-h']",
        ),
        (
            r#""mysql" "--password" "pw1" "-h""#,
            r#""mysql" "--password" "[REDACTED_SECRET]" "-h""#,
        ),
        (
            r#"["mysql","--password","pw1","-h"]"#,
            r#"["mysql","--password","[REDACTED_SECRET]","-h"]"#,
        ),
        (
            "[\n  \"--api-key\",\n  \"k1\"\n]",
            "[\n  \"--api-key\",\n  \"[REDACTED_SECRET]\"\n]",
        ),
        (
            r#"{"cmd":"[\"--token\",\"t1\",\"-v\"]"}"#,
            r#"{"cmd":"[\"--token\",\"[REDACTED_SECRET]\",\"-v\"]"}"#,
        ),
        (
            "['--password', \"it's\", '-h']",
            "['--password', \"[REDACTED_SECRET]\", '-h']",
        ),
        (
            "[b'--password', b'pw1']",
            "[b'--password', b'[REDACTED_SECRET]']",
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn a_flag_after_any_punctuation_is_seen() {
    for before in ["(", "[", "=", ",", "`", "$(", ";", "|"] {
        assert_becomes(
            &format!("x{before}--password pw1 y"),
            &format!("x{before}--password [REDACTED_SECRET] y"),
        );
    }
}

#[test]
fn a_value_that_starts_with_a_dash_is_redacted() {
    for value in ["-x9z", "--x9$z", "-", "-9", "---"] {
        assert_becomes(
            &format!("mysql --password {value} -h db"),
            "mysql --password [REDACTED_SECRET] -h db",
        );
        assert_becomes(
            &format!("['--password', '{value}', '-h']"),
            "['--password', '[REDACTED_SECRET]', '-h']",
        );
    }
}

#[test]
fn a_value_that_starts_with_an_operator_is_redacted() {
    for value in [
        "&Xk9", "|Xk9", ";Xk9", "<Xk9", ">Xk9", "&&Xk9", "<Xk9>", "<XK9",
        "<XK9>a", "<XK>9&", ";--x", "<(Xk9)",
    ] {
        assert_becomes(
            &format!("mysqldump --password {value} -h db"),
            "mysqldump --password [REDACTED_SECRET] -h db",
        );
    }
}

#[test]
fn a_flag_in_a_printed_map_is_seen() {
    for (input, want) in [
        ("{'--pwd': 'pw1'}", "{'--pwd': '[REDACTED_SECRET]'}"),
        ("{'--pwd' => 'pw1'}", "{'--pwd' => '[REDACTED_SECRET]'}"),
        ("--pwd = pw1 x", "--pwd = [REDACTED_SECRET] x"),
        ("--pwd \"--ab\"cd x", "--pwd \"[REDACTED_SECRET]\" x"),
        ("--pwd '--ab'cd x", "--pwd '[REDACTED_SECRET]' x"),
        ("--pwd : pw1 x", "--pwd : [REDACTED_SECRET] x"),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn a_placeholder_in_an_argument_does_not_shield_the_rest() {
    let id = ["AKIA", "ABCDEFGHIJKLMNOP"].concat();
    assert_becomes(
        &format!("x --password \"{id} tail\" -h"),
        "x --password \"[REDACTED_SECRET]\" -h",
    );
    assert_untouched("x --token \"Bearer [REDACTED_SECRET]\" -h");
    assert_untouched("x --password '[REDACTED_SECRET]");
}

#[test]
fn a_header_that_ends_in_a_key_takes_the_next_line() {
    for eol in ["\n", "\r\n"] {
        assert_becomes(
            &format!("Cookie: a=b; token:{eol}  s3cr3ts3cr3t{eol}Host: h"),
            &format!("Cookie: [REDACTED_SECRET]{eol}Host: h"),
        );
        assert_becomes(
            &format!("Cookie: a=b=={eol}Host: h"),
            &format!("Cookie: [REDACTED_SECRET]{eol}Host: h"),
        );
    }
}

#[test]
fn a_value_that_only_resembles_a_flag_is_redacted() {
    for value in ["-h,x", "--x\"9", "--x\\9"] {
        assert_becomes(
            &format!("x --password {value} y"),
            "x --password [REDACTED_SECRET] y",
        );
    }
    for value in ["-h x", "--ab cd", "--ab\ncd", "--ab'cd"] {
        assert_becomes(
            &format!("x --password \"{value}\" y"),
            "x --password \"[REDACTED_SECRET]\" y",
        );
    }
}

#[test]
fn a_flag_without_a_value_keeps_the_next_word() {
    for clean in [
        "--password",
        "--password --verbose",
        "--password --host=db",
        "--password -h db",
        "['--password', '--verbose']",
        "--password | less",
        "--password && ls",
        "--password > out",
        "--password, --token <FILE>",
        "[--token <API_KEY-2>], --password <FILE>...",
        "'x --password |', 'y --password --verbose'",
        "x --password --a=(",
        "x --password ; ls",
        r#"{"a":"--password --verbose","b":"--password ;"}"#,
        r#"["--password","-h"]"#,
        r#"{"cmd":"[\"--token\",\"--verbose\"]"}"#,
        "--token-file /etc/tok",
        "--passwords abc",
        "x--password abc",
        "--password \"\"",
        "--password [REDACTED_SECRET], then more",
    ] {
        assert_untouched(clean);
    }
}

#[test]
fn shell_quoting_in_a_flag_value_is_followed() {
    for (input, want) in [
        (
            "x --password pa\"ss word\" -h",
            "x --password [REDACTED_SECRET] -h",
        ),
        (
            "x --password 'it'\\''s' -h",
            "x --password '[REDACTED_SECRET]' -h",
        ),
        (
            "x --password \"a\\\"b c\" -h",
            "x --password \"[REDACTED_SECRET]\" -h",
        ),
        ("x --password 'cut off", "x --password '[REDACTED_SECRET]"),
        (
            "x --password \\\n    pw1 \\\n    -h",
            "x --password \\\n    [REDACTED_SECRET] \\\n    -h",
        ),
        (
            "'x --password pw1', y",
            "'x --password [REDACTED_SECRET]', y",
        ),
    ] {
        assert_becomes(input, want);
    }
}

#[test]
fn short_password_flags_are_seen() {
    for flag in ["--pass", "-pass", "-passin", "--passout", "--pwd", "-pw"] {
        assert_becomes(
            &format!("x {flag} pass:abc y"),
            &format!("x {flag} [REDACTED_SECRET] y"),
        );
    }
}

#[test]
fn an_auth_key_is_a_secret() {
    assert_becomes("X-Auth-Key: abc", "X-Auth-Key: [REDACTED_SECRET]");
}

#[cfg(feature = "json")]
#[test]
fn json_arrays_of_arguments_and_headers_are_scrubbed() {
    let gone = "[REDACTED_SECRET]";
    for (mut value, want) in [
        (
            serde_json::json!(["x", "--password", "pw1", "--token", "t"]),
            serde_json::json!(["x", "--password", gone, "--token", gone]),
        ),
        (
            serde_json::json!(["--password", "--verbose", "x"]),
            serde_json::json!(["--password", "--verbose", "x"]),
        ),
        (
            serde_json::json!(["--pin-token", 1234, 5]),
            serde_json::json!(["--pin-token", gone, 5]),
        ),
        (
            serde_json::json!([["Cookie", "sid=s1d"], ["Host", "h"]]),
            serde_json::json!([["Cookie", gone], ["Host", "h"]]),
        ),
        (
            serde_json::json!(["Host", "Cookie", "Authorization"]),
            serde_json::json!(["Host", "Cookie", "Authorization"]),
        ),
        (
            serde_json::json!({"HTTP_COOKIE": "sid=s1d", "cookies": {"s": 1}}),
            serde_json::json!({"HTTP_COOKIE": gone, "cookies": {"s": gone}}),
        ),
    ] {
        spelsafe_redact::redact_json_string_values(&mut value);
        assert_eq!(value, want);
    }
}

#[test]
fn many_headers_and_flags_stay_linear() {
    for unit in [
        "Cookie: ",
        "Cookie: a='",
        "\"Cookie\",[",
        "--password ",
        "--password '",
        "'--password', ",
        "--password \\\n",
        "Authorization: Bearer [REDACTED_SECRET] ",
    ] {
        let _ = redact_secrets(&unit.repeat(100_000));
    }
}
