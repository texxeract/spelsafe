// SPDX-License-Identifier: Apache-2.0
//! Attack suite for scan time: inputs that make a naive scanner read the
//! rest of the text once per key.
//!
//! Each unit is repeated to a short and to a long text. A linear scan takes
//! `GROWTH` times as long on the long one and a quadratic scan `GROWTH`
//! squared; the limit is the geometric mean of the two, so neither a slow
//! machine nor a debug build changes the verdict. Time is the processor
//! time of the scanning thread, so other work on the machine does not
//! change it either.

use spelsafe_redact::redact_secrets;
use std::time::Duration;

const SHORT: usize = 32 * 1024;
const GROWTH: u32 = 8;

/// `unit` repeated to about `growth` times [`SHORT`].
fn repeated(unit: &str, growth: u32) -> String {
    let times = SHORT / unit.len();
    (0..growth).map(|_| unit.repeat(times)).collect()
}

/// The geometric mean of linear and quadratic growth.
fn limit() -> f64 {
    f64::from(GROWTH).powf(1.5)
}

/// The processor time this thread has used so far. Wall time also counts
/// the time other processes hold the processor, so on a loaded machine it
/// measures the load as much as the scan.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn used() -> Duration {
    let now =
        rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    Duration::try_from(now).unwrap_or_default()
}

/// Wall time, where no per-thread processor clock is available.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn used() -> Duration {
    use std::{sync::OnceLock, time::Instant};
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

/// The fastest of `runs` scrubs of `text`.
fn fastest(text: &str, runs: usize) -> Duration {
    (0..runs)
        .map(|_| {
            let start = used();
            std::hint::black_box(redact_secrets(text));
            used().saturating_sub(start)
        })
        .min()
        .unwrap_or_default()
}

#[track_caller]
fn assert_linear(unit: &str, tail: &str) {
    assert_grows_linearly(|growth| repeated(unit, growth) + tail, unit);
}

#[track_caller]
fn assert_grows_linearly(text: impl Fn(u32) -> String, what: &str) {
    let short = fastest(&text(1), 5).as_secs_f64();
    let long = text(GROWTH);
    // A busy machine can slow one run down, not three.
    let linear =
        (0..3).any(|_| fastest(&long, 1).as_secs_f64() / short < limit());
    assert!(linear, "{what:?} grows faster than linear");
}

#[test]
fn kept_flag_values_stay_linear() {
    for unit in [
        "-pw\"\"\n",
        "-pw --a=( ",
        "-pw '--a=\"( ",
        "-pw\"\"--a= ",
        "--password <A",
        "--password ; ",
        "--password \"\"\"\" ",
    ] {
        assert_linear(unit, "");
        assert_linear(unit, "\"");
    }
}

/// A literal under a quoted key ends at every quote a key can have: at a
/// backtick as well, which JSON and Python do not use.
#[test]
fn keys_in_backticks_stay_linear() {
    for unit in [":token`", "--token`:", "#:=api_key`", "a=)/api_key`:"] {
        assert_linear(unit, "");
    }
}

#[test]
fn yaml_block_headers_stay_linear() {
    for unit in [
        "token: |\n",
        "token: |\\n",
        "token: |\n \n",
        "token: |# ",
        "token: |#",
        "cookie: >-\\n ",
        "- - token: |\n",
    ] {
        assert_linear(unit, "");
    }
}

#[test]
fn escapes_and_colour_codes_stay_linear() {
    for unit in [
        "\u{1b}[0m",
        "password\u{1b}[0m",
        "token\u{1b}[0m=\u{1b}[0m",
        "[0;",
        "\\u001b[",
        "cookie\\e[1;",
    ] {
        assert_linear(unit, "");
    }
}

#[test]
fn kept_headers_stay_linear() {
    for unit in [
        "?authorization=<",
        "&authorization=<",
        "authorization: \"[REDACTED_SECRET]\"\"\n",
        "cookie: \"\"\n",
        "\"cookie\":\"\"\"\"\n",
        "'cookie: a' ",
        "\"cookie: a=\\\"b ",
    ] {
        assert_linear(unit, "");
        assert_linear(unit, "\"");
    }
}

#[test]
fn unclosed_quotes_in_words_stay_linear() {
    for unit in [
        "x\\\"b ",
        "x'\\\"b ",
        "x\"\"b ",
        "x\"'\"'\"b ",
        "x`b\\` ",
        // A quote behind a backslash and the other kind of quote.
        "'c'\\\"b ",
        "\"c\"\\'b ",
        "`c`\\\"b ",
    ] {
        assert_linear(&format!("token=a{unit}"), "");
        assert_linear(&format!("password=a {unit}"), "");
        assert_linear(&format!("--password a{unit}"), "");
        assert_linear(&format!("\"token\":a{unit}"), "");
        // One key, then only words.
        let words = |growth| format!("password={}", repeated(unit, growth));
        assert_grows_linearly(words, unit);
    }
}

/// One word made only of quotes: every quote in it starts a search, and a
/// search steps over the quotes of the idioms it meets (`'"'"`, `\''`).
#[test]
fn a_word_of_quotes_stays_linear() {
    for unit in ["\"'", "'\"", "\"'\"'x", "''", "'\\'", "\"\\\"'", "`\""] {
        for key in ["token=a", "password=a ", "--password a", "\"token\":a"] {
            let word = |growth| format!("{key}{}\n", repeated(unit, growth));
            assert_grows_linearly(word, unit);
        }
    }
}

#[test]
fn unclosed_values_stay_linear() {
    for unit in [
        "token=\\\"a\\\\\\\"\n",
        "token=\\\"a\n",
        "token=a\"b\\\"c\n",
        "token=a'b\\'c\n",
        "token=\"a\\\"\ntoken='a\\'\n",
        "token=\"\"\"\n",
        "token='\"'\"'\n",
        "[REDACTED_SECRET]:\"\" ",
        "[REDACTED_SECRET]: ",
        "\"token\":[\"",
        "\"token\":1x",
        "\"token=\"",
        "\"token=\";",
        "token=\"'\"'\"",
        "a=1;token=x&",
        "a;token=",
        "token=a,token=",
        ",token=a",
        ",aaaaaaaaaaaa",
        ";pwd=",
        ";pwd={",
        ";pwd={}}",
        "pwd=a;b=",
        "--password --token ",
        "a%3Db",
        "token=a%3D",
    ] {
        assert_linear(unit, "");
        assert_linear(unit, "\"");
        assert_linear(unit, "\"x");
    }
}

/// A connection-string password is read as one when a `;` and the next
/// `key=` follow it. A kept one (`Pwd=""`) is followed by the next `Pwd=`,
/// and finding that `;key=` again for each would read the rest of the text
/// each time.
#[test]
fn kept_connection_passwords_stay_linear() {
    for unit in [
        "(pwd=\"\"",
        ",pwd=''",
        "pwd=\"x\",",
        "{pwd=\"\" ",
        ",pwd=***",
        "(pwd=",
    ] {
        assert_linear(unit, ";a=");
        assert_linear(unit, ";a=\n");
        assert_linear(unit, "");
    }
}

/// Every nesting depth needs a search of its own, so the depth is bounded.
#[test]
fn deeply_escaped_quotes_stay_linear() {
    let text = |growth: u32| {
        let len: usize = (0..growth).map(|_| SHORT).sum();
        (0_usize..)
            .take_while(|escapes| escapes * escapes < 2 * len)
            .flat_map(|n| ["token=".to_owned(), "\\".repeat(n) + "\"a\n"])
            .collect()
    };
    assert_grows_linearly(text, "ever deeper quotes");
}
