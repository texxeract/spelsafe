//! Regression suite for an adversarial (hostile) review of the scrubber.
//!
//! Every test here reproduces a finding against the public API: a leak
//! the reference sanitizer this crate replaced did not have, a secret shape that passed
//! through, or benign text the scrubber mangled.

use spelsafe_redact::{REDACTED, redact_secrets};
use std::borrow::Cow;

/// Joins fixture fragments at runtime so realistic-looking fake tokens
/// never appear contiguously in the source (secret-scanner hygiene).
fn fx(parts: &[&str]) -> String {
    parts.concat()
}

#[track_caller]
fn assert_scrubbed(input: &str, secret: &str) {
    let out = redact_secrets(input);
    assert!(
        !out.contains(secret),
        "leaked {secret:?}\n in={input:?}\nout={out:?}"
    );
}

#[track_caller]
fn assert_untouched(input: &str) {
    let out = redact_secrets(input);
    assert_eq!(out, input, "mangled clean input");
    assert!(
        matches!(out, Cow::Borrowed(_)),
        "allocated for clean input {input:?}"
    );
}

// ---- Parity with the reference sanitizer -------------------------------

/// Reference sanitizer positive Bearer vectors, verbatim.
const REFERENCE_POSITIVE: &[(&str, &str)] = &[
    (
        "Bearer abcde+fghijklmnopqrstuvwxyz012345",
        "Bearer [REDACTED_SECRET]",
    ),
    (
        "Bearer abcdefghijklmnop+secret_suffix",
        "Bearer [REDACTED_SECRET]",
    ),
    (
        "Bearer sk-abcdefghijklmnopqrst+secret_suffix",
        "Bearer [REDACTED_SECRET]",
    ),
    (
        "Bearer AKIAABCDEFGHIJKLMNOP/~secret_suffix",
        "Bearer [REDACTED_SECRET]",
    ),
    (
        "Bearer AbcdefghijklMN09._~+/-==; echo done",
        "Bearer [REDACTED_SECRET]; echo done",
    ),
    (
        "authorization: bEaReR\tabcdefghijklmnop",
        "authorization: Bearer [REDACTED_SECRET]",
    ),
    ("Bearer   abcdefghijklmnop", "Bearer [REDACTED_SECRET]"),
];

/// Reference sanitizer negative Bearer vectors, verbatim: unchanged.
const REFERENCE_NEGATIVE: &[&str] = &[
    "Bearer of good news",
    "Bearer abcdefghijklmno",
    "NotABearer abcdefghijklmnop",
    "Bearerabcdefghijklmnop",
    "Bearer\nabcdefghijklmnop",
    "Bearer\u{a0}abcdefghijklmnop",
    "Bearer abcdefghijklmno\u{212a}",
];

#[test]
fn reference_positive_bearer_vectors() {
    for (input, want) in REFERENCE_POSITIVE {
        assert_eq!(redact_secrets(input), *want, "input {input:?}");
    }
}

#[test]
fn reference_negative_bearer_vectors() {
    for input in REFERENCE_NEGATIVE {
        assert_untouched(input);
    }
}

#[test]
fn reference_differential_rows_are_scrubbed() {
    let sk = fx(&["sk-", "0123456789abcdefghijKLMN"]);
    let rows = [
        ("password=hunt,er2hunter2".to_owned(), "hunt,er2hunter2"),
        ("token=abc&defghijkl".to_owned(), "abc&defghijkl"),
        ("secret: P@ss,w0rd!xyz".to_owned(), "P@ss,w0rd!xyz"),
        (fx(&["q=key%3D", &sk]), "0123456789abcdefghijKLMN"),
        (
            "Authorization: Bearer ab/cdEFgh+ijKLmnOPqrST==".to_owned(),
            "cdEFgh+ijKLmnOPqrST",
        ),
    ];
    for (input, secret) in &rows {
        assert_scrubbed(input, secret);
    }
}

// ---- placeholder brackets must not end the URL scrub ---------------

#[cfg(feature = "url")]
#[test]
fn url_query_after_prefixed_key_is_still_scrubbed() {
    let input = fx(&[
        "GET https://idp.example.com/cb?client=xai-",
        "abc123XYZdef456GHIjkl789",
        "&code=SplxlOBeZQQYbYS6WxSbIA&state=af0ifjsldkj",
    ]);
    assert_scrubbed(&input, "SplxlOBeZQQYbYS6WxSbIA");
    assert_scrubbed(&input, "af0ifjsldkj");
}

#[cfg(feature = "url")]
#[test]
fn url_query_after_jwt_is_still_scrubbed() {
    let input = fx(&[
        "https://idp.example.com/cb?hint=eyJhbGciOiJSUzI1NiJ9",
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz",
        "&session_id=S3SS10N-0000-1111",
    ]);
    assert_scrubbed(&input, "S3SS10N-0000-1111");
}

// ---- key-context blind spots ---------------------------------------

#[test]
fn json_keyed_value_in_text_is_scrubbed() {
    assert_scrubbed(
        r#"{"password":"hunter2hunter2","user":"bob"}"#,
        "hunter2hunter2",
    );
}

#[test]
fn prefixed_and_compound_keys_are_scrubbed() {
    assert_scrubbed("DB_PASSWORD=hunter2hunter2", "hunter2hunter2");
    assert_scrubbed(
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "wJalrXUtnFEMI/K7MDENG",
    );
    assert_scrubbed(
        "user[password]=hunter2hunter2&user[email]=a@b.c",
        "hunter2hunter2",
    );
    assert_scrubbed("my_password=abcdefghij", "abcdefghij");
    assert_scrubbed("clientSecret: 0aB1cD2eF3gH4iJ5", "0aB1cD2eF3gH4iJ5");
}

#[test]
fn quoted_passphrase_with_spaces_is_scrubbed() {
    assert_scrubbed(
        r#"password: "correct horse battery staple""#,
        "horse battery staple",
    );
}

#[test]
fn cli_secret_flag_is_scrubbed() {
    assert_scrubbed("mysql --password hunter2hunter2 -h db", "hunter2hunter2");
}

#[cfg(feature = "json")]
#[test]
fn structured_json_sensitive_keys_are_scrubbed() {
    let mut value = serde_json::json!({
        "password": "hunter2hunter2",
        "nested": { "client_secret": "0aB1cD2eF3gH4iJ5kL6m", "pin": "1234" },
        "list": [{ "api_key": "short" }],
        "user": "bob",
    });
    spelsafe_redact::redact_json_string_values(&mut value);
    let text = value.to_string();
    assert!(!text.contains("hunter2hunter2"), "leaked: {text}");
    assert!(!text.contains("0aB1cD2eF3gH4iJ5kL6m"), "leaked: {text}");
    assert!(!text.contains("short"), "leaked short keyed value: {text}");
    assert_eq!(value["user"], "bob");
    assert_eq!(value["nested"]["pin"], "1234");
}

// ---- URL credential gaps -------------------------------------------

#[test]
fn userinfo_is_stripped_for_any_scheme() {
    assert_scrubbed(
        "HTTPS://admin:hunter2hunter2@db.example.com/",
        "hunter2hunter2",
    );
    assert_scrubbed(
        "postgres://app:S3cr3tPassw0rd@db.internal:5432/app",
        "S3cr3tPassw0rd",
    );
    assert_scrubbed(
        "https://deploy:pa;ss-word-123@git.example.com/r.git",
        "pa;ss-word-123",
    );
    assert_scrubbed(
        "https://admin:hunter2hunter2@[2001:db8::1]:8443/x",
        "hunter2hunter2",
    );
}

#[cfg(feature = "url")]
#[test]
fn url_gaps_are_scrubbed() {
    assert_scrubbed(
        "https://example.com/cb?next=Bearer%20abcdefghijklmnop1234",
        "abcdefghijklmnop1234",
    );
    assert_scrubbed(
        &fx(&[
            "https://hooks.slack.com/services/T00000000/B00000000/",
            "XXXXXXXXXXXXXXXXXXXXXXXX",
        ]),
        "XXXXXXXXXXXXXXXXXXXXXXXX",
    );
    let sig = "fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f";
    assert_scrubbed(
        &fx(&[
            "https://bucket.s3.amazonaws.com/k?X-Amz-Algorithm=AWS4",
            "&X-Amz-Signature=",
            sig,
        ]),
        sig,
    );
    assert_scrubbed("https://[2001:db8::1]:8443/cb?code=Spl0xOBe", "Spl0xOBe");
}

// ---- missing secret shapes -----------------------------------------

#[test]
fn missing_shapes_are_scrubbed() {
    assert_scrubbed(
        "Authorization: Basic dXNlcjpodW50ZXIyaHVudGVyMg==",
        "dXNlcjpodW50ZXIyaHVudGVyMg",
    );
    assert_scrubbed(
        "Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b",
        "9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b",
    );
    assert_scrubbed(
        &fx(&[
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
        ]),
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
    );
    assert_scrubbed(
        &fx(&[
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF2qL5ABCAC0",
            "\n-----END PGP PRIVATE KEY BLOCK-----",
        ]),
        "lQOYBF2qL5ABCAC0",
    );
    assert_scrubbed(
        &fx(&["xoxc-", "1234567890-1234567890123-abcdef0123456789"]),
        "abcdef0123456789",
    );
}

// ---- benign URLs come back verbatim and borrowed -------------------

#[test]
fn benign_urls_are_not_rewritten() {
    for input in [
        "see https://example.com for docs",
        "https://Docs.Example.COM/Guide",
        "https://example.com/search?q=rust%20regex",
        "https://example.com/login?next=/home",
        "https://example.com:443/x",
        "https://example.com/feed?debug",
        "https://docs.rs/regex/latest/regex/#syntax",
    ] {
        assert_untouched(input);
    }
}

#[cfg(feature = "url")]
#[test]
fn redacted_url_keeps_unrelated_query_text_verbatim() {
    let out = redact_secrets(
        "https://example.com/cb?q=rust%20regex&debug&code=abc12345",
    );
    assert!(out.contains("q=rust%20regex&debug&"), "rewritten: {out}");
    assert!(!out.contains("abc12345"), "leaked: {out}");
}

// ---- Vendor crate names are not API keys -------------------------------

#[test]
fn vendor_crate_names_are_not_api_keys() {
    for input in [
        "Compiling xai-grok-shell-session-support v0.1.0",
        "~/src/project/crates/codegen/xai-grok-plugin-marketplace/src/lib.rs",
        "xai-grok-pager-pty-harness",
        "xai-grok-subagent-resolution",
        "xai-grok-sampling-types",
    ] {
        assert_untouched(input);
    }
}

#[test]
fn placeholder_is_stable_under_rescan() {
    let once = redact_secrets("token=abcdefghij secret: P@ss,w0rd!xyz");
    let twice = redact_secrets(&once);
    assert_eq!(once, twice);
    assert!(once.contains(REDACTED));
}
