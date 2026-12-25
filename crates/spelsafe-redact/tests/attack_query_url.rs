// SPDX-License-Identifier: Apache-2.0
//! Attack suite for query strings and URLs.
//!
//! Each test names a way a credential in a URL, a request target or a
//! form body used to reach the output, or a way such text could stop the
//! scrubber. Everything goes through the public API.

use spelsafe_redact::{
    FingerprintKey, Fingerprinter, Hit, MAX_INPUT_BYTES, redact_secrets,
    redact_secrets_with_hits,
};
use std::borrow::Cow;

/// Joins fixture fragments at runtime so realistic-looking fake tokens
/// never appear contiguously in the source (secret-scanner hygiene).
fn fx(parts: &[&str]) -> String {
    parts.concat()
}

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

#[cfg(feature = "url")]
#[track_caller]
fn assert_gone(input: &str, secret: &str) {
    let out = redact_secrets(input);
    assert!(
        !out.contains(secret),
        "leaked {secret:?}\n in={input:?}\nout={out:?}"
    );
}

// ---- nesting depth and input size ----------------------------------

#[test]
fn nested_url_chain_does_not_exhaust_the_stack() {
    // One level of `a://b?` per six bytes; the process used to abort.
    let bomb = "a://b?".repeat(200_000);
    let _ = redact_secrets(&bomb);
    let keyed = "a://b?x=".repeat(150_000);
    let _ = redact_secrets(&keyed);
    let fragments = "a://b#x=".repeat(150_000);
    let _ = redact_secrets(&fragments);
}

#[test]
fn many_small_pairs_stay_linear() {
    let pairs = format!("https://h.example/?{}", "a=b&".repeat(100_000));
    assert_untouched(&pairs);
    let question_marks = format!("https://h.example/{}", "?".repeat(300_000));
    assert_untouched(&question_marks);
}

#[cfg(feature = "url")]
#[test]
fn a_secret_nested_two_urls_deep_is_found() {
    assert_becomes(
        "https://a.example/?page=2&next=https%3A%2F%2Fb.example%2F%3Fgo%3D\
         https%253A%252F%252Fc.example%252F%253Fcode%253Dabc",
        "https://a.example/?page=2&next=redacted",
    );
}

#[cfg(feature = "url")]
#[test]
fn nesting_past_the_limit_is_redacted_not_passed_through() {
    let mut url = "https://z.example/?code=s3cr3t".to_owned();
    for _ in 0..6 {
        let value: String =
            url::form_urlencoded::byte_serialize(url.as_bytes()).collect();
        url = format!("https://h.example/?next={value}");
    }
    assert_becomes(&url, "https://h.example/?next=redacted");
}

#[cfg(feature = "url")]
#[test]
fn a_benign_nested_url_survives() {
    assert_untouched(
        "https://a.example/login?next=https%3A%2F%2Fb.example%2Fhome%3Fp%3D2",
    );
    assert_untouched("https://a.example/?u=https://b.example/?v=1");
}

#[test]
fn input_past_the_cap_is_dropped_at_a_line_break() {
    let line = "0123456789 benign words\n";
    let mut input = line.repeat(MAX_INPUT_BYTES / line.len());
    let kept = input.len();
    input.push_str("password=hunter2hunter2 straddles the cap\n");
    input.push_str("tail\n");
    assert!(kept <= MAX_INPUT_BYTES && input.len() > MAX_INPUT_BYTES);
    let fingerprinter =
        Fingerprinter::new(&FingerprintKey::from_bytes([7; 32]));
    let (out, hits) = redact_secrets_with_hits(&input, &fingerprinter);
    assert_eq!(out.len(), kept + "[REDACTED_SECRET]".len());
    assert!(out.ends_with("benign words\n[REDACTED_SECRET]"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule(), "input_limit");
    assert_eq!(
        hits[0].fingerprint(),
        fingerprinter.fingerprint(input[kept..].trim_end())
    );
}

#[test]
fn input_at_the_cap_is_scrubbed_in_full() {
    let mut input = "x ".repeat(MAX_INPUT_BYTES / 2);
    assert_eq!(input.len(), MAX_INPUT_BYTES);
    assert_untouched(&input);
    input.push('y');
    // No line break to cut at: nothing can be kept safely.
    assert_eq!(redact_secrets(&input), "[REDACTED_SECRET]");
}

// ---- every pair of a bare query string or form body ----------------

#[test]
fn every_secret_pair_of_a_form_body_is_redacted() {
    assert_becomes(
        "username=bob&password=hunter2hunter2&client_secret=cs-999999999",
        "username=bob&password=[REDACTED_SECRET]\
         &client_secret=[REDACTED_SECRET]",
    );
    assert_becomes(
        "GET /api?api_key=aaaa1111&token=bbbb2222&page=3 HTTP/1.1",
        "GET /api?api_key=[REDACTED_SECRET]&token=[REDACTED_SECRET]\
         &page=3 HTTP/1.1",
    );
    // A short value has no length floor once it is in a query.
    assert_becomes(
        "a=1&password=pw&b=2",
        "a=1&password=[REDACTED_SECRET]&b=2",
    );
}

#[test]
fn a_placeholder_first_value_does_not_shield_later_pairs() {
    assert_becomes(
        "x=1&password=redacted&client_secret=cs-999999999",
        "x=1&password=redacted&client_secret=[REDACTED_SECRET]",
    );
    assert_becomes(
        "?token=[REDACTED_SECRET]&refresh_token=rt-999999999",
        "?token=[REDACTED_SECRET]&refresh_token=[REDACTED_SECRET]",
    );
}

#[test]
fn bare_query_strings_honour_the_query_parameter_list() {
    assert_becomes(
        "GET /cb?code=4/0AbCd&state=xyz&page=1 HTTP/1.1",
        "GET /cb?code=[REDACTED_SECRET]&state=[REDACTED_SECRET]\
         &page=1 HTTP/1.1",
    );
    assert_becomes(
        "grant_type=authorization_code&code=4/0AbCd",
        "grant_type=authorization_code&code=[REDACTED_SECRET]",
    );
    // The first pair of a body has no `?` or `&` in front of it.
    assert_becomes(
        "code=4/0AbCd&state=xyz&grant_type=authorization_code",
        "code=[REDACTED_SECRET]&state=[REDACTED_SECRET]\
         &grant_type=authorization_code",
    );
    // `&amp;` in HTML and XML output.
    assert_becomes(
        "href=/cb?a=1&amp;sig=abc&amp;b=2",
        "href=/cb?a=1&amp;sig=[REDACTED_SECRET]&amp;b=2",
    );
}

#[test]
fn query_names_outside_a_query_are_prose() {
    for clean in [
        "state=running code=0 key=primary",
        "exit code=1, state=failed",
        "country_code=1&zipcode=2&keyword=x",
        "a && b",
        "x?state:code",
    ] {
        assert_untouched(clean);
    }
}

#[test]
fn bracketed_form_names_are_sensitive() {
    assert_becomes(
        "a=1&user[password]=pw1&b=2",
        "a=1&user[password]=[REDACTED_SECRET]&b=2",
    );
}

#[test]
fn each_pair_is_its_own_hit() {
    let fingerprinter =
        Fingerprinter::new(&FingerprintKey::from_bytes([7; 32]));
    let (_, hits) = redact_secrets_with_hits(
        "u=bob&password=hunter2hunter2&client_secret=cs-999999999",
        &fingerprinter,
    );
    let got: Vec<_> = hits.iter().map(Hit::fingerprint).collect();
    assert_eq!(
        got,
        [
            fingerprinter.fingerprint("hunter2hunter2"),
            fingerprinter.fingerprint("cs-999999999"),
        ]
    );
}

#[test]
fn a_body_that_opens_with_a_secret_loses_everything_after_it() {
    // The `&` may as well be part of the password.
    assert_becomes("password=pw&b=2", "password=[REDACTED_SECRET]");
    assert_becomes("x password=p&b=2 y", "x password=[REDACTED_SECRET] y");
}

#[test]
fn a_password_in_a_connection_string_may_hold_an_ampersand() {
    // `Pwd` is read as a connection-string password, which ends at the `;`
    // in front of the next `key=`.
    assert_becomes(
        "Server=db;Database=a;Pwd=aa&bbbb;Encrypt=True x",
        "Server=db;Database=a;Pwd=[REDACTED_SECRET];Encrypt=True x",
    );
    for name in ["Password", "db_password"] {
        assert_becomes(
            &format!("Server=db;Database=a;{name}=aa&bbbb;Encrypt=True x"),
            &format!("Server=db;Database=a;{name}=[REDACTED_SECRET] x"),
        );
    }
    assert_becomes(
        "Server=a&b;Password=aa&bbbb;Encrypt=True",
        "Server=a&b;Password=[REDACTED_SECRET]",
    );
    assert_becomes(
        "a=1&token=t1&b=2;password=aa&bb=3",
        "a=1&token=[REDACTED_SECRET]&b=2;password=[REDACTED_SECRET]",
    );
    assert_becomes(
        "a=1&code=c;x=[REDACTED_SECRET]&b=2",
        "a=1&code=[REDACTED_SECRET]&b=2",
    );
    assert_becomes(
        "#DB_PASSWORD=aa&bb=cc;x=1\ny",
        "#DB_PASSWORD=[REDACTED_SECRET]\ny",
    );
    assert_becomes("amp;password=aa&bb=3", "amp;password=[REDACTED_SECRET]");
}

#[test]
fn a_colon_names_a_secret_in_a_query_as_well() {
    for (input, want) in [
        ("password:%ab&cd=ef x", "password:[REDACTED_SECRET] x"),
        ("u:token=ab&cd=ef x", "u:token=[REDACTED_SECRET] x"),
        (
            "a=1&password=ab;cdtoken= x",
            "a=1&password=[REDACTED_SECRET] x",
        ),
        ("a=1&pwd=ab;pin=2&cd x", "a=1&pwd=[REDACTED_SECRET] x"),
        ("code=ab;pin=2&cd=ef x", "code=[REDACTED_SECRET] x"),
        ("a=1&pin=2&b;c=3 x", "a=1&pin=[REDACTED_SECRET]&b;c=3 x"),
        ("a=1&pin=2&b;pin=3&c x", {
            "a=1&pin=[REDACTED_SECRET]&b;pin=[REDACTED_SECRET] x"
        }),
        ("#api_key:+ab9cdefg&b=cd x", "#api_key:[REDACTED_SECRET] x"),
        ("u:ab%20c&b=cd x", "u:ab%20c&b=cd x"),
    ] {
        let out = redact_secrets(input);
        assert_eq!(out, want, "input {input:?}");
    }
    let id = fx(&["AKIA", "ABCDEFGHIJKLMNOP"]);
    assert_becomes(&format!("{id}:%ab&cd=ef x"), "[REDACTED_SECRET] x");
}

#[cfg(feature = "url")]
#[test]
fn a_colon_pair_cut_off_by_a_quote_is_redacted_whole() {
    assert_becomes(
        "https://h.example/?a=1&token:;ab9cdefg`hijk x",
        "https://h.example/?a=1&token:[REDACTED_SECRET] x",
    );
}

#[test]
fn a_pair_after_an_escaped_ampersand_ends_at_the_next() {
    assert_becomes(
        "a=1&amp;token=t1&amp;user[secret]=s1&amp;b=2 x",
        "a=1&amp;token=[REDACTED_SECRET]\
         &amp;user[secret]=[REDACTED_SECRET]&amp;b=2 x",
    );
}

#[test]
fn an_encoded_value_is_decoded_before_the_check() {
    assert_becomes(
        "GET /cb?h=Bearer%20abcdefghijklmnopqrst&b=2 HTTP/1.1",
        "GET /cb?h=[REDACTED_SECRET]&b=2 HTTP/1.1",
    );
    assert_becomes(
        "GET /cb?Bearer%20abcdefghijklmnopqrst&b=2 HTTP/1.1",
        "GET /cb?[REDACTED_SECRET]&b=2 HTTP/1.1",
    );
}

#[test]
fn a_readable_value_keeps_what_surrounds_its_secret() {
    let key = fx(&["AKIA", "ABCDEFGHIJKLMNOP"]);
    assert_becomes(
        &format!("a=1&y=id:{key}/us&b=2"),
        "a=1&y=id:[REDACTED_SECRET]/us&b=2",
    );
}

#[test]
fn a_space_in_a_form_value_is_not_a_secret() {
    assert_untouched("GET /s?q=a+b&lang=en");
    assert_untouched("https://a.example/s?q=a+b&lang=en%2Dus");
}

#[test]
fn a_placeholder_only_shields_itself() {
    // No `=` after the `&`, so this is one value, not two pairs.
    assert_becomes("token=redacted&defghijkl", "token=[REDACTED_SECRET]");
}

// ---- punctuation inside a URL --------------------------------------

#[cfg(feature = "url")]
#[test]
fn punctuation_in_a_query_does_not_end_the_scrub() {
    assert_becomes(
        "https://acct.example/c/b?sv=2022-11-02&spr=https,http&sig=aBcD%3D",
        "https://acct.example/c/b?sv=2022-11-02&spr=https,http&sig=redacted",
    );
    assert_becomes(
        "https://a.example/cb?scope=read,write&code=4/0AbCd&state=xyz",
        "https://a.example/cb?scope=read,write&code=redacted&state=redacted",
    );
    assert_becomes(
        "https://a.example/?ids[]=1&signature=abc",
        "https://a.example/?ids[]=1&signature=redacted",
    );
    for open in ["(", ")", "{", "}", "[", "]", ",", ";"] {
        let input = format!("https://a.example/?q=1{open}2&sig=s3cr3t");
        assert_becomes(
            &input,
            &format!("https://a.example/?q=1{open}2&sig=redacted"),
        );
        assert_gone(
            &format!("https://a.example/p{open}q?sig=s3cr3t"),
            "s3cr3t",
        );
    }
}

#[cfg(feature = "url")]
#[test]
fn punctuation_around_a_url_is_kept() {
    for (open, close) in [
        ("(", ")"),
        ("[", "]"),
        ("{", "}"),
        ("", ","),
        ("", ";"),
        ("[(", ")];"),
        ("`", "`"),
        ("'", "'"),
        ("<", ">"),
    ] {
        assert_becomes(
            &format!("see {open}https://a.example/?code=abc{close} now"),
            &format!("see {open}https://a.example/?code=redacted{close} now"),
        );
        assert_untouched(&format!("see {open}https://a.example/p{close} now"));
    }
}

#[cfg(feature = "url")]
#[test]
fn a_quote_inside_a_query_does_not_hide_later_pairs() {
    for quote in ["'", "\"", "`", "<", ">"] {
        assert_gone(
            &format!("https://a.example/?q=it{quote}s&sig=s3cr3t"),
            "s3cr3t",
        );
    }
}

#[cfg(feature = "url")]
#[test]
fn a_semicolon_separated_query_is_scrubbed() {
    assert_becomes(
        "https://a.example/?a=1;code=abc&b=2",
        "https://a.example/?a=1;code=redacted&b=2",
    );
    // A `;` inside a secret value belongs to the value.
    assert_becomes(
        "https://a.example/?password=ab;cd&b=2",
        "https://a.example/?password=redacted&b=2",
    );
}

#[cfg(feature = "url")]
#[test]
fn a_url_the_parser_rejects_is_still_scrubbed() {
    for (input, want) in [
        (
            "https://a.example:99999/cb?page=1&code=abc&state=xyz",
            "https://a.example:99999/cb?page=1&code=[REDACTED_SECRET]\
             &state=[REDACTED_SECRET]",
        ),
        (
            "http://a.example:port/x#/cb?code=abc",
            "http://a.example:port/x#/cb?code=[REDACTED_SECRET]",
        ),
        ("https://?code=abc", "https://?code=[REDACTED_SECRET]"),
        (
            "https://hooks.slack.com:99999/services/T0/B0/xyz",
            "https://hooks.slack.com:99999/services/redacted",
        ),
    ] {
        assert_becomes(input, want);
    }
    assert_untouched("http://{host}:{port}/health?verbose=1");
}

// ---- parameter names -----------------------------------------------

#[cfg(feature = "url")]
#[test]
fn a_hash_route_does_not_hide_its_first_parameter() {
    assert_becomes(
        "https://app.example/#/callback?code=abc&state=xyz",
        "https://app.example/#/callback?code=redacted&state=redacted",
    );
    assert_becomes(
        "https://app.example/#/access_token=abc",
        "https://app.example/#/access_token=redacted",
    );
    assert_becomes(
        "https://app.example/#!/a?b=1?sig=abc",
        "https://app.example/#!/a?b=1?sig=redacted",
    );
    assert_becomes(
        "https://app.example/#/r#code=abc",
        "https://app.example/#/r#code=redacted",
    );
    assert_untouched("https://app.example/#/token/list?page=2");
}

#[cfg(feature = "url")]
#[test]
fn encoded_and_bracketed_parameter_names_are_sensitive() {
    for name in [
        "user[password]",
        "user%5Bpassword%5D",
        "password[]",
        "token[0]",
        "client%5Fsecret",
    ] {
        assert_becomes(
            &format!("https://a.example/?{name}=pw1&b=2"),
            &format!("https://a.example/?{name}=redacted&b=2"),
        );
    }
}

#[cfg(feature = "url")]
#[test]
fn a_plus_in_a_value_does_not_hide_a_token() {
    // Form decoding turns `+` into a space; a raw b64 token keeps it.
    assert_becomes(
        "https://a.example/?h=Bearer%20ab+cdefghijklmnopqrst&b=2",
        "https://a.example/?h=redacted&b=2",
    );
}

// ---- userinfo ------------------------------------------------------

#[test]
fn every_userinfo_character_is_stripped() {
    for password in ["it's", "p@ss", "a@b@c", "x;y,z", "(a)[b]{c}", "!$&*+="] {
        assert_becomes(
            &fx(&["DATABASE_URL=postgres://app:", password, "@db.example/x"]),
            "DATABASE_URL=postgres://db.example/x",
        );
    }
}

#[cfg(feature = "url")]
#[test]
fn a_delimiter_in_a_userinfo_password_does_not_leak_it() {
    // Not legal unencoded, so the parser rejects the URL.
    for password in ["pa/ss", "pa?ss", "pa#ss"] {
        assert_becomes(
            &fx(&["postgres://app:", password, "@db.example/x"]),
            "postgres://db.example/x",
        );
    }
}

#[cfg(feature = "url")]
#[test]
fn a_rejected_userinfo_is_one_hit() {
    let fingerprinter =
        Fingerprinter::new(&FingerprintKey::from_bytes([7; 32]));
    let input = fx(&["postgres://app:", "pa/ss", "@db.example/x"]);
    let (_, hits) = redact_secrets_with_hits(&input, &fingerprinter);
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].fingerprint(),
        fingerprinter.fingerprint("app:pa/ss")
    );
    // A rejected URL without one reports nothing.
    let (out, hits) =
        redact_secrets_with_hits("http://a.example:port/x", &fingerprinter);
    assert!(matches!(out, Cow::Borrowed(_)));
    assert_eq!(hits.len(), 0);
}

#[cfg(feature = "url")]
#[test]
fn redact_url_strips_a_user_name_alone_and_checks_readable_values() {
    let key = fx(&["AKIA", "ABCDEFGHIJKLMNOP"]);
    for (input, want) in [
        (
            "https://t0k3n@a.example/p".to_owned(),
            "https://a.example/p",
        ),
        (
            format!("https://a.example/?id={key}"),
            "https://a.example/?id=redacted",
        ),
    ] {
        let mut url = url::Url::parse(&input).expect("test URL");
        assert!(spelsafe_redact::redact_url(&mut url));
        assert_eq!(url.as_str(), want);
    }
}

// ---- capability URLs -----------------------------------------------

#[cfg(feature = "url")]
#[test]
fn every_discord_webhook_form_is_redacted() {
    for (host, api) in [
        ("discord.com", "/api"),
        ("discord.com", "/api/v10"),
        ("discordapp.com", "/api/v6"),
        ("canary.discord.com", "/api"),
        ("ptb.discord.com", "/api/v9"),
        ("DISCORD.com", "/api"),
        ("discord.com.", "/api"),
        ("discord.com:443", "/api"),
    ] {
        let input = fx(&["https://", host, api, "/webhooks/123/", "t0k3n"]);
        assert_gone(&input, "t0k3n");
        assert!(
            redact_secrets(&input)
                .ends_with(&format!("{api}/webhooks/redacted"))
        );
    }
    for clean in [
        "https://discord.com/api/v10/channels/123/messages",
        "https://notdiscord.com/api/webhooks/123/abc",
        "https://discord.com.example/api/webhooks/123/abc",
        "https://discord.com/api/vx/webhooks/1/abc",
    ] {
        assert_untouched(clean);
    }
}

/// A value of the form `name:rest` keeps `name:` only when the name, decoded,
/// holds no secret of its own. Text that decodes to a secret pair ending in
/// a secret name (`api_key%3DSEKRIT%20token:`) is part of the value.
#[cfg(feature = "url")]
#[test]
fn an_encoded_pair_in_front_of_a_colon_is_not_kept_as_a_name() {
    for input in [
        fx(&[
            "https://h.example/?msg=api_key%3D",
            "SEKRIT",
            "%20token:xyz",
        ]),
        fx(&[
            "https://h.example/?a=1&data=api_key%3D",
            "SEKRIT",
            "%26auth_token:xyz",
        ]),
        fx(&[
            "https://h.example/#/r?msg=api_key%3D",
            "SEKRIT",
            "%20token:xyz",
        ]),
        fx(&["a=1&data=api_key%3D", "SEKRIT", "%26auth_token:xyz"]),
        fx(&["api_key%3D", "SEKRIT", "%20token:xyz&b=1"]),
        fx(&["password%3D", "SEKRIT", "%20token:xyz;b=1"]),
        fx(&["api_key%3D", "SEKRIT", "%20password=xyz"]),
        fx(&["a%20api_key%3D", "SEKRIT", "%20user:password=xyz"]),
    ] {
        assert_gone(&input, "SEKRIT");
        assert_gone(&input, "xyz");
    }
    // A plain name stays, so that a reader still sees what was removed.
    for (input, name) in [
        ("https://h.example/?msg=token:xyz", "msg=token:"),
        ("https://h.example/?msg=auth_token:xyz", "msg=auth_token:"),
        ("user:password=xyz", "user:password="),
        // `x=abc` is kept as plain text too, so its name may stay.
        ("x%3Dabc%20token:xyz;b=1", "x%3Dabc%20token:"),
    ] {
        assert_gone(input, "xyz");
        assert!(
            redact_secrets(input).contains(name),
            "lost the name in {input:?}"
        );
    }
}
