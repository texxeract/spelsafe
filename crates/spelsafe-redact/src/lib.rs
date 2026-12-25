// Derived from xai-grok-secrets/src/sanitizer.rs, Copyright 2023-2026
// SpaceXAI, licensed under the Apache License, Version 2.0. Modified by
// Texxeract (see NOTICE).
// SPDX-License-Identifier: Apache-2.0
//! The single secret scrubber for the `spelsafe` family.
//!
//! Every outbound byte stream that may carry credentials — telemetry,
//! crash reports, logs, transcripts — passes through [`redact_text`]
//! (secrets via [`redact_secrets`], then filesystem paths via
//! [`redact_user_paths`]) before it leaves the process.
//!
//! ```
//! let line = "Authorization: Bearer abcdefghijklmnop1234";
//! assert_eq!(
//!     spelsafe_redact::redact_secrets(line),
//!     "Authorization: Bearer [REDACTED_SECRET]",
//! );
//! ```
//!
//! # Design invariants
//! - **One table.** Every secret pattern lives in exactly one row of a
//!   private pattern table. The fast-path [`regex::RegexSet`] and the
//!   per-pattern replacement passes are both derived from that table, so
//!   they cannot drift apart.
//! - **URLs first.** The URL row runs before any row that inserts
//!   [`REDACTED`], so it sees each URL as it was written. The `<user>`
//!   placeholder does end a URL match, so secrets are redacted before user
//!   paths are folded to [`REDACTED_USER_SEGMENT`]; [`redact_text`] runs
//!   both in that order.
//! - **One pair scrubber.** Parsed URLs, bare query strings and form
//!   bodies all go through the same pair scrubber, so a parameter that is
//!   secret in one is secret in all three.
//! - **Bounded work.** A URL inside a query value is followed two levels
//!   deep; a value with more encoding below that is redacted unread. Input
//!   past [`MAX_INPUT_BYTES`] is dropped, never passed through.
//! - **Borrow when unchanged.** Text that comes out identical comes back
//!   as [`Cow::Borrowed`], and text matching no pattern returns before
//!   any allocation. A URL is re-serialized only when something in it was
//!   redacted.
//! - **Hits come from the same pass.** [`redact_secrets_with_hits`] and
//!   [`redact_text_with_hits`] run the one table pass that
//!   [`redact_secrets`] runs and report each change as a [`Hit`]: the row
//!   name and a fingerprint of the removed span, never the value.
//!   No caller re-matches the text to learn what was redacted.
//! - **Fingerprints are keyed.** A fingerprint is HMAC-SHA256 under a
//!   [`FingerprintKey`] held in a secret store, and a [`Fingerprinter`] exists only with
//!   a key. An unkeyed hash of a PIN or a short password can be reversed by
//!   enumerating candidates; a keyed one cannot without the key.
//!   Fingerprints are derived: rotating the key means re-fingerprinting
//!   from the source records.
//! - **Features degrade, never break.** `json` and `url` are on by default;
//!   with `url` disabled a URL is scrubbed as a bare query string, capability
//!   URL paths are kept, and every other pattern, including the userinfo
//!   strip, still applies.
//!
//! # What it finds, and what it cannot
//! A secret is found by its own shape or by what stands in front of it:
//! - PEM and PGP private keys, JWTs, `Bearer` tokens and URL userinfo;
//! - tokens with an issuer's prefix: `sk-`/`sk_` keys (`OpenAI`, Anthropic,
//!   Stripe), xAI, AWS access-key ids, GitHub, GitLab, Slack, Google, npm,
//!   `PyPI`, Hugging Face, Docker Hub, `DigitalOcean`, Shopify, `SendGrid`,
//!   `HashiCorp` Vault, Tailscale and age;
//! - a value behind a name that says it is one and a `=` or `:`
//!   (`password=`, `api_key:`), behind a flag (`--token`), in a header
//!   (`Cookie:`) or in a query (`?code=`). Colour codes may stand around the
//!   separator, and a YAML block (`password: |`) goes with its lines.
//!
//! Everything else goes through unchanged. In particular:
//! - a bare password or random string in prose, and a token of an issuer not
//!   listed here;
//! - a password behind a one-letter flag (`-u user:pw`, `-psecret`);
//! - a name and a value joined by anything but `=` or `:`: XML elements
//!   (`<password>x</password>`), SQL (`PASSWORD 'x'`, `IDENTIFIED BY 'x'`),
//!   `.netrc`, `password -> x`, a tuple (`("password", "x")`), a pair of
//!   attributes (`key="password" value="x"`) and a multipart form field;
//! - names that also mean something else, outside a query: `pass`, `pwd`,
//!   `pin` and `key` on their own (`"pass": "x"`), and plural names
//!   (`passwords`);
//! - a token written straight behind an ASCII letter, digit or `_`;
//! - a URL password that holds an unencoded `/`, `?` or `#`, which is not a
//!   valid URL (`postgres://u:12/x@host`).
//!
//! This is a safety net under code that keeps secrets out of its logs, not a
//! replacement for it.
//!
//! # Deliberate trade-offs
//! Where text is ambiguous the scrubber removes too much rather than too
//! little:
//! - Text that opens with `password=` (or any secret key) is read as one
//!   assignment, so `password=a&b=2` loses `&b=2` too. A `&` in the password
//!   looks exactly the same.
//! - An unquoted password may hold spaces, so it runs to the end of its
//!   line or to the next `key=`, `key:`, flag, quote or bracket:
//!   `password=x for bob` loses `for bob`. Other secrets end at a space, and
//!   so does a password with a query pair in it (`password=a&b=2 c`).
//! - A `Cookie`, `Set-Cookie` or `Authorization` line loses everything after
//!   the name, unless a known scheme (`Bearer`, `Basic`, `Token`) lets only
//!   the credentials go.
//! - A flag's value that looks like a flag itself (`--verbose`, `-h`) is taken
//!   for one and kept. `-x9` and `--x9$` are taken for values.
//! - A colour code behind an unquoted value goes with it, and it does not
//!   hide the next key from a password: in coloured output
//!   `password=x user=bob` can lose `user=bob`.
//! - A value has no minimum length (`token=t` is redacted), except on the
//!   line after its key, where a bare word under eight characters is kept.
//! - An unclosed quote takes the rest of its line, and an unclosed `[` or
//!   `{` under a quoted key takes the rest of the text. A quote behind more
//!   than 31 backslashes is taken to be unclosed. In input cut at
//!   [`MAX_INPUT_BYTES`], a quoted value left open takes all that is kept.
//! - A `,` or `;` with a secret key behind it ends an unquoted value, so
//!   `token=a,password=b c` loses both values; a secret that itself holds
//!   `,password=` keeps that much of it.
//! - `Pwd=` names a password only in a connection string: behind a `;`, or
//!   in front of one and the next `key=`. A shell's `;PWD=/x` loses `/x`.
//!   Its value runs to the `;` of the next `key=` or to the end of the
//!   line, so `Pwd=a; then more` loses `then more`.
//! - A word holding an encoded `=` (`%3D`) is decoded as a pair, and goes
//!   whole when it holds a secret: `q=key%3Dsk-…` loses `key%3D` too.
//! - A letter or digit right behind a closing quote or a placeholder goes on
//!   with the value: `token="a"b` and `token=[REDACTED_SECRET]b` lose the
//!   `b`.
//! - After a string that ends in a key (`"token=" x9y8z7w6`) the next word
//!   goes, unless it is short or made of letters alone.
//! - The `<NAME>` of a usage text is kept after a flag only in uppercase;
//!   `--token <name>` loses it.
//! - A form body with a secret name behind a `;` loses everything from the
//!   first secret of that pair to its end.
//! - A sensitive query value runs to the next `&`, over any `;`, `?`, `#`
//!   or `,` inside it.
//! - Home directories and usernames are matched in either case on every
//!   system, in paths only. A username of one or two letters is matched only
//!   directly under `home` or `Users`.
//! - With no home or username known, the name after `/home/` runs to the next
//!   separator if one follows on the line, spaces included, so
//!   `/home/bob or a/b` loses `or a`.
//! - In a URL the parser rejects, everything up to the last `@` is taken to
//!   be userinfo.
//! - `code`, `state`, `key` and the other names that are secret only in a
//!   query are left alone in prose (`state=running`).
//! - Brackets, commas and semicolons at the very end of a URL are kept as
//!   punctuation, even if a secret happened to end with them.

// Compiles and runs the README's examples with the doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

use hmac::digest::KeyInit;
use hmac::digest::generic_array::GenericArray;
use hmac::{Hmac, Mac};
use regex::{Captures, Regex, RegexSet};
use sha2::Sha256;
use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;
use value::{Scan, Value, WordEnd};
use zeroize::Zeroizing;

mod paths;
mod value;

pub use paths::{UserPathEnv, redact_user_paths};

/// Replacement for a redacted secret.
pub const REDACTED: &str = "[REDACTED_SECRET]";
/// Replacement for the value of a sensitive URL query parameter. Plain
/// letters so `form_urlencoded` never percent-encodes it.
pub const REDACTED_URL_VALUE: &str = "redacted";
/// Replacement for a path segment equal to the OS username.
pub const REDACTED_USER_SEGMENT: &str = "<user>";

/// Bearer replacement normalizes the scheme so the header stays readable.
const BEARER_REPLACEMENT: &str = "${1}Bearer [REDACTED_SECRET]";
/// Keeps the escape in front of a token (`$1`), if there is one.
const TOKEN_REPLACEMENT: &str = "${1}[REDACTED_SECRET]";
/// Keeps the header name (`$1`) and the scheme (`$2`).
const AUTH_SCHEME_REPLACEMENT: &str = "$1$2 [REDACTED_SECRET]";
/// Keeps the scheme (`$1`) and drops the userinfo.
const USERINFO_REPLACEMENT: &str = "$1";
/// Longest input the table runs over, in bytes.
///
/// Text past the last line break before this limit is replaced by one
/// [`REDACTED`], never passed through: a longer input would let one
/// caller-supplied string hold a CPU for as long as it likes. Work is linear
/// in the input. The costliest input of this size found so far,
/// `'Authorization:%3D$` over and over, takes 3.4 seconds on a server core.
/// Split larger streams into records first.
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Decoded query values examined inside one another (a `next=` URL that
/// carries a `next=` URL). A value that still has encoded text below this
/// level is redacted unread.
const MAX_NESTED_VALUES: u8 = 2;
/// Closing or separating punctuation that belongs to the text around a URL
/// when it ends one.
const TRAILING_PUNCTUATION: [char; 8] =
    ['(', ')', '[', ']', '{', '}', ',', ';'];

/// The key names whose value is a secret.
///
/// One source for the assignment row, the CLI-flag row and the structured
/// key matcher, so text and structured scrubbing agree on what a secret key
/// is. A listed word may be followed by what a program adds to it
/// (`SECRET_KEY_BASE`, `password_confirmation`, `password2`); anything else
/// after it names something about the secret (`token_count`,
/// `password_hint`) and does not match.
macro_rules! secret_key_core {
    () => {
        concat!(
            r"(?:(?:api|access|private|secret|account|encryption",
            r"|signing|master|auth)[_-]?key",
            r"|token|secret(?:[_-]?id)?|passw(?:or)?d|passphrase",
            r"|[_-](?:pass|pwd))",
            r"(?:[_-]?(?:key|base|confirm(?:ation)?|verify|repeat",
            r"|old|new|current|previous|value|plain|text|raw",
            r"|b64|base64|hex|[0-9]+))*",
        )
    };
}

/// The header names whose value is a credential in its entirety.
///
/// One source for the `credential_header` row and the structured key
/// matcher. Any prefix may precede them (`HTTP_COOKIE`).
macro_rules! credential_header_core {
    () => {
        concat!(r"(?:[a-z0-9_.-]*[_.-])?", r"(?:authorization|cookies?)",)
    };
}

/// A command-line flag whose value is a secret. One source for the
/// `cli_secret_flag` row and for JSON argument arrays.
macro_rules! secret_flag_core {
    () => {
        concat!(
            r"--?(?:[a-z0-9_.-]*",
            secret_key_core!(),
            r"|pass(?:in|out)?|pwd?)",
        )
    };
}

/// A terminal colour code, raw or as escaped text (`\u001b[0m`). Colouring
/// loggers write them between a key, its separator and the value.
macro_rules! colour_code {
    () => {
        r"(?:\x1b|\\(?:x1b|u001b|u\{1b\}|033|e))\[[0-9;]*m"
    };
}

/// White space and colour codes around a separator.
macro_rules! gap {
    () => {
        concat!(r"(?:\s|", colour_code!(), ")*")
    };
}

/// A text escape (`\n`, `\x0a`, `\u000a`), a percent-escape or a colour
/// code. Each can end in a letter or digit, so a word right behind one has
/// no word boundary in front of it.
macro_rules! escape {
    () => {
        concat!(
            r"\\(?:[abefnrtv0]|x[0-9A-Fa-f]{2}",
            r"|u(?:[0-9A-Fa-f]{4}|\{[0-9A-Fa-f]{1,6}\}))",
            r"|%[0-9A-Fa-f]{2}",
            r"|\x1b\[[0-9;]*m|\[[0-9;]+m",
        )
    };
}

/// Where a token or a header name can start: at a word or behind an escape.
/// Only ASCII letters make a word here: Japanese and Chinese text puts no
/// space in front of a token.
macro_rules! token_start {
    () => {
        concat!("(?:", escape!(), r"|(?-u:\b))")
    };
}

/// Finds the secret value of one match of a key-context row.
type FindValue = for<'t> fn(
    text: &'t str,
    caps: &Captures<'t>,
    scan: &mut Scan,
) -> Option<Value<'t>>;

/// How a matched pattern is rewritten.
#[derive(Clone, Copy, Debug)]
enum Replacement {
    /// `regex` replacement string (`$n` group references are expanded).
    Template(&'static str),
    /// The row matches a key and the start of its value (`head` is what
    /// comes before the value); the function says where the value ends.
    Value(FindValue),
    /// A URL: see [`scrub_url_text`].
    #[cfg(feature = "url")]
    UrlScrub,
    /// A query string or form body: see [`scrub_query_text`].
    QueryScrub,
}

/// One row of the pattern table.
#[derive(Debug)]
struct Pattern {
    /// Stable identifier, used by tests and diagnostics.
    name: &'static str,
    /// Regex source. Compiled once into [`COMPILED`] and [`MATCH_ANY`].
    source: &'static str,
    replacement: Replacement,
}

/// THE pattern table. Rows are applied in order: PEM blocks first so a
/// key body is never half-eaten by a narrower pattern, then the URL rows
/// (see the module invariants), then the specific shapes, and the generic
/// key-context rows last so specific shapes win.
const PATTERNS: &[Pattern] = &[
    // PEM/PGP private-key block (any key type), body included. `(?s)` so
    // `.` spans the body; a block with no END line (a truncated paste)
    // runs to the end of the input.
    Pattern {
        name: "pem_private_key",
        source: concat!(
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----",
            r".*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
        ),
        replacement: Replacement::Template(REDACTED),
    },
    // `scheme://user:pass@` for any scheme. Runs without the `url`
    // feature, and before the url row so a `'` in a password cannot
    // truncate the URL match. Runs to the last `@` of the authority, as
    // URL parsers do.
    Pattern {
        name: "url_userinfo",
        source: r#"(?i)(?-u:\b)([a-z][a-z0-9+.-]*://)[^\s/?#"<>`]+@"#,
        replacement: Replacement::Template(USERINFO_REPLACEMENT),
    },
    // Any `scheme://` URL, up to whitespace or a quoting character.
    // Brackets, commas and semicolons are legal inside a URL, so they do
    // not end it; the ones that trail it are handed back (see
    // [`split_trailing_punctuation`]).
    #[cfg(feature = "url")]
    Pattern {
        name: "url",
        source: r#"(?i)(?-u:\b)[a-z][a-z0-9+.-]*://[^\s"'<>`]*"#,
        replacement: Replacement::UrlScrub,
    },
    // `Pwd=` of an ADO.NET or ODBC connection string. Alone, `PWD` is the
    // working directory, so it counts only behind a `;`, or in front of
    // one and the next `key=` (checked by `connection_value_first`, so that
    // no match reads on to that `;`). Before `query_string`: a placeholder
    // written later would let that row read on past text that stopped it.
    Pattern {
        name: "connection_password",
        source: r"(?i)(?P<head>;[ \t]*pwd[ \t]*=[ \t]*)\S",
        replacement: Replacement::Value(connection_value),
    },
    Pattern {
        name: "connection_password_first",
        source: r"(?i)(?P<head>(?:^|[\s,{(])pwd[ \t]*=[ \t]*)[^;\s]",
        replacement: Replacement::Value(connection_value_first),
    },
    // `?k=v&k=v` with no `scheme://` in front (a request target, what a
    // quote cut off a URL), `k=v&k=v` (a form body) and a word holding an
    // encoded `=` (`api_key%3Dabc`). Takes the whole run of non-space
    // characters, so every pair is examined.
    Pattern {
        name: "query_string",
        source: concat!(
            r#"[^\s"'<>`]*(?:[?&#][^\s"'<>`=]*=|%3[Dd])"#,
            r#"[^\s"'<>`]+"#,
        ),
        replacement: Replacement::QueryScrub,
    },
    // RFC 6750 `b64token`, case-insensitive on the scheme word only (a
    // whole-pattern `(?i)` lets `[A-Z]` match the Kelvin sign).
    Pattern {
        name: "bearer_token",
        source: concat!(
            "(",
            token_start!(),
            r")(?i:Bearer)[ \t]+[A-Za-z0-9._~+/-]{16,}=*",
        ),
        replacement: Replacement::Template(BEARER_REPLACEMENT),
    },
    // `Authorization: Basic …` / `Token …`. Needs the header name: the
    // bare words are ordinary prose.
    Pattern {
        name: "auth_scheme",
        source: concat!(
            "(",
            token_start!(),
            r#"(?i:(?:proxy-)?authorization)["']?\s*[:=]\s*["']?)"#,
            r"((?i:basic|token))[ \t]+[A-Za-z0-9._~+/=-]+",
        ),
        replacement: Replacement::Template(AUTH_SCHEME_REPLACEMENT),
    },
    // `Cookie: …`, `Set-Cookie: …` and `Authorization: …` with any other
    // scheme: the whole value goes. Also `"cookie":"…"` and, for a quoted
    // name, the header lists HTTP libraries print (`("cookie", "…")`).
    Pattern {
        name: "credential_header",
        source: concat!(
            "(?i)",
            token_start!(),
            "(?P<head>",
            credential_header_core!(),
            r#"(?:(?P<key_quote>\\*["'`])"#,
            gap!(),
            "(?:[:=]+>?|,)",
            gap!(),
            r"|(?:[ \t]|",
            colour_code!(),
            r")*[:=]+(?:[ \t]|",
            colour_code!(),
            r")*))\S",
        ),
        replacement: Replacement::Value(header_value),
    },
    // Vendor API keys with `sk-`/`sk_` prefixes, and xAI keys (`xai-`
    // plus an alphanumeric body: no hyphens, so the `xai-grok-*` crate
    // names never match). The word start keeps `task-`/`disk-`/`risk-`
    // from folding a stray `sk-`.
    Pattern {
        name: "api_key_prefix",
        source: concat!(
            "(",
            token_start!(),
            r")(?:sk[-_][A-Za-z0-9_-]{20,}|xai-[A-Za-z0-9]{20,})",
        ),
        replacement: Replacement::Template(TOKEN_REPLACEMENT),
    },
    // AWS long-term (`AKIA`) and temporary (`ASIA`) access-key IDs.
    Pattern {
        name: "aws_access_key",
        source: concat!(
            "(",
            token_start!(),
            r")(?:AKIA|ASIA)[0-9A-Z]{16}(?-u:\b)",
        ),
        replacement: Replacement::Template(TOKEN_REPLACEMENT),
    },
    // GitHub PATs: classic (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`) and
    // fine-grained (`github_pat_`).
    Pattern {
        name: "github_token",
        source: concat!(
            "(",
            token_start!(),
            r")(?:gh[opusr]_[A-Za-z0-9]{20,}",
            r"|github_pat_[A-Za-z0-9_]{20,})",
        ),
        replacement: Replacement::Template(TOKEN_REPLACEMENT),
    },
    // GitLab (`glpat-` and its other prefixes; a body may hold `_` and `.`)
    // and every Slack token type (`xoxa-`, `xoxb-`, `xoxc-`, `xoxp-`, … and
    // `xapp-`). `xoxd-` is a cookie, percent-encoded or not.
    Pattern {
        name: "vendor_token",
        source: concat!(
            "(",
            token_start!(),
            r")(?:gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|soat|ffct)-",
            r"[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)*",
            r"|xoxd-[A-Za-z0-9%+/=_-]{10,}",
            r"|(?:xox[a-z]-|xapp-)[A-Za-z0-9-]{10,})",
        ),
        replacement: Replacement::Template(TOKEN_REPLACEMENT),
    },
    // Google API keys (`AIza` + 35 chars).
    Pattern {
        name: "google_api_key",
        source: concat!("(", token_start!(), ")AIza[0-9A-Za-z_-]{35}"),
        replacement: Replacement::Template(TOKEN_REPLACEMENT),
    },
    // Tokens whose issuer gives them a prefix of their own: npm, PyPI,
    // Hugging Face, Docker Hub, DigitalOcean, Shopify, SendGrid, Stripe
    // (restricted keys, webhook secrets), HashiCorp Vault, Google OAuth,
    // Tailscale and age. The length an issuer fixes is the least taken, so a
    // token that grows still goes whole.
    Pattern {
        name: "service_token",
        source: concat!(
            "(",
            token_start!(),
            r")(?:npm_[A-Za-z0-9]{36,}",
            r"|pypi-AgE[A-Za-z0-9_-]{20,}",
            r"|hf_[A-Za-z0-9]{34,}",
            r"|dckr_[a-z]+_[A-Za-z0-9_-]{20,}",
            r"|do[opr]_v1_[a-f0-9]{64,}",
            r"|shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32,}",
            r"|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43,}",
            r"|rk_(?:live|test)_[A-Za-z0-9]{20,}",
            r"|whsec_[A-Za-z0-9+/]{20,}=*",
            r"|hv[sbr]\.[A-Za-z0-9_-]{20,}",
            r"|GOCSPX-[A-Za-z0-9_-]{28,}",
            r"|ya29\.[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*",
            r"|tskey-[a-z]+-[A-Za-z0-9-]{20,}",
            r"|AGE-SECRET-KEY-1[A-Z0-9]{58,})",
        ),
        replacement: Replacement::Template(TOKEN_REPLACEMENT),
    },
    // Bare JWT (`eyJ...header.payload.signature`) with no `Bearer`/`sk-`
    // prefix — the shape used by deployment keys and OIDC tokens.
    Pattern {
        name: "jwt",
        source: concat!(
            "(",
            token_start!(),
            r")eyJ[A-Za-z0-9_-]{8,}",
            r"\.[A-Za-z0-9_-]{8,}",
            r"\.[A-Za-z0-9_-]{8,}(?-u:\b)",
        ),
        replacement: Replacement::Template(TOKEN_REPLACEMENT),
    },
    // `key = value` / `key: "value"` / `"key":"value"` / `k[key]=value` /
    // `'key' => 'value'`, where key is a secret key name with any prefix
    // (`DB_PASSWORD`, `aws_secret_access_key`, `clientSecret`).
    Pattern {
        name: "secret_assignment",
        source: concat!(
            r"(?i)(?P<head>(?-u:\b)[a-z0-9_.-]*",
            secret_key_core!(),
            r#"(?P<key_quote>\\*["'`])?\]?"#,
            gap!(),
            "[:=]+>?",
            gap!(),
            r")\S",
        ),
        replacement: Replacement::Value(assigned_value),
    },
    // `--password value` / `-token value` on a command line, across a
    // `\` line break, and in a printed argument list or map
    // (`['--password', 'x']`, `"--password" "x"`, `{'--pwd': 'x'}`).
    Pattern {
        name: "cli_secret_flag",
        source: concat!(
            r"(?i)(?P<head>(?:^|[^a-z0-9_.-]|",
            escape!(),
            ")",
            secret_flag_core!(),
            r#"(?:(?P<key_quote>\\*["'`])\s*[,:=]*>?\s*"#,
            r"|[ \t]+(?:\\\r?\n[ \t]*|[:=]+[ \t]+)?))\S",
        ),
        replacement: Replacement::Value(flag_value),
    },
];

/// Query parameters whose values are always redacted (ASCII
/// case-insensitive), beyond every key [`is_sensitive_key`] accepts.
const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    // OAuth, OpenID Connect and device flows.
    "assertion",
    "auth",
    "auth_code",
    "authcode",
    "authorization_code",
    "client_assertion",
    "code",
    "code_verifier",
    "device_code",
    "id_token_hint",
    "jwt",
    "oauth_signature",
    "oauth_verifier",
    "state",
    "user_code",
    // Single sign-on and sessions.
    "jsessionid",
    "phpsessid",
    "samlresponse",
    "session",
    "session_id",
    "sessionid",
    "sid",
    "ticket",
    // Signed URLs and webhooks.
    "credential",
    "hmac",
    "key",
    "sig",
    "sign",
    "signature",
    "x-amz-credential",
    "x-amz-signature",
    "x-goog-credential",
    "x-goog-signature",
    // Typed by a person.
    "otp",
    "pass",
    "passcode",
    "pin",
    "pwd",
];

/// Capability URLs, matched against host and path joined: the path after
/// the match is itself the credential. Discord serves one webhook on every
/// subdomain (`canary.`, `ptb.`) and under every API version.
#[cfg(feature = "url")]
static CAPABILITY_URL: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?i)^(?:hooks\.slack(?:-gov)?\.com\.?",
        r"/(?:services|workflows|triggers)/",
        r"|(?:[a-z0-9-]+\.)*discord(?:app)?\.com\.?",
        r"/api(?:/v[0-9]+)?/webhooks/)",
    ))
});

/// [`PATTERNS`] compiled, index-aligned with the table.
static COMPILED: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    PATTERNS
        .iter()
        .map(|p| {
            Regex::new(p.source).unwrap_or_else(|e| {
                panic!("redaction pattern `{}` invalid: {e}", p.name)
            })
        })
        .collect()
});

/// Fast-path pre-filter, built from the same table as [`COMPILED`].
static MATCH_ANY: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(PATTERNS.iter().map(|p| p.source))
        .unwrap_or_else(|e| panic!("invalid redaction RegexSet: {e}"))
});

/// A whole key that names a secret (`api_key`, `DB_PASSWORD`,
/// `x-amz-security-token`, `clientSecret`), whatever comes before the
/// secret word.
static SENSITIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!("(?i)", secret_key_core!(), "[^a-z0-9]*$"))
});

/// A secret key joined to the word in front of it by a `,` or `;`
/// (`abc,password=`): where an unquoted value ends, so that the key is read.
static JOINED_KEY: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!(
        r"(?i)^[,;][a-z0-9_.-]*",
        secret_key_core!(),
        r"\]?[ \t]*[:=]",
    ))
});

/// Whether `text` starts with a `,` or `;` and a secret key behind it.
fn joins_key(text: &str) -> bool {
    JOINED_KEY.is_match(text)
}

/// A whole header name whose value is a credential.
static CREDENTIAL_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    compile(concat!("(?i)^", credential_header_core!(), "$"))
});

/// A whole argument that is a flag taking a secret.
#[cfg(feature = "json")]
static SECRET_FLAG: LazyLock<Regex> =
    LazyLock::new(|| compile(concat!("(?i)^", secret_flag_core!(), "$")));

/// An argument that is a flag rather than a value that starts with `-`: one
/// letter after one dash, or a word after two.
static IS_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    compile("(?i)^(?:-[a-z]|--(?:[a-z][a-z0-9_.-]*(?:=.*)?)?)$")
});

/// An unquoted word that is no argument: shell operators alone, or the
/// `<NAME>` a usage text has in place of a value.
static IS_SHELL_OR_USAGE: LazyLock<Regex> = LazyLock::new(|| {
    compile(r"^(?:[|&;<>]+|<[A-Z][A-Z0-9_-]*>[]\[(){},;.]*)$")
});

/// Redact every secret shape the pattern table knows in `input`.
///
/// Returns [`Cow::Borrowed`] when nothing was changed.
#[must_use]
pub fn redact_secrets(input: &str) -> Cow<'_, str> {
    redact_secrets_into(input, &mut |_, _, _| {})
}

/// Bytes in a [`FingerprintKey`].
pub const FINGERPRINT_KEY_LEN: usize = 32;

/// The secret key every hit fingerprint is computed under.
///
/// Without it a fingerprint cannot be checked against a guess, so a
/// low-entropy secret (a PIN, a short password) cannot be recovered by
/// enumerating candidates. Load it from your secret store (for example into
/// an environment variable read at startup), never from argv. The bytes
/// are zeroized on drop and never printed.
pub struct FingerprintKey(Zeroizing<[u8; FINGERPRINT_KEY_LEN]>);

impl FingerprintKey {
    /// A key from its raw bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; FINGERPRINT_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// A key from its stored form: exactly 64 hex digits, surrounding ASCII
    /// whitespace ignored.
    ///
    /// # Errors
    /// [`spelsafe_error::Error::InvalidInput`] when the text is not 64 hex digits.
    /// The message never contains the text.
    pub fn from_hex(text: &str) -> Result<Self, spelsafe_error::Error> {
        let digits = text
            .trim_matches(|c: char| c.is_ascii_whitespace())
            .as_bytes();
        let invalid = || spelsafe_error::Error::InvalidInput {
            what: format!(
                "fingerprint key must be {} hex digits",
                FINGERPRINT_KEY_LEN * 2
            ),
        };
        if digits.len() != FINGERPRINT_KEY_LEN * 2 {
            return Err(invalid());
        }
        let mut bytes = Zeroizing::new([0_u8; FINGERPRINT_KEY_LEN]);
        // The length check above leaves no remainder.
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
            let (Some(high), Some(low)) = (hex_value(high), hex_value(low))
            else {
                return Err(invalid());
            };
            *byte = high * 16 + low;
        }
        Ok(Self(bytes))
    }
}

impl std::fmt::Debug for FingerprintKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerprintKey(..)")
    }
}

/// The value of one hex digit.
const fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Computes hit fingerprints: HMAC-SHA256 under a [`FingerprintKey`].
///
/// It can only be built from a key, so an unkeyed fingerprint cannot be
/// produced. One key gives one fingerprint per secret in every context.
/// Fingerprints are derived values: after a key rotation, re-fingerprint
/// from the source.
#[derive(Clone)]
pub struct Fingerprinter {
    /// HMAC state with the key already absorbed; cloned per fingerprint.
    mac: Hmac<Sha256>,
}

impl Fingerprinter {
    /// A fingerprinter keyed with `key`.
    #[must_use]
    pub fn new(key: &FingerprintKey) -> Self {
        // RFC 2104 pads a key shorter than the block with zeros, so the padded
        // block is the same key, and the block-sized constructor cannot fail.
        let mut block = Zeroizing::new([0_u8; 64]);
        block[..FINGERPRINT_KEY_LEN].copy_from_slice(&key.0[..]);
        Self {
            mac: <Hmac<Sha256> as KeyInit>::new(GenericArray::from_slice(
                &block[..],
            )),
        }
    }

    /// Lowercase hex HMAC-SHA256 of `span` under this fingerprinter's key.
    #[must_use]
    pub fn fingerprint(&self, span: &str) -> String {
        let mut mac = self.mac.clone();
        mac.update(span.as_bytes());
        hex_lower(&mac.finalize().into_bytes())
    }
}

impl std::fmt::Debug for Fingerprinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fingerprinter(..)")
    }
}

/// One redaction made by [`redact_secrets_with_hits`]: which table row
/// fired, and a keyed fingerprint of what it removed. Never the value itself.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Hit {
    rule: &'static str,
    fingerprint: String,
}

impl Hit {
    /// The table row's stable name (`bearer_token`, `secret_assignment`, ...).
    #[must_use]
    pub const fn rule(&self) -> &'static str {
        self.rule
    }

    /// [`Fingerprinter::fingerprint`] of the span the row removed: the match
    /// minus the prefix and suffix its replacement kept (`Bearer `,
    /// `DB_PASSWORD="`, a closing quote). Under one key the same secret has
    /// one fingerprint in every context it is redacted from, so findings can
    /// be correlated across sources without the value being stored.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// [`redact_secrets`], also reporting every redaction made.
///
/// Hits come in the order the table applied them, fingerprinted by
/// `fingerprinter`. A match whose replacement equals it (a benign URL, a
/// value that is already a placeholder) is not a hit.
#[must_use]
pub fn redact_secrets_with_hits<'a>(
    input: &'a str,
    fingerprinter: &Fingerprinter,
) -> (Cow<'a, str>, Vec<Hit>) {
    let mut hits = Vec::new();
    let text =
        redact_secrets_into(input, &mut |rule, matched, replacement| {
            hits.push(Hit {
                rule,
                fingerprint: fingerprinter
                    .fingerprint(removed_span(matched, replacement)),
            });
        });
    (text, hits)
}

/// [`redact_text`], also reporting the secret redactions made. Folding user
/// paths is not a secret redaction and reports nothing.
#[must_use]
pub fn redact_text_with_hits<'a>(
    input: &'a str,
    paths: &UserPathEnv,
    fingerprinter: &Fingerprinter,
) -> (Cow<'a, str>, Vec<Hit>) {
    let (scrubbed, hits) = redact_secrets_with_hits(input, fingerprinter);
    (fold_after_scrub(scrubbed, paths), hits)
}

/// Hears every redaction as `(rule, matched, replacement)`.
type Sink<'s> = dyn FnMut(&'static str, &str, &str) + 's;

/// The one way in: the table over `input`, held to [`MAX_INPUT_BYTES`].
///
/// A longer input is cut at its last line break below the limit, so no
/// secret is split into halves that match nothing, and the rest is dropped.
/// A quote the cut leaves open takes the rest of what is kept: its closing
/// quote may lie past the cut.
fn redact_secrets_into<'a>(
    input: &'a str,
    sink: &mut Sink<'_>,
) -> Cow<'a, str> {
    if input.len() <= MAX_INPUT_BYTES {
        return run_table(input, 0, false, sink);
    }
    let limit = input.floor_char_boundary(MAX_INPUT_BYTES);
    let cut = input[..limit].rfind('\n').map_or(0, |at| at + 1);
    let (kept, dropped) = input.split_at(cut);
    let mut out = run_table(kept, 0, true, sink).into_owned();
    sink("input_limit", dropped, "");
    out.push_str(REDACTED);
    Cow::Owned(out)
}

/// The one pass over the table. `nesting` counts the query values decoded
/// to reach `input`; `cut_off` says that `input` was cut off at its end.
fn run_table<'a>(
    input: &'a str,
    nesting: u8,
    cut_off: bool,
    sink: &mut Sink<'_>,
) -> Cow<'a, str> {
    if !MATCH_ANY.is_match(input) {
        return Cow::Borrowed(input);
    }
    let mut out: Option<String> = None;
    for (pattern, regex) in PATTERNS.iter().zip(COMPILED.iter()) {
        let current = out.as_deref().unwrap_or(input);
        if let Some(next) =
            apply(pattern, regex, current, nesting, cut_off, sink)
        {
            out = Some(next);
        }
    }
    // `apply` returns `Some` only when a match changed, so `Some` is new text.
    out.map_or(Cow::Borrowed(input), Cow::Owned)
}

/// The part of `matched` that `replacement` did not keep: the common prefix
/// and common suffix are dropped (compared ASCII case-insensitively, the
/// suffix never reaching into the replacement's prefix, both ends moved
/// outward to char boundaries), then ASCII whitespace is trimmed.
/// `bearer\t<tok>` rewritten to `Bearer [...]` and `api_key="<tok>"`
/// rewritten to `api_key="[...]"` both yield `<tok>`. A replacement that
/// keeps everything around nothing yields the whole match.
fn removed_span<'m>(matched: &'m str, replacement: &str) -> &'m str {
    let common_prefix = matched
        .bytes()
        .zip(replacement.bytes())
        .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
        .count();
    let start = matched.floor_char_boundary(common_prefix);
    let common_suffix = matched
        .bytes()
        .rev()
        .zip(replacement.bytes().rev())
        .take(replacement.len().saturating_sub(start))
        .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
        .count();
    let end = matched.ceil_char_boundary(matched.len() - common_suffix);
    if start >= end {
        return matched;
    }
    let span =
        matched[start..end].trim_matches(|c: char| c.is_ascii_whitespace());
    if span.is_empty() { matched } else { span }
}

/// Lowercase hex of `bytes`.
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Run [`redact_secrets`], then [`redact_user_paths`] — the one order in
/// which the `<user>` placeholder cannot end a URL match early.
#[must_use]
pub fn redact_text<'a>(input: &'a str, paths: &UserPathEnv) -> Cow<'a, str> {
    fold_after_scrub(redact_secrets(input), paths)
}

/// Fold user paths in already-scrubbed text, keeping it borrowed when neither
/// step changed anything.
fn fold_after_scrub<'a>(
    scrubbed: Cow<'a, str>,
    paths: &UserPathEnv,
) -> Cow<'a, str> {
    match scrubbed {
        Cow::Borrowed(clean) => redact_user_paths(clean, paths),
        Cow::Owned(scrubbed) => {
            let folded = match redact_user_paths(&scrubbed, paths) {
                Cow::Owned(folded) => Some(folded),
                Cow::Borrowed(_) => None,
            };
            Cow::Owned(folded.unwrap_or(scrubbed))
        }
    }
}

/// What a match is changed to.
struct Edit {
    /// The bytes of the text it replaces.
    range: Range<usize>,
    replacement: String,
}

/// Apply one table row. `None` means the text is unchanged. Each redaction
/// goes to `sink`.
fn apply(
    pattern: &Pattern,
    re: &Regex,
    text: &str,
    nesting: u8,
    cut_off: bool,
    sink: &mut Sink<'_>,
) -> Option<String> {
    let mut out: Option<String> = None;
    let mut copied = 0;
    let mut at = 0;
    let mut scan = Scan::new(cut_off);
    while let Some(caps) = re.captures_at(text, at) {
        // A value that is kept can hold the next key. A head ends in the
        // space in front of its value, and a flag there (`--password
        // --token x`) needs that space in front of it to be found.
        let whole = caps.get(0).map_or(text.len()..text.len(), |m| m.range());
        at = caps.name("head").map_or(whole.end, |head| {
            let space = text[..head.end()]
                .chars()
                .next_back()
                .filter(|c| c.is_whitespace())
                .map_or(0, char::len_utf8);
            // Always past where this match began, so the scan moves on.
            let first = text[whole.start..].chars().next();
            (head.end() - space)
                .max(whole.start + first.map_or(0, char::len_utf8))
        });
        if let Some(edit) =
            rewrite(pattern, text, &caps, &mut scan, nesting, sink)
        {
            let out = out.get_or_insert_default();
            out.push_str(&text[copied..edit.range.start]);
            out.push_str(&edit.replacement);
            copied = edit.range.end;
            at = copied;
        }
    }
    out.map(|mut out| {
        out.push_str(&text[copied..]);
        out
    })
}

/// How one match of a row is rewritten; `None` keeps it.
fn rewrite<'t>(
    pattern: &Pattern,
    text: &'t str,
    caps: &Captures<'t>,
    scan: &mut Scan,
    nesting: u8,
    sink: &mut Sink<'_>,
) -> Option<Edit> {
    let whole = caps.get(0)?;
    let matched = whole.as_str();
    // A URL or a query holds several secrets, each a hit of its own.
    let mut report = |span: &str| sink(pattern.name, span, "");
    let replacement = match pattern.replacement {
        #[cfg(feature = "url")]
        Replacement::UrlScrub => {
            scrub_url_text(matched, nesting, &mut report)?
        }
        Replacement::QueryScrub => {
            scrub_query_text(matched, nesting, &mut report)?
        }
        Replacement::Value(find) => {
            let value = find(text, caps, scan)?;
            report(value.secret);
            return Some(Edit {
                range: value.range,
                replacement: [value.open, REDACTED, value.close].concat(),
            });
        }
        Replacement::Template(template) => {
            let mut out = String::new();
            caps.expand(template, &mut out);
            if out == matched {
                return None;
            }
            sink(pattern.name, matched, &out);
            out
        }
    };
    Some(Edit {
        range: whole.range(),
        replacement,
    })
}

/// The value of one `secret_assignment` match.
///
/// - Under a quoted key the value follows JSON: a quoted string, a scalar,
///   or a whole array or object. Anything else there is read as an unquoted
///   value.
/// - In a query string (`?k=v&…`) it ends at the next `&`; elsewhere `,`
///   and `&` are part of it.
/// - An unquoted password may hold spaces.
/// - A bare value on the line after its key needs eight characters: below
///   that it is more likely the next line of a log.
/// - What is joined to a removed secret (`<key id>:<key>`) is the other half
///   of a credential pair; prose after one is kept.
///
/// `None` for an empty value, a null, and one an earlier row replaced.
fn assigned_value<'t>(
    text: &'t str,
    caps: &Captures<'t>,
    scan: &mut Scan,
) -> Option<Value<'t>> {
    let head = caps.name("head")?;
    let before = &text[..head.start()];
    let rest = &text[head.end()..];
    let key_quote = caps.name("key_quote").map(|m| m.as_str());
    // `'token=', 'x'`: the quote in front of the key closes here.
    let closes_outer = key_quote.is_none()
        && before.chars().next_back().is_some_and(|c| {
            "\"'`".contains(c)
                && rest.strip_prefix(c).is_some_and(|after| {
                    value::is_boundary(after)
                        && is_prose(after.trim_start_matches([' ', '\t']))
                })
        });
    // The word in a placeholder is not a key (`[REDACTED_SECRET]: denied`).
    let in_placeholder = before.ends_with('[')
        && text[before.len() - 1..].starts_with(REDACTED);
    let spaced = head.as_str().ends_with(char::is_whitespace);
    if closes_outer || (in_placeholder && spaced && is_prose(rest)) {
        return None;
    }
    // `?token": a&b` is an object key behind a `?`, not a query name.
    let in_query = key_quote.is_none() && opens_pair(before);
    if is_already_redacted(rest, in_query) {
        return None;
    }
    if let Some(value) = value::block_scalar(before, rest) {
        let keep = is_placeholder(value.secret);
        return (!keep).then(|| value.shifted(head.end()));
    }
    if let Some(value) = scan.quoted(rest) {
        let keep = value.secret.is_empty() || is_placeholder(value.secret);
        return (!keep).then(|| value.shifted(head.end()));
    }
    let json = key_quote.and_then(|quote| {
        let mut value = scan.json(rest)?;
        (value.open, value.close) = (quote, quote);
        Some(value)
    });
    let value = if let Some(value) = json {
        value
    } else {
        let head = head.as_str();
        let next_line = key_quote.is_none() && spaced && head.contains('\n');
        let phrase = !next_line && head.to_ascii_lowercase().contains("pass");
        // `token=abc,password=correct horse`: the password is a value of
        // its own. In a query the value runs over the `,` instead.
        let end = if in_query {
            WordEnd::Query
        } else {
            WordEnd::Key(joins_key)
        };
        let value = scan.bare(rest, end, phrase);
        if next_line && value.secret.chars().count() < MIN_LOOSE_CHARS {
            return None;
        }
        value
    };
    (!is_blank(value.secret)).then(|| value.shifted(head.end()))
}

/// Whether a key right after `before` is the name of a query pair:
/// `?token=`, `&amp;token=` in markup, or `&user[token]=`.
fn opens_pair(before: &str) -> bool {
    let name = before.strip_suffix('[').map_or(before, |outer| {
        outer.trim_end_matches(|c: char| {
            c.is_alphanumeric() || "_-.".contains(c)
        })
    });
    name.ends_with(['?', '&']) || name.ends_with("&amp;")
}

/// Fewest characters of a secret that only loosely follows its key.
const MIN_LOOSE_CHARS: usize = 8;

/// Whether the word `text` starts with reads as prose and not as a secret:
/// it is short or made of letters alone, punctuation around it aside.
///
/// Reads no further than it has to: without a space the word is the rest of
/// the text, and reading that once per key would be quadratic.
fn is_prose(text: &str) -> bool {
    let word = text.trim_start_matches(TRAILING_PUNCTUATION);
    let ends_at = |at: usize| {
        word[at..]
            .trim_start_matches(TRAILING_PUNCTUATION)
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
    };
    let letters = word.trim_start_matches(char::is_alphabetic);
    ends_at(word.len() - letters.len())
        || word
            .char_indices()
            .map(|(at, _)| at)
            .chain([word.len()])
            .take(MIN_LOOSE_CHARS)
            .any(ends_at)
}

/// The value of one `credential_header` match: a quoted string, the JSON
/// value under a quoted name, or the rest of the line.
fn header_value<'t>(
    text: &'t str,
    caps: &Captures<'t>,
    scan: &mut Scan,
) -> Option<Value<'t>> {
    let head = caps.name("head")?;
    let before = &text[..head.start()];
    let rest = &text[head.end()..];
    let key_quote = caps.name("key_quote").map(|m| m.as_str());
    // The `query_string` row has been over a pair of a query.
    if key_quote.is_none() && before.ends_with(['?', '&']) {
        return None;
    }
    // Before the value is measured: it runs to the end of the line, and
    // reading that once per kept header would be quadratic.
    if is_spent_authorization(head.as_str(), rest) {
        return None;
    }
    if let Some(value) = value::block_scalar(before, rest) {
        let keep = is_placeholder(value.secret);
        return (!keep).then(|| value.shifted(head.end()));
    }
    let structured = key_quote.and_then(|quote| {
        scan.quoted(rest).or_else(|| {
            let mut value = scan.json(rest)?;
            (value.open, value.close) = (quote, quote);
            Some(value)
        })
    });
    let value = structured.unwrap_or_else(|| scan.header(before, rest));
    let keep = is_blank(value.secret)
        || is_placeholder(value.secret)
        || is_credential_header(value.secret);
    (!keep).then(|| value.shifted(head.end()))
}

/// Whether an `Authorization` value is one whose credentials an earlier row
/// replaced. It holds one credential, so what follows is other text. A
/// cookie holds many and is never spent by one of them.
fn is_spent_authorization(head: &str, value: &str) -> bool {
    !head.to_ascii_lowercase().contains("cookie")
        && is_already_redacted(value, false)
}

/// The value of one `cli_secret_flag` match. `None` when the flag was given
/// no value.
fn flag_value<'t>(
    text: &'t str,
    caps: &Captures<'t>,
    scan: &mut Scan,
) -> Option<Value<'t>> {
    let head = caps.name("head")?;
    let rest = &text[head.end()..];
    // Before the value is measured: it can run to the end of the text, and
    // a kept one is read again for every flag in it.
    if is_already_redacted(rest, false) || is_no_value(rest) {
        return None;
    }
    let value = scan
        .quoted(rest)
        .unwrap_or_else(|| scan.bare(rest, WordEnd::Key(joins_key), false));
    let keep = is_blank(value.secret) || is_placeholder(value.secret);
    (!keep).then(|| value.shifted(head.end()))
}

/// The value of one `connection_password` match: a quoted string, or the
/// text up to the `;` of the next pair or the end of the line, spaces
/// included.
fn connection_value<'t>(
    text: &'t str,
    caps: &Captures<'t>,
    scan: &mut Scan,
) -> Option<Value<'t>> {
    let head = caps.name("head")?;
    let rest = &text[head.end()..];
    // The `query_string` row took it, up to the end of the body.
    if is_already_redacted(rest, false) {
        return None;
    }
    let value = scan
        .quoted(rest)
        .unwrap_or_else(|| Value::unquoted(rest, connection_value_len(rest)));
    let keep = is_blank(value.secret) || is_placeholder(value.secret);
    (!keep).then(|| value.shifted(head.end()))
}

/// The value of one `connection_password_first` match, as
/// [`connection_value`] reads it, when the run of text behind `Pwd=` up to
/// the first `;` or space is followed by `;` and the next `key=`.
fn connection_value_first<'t>(
    text: &'t str,
    caps: &Captures<'t>,
    scan: &mut Scan,
) -> Option<Value<'t>> {
    let head = caps.name("head")?;
    if !scan.run_ends_in(&text[head.end()..], starts_next_pair) {
        return None;
    }
    connection_value(text, caps, scan)
}

/// Bytes of an unquoted connection-string value: up to the `;` in front of
/// the next `key=`, or at the end of the text or line, so that a `;` in
/// the password stays in it. A leading `{…}` may hold any `;`.
fn connection_value_len(text: &str) -> usize {
    let mut from = if text.starts_with('{') {
        braced_len(text)
    } else {
        0
    };
    while let Some(at) = text[from..].find([';', '\r', '\n']) {
        let at = from + at;
        if !text[at..].starts_with(';') || ends_pair(&text[at + 1..]) {
            return at;
        }
        from = at + 1;
    }
    text.len()
}

/// Whether the text after a `;` is the next pair of a connection string
/// (`Server=`, ` User Id=`), or nothing more on the line.
fn ends_pair(after: &str) -> bool {
    let rest = after.trim_start_matches([' ', '\t']);
    rest.is_empty() || rest.starts_with(['\r', '\n']) || names_a_pair(rest)
}

/// Whether `after` is a `;` and the next pair of a connection string.
fn starts_next_pair(after: &str) -> bool {
    after
        .strip_prefix(';')
        .is_some_and(|rest| names_a_pair(rest.trim_start_matches([' ', '\t'])))
}

/// Whether `text` starts with a connection-string key and its `=`: a
/// letter, then letters, digits, `_` and spaces.
fn names_a_pair(text: &str) -> bool {
    let name_len = text.len()
        - text
            .trim_start_matches(|c: char| {
                c.is_ascii_alphanumeric() || " _".contains(c)
            })
            .len();
    text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text[name_len..].starts_with('=')
}

/// Bytes of the `{…}` `text` starts with, or of the rest of its line when
/// it is not closed there.
fn braced_len(text: &str) -> usize {
    let mut from = 1;
    while let Some(at) = text[from..].find(['}', '\r', '\n']) {
        let close = from + at;
        if !text[close..].starts_with('}') {
            return close;
        }
        if !text[close + 1..].starts_with('}') {
            return close + 1;
        }
        from = close + 2;
    }
    text.len()
}

/// Whether the argument after a flag is not its value: another flag or,
/// unquoted, a shell operator or a `<NAME>` from a usage text. A word that
/// only starts like one of those is a value.
fn is_no_value(text: &str) -> bool {
    let (open, argument) = text.split_at(value::opening(text).len());
    let word = argument
        .split(|c: char| c.is_whitespace() || "\"'`\\".contains(c))
        .next()
        .unwrap_or(argument);
    let after = &argument[word.len()..];
    let ends = || value::ends_argument(after, open) && value::ends_word(after);
    IS_FLAG.is_match(word) && (word.contains('=') || ends())
        || open.is_empty() && IS_SHELL_OR_USAGE.is_match(word) && ends()
}

/// Whether a bare value holds nothing to redact: only punctuation or a null.
fn is_blank(value: &str) -> bool {
    const NULLS: [&str; 4] = ["null", "none", "nil", "undefined"];
    let (word, _) = split_trailing_punctuation(value);
    word.is_empty() || NULLS.iter().any(|null| null.eq_ignore_ascii_case(word))
}

/// Whether an earlier row has been over the value `text` starts with, quoted
/// or bare: it is a placeholder, or a scheme whose credentials were replaced
/// (`Bearer [REDACTED_SECRET]`).
///
/// Reads no further than it has to. The caller steps over a value it keeps
/// one key at a time, so reading all of it each time would be quadratic.
fn is_already_redacted(text: &str, in_query: bool) -> bool {
    const SCHEMES: [&str; 3] = ["basic", "bearer", "token"];
    let (open, text) = text.split_at(value::opening(text).len());
    let is_spent = |text: &str| {
        if open.is_empty() {
            is_whole_placeholder(text, in_query)
        } else {
            strip_placeholder(text).is_some_and(|after| {
                value::ends_argument(after, open) && value::ends_word(after)
            })
        }
    };
    is_spent(text)
        || SCHEMES.iter().any(|scheme| {
            let credentials = text
                .split_at_checked(scheme.len())
                .filter(|(word, _)| word.eq_ignore_ascii_case(scheme))
                .map_or("", |(_, rest)| rest);
            credentials.starts_with(char::is_whitespace)
                && is_spent(credentials.trim_start())
        })
}

/// What follows the placeholder `text` starts with.
fn strip_placeholder(text: &str) -> Option<&str> {
    text.strip_prefix(REDACTED)
        .or_else(|| text.strip_prefix(REDACTED_URL_VALUE))
}

/// Whether the bare value `text` starts with is a placeholder and nothing
/// else.
///
/// The next pair of a query may follow it. Outside one a `&` belongs to the
/// value, and what it joins to the placeholder is the rest of a secret;
/// only [`REDACTED_URL_VALUE`], which is written in URLs, may be followed by
/// a pair anywhere. So may an escaped line break, in JSON text.
fn is_whole_placeholder(text: &str, in_query: bool) -> bool {
    let in_url = text.starts_with(REDACTED_URL_VALUE);
    let Some(rest) = strip_placeholder(text) else {
        return false;
    };
    let after = rest.trim_start_matches(TRAILING_PUNCTUATION);
    // `redacted&defghijk` is one value, not two pairs.
    let next_pair = || {
        after.strip_prefix('&').is_some_and(|pair| {
            in_query
                || in_url
                    && pair
                        .split(|c: char| c.is_whitespace() || c == '&')
                        .next()
                        .is_some_and(|pair| pair.contains('='))
        })
    };
    value::ends_word(after)
        || [r"\n", r"\r"].iter().any(|eol| after.starts_with(eol))
        || next_pair()
}

/// True when a whole key (JSON object key, query parameter, header name)
/// names a secret.
fn is_sensitive_key(key: &str) -> bool {
    SENSITIVE_KEY.is_match(key) || is_credential_header(key)
}

/// True when `name` is a header whose value is a credential.
fn is_credential_header(name: &str) -> bool {
    CREDENTIAL_HEADER.is_match(name)
}

/// Visit every JSON string value (recursively through arrays and object
/// values; object keys are untouched).
///
/// Use [`redact_json_string_values`] for the standard scrub; use this
/// directly only when composing a custom one.
#[cfg(feature = "json")]
pub fn walk_json_strings(
    value: &mut serde_json::Value,
    f: &mut impl FnMut(&mut String),
) {
    match value {
        serde_json::Value::String(s) => f(s),
        serde_json::Value::Array(arr) => {
            for v in arr {
                walk_json_strings(v, f);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                walk_json_strings(v, f);
            }
        }
        _ => {}
    }
}

/// Scrub every string in a JSON value, honouring key context.
///
/// Every non-empty string, number and boolean under a key that names a
/// secret (`password`, `DB_TOKEN`, `authorization`, …) becomes the string
/// [`REDACTED`], at any depth below that key: a PIN is as secret as `1234`
/// as it is as `"1234"`. So does an array element that follows a secret flag
/// (`["--password", "x"]`) or a credential header name. Every other string
/// goes through [`redact_secrets`].
#[cfg(feature = "json")]
pub fn redact_json_string_values(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => {
            if let Cow::Owned(replaced) = redact_secrets(s) {
                *s = replaced;
            }
        }
        serde_json::Value::Array(arr) => {
            let mut expects_secret = false;
            for element in arr {
                let text = element.as_str().unwrap_or("");
                let names_secret =
                    SECRET_FLAG.is_match(text) || is_credential_header(text);
                if expects_secret && !names_secret && !IS_FLAG.is_match(text) {
                    redact_json_scalars(element);
                } else {
                    redact_json_string_values(element);
                }
                expects_secret = names_secret;
            }
        }
        serde_json::Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                if is_sensitive_key(key) {
                    redact_json_scalars(v);
                } else {
                    redact_json_string_values(v);
                }
            }
        }
        _ => {}
    }
}

/// Replace every scalar in `value` but null and the empty string.
#[cfg(feature = "json")]
fn redact_json_scalars(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(arr) => {
            arr.iter_mut().for_each(redact_json_scalars);
        }
        serde_json::Value::Object(map) => {
            map.values_mut().for_each(redact_json_scalars);
        }
        serde_json::Value::Null => {}
        serde_json::Value::String(s) if s.is_empty() => {}
        scalar => *scalar = REDACTED.into(),
    }
}

/// Splits off the punctuation that closes the text around `raw`
/// (`(https://…)`, `{url: https://…},`). The closing bracket of a
/// [`REDACTED`] placeholder is part of it, not punctuation.
fn split_trailing_punctuation(raw: &str) -> (&str, &str) {
    let mut end = raw.trim_end_matches(TRAILING_PUNCTUATION).len();
    if raw[end..].starts_with(']') && raw[..=end].ends_with(REDACTED) {
        end += 1;
    }
    raw.split_at(end)
}

/// Scrub one `url` match: `None` when nothing in it was redacted. `report`
/// hears each removed span.
///
/// A URL the parser rejects is scrubbed as text: its userinfo and
/// capability path here, its pairs by the `query_string` row.
#[cfg(feature = "url")]
fn scrub_url_text(
    raw: &str,
    nesting: u8,
    report: &mut dyn FnMut(&str),
) -> Option<String> {
    let (core, tail) = split_trailing_punctuation(raw);
    let mut scrubbed = match url::Url::parse(core) {
        Ok(mut parsed) => {
            if !scrub_url(&mut parsed, nesting, report) {
                return None;
            }
            String::from(parsed)
        }
        Err(_) => scrub_rejected_url(core, report)?,
    };
    scrubbed.push_str(tail);
    Some(scrubbed)
}

/// The userinfo and capability path of a URL that does not parse.
#[cfg(feature = "url")]
fn scrub_rejected_url(
    raw: &str,
    report: &mut dyn FnMut(&str),
) -> Option<String> {
    const PATH_START: [char; 3] = ['/', '?', '#'];
    let scheme_len = raw.find("://")? + "://".len();
    let (scheme, rest) = raw.split_at(scheme_len);
    let authority_len = rest.find(PATH_START).unwrap_or(rest.len());
    // `user:pa/ss@host`: an unencoded delimiter in the password ended the
    // authority early, so the host is what follows the last `@`.
    let (userinfo, rest) = rest
        .rsplit_once('@')
        .filter(|_| rest[..authority_len].contains(':'))
        .unwrap_or(("", rest));
    if !userinfo.is_empty() {
        report(userinfo);
    }
    let authority_len = rest.find(PATH_START).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(authority_len);
    let host = authority.split(':').next().unwrap_or(authority);
    let path = &path[..path.find(['?', '#']).unwrap_or(path.len())];
    if let Some(kept) = capability_prefix_len(host, path) {
        report(&path[kept..]);
        let after = &rest[authority_len + path.len()..];
        return Some(format!(
            "{scheme}{authority}{}{REDACTED_URL_VALUE}{after}",
            &path[..kept]
        ));
    }
    (!userinfo.is_empty()).then(|| format!("{scheme}{rest}"))
}

/// Scrub one `query_string` match: `None` when nothing in it was
/// redacted. `report` hears each removed value.
fn scrub_query_text(
    raw: &str,
    nesting: u8,
    report: &mut dyn FnMut(&str),
) -> Option<String> {
    let (core, tail) = split_trailing_punctuation(raw);
    let mut pairs = PairScrubber {
        placeholder: REDACTED,
        nesting,
        in_text: true,
        report,
    };
    let Some(first) = core.find(['?', '#', '&', '=']) else {
        // Only encoded pairs (`api_key%3Dabc%26b%3D1`): one value, decoded.
        let scrubbed = pairs.scrub_pair(core)?;
        return Some([&scrubbed, tail].concat());
    };
    let (head, scrubbed) = if core[first..].starts_with(['?', '#']) {
        let (head, query) = core.split_at(first + 1);
        (head, pairs.scrub(query)?)
    } else {
        ("", pairs.scrub_body(core)?)
    };
    Some([head, &scrubbed, tail].concat())
}

/// Scrub `url` in place; returns whether anything changed.
///
/// Drops userinfo, replaces the token in a capability URL path
/// (Slack/Discord webhooks), and replaces with [`REDACTED_URL_VALUE`]
/// every query or fragment value whose key is sensitive or whose decoded
/// text holds a secret. Untouched query and fragment pairs keep their
/// exact original encoding.
#[cfg(feature = "url")]
pub fn redact_url(url: &mut url::Url) -> bool {
    scrub_url(url, 0, &mut |_| {})
}

/// [`redact_url`] at a given nesting; `report` hears each removed span.
#[cfg(feature = "url")]
fn scrub_url(
    url: &mut url::Url,
    nesting: u8,
    report: &mut dyn FnMut(&str),
) -> bool {
    let userinfo = !url.username().is_empty() || url.password().is_some();
    if userinfo {
        report(url.password().unwrap_or_else(|| url.username()));
        // Both setters only fail for URLs without a host, which carry no
        // userinfo to strip — ignoring the error is correct.
        let _ = url.set_username("");
        let _ = url.set_password(None);
    }
    let path = url.host_str().and_then(|host| {
        let path = url.path();
        let kept = capability_prefix_len(host, path)?;
        report(&path[kept..]);
        Some(format!("{}{REDACTED_URL_VALUE}", &path[..kept]))
    });
    if let Some(path) = &path {
        url.set_path(path);
    }
    let mut pairs = PairScrubber {
        placeholder: REDACTED_URL_VALUE,
        nesting,
        in_text: false,
        report,
    };
    let query = url.query().and_then(|query| pairs.scrub(query));
    if let Some(query) = &query {
        url.set_query(Some(query));
    }
    let fragment = url.fragment().and_then(|text| pairs.scrub(text));
    if let Some(fragment) = &fragment {
        url.set_fragment(Some(fragment));
    }
    userinfo || path.is_some() || query.is_some() || fragment.is_some()
}

/// How much of `path` a capability URL keeps in front of its token, or
/// `None` when this is not one (or its token is already redacted).
#[cfg(feature = "url")]
fn capability_prefix_len(host: &str, path: &str) -> Option<usize> {
    let joined = format!("{host}{path}");
    let kept = CAPABILITY_URL
        .find(&joined)?
        .end()
        .checked_sub(host.len())?;
    let token = &path[kept..];
    (!token.is_empty() && token != REDACTED_URL_VALUE).then_some(kept)
}

/// Scrubs `&`-separated `k=v` pairs. The one place that decides which
/// query, fragment and form-body values are secret, for parsed URLs and
/// for text alike.
struct PairScrubber<'r> {
    /// What a removed value becomes.
    placeholder: &'static str,
    /// How many values were decoded to reach this text.
    nesting: u8,
    /// The pairs stay in text the later rows scan, so a value needs
    /// decoding here only when it is encoded.
    in_text: bool,
    /// Hears each removed value.
    report: &'r mut dyn FnMut(&str),
}

impl PairScrubber<'_> {
    /// Scrub every pair of a query or fragment. `None` when nothing was
    /// redacted; untouched pairs keep their raw text.
    fn scrub(&mut self, raw: &str) -> Option<String> {
        let mut changed = false;
        let pieces: Vec<Cow<'_, str>> = raw
            .split('&')
            .map(|piece| {
                let redacted = self.scrub_pair(piece);
                changed |= redacted.is_some();
                redacted.map_or(Cow::Borrowed(piece), Cow::Owned)
            })
            .collect();
        changed.then(|| pieces.join("&"))
    }

    /// Scrub a form body or a `;`-separated list: pairs with no `?` in
    /// front. After `password=` at its start or behind a `;` a raw `&` may as
    /// well be part of the value, so everything after that `=` goes.
    fn scrub_body(&mut self, raw: &str) -> Option<String> {
        let Some((name, value)) = open_ended_value(raw, self.nesting) else {
            // Text in front of the first `&` that is no pair (`id:ab&cd`)
            // shows that the `&` does not separate pairs.
            let first = raw.split('&').next().unwrap_or(raw);
            let secret = (!first.contains('='))
                .then(|| self.scrub_pair(first))
                .flatten();
            return secret.or_else(|| self.scrub(raw));
        };
        let (pairs, last) = raw.split_at(name);
        let pairs_scrubbed = self.scrub(pairs);
        let last_scrubbed = self.replace_from(last, value - name);
        (pairs_scrubbed.is_some() || last_scrubbed.is_some()).then(|| {
            [
                pairs_scrubbed.as_deref().unwrap_or(pairs),
                last_scrubbed.as_deref().unwrap_or(last),
            ]
            .concat()
        })
    }

    /// One `k=v` (or bare `v`) piece; `Some` holds its redacted form.
    fn scrub_pair(&mut self, piece: &str) -> Option<String> {
        if let Some(start) = sensitive_value_start(piece) {
            return self.replace_from(piece, start);
        }
        let start = piece.find('=').map_or(0, |eq| eq + 1);
        let value = &piece[start..];
        if self.in_text && !is_encoded(value) {
            return None;
        }
        if !holds_secret(value, self.nesting) {
            return None;
        }
        // `token:abc` keeps its name, so that the later rows see what else
        // belongs to the value.
        let name = value
            .split_once(':')
            .filter(|(name, _)| {
                any_name_part(name, is_sensitive_key)
                    && !holds_secret(name, self.nesting)
            })
            .map_or(0, |(name, _)| name.len() + 1);
        self.replace_from(piece, start + name)
    }

    /// `text` with everything from `start` replaced, or `None` when that
    /// is empty or already a placeholder.
    fn replace_from(&mut self, text: &str, start: usize) -> Option<String> {
        let (kept, value) = text.split_at(start);
        if value.is_empty() || is_placeholder(value) {
            return None;
        }
        (self.report)(value);
        Some(format!("{kept}{}", self.placeholder))
    }
}

/// Where the first secret assignment of a form body that runs to its end
/// starts, and where its value does: one at the start of the body, or one
/// with another behind a `;` in it.
fn open_ended_value(raw: &str, nesting: u8) -> Option<(usize, usize)> {
    let mut offset = 0;
    let mut delimiter = None;
    // The secret of the current pair. A `;` behind it may be part of it.
    let mut in_pair = None;
    for segment in raw.split_inclusive(['&', ';']) {
        if delimiter == Some('&') {
            in_pair = None;
        }
        // `user:password=` and `password:` name a secret as well.
        let mut value = offset;
        // Names are kept only while none of them holds a secret itself
        // (`api_key%3D…%20password=`).
        let mut clean = true;
        for name in segment.split_inclusive([':', '=']) {
            value += name.len();
            let Some(key) = name.strip_suffix([':', '=']) else {
                break;
            };
            clean &= !holds_secret(key, nesting);
            if any_name_part(key, is_sensitive_param) {
                let kept = if clean { value } else { offset };
                let secret = *in_pair.get_or_insert((offset, kept));
                let runs_on = delimiter.map_or_else(
                    || any_name_part(key, is_sensitive_key),
                    |delimiter| delimiter == ';',
                );
                if runs_on {
                    return Some(secret);
                }
            }
            if name.ends_with('=') {
                break;
            }
        }
        offset += segment.len();
        // `&amp;` is the `&` of markup.
        if segment != "amp;" || delimiter != Some('&') {
            delimiter = segment.chars().next_back();
        }
    }
    None
}

/// Where the value of the first sensitive parameter in `piece` starts.
///
/// A piece usually holds one parameter. A hash route (`#/cb?code=…`), a
/// second fragment and a `;`-separated query put more in it, so the name is
/// looked for after each of those. The value runs to the end of the piece:
/// a `;` in a password must not end it.
fn sensitive_value_start(piece: &str) -> Option<usize> {
    let mut offset = 0;
    for segment in piece.split_inclusive(['?', '#', ';']) {
        if let Some((name, _)) = segment.split_once('=')
            && any_name_part(name, is_sensitive_param)
        {
            return Some(offset + name.len() + 1);
        }
        offset += segment.len();
    }
    None
}

/// True when a whole query parameter name is sensitive.
fn is_sensitive_param(name: &str) -> bool {
    is_sensitive_key(name)
        || SENSITIVE_QUERY_PARAMS
            .iter()
            .any(|param| param.eq_ignore_ascii_case(name))
}

/// Whether `accept` takes any part of a raw (percent-encoded) parameter
/// name: what follows its last punctuation (`/route/code`, `{code`), split
/// at brackets (`user[password]`, `token[0]`).
fn any_name_part(raw_name: &str, accept: impl Fn(&str) -> bool) -> bool {
    let punctuation = |c: char| !(c.is_alphanumeric() || "_-.[]".contains(c));
    let decoded = percent_decode(raw_name);
    decoded
        .trim_end_matches(punctuation)
        .rsplit(punctuation)
        .next()
        .is_some_and(|name| {
            name.split(['[', ']'])
                .any(|part| !part.is_empty() && accept(part))
        })
}

/// Whether decoding `value` can show text its raw form does not.
fn is_encoded(value: &str) -> bool {
    value.contains(['%', '+'])
}

/// Whether the decoded form of a raw value matches any row of the table.
///
/// At [`MAX_NESTED_VALUES`] an encoded value is taken to hold one, so the
/// recursion is bounded and fails toward redaction.
fn holds_secret(value: &str, nesting: u8) -> bool {
    if nesting >= MAX_NESTED_VALUES {
        return is_encoded(value);
    }
    let matches_table = |text: &str| {
        matches!(
            run_table(text, nesting + 1, false, &mut |_, _, _| {}),
            Cow::Owned(_)
        )
    };
    // `+` is a space in a form and itself in a raw base64 token.
    matches_table(&percent_decode(value))
        || (value.contains('+')
            && matches_table(&percent_decode(&value.replace('+', " "))))
}

/// Percent-decoded `raw`; bytes that are not UTF-8 become U+FFFD.
fn percent_decode(raw: &str) -> Cow<'_, str> {
    percent_encoding::percent_decode_str(raw).decode_utf8_lossy()
}

/// A value an earlier pass or row already replaced.
fn is_placeholder(value: &str) -> bool {
    value == REDACTED || value == REDACTED_URL_VALUE
}

fn compile(pattern: &str) -> Regex {
    Regex::new(pattern)
        .unwrap_or_else(|e| panic!("invalid regex `{pattern}`: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Joins fixture fragments at runtime so realistic-looking fake tokens
    /// never appear contiguously in the source text. Keeps secret scanners
    /// (e.g. GitHub push protection) from flagging the redaction tests'
    /// synthetic credentials while the assembled strings still exercise
    /// the real patterns.
    fn fixture(parts: &[&str]) -> String {
        parts.concat()
    }

    /// The compiled regex for table row `name`. Panics (test goes red)
    /// when the row has been removed from [`PATTERNS`].
    fn row_regex(name: &str) -> &'static Regex {
        let idx = PATTERNS
            .iter()
            .position(|p| p.name == name)
            .unwrap_or_else(|| panic!("pattern `{name}` missing"));
        &COMPILED[idx]
    }

    /// Every positive must match the row's own regex AND be scrubbed by
    /// [`redact_secrets`] (its `leak` fragment gone). Every negative must
    /// NOT match the row's own regex.
    fn assert_pattern(
        name: &str,
        positives: &[(String, &str)],
        negatives: &[String],
    ) {
        assert_regex(row_regex(name), name, positives, negatives);
    }

    fn assert_regex(
        re: &Regex,
        name: &str,
        positives: &[(String, &str)],
        negatives: &[String],
    ) {
        assert!(positives.len() >= 5, "{name}: need >=5 positives");
        assert!(negatives.len() >= 5, "{name}: need >=5 negatives");
        for (input, leak) in positives {
            assert!(re.is_match(input), "{name} missed: {input:?}");
            let out = redact_secrets(input);
            assert!(
                matches!(out, Cow::Owned(_)),
                "{name} not redacted: {input:?}"
            );
            assert!(!out.contains(leak), "{name} leaked {leak:?}: {out:?}");
        }
        for input in negatives {
            assert!(!re.is_match(input), "{name} false hit: {input:?}");
        }
    }

    fn strs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn env(pairs: &[(&str, &str)]) -> UserPathEnv {
        UserPathEnv::from_lookup(&|var| {
            pairs
                .iter()
                .find(|(name, _)| *name == var)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    // ---- table / fast-path consistency ---------------------------------

    #[test]
    fn match_any_is_built_from_pattern_table() {
        let set = MATCH_ANY.patterns();
        assert_eq!(set.len(), PATTERNS.len());
        assert_eq!(COMPILED.len(), PATTERNS.len());
        for (i, pattern) in PATTERNS.iter().enumerate() {
            assert_eq!(set[i], pattern.source, "set row {i}");
            assert_eq!(COMPILED[i].as_str(), pattern.source, "row {i}");
        }
    }

    /// The regex engine leaves its fast path at the first letter that is not
    /// ASCII when a pattern holds a Unicode `\b`, 300 times slower. The set
    /// joins all rows, so one such row slows down every text.
    #[test]
    fn no_row_holds_a_unicode_word_boundary() {
        for pattern in PATTERNS {
            let rest = pattern.source.replace(r"(?-u:\b)", "");
            assert!(!rest.contains(r"\b"), "row {}", pattern.name);
        }
    }

    #[test]
    fn pattern_table_rows_are_exactly_the_expected_set() {
        let names: Vec<&str> = PATTERNS.iter().map(|p| p.name).collect();
        let mut want = vec!["pem_private_key", "url_userinfo"];
        if cfg!(feature = "url") {
            want.push("url");
        }
        want.extend([
            "connection_password",
            "connection_password_first",
            "query_string",
            "bearer_token",
            "auth_scheme",
            "credential_header",
            "api_key_prefix",
            "aws_access_key",
            "github_token",
            "vendor_token",
            "google_api_key",
            "service_token",
            "jwt",
            "secret_assignment",
            "cli_secret_flag",
        ]);
        assert_eq!(names, want);
    }

    #[test]
    fn every_pattern_hit_trips_the_fast_path() {
        // A row whose regex matches but whose set entry does not would be
        // skipped by the `MATCH_ANY` early return.
        let samples = [
            fixture(&["-----BEGIN PRIVATE KEY-----\nMII\n", END_PEM]),
            fixture(&["https://u:", "pw@example.com/"]),
            fixture(&["Bearer ", "abcdefghijklmnop1234"]),
            fixture(&["Authorization: Basic ", "dXNlcjpwdw=="]),
            fixture(&["sk-", "0123456789abcdefghijKLMN"]),
            fixture(&["AKIA", "ABCDEFGHIJKLMNOP"]),
            fixture(&["ghp_", "0123456789abcdefghijABCD"]),
            fixture(&["glpat-", "0123456789abcdef"]),
            fixture(&["AIza", &"x".repeat(35)]),
            fixture(&["npm_", &"x".repeat(36)]),
            jwt("hbGciOiJIUzI1NiJ9", "abcdefghij", "klmnopqrst"),
            fixture(&["password=", "hunter2hunter2"]),
            fixture(&["run --password ", "hunter2"]),
            fixture(&["Server=db;Pwd=", "hunter2"]),
            fixture(&["Pwd=", "hunter2;Server=db"]),
        ];
        for sample in &samples {
            assert!(MATCH_ANY.is_match(sample), "fast path missed {sample}");
            assert!(
                matches!(redact_secrets(sample), Cow::Owned(_)),
                "not redacted: {sample}"
            );
        }
    }

    // ---- borrow-on-clean -----------------------------------------------

    #[test]
    fn no_match_returns_borrowed() {
        for input in [
            "just a normal log line",
            "model=grok-3",
            "task-runner finished in 412ms",
            "the bearer of bad news",
            "",
        ] {
            assert!(
                matches!(redact_secrets(input), Cow::Borrowed(_)),
                "allocated for clean input {input:?}"
            );
        }
    }

    #[cfg(feature = "url")]
    #[test]
    fn benign_url_returns_borrowed() {
        let input = "https://api.example.com/v1/health?region=us-east-1";
        assert!(matches!(redact_secrets(input), Cow::Borrowed(_)));
    }

    #[test]
    fn redact_text_scrubs_secrets_before_folding_paths() {
        // Folding first would put `<user>` in the URL and end its match
        // before `code=`.
        let paths = env(&[("HOME", "/home/alice"), ("USER", "alice")]);
        let out = redact_text(
            "https://h.example/home/alice/f?code=Spl0xOBe&state=af0ifjsl",
            &paths,
        );
        if cfg!(feature = "url") {
            assert!(!out.contains("Spl0xOBe"), "code leaked: {out}");
            assert!(!out.contains("af0ifjsl"), "state leaked: {out}");
        }
        let empty = UserPathEnv::default();
        assert_eq!(redact_text("plain", &empty), "plain");
        assert!(matches!(redact_text("plain", &empty), Cow::Borrowed(_)));
        let input = fixture(&["token=abcdefghij at ", "/home/alice", "/x"]);
        assert_eq!(
            redact_text(&input, &paths),
            "token=[REDACTED_SECRET] at ~/x"
        );
    }

    // ---- hit reporting -------------------------------------------------

    /// A fake token assembled at runtime (see [`fixture`]).
    fn hit_token() -> String {
        fixture(&["abcdefghij", "klmnop1234"])
    }

    const TEST_KEY: [u8; FINGERPRINT_KEY_LEN] = [0x5a; FINGERPRINT_KEY_LEN];

    /// The fingerprinter every hit test uses.
    fn fp() -> Fingerprinter {
        Fingerprinter::new(&FingerprintKey::from_bytes(TEST_KEY))
    }

    fn hit(rule: &'static str, secret: &str) -> Hit {
        Hit {
            rule,
            fingerprint: fp().fingerprint(secret),
        }
    }

    /// Plain SHA-256 hex: what an attacker without the key can compute.
    fn unkeyed_sha256(text: &str) -> String {
        use sha2::Digest;
        hex_lower(&Sha256::digest(text.as_bytes()))
    }

    #[test]
    fn hex_lower_encodes_every_nibble() {
        assert_eq!(
            hex_lower(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
            "0123456789abcdef"
        );
        assert_eq!(hex_lower(&[]), "");
        assert_eq!(
            unkeyed_sha256("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn fingerprint_is_hmac_sha256_under_the_key() {
        // RFC 4231 test case 2 data under a 32-byte key, checked against the
        // hmac crate's own variable-length constructor.
        let Ok(mut reference) =
            <Hmac<Sha256> as KeyInit>::new_from_slice(&TEST_KEY)
        else {
            panic!("HMAC accepts any key length");
        };
        reference.update(b"what do ya want for nothing?");
        assert_eq!(
            fp().fingerprint("what do ya want for nothing?"),
            hex_lower(&reference.finalize().into_bytes())
        );
        assert_ne!(fp().fingerprint("x"), unkeyed_sha256("x"));
        let other = Fingerprinter::new(&FingerprintKey::from_bytes(
            [0x5b; FINGERPRINT_KEY_LEN],
        ));
        assert_ne!(
            fp().fingerprint("x"),
            other.fingerprint("x"),
            "the key must matter"
        );
    }

    #[test]
    fn pin_cannot_be_recovered_from_its_fingerprint_without_the_key() {
        // Attack: a 4-digit PIN redacted from a command line; the attacker
        // holds the hit and enumerates all 10^4 PINs.
        let pin = "4821";
        let line = format!("login --password {pin}");
        let (out, hits) = redact_secrets_with_hits(&line, &fp());
        assert!(!out.contains(pin), "{out}");
        assert_eq!(hits.len(), 1, "{hits:?}");
        let candidates = || (0..10_000).map(|n| format!("{n:04}"));
        let unkeyed =
            candidates().find(|c| unkeyed_sha256(c) == hits[0].fingerprint());
        assert_eq!(unkeyed, None, "an unkeyed enumeration recovered the PIN");
        // Control: with the key the same enumeration does find it, so the
        // fingerprint is of the PIN and the search above was able to succeed.
        let keyed = candidates()
            .find(|c| fp().fingerprint(c) == hits[0].fingerprint());
        assert_eq!(keyed.as_deref(), Some(pin));
    }

    #[test]
    fn fingerprint_key_parses_only_64_hex_digits() {
        let hex = "5a".repeat(FINGERPRINT_KEY_LEN);
        let Ok(key) = FingerprintKey::from_hex(&format!("  {hex}\n")) else {
            panic!("valid key refused");
        };
        assert_eq!(
            Fingerprinter::new(&key).fingerprint("x"),
            fp().fingerprint("x")
        );
        let Ok(upper) = FingerprintKey::from_hex(&hex.to_uppercase()) else {
            panic!("uppercase key refused");
        };
        assert_eq!(
            Fingerprinter::new(&upper).fingerprint("x"),
            fp().fingerprint("x")
        );
        let digits = "0123456789abcdef".repeat(4);
        let Ok(mixed) = FingerprintKey::from_hex(&digits) else {
            panic!("valid key refused");
        };
        assert_eq!(
            mixed.0[..],
            [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
                0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
                0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ]
        );
        let secretish = "g".repeat(64);
        for bad in [
            String::new(),
            "5a".repeat(31),
            "5a".repeat(33),
            secretish.clone(),
            format!("{} 5a", "5a".repeat(31)),
        ] {
            match FingerprintKey::from_hex(&bad) {
                Err(spelsafe_error::Error::InvalidInput { what }) => {
                    assert!(
                        !what.contains(&secretish),
                        "key text echoed: {what}"
                    );
                }
                other => panic!("{bad:?} accepted: {other:?}"),
            }
        }
        assert_eq!(format!("{key:?}"), "FingerprintKey(..)");
        assert_eq!(format!("{:?}", fp()), "Fingerprinter(..)");
    }

    #[test]
    fn bearer_hit_fingerprints_the_token_only() {
        let token = hit_token();
        let input = format!("Authorization: Bearer {token}");
        let (out, hits) = redact_secrets_with_hits(&input, &fp());
        assert_eq!(out, redact_secrets(&input));
        assert!(!out.contains(&token), "token leaked: {out}");
        assert_eq!(hits, vec![hit("bearer_token", &token)]);
    }

    #[test]
    fn assignment_hit_fingerprints_the_value_only() {
        let token = hit_token();
        for input in [
            format!("DB_PASSWORD=\"{token}\""),
            format!("api_key={token}"),
            format!("{{\"clientSecret\": '{token}'}}"),
        ] {
            let (out, hits) = redact_secrets_with_hits(&input, &fp());
            assert!(!out.contains(&token), "token leaked: {out}");
            assert_eq!(
                hits,
                vec![hit("secret_assignment", &token)],
                "{input}"
            );
        }
    }

    #[test]
    fn one_secret_has_one_fingerprint_across_contexts() {
        let token = hit_token();
        let contexts = [
            format!("Authorization: Bearer {token}"),
            format!("authorization: bearer\t{token}"),
            format!("api_key = \"{token}\""),
            format!("--password {token}"),
        ];
        for input in &contexts {
            let (_, hits) = redact_secrets_with_hits(input, &fp());
            assert_eq!(hits.len(), 1, "{input}: {hits:?}");
            assert_eq!(
                hits[0].fingerprint(),
                fp().fingerprint(&token),
                "{input}"
            );
        }
    }

    #[test]
    fn hits_follow_table_order() {
        let token = hit_token();
        let input = format!("api_key={token} then Bearer {token}");
        let (_, hits) = redact_secrets_with_hits(&input, &fp());
        let rules: Vec<&str> = hits.iter().map(Hit::rule).collect();
        assert_eq!(rules, ["bearer_token", "secret_assignment"]);
    }

    #[test]
    fn clean_and_placeholder_input_reports_no_hits() {
        for input in [
            "just a normal log line",
            "the bearer of bad news",
            "api_key=[REDACTED_SECRET]",
            "",
        ] {
            let (out, hits) = redact_secrets_with_hits(input, &fp());
            assert!(matches!(out, Cow::Borrowed(_)), "allocated: {input:?}");
            assert!(hits.is_empty(), "{input:?}: {hits:?}");
        }
    }

    #[cfg(feature = "url")]
    #[test]
    fn benign_url_reports_no_hits() {
        let input = "https://api.example.com/v1/health?region=us-east-1";
        let (out, hits) = redact_secrets_with_hits(input, &fp());
        assert!(matches!(out, Cow::Borrowed(_)));
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn with_hits_matches_redact_secrets_text() {
        let token = hit_token();
        let inputs = [
            fixture(&["key: xai-", "abc123XYZdef456GHIjkl789"]),
            fixture(&["aws AKIA", "ABCDEFGHIJKLMNOP key"]),
            fixture(&["refresh_token: \"rt_", "abc1234567\""]),
            fixture(&[
                "deployment key eyJhbGciOiJIUzI1NiJ9",
                ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4f",
            ]),
            format!("https://u:{token}@h.example/p?code={token}&x=1"),
            format!("api_key={token} Bearer {token}"),
            "model=grok-3".to_owned(),
        ];
        for input in &inputs {
            let (out, hits) = redact_secrets_with_hits(input, &fp());
            assert_eq!(out, redact_secrets(input), "{input}");
            assert_eq!(
                hits.is_empty(),
                matches!(out, Cow::Borrowed(_)),
                "{input}: {hits:?}"
            );
            for h in &hits {
                assert_eq!(h.fingerprint().len(), 64, "{h:?}");
                assert!(!h.fingerprint().contains(&token), "{h:?}");
            }
        }
    }

    #[test]
    fn redact_text_with_hits_folds_paths_and_reports_secrets() {
        let token = hit_token();
        let paths = env(&[("HOME", "/home/alice"), ("USER", "alice")]);
        let input = format!("token={token} at /home/alice/x");
        let (out, hits) = redact_text_with_hits(&input, &paths, &fp());
        assert_eq!(out, redact_text(&input, &paths));
        assert_eq!(out, "token=[REDACTED_SECRET] at ~/x");
        assert_eq!(hits, vec![hit("secret_assignment", &token)]);
        let (out, hits) =
            redact_text_with_hits("/home/alice/x", &paths, &fp());
        assert_eq!(out, "~/x");
        assert!(hits.is_empty(), "path folding is not a secret hit");
        let (out, hits) = redact_text_with_hits("plain", &paths, &fp());
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(hits.len(), 0);
    }

    #[test]
    fn removed_span_drops_kept_prefix_and_suffix() {
        assert_eq!(removed_span("aéb", "aêb"), "é");
        assert_eq!(removed_span("Bearer tok", "Bearer [R]"), "tok");
        assert_eq!(removed_span("bearer\ttok", "Bearer [R]"), "tok");
        assert_eq!(removed_span("k=\"v1\"", "k=\"[R]\""), "v1");
        assert_eq!(removed_span("u:pw@h", "h"), "u:pw@");
        // The suffix never reaches into the replacement's kept prefix.
        assert_eq!(removed_span("aba", "a"), "ba");
        // Multibyte ends: the kept suffix stops at a char boundary.
        assert_eq!(removed_span("xé", "yè"), "xé");
        assert_eq!(removed_span("éa", "èa"), "é");
        // Nothing removed between the kept ends: the whole match.
        assert_eq!(removed_span("ab", "aXb"), "ab");
        assert_eq!(removed_span("a b", "a  b"), "a b");
    }

    // ---- ported upstream cases -----------------------------------------

    #[test]
    fn redacts_known_secret_shapes() {
        let cases = [
            (
                fixture(&["key: xai-", "abc123XYZdef456GHIjkl789"]),
                "xai api key",
            ),
            (
                fixture(&["aws AKIA", "ABCDEFGHIJKLMNOP key"]),
                "aws access key",
            ),
            (
                fixture(&[
                    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
                    ".foo.bar.baz",
                ]),
                "bearer token",
            ),
            (fixture(&["api_key=", "ABCDEFGHIJ"]), "key=value"),
            (
                fixture(&["refresh_token: \"rt_", "abc1234567\""]),
                "compound token name",
            ),
            (
                fixture(&[
                    "deployment key eyJhbGciOiJIUzI1NiJ9",
                    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4f",
                ]),
                "bare jwt without prefix",
            ),
        ];
        for (input, label) in cases {
            let out = redact_secrets(&input);
            assert!(out.contains(REDACTED), "{label}: {out:?}");
        }
    }

    #[test]
    fn redacts_additional_provider_prefixes() {
        let cases = [
            (
                fixture(&[
                    "token ghp_",
                    "0123456789abcdefghijABCDEFGHIJ012345",
                ]),
                "github classic pat",
            ),
            (
                fixture(&[
                    "github_pat_",
                    "11ABCDE0123456789_abcdefghijklmnopqrstuvwxyz",
                    "0123456789",
                ]),
                "github fine-grained pat",
            ),
            (
                fixture(&["glpat-", "0123456789abcdefABCD here"]),
                "gitlab pat",
            ),
            (
                fixture(&[
                    "xoxb-",
                    "2420837490-2420837490-AbCdEfGhIjKlMnOpQr",
                ]),
                "slack bot token",
            ),
            (
                fixture(&["xapp-1-", "A0123BCDEF-0123456789-abcdef0123"]),
                "slack app token",
            ),
            (
                fixture(&["AIza", "SyD0123456789abcdefghijklmnopqrstuvw"]),
                "google api key",
            ),
            (
                fixture(&["aws ASIA", "ABCDEFGHIJKLMNOP creds"]),
                "aws temporary access key",
            ),
            (
                fixture(&["stripe sk_live_", "0123456789abcdefghijABCD"]),
                "vendor sk_ key",
            ),
        ];
        for (input, label) in cases {
            let out = redact_secrets(&input);
            assert!(out.contains(REDACTED), "{label} not redacted: {out:?}");
        }
    }

    #[test]
    fn does_not_over_redact_sk_lookalikes() {
        // `\b` anchor: a stray `sk-`/`sk_` mid-word must not fold the
        // suffix.
        for input in [
            "task-deadbeefdeadbeefdeadbeef0123",
            "disk-0123456789abcdefghijklmno",
            "risk-0123456789abcdefghijklmno",
        ] {
            assert_eq!(redact_secrets(input), input, "over-redacted: {input}");
        }
    }

    #[test]
    fn redacts_pem_private_key_block() {
        let input = fixture(&[
            "key:\n-----BEGIN PRIVATE KEY-----\n",
            "MIIabc123def456\nMIIxyz789\n",
            END_PEM,
            "\ndone",
        ]);
        let out = redact_secrets(&input);
        assert!(out.contains(REDACTED), "PEM not redacted: {out}");
        assert!(!out.contains("MIIabc123"), "PEM body leaked: {out}");
        assert!(
            !out.contains("BEGIN PRIVATE KEY"),
            "PEM header leaked: {out}"
        );
        assert!(out.ends_with("\ndone"), "trailing text lost: {out}");
    }

    #[test]
    fn redacts_bare_jwt_leaving_no_token() {
        let input = fixture(&[
            "deployment key eyJhbGciOiJIUzI1NiJ9",
            ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4f",
        ]);
        let out = redact_secrets(&input);
        assert!(!out.contains("eyJ"), "bare JWT survived redaction: {out}");
    }

    #[cfg(feature = "url")]
    #[test]
    fn redacts_sensitive_url_query_params() {
        let out = redact_secrets(
            "callback https://x.ai/cb?code=ABC123XYZ&state=xyz789 failed",
        );
        assert!(!out.contains("ABC123XYZ"), "OAuth code leaked: {out}");
        assert!(!out.contains("xyz789"), "state leaked: {out}");
    }

    #[cfg(feature = "url")]
    #[test]
    fn url_regex_excludes_trailing_punctuation() {
        let out = redact_secrets("see `https://x.ai/cb?code=ABCD12345`");
        assert!(out.ends_with('`'), "trailing backtick lost: {out}");
    }

    #[test]
    fn leaves_unrelated_strings_alone() {
        let input = "https://api.example.com/v1/health?region=us-east-1";
        assert_eq!(redact_secrets(input), input);
    }

    // ---- URL scrubbing -------------------------------------------------

    #[cfg(feature = "url")]
    #[test]
    fn redact_url_strips_credentials_and_scrubs_fragment() {
        let mut url = url::Url::parse(
            "https://user:pw@idp.example.com/cb\
             ?code=ABC123XYZ&page=2#access_token=DEF456&x=1",
        )
        .expect("fixture URL parses");
        assert!(redact_url(&mut url));
        let out = url.to_string();
        assert!(!out.contains("user"), "userinfo leaked: {out}");
        assert!(!out.contains("pw"), "password leaked: {out}");
        assert!(!out.contains("ABC123XYZ"), "OAuth code leaked: {out}");
        assert!(!out.contains("DEF456"), "fragment token leaked: {out}");
        assert!(out.contains("idp.example.com/cb"), "lost host/path: {out}");
        assert!(out.contains("page=2"), "lost benign param: {out}");
        assert!(out.ends_with("#access_token=redacted&x=1"), "{out}");
        assert!(
            !out.contains("%5B") && !out.contains("%5D"),
            "placeholder bracket-encoded: {out}"
        );
    }

    #[cfg(feature = "url")]
    #[test]
    fn redact_url_reports_no_change_for_clean_urls() {
        for raw in [
            "https://example.com/a?q=1#top",
            "https://hooks.slack.com/services/redacted",
            "https://example.com/cb?code=redacted",
            "https://example.com/cb?code=",
            "https://discord.com/api/webhooks/",
        ] {
            let mut url = url::Url::parse(raw).expect("fixture URL parses");
            let before = url.to_string();
            assert!(!redact_url(&mut url), "reported change: {raw}");
            assert_eq!(url.to_string(), before);
        }
    }

    #[cfg(feature = "url")]
    #[test]
    fn every_sensitive_query_param_is_redacted() {
        // A literal list, not SENSITIVE_QUERY_PARAMS itself: deleting a
        // table entry must turn this red. Values stay under 8 chars so
        // the assignment row cannot mask a missing entry.
        for key in [
            "assertion",
            "auth",
            "client_assertion",
            "code",
            "code_verifier",
            "key",
            "session_id",
            "sig",
            "signature",
            "state",
            "X-Amz-Credential",
            "X-Amz-Signature",
            "x-goog-credential",
            "X-Goog-Signature",
            "auth_code",
            "authcode",
            "authorization_code",
            "credential",
            "device_code",
            "hmac",
            "id_token_hint",
            "JSESSIONID",
            "jwt",
            "oauth_signature",
            "oauth_verifier",
            "otp",
            "pass",
            "passcode",
            "PHPSESSID",
            "pin",
            "pwd",
            "SAMLResponse",
            "session",
            "sessionid",
            "sid",
            "sign",
            "ticket",
            "user_code",
            // Keys accepted through `is_sensitive_key`.
            "access_token",
            "api_key",
            "client_secret",
            "id_token",
            "password",
            "refresh_token",
            "requested_token",
            "subject_token",
            "token",
            "X-Amz-Security-Token",
            "authorization",
            "db_passwd",
        ] {
            let input = fixture(&["https://a.example/p?x=1&", key, "=v4lu3"]);
            let out = redact_secrets(&input);
            assert!(!out.contains("v4lu3"), "{key} leaked: {out}");
            assert!(out.contains("x=1&"), "{key} lost benign param: {out}");
        }
    }

    #[cfg(feature = "url")]
    #[test]
    fn every_capability_url_is_redacted() {
        let token = "T0000/B0000/XXXXXXXXXXXX";
        for base in [
            "https://hooks.slack.com/services/",
            "https://hooks.slack.com/workflows/",
            "https://hooks.slack.com/triggers/",
            "https://discord.com/api/webhooks/",
            "https://discordapp.com/api/webhooks/",
        ] {
            let out = redact_secrets(&fixture(&[base, token])).into_owned();
            assert!(!out.contains("XXXXXXXXXXXX"), "leaked: {out}");
            assert_eq!(out, fixture(&[base, REDACTED_URL_VALUE]));
        }
        let other = fixture(&["https://example.com/services/", token]);
        assert_eq!(redact_secrets(&other), other);
    }

    #[cfg(feature = "url")]
    #[test]
    fn secret_inside_benign_query_value_is_redacted() {
        let out = redact_secrets(&fixture(&[
            "https://e.example/cb?next=Bearer%20",
            "abcdefghijklmnop1234&page=2",
        ]))
        .into_owned();
        assert_eq!(out, "https://e.example/cb?next=redacted&page=2");
    }

    #[cfg(feature = "url")]
    #[test]
    fn url_scrub_keeps_benign_params() {
        // Near-miss parameter names: substrings of sensitive names must
        // not be treated as sensitive.
        for input in [
            "https://cdn.example.com/v?codec=h264",
            "https://search.example.com/s?keyword=rust",
            "https://api.example.com/v1/states?page=2",
            "https://auth.example.com/authorize?scope=openid",
            "https://shop.example.com/c?tokens_left=3",
        ] {
            assert_eq!(redact_secrets(input), input, "over-redacted");
        }
    }

    // ---- per-pattern >=5 positive / >=5 negative -----------------------

    const END_PEM: &str = "-----END PRIVATE KEY-----";

    fn jwt(header: &str, payload: &str, sig: &str) -> String {
        fixture(&["eyJ", header, ".", payload, ".", sig])
    }

    #[test]
    fn pem_private_key_cases() {
        let pem = |kind: &str, body: &str| {
            fixture(&[
                "-----BEGIN ",
                kind,
                "PRIVATE KEY-----\n",
                body,
                "\n-----END ",
                kind,
                "PRIVATE KEY-----",
            ])
        };
        let positives = [
            (pem("", "MIIEvQIBADANBg"), "MIIEvQIBADANBg"),
            (pem("RSA ", "MIIEpAIBAAKCAQ"), "MIIEpAIBAAKCAQ"),
            (pem("EC ", "MHcCAQEEIBqk3x"), "MHcCAQEEIBqk3x"),
            (pem("OPENSSH ", "b3BlbnNzaC1rZX"), "b3BlbnNzaC1rZX"),
            (pem("ENCRYPTED ", "MIIFHDBOBgkqhk"), "MIIFHDBOBgkqhk"),
            (fixture(&["k=", &pem("DSA ", "MIIBuwIBAAKBgQ")]), "MIIBuwIB"),
            (
                fixture(&["-----BEGIN PRIVATE KEY-----\nMIIEvQ truncated"]),
                "MIIEvQ",
            ),
            (
                fixture(&[
                    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF2q\n",
                    "-----END PGP PRIVATE KEY BLOCK-----",
                ]),
                "lQOYBF2q",
            ),
        ];
        let negatives = strs(&[
            "-----BEGIN PUBLIC KEY-----\nMIIBIj\n-----END PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----\nMIID\n-----END CERTIFICATE-----",
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQIN\n",
            "-----begin private key-----\nx\n-----end private key-----",
            "rotate the private key every 90 days",
            "----BEGIN PRIVATE KEY----\nMII\n----END PRIVATE KEY----",
        ]);
        assert_pattern("pem_private_key", &positives, &negatives);
        let input = fixture(&[&pem("", "MII"), "\nafter"]);
        let out = redact_secrets(&input);
        assert!(out.ends_with("\nafter"), "END not honoured: {out}");
    }

    #[test]
    fn url_userinfo_cases() {
        let positives = [
            (
                fixture(&["HTTPS://admin:", "hunter2hunter2@db.example.com/"]),
                "hunter2hunter2",
            ),
            (
                fixture(&["postgres://app:", "S3cr3tPassw0rd@db:5432/app"]),
                "S3cr3tPassw0rd",
            ),
            (
                fixture(&["https://deploy:", "pa;ss-word-123@git.example/r"]),
                "pa;ss-word-123",
            ),
            (
                fixture(&["https://admin:", "hunter2@[2001:db8::1]:8443/x"]),
                "hunter2",
            ),
            (fixture(&["redis://:", "r3d1sPw@cache:6379/0"]), "r3d1sPw"),
            (fixture(&["git+ssh://", "tok3n@host/repo"]), "tok3n"),
        ];
        let out = redact_secrets(&positives[1].0);
        assert_eq!(out, "postgres://db:5432/app");
        let negatives = strs(&[
            "https://example.com/a@b",
            "mailto:ops@example.com",
            "git@github.com:org/repo.git",
            "user:pw@host.example.com",
            "https://example.com?u=a@b.c",
            "see https:// and bob@example.com",
        ]);
        assert_pattern("url_userinfo", &positives, &negatives);
    }

    #[test]
    fn api_key_prefix_cases() {
        let positives = [
            (
                fixture(&["xai-", "abc123XYZdef456GHIjkl789"]),
                "abc123XYZdef456",
            ),
            (
                fixture(&["sk-", "proj-0123456789abcdefghijKLMN"]),
                "0123456789abcdefghij",
            ),
            (
                fixture(&["sk_live_", "0123456789abcdefghijABCD"]),
                "0123456789abcdefghij",
            ),
            (
                fixture(&["key=sk-", "ant-api03-abcdefghijklmnopqrst"]),
                "abcdefghijklmnopqrst",
            ),
            (
                fixture(&["(xai-", "ZYXWVUTSRQPONMLKJIHGFEDC)"]),
                "ZYXWVUTSRQPONMLKJIHG",
            ),
            (
                fixture(&["q=key%3Dsk-", "0123456789abcdefghijKLMN"]),
                "0123456789abcdefghij",
            ),
        ];
        // The encoded value is decoded as a pair and goes whole.
        let out = redact_secrets(&positives[5].0);
        assert_eq!(out, "q=[REDACTED_SECRET]");
        let negatives = strs(&[
            "task-deadbeefdeadbeefdeadbeef0123",
            "disk-0123456789abcdefghijklmno",
            "risk-0123456789abcdefghijklmno",
            "sk-short123",
            "xai-grok-3 replied in 412ms",
            "mask_0123456789abcdefghijklmn",
            "the sky is blue and the skier is skilled",
            "Compiling xai-grok-shell-session-support v0.1.0",
            "crates/codegen/xai-grok-plugin-marketplace/src",
            "%3Dtask-0123456789abcdefghijklmno",
        ]);
        assert_pattern("api_key_prefix", &positives, &negatives);
    }

    #[test]
    fn aws_access_key_cases() {
        let positives = [
            (fixture(&["AKIA", "ABCDEFGHIJKLMNOP"]), "ABCDEFGHIJKLMNOP"),
            (
                fixture(&["creds ASIA", "ABCDEFGHIJKLMNOP x"]),
                "ABCDEFGHIJKLMNOP",
            ),
            (
                fixture(&["id=AKIA", "0123456789ABCDEF"]),
                "0123456789ABCDEF",
            ),
            (
                fixture(&["\"AKIA", "Z9Y8X7W6V5U4T3S2\""]),
                "Z9Y8X7W6V5U4T3S2",
            ),
            (fixture(&["ASIA", "QWERTYUIOPASDFGH,"]), "QWERTYUIOPASDFGH"),
        ];
        let negatives = vec![
            fixture(&["AKIA", "ABCDEFGHIJKLMNO"]),
            fixture(&["AKIA", "ABCDEFGHIJKLMNOPQ"]),
            fixture(&["akia", "abcdefghijklmnop"]),
            fixture(&["XAKIA", "ABCDEFGHIJKLMNOP"]),
            fixture(&["AKIA", "abcdefghijklmnop"]),
            "ASIAN CUISINE IS GREAT".to_owned(),
        ];
        assert_pattern("aws_access_key", &positives, &negatives);
    }

    #[test]
    fn github_token_cases() {
        let body = "0123456789abcdefghijABCD";
        let positives = [
            (fixture(&["ghp_", body]), body),
            (fixture(&["token gho_", body]), body),
            (fixture(&["ghu_", body, " end"]), body),
            (fixture(&["ghs_", body]), body),
            (fixture(&["ghr_", body]), body),
            (fixture(&["github_pat_", "11ABC_", body]), body),
        ];
        let negatives = vec![
            fixture(&["ghx_", body]),
            fixture(&["ghp_", "short123"]),
            fixture(&["ghp-", body]),
            fixture(&["xghp_", body]),
            fixture(&["github_pat_", "short"]),
            fixture(&["github-pat-", body]),
        ];
        assert_pattern("github_token", &positives, &negatives);
    }

    #[test]
    fn vendor_token_cases() {
        let body = "0123456789abcdef";
        let positives = [
            (fixture(&["glpat-", body]), body),
            (fixture(&["xoxa-", body]), body),
            (fixture(&["slack xoxb-", body, " ok"]), body),
            (fixture(&["xoxp-", body]), body),
            (fixture(&["xapp-", body]), body),
            (fixture(&["xoxc-", body]), body),
            (fixture(&["xoxd-", body]), body),
        ];
        let negatives = vec![
            fixture(&["xox1-", body]),
            fixture(&["glpat-", "short"]),
            fixture(&["glpat_", body]),
            fixture(&["myxoxb-", body]),
            fixture(&["xapp-", "12345"]),
            fixture(&["xox-", body]),
            fixture(&["xoxC-", body]),
        ];
        assert_pattern("vendor_token", &positives, &negatives);
    }

    // A body character the row does not know would end the match there and
    // leave the rest of the token standing.
    #[test]
    fn vendor_tokens_go_whole() {
        for parts in [
            ["glpat-", "0123456789a_bcd-EFG"],
            ["glpat-", "0123456789a_bcd-EFG.01.0w1abcdef"],
            ["glrt-", "0123456789a_bcd"],
            ["gldt-", "0123456789a_bcd"],
            ["xoxd-", "0123456789%2Babc%2Fdef%3D"],
        ] {
            let token = fixture(&parts);
            assert_eq!(redact_secrets(&token), REDACTED, "{token}");
            assert_eq!(
                redact_secrets(&format!("got {token}, then")),
                format!("got {REDACTED}, then"),
            );
        }
    }

    #[test]
    fn service_token_cases() {
        // The prefix and the least length of its body.
        let kinds = [
            ("npm_", 36),
            ("pypi-AgE", 20),
            ("hf_", 34),
            ("dckr_pat_", 20),
            ("doo_v1_", 64),
            ("dop_v1_", 64),
            ("dor_v1_", 64),
            ("shpat_", 32),
            ("shpca_", 32),
            ("shppa_", 32),
            ("shpss_", 32),
            ("rk_live_", 20),
            ("rk_test_", 20),
            ("whsec_", 20),
            ("hvs.", 20),
            ("hvb.", 20),
            ("hvr.", 20),
            ("GOCSPX-", 28),
            ("ya29.", 20),
            ("tskey-auth-", 20),
        ];
        let body = |len: usize| "a1b2c3d4".repeat(12)[..len].to_owned();
        let mut positives = Vec::new();
        let mut negatives = strs(&[
            "npm_config_registry and npm_package_version are set",
            "pypi-AgE is how such a token begins",
            "SG.1 and SG.2 are two sections",
            "the shpat_ prefix, the hvs. prefix",
        ]);
        for (prefix, len) in kinds {
            let token = fixture(&[prefix, &body(len)]);
            assert_eq!(redact_secrets(&token), REDACTED, "{prefix}");
            positives.push((format!("got {token}, then"), "a1b2c3d4"));
            negatives.push(fixture(&[prefix, &body(len - 1)]));
            negatives.push(format!("x{token}"));
            let longer = fixture(&[prefix, &body(len + 17)]);
            assert_eq!(redact_secrets(&longer), REDACTED, "{prefix}");
        }
        let upper = "A1B2C3D4".repeat(8);
        for token in [
            fixture(&["SG.", &body(22), ".", &body(43)]),
            fixture(&["AGE-SECRET-KEY-1", &upper[..58]]),
        ] {
            assert_eq!(redact_secrets(&token), REDACTED);
            positives.push((token, "2"));
        }
        assert_pattern("service_token", &positives, &negatives);
    }

    #[test]
    fn google_api_key_cases() {
        let b35 = "SyD0123456789abcdefghijklmnopqrstuv";
        assert_eq!(b35.len(), 35);
        let positives = [
            (fixture(&["AIza", b35]), b35),
            (fixture(&["key=AIza", b35]), b35),
            (fixture(&["\"AIza", b35, "\""]), b35),
            (fixture(&["AIza", &"_-".repeat(17), "x"]), "_-_-_-_-"),
            (fixture(&["maps AIza", &"Q".repeat(35), " ok"]), "QQQQQQQQ"),
        ];
        let negatives = vec![
            fixture(&["AIza", &b35[..34]]),
            fixture(&["aiza", b35]),
            fixture(&["AIzb", b35]),
            fixture(&["xAIza", b35]),
            fixture(&["AIza", "Sy.", &b35[3..]]),
            "AIzawa is a surname".to_owned(),
        ];
        assert_pattern("google_api_key", &positives, &negatives);
    }

    #[test]
    fn bearer_token_cases() {
        let positives = [
            (
                fixture(&["Authorization: Bearer ", "abcdefghijklmnop1234"]),
                "abcdefghijklmnop",
            ),
            (
                fixture(&["bearer ", "0123456789abcdef"]),
                "0123456789abcdef",
            ),
            (
                fixture(&["BEARER  ", "tok.en-with_mixed.0123"]),
                "tok.en-with_mixed",
            ),
            (
                fixture(&["Bearer\t", "ZYXWVUTSRQPONMLK9876"]),
                "ZYXWVUTSRQPONMLK9876",
            ),
            (
                fixture(&["h=Bearer ", "eyJhbGciOiJIUzI1NiJ9.foo"]),
                "eyJhbGciOiJIUzI1NiJ9",
            ),
            (
                fixture(&["Bearer ", "ab/cdEFgh+ijKLmnOPqrST=="]),
                "ijKLmnOPqrST",
            ),
        ];
        for (input, _) in &positives {
            let out = redact_secrets(input);
            let kept = format!("Bearer {REDACTED}");
            assert!(out.contains(&kept), "scheme lost: {out}");
        }
        let negatives = strs(&[
            "Bearer short123",
            "Bearer",
            "Bearer: abcdefghijklmnop1234",
            "Bearers abcdefghijklmnop1234",
            "the bearer of bad news",
            "Bearer <abcdefghijklmnop>",
            "Bearer\nabcdefghijklmnop",
            "Bearer\u{a0}abcdefghijklmnop",
            "Bearer abcdefghijklmno\u{212a}",
        ]);
        assert_pattern("bearer_token", &positives, &negatives);
    }

    #[test]
    fn auth_scheme_cases() {
        let positives = [
            (
                fixture(&["Authorization: Basic ", "dXNlcjpodW50ZXIy"]),
                "dXNlcjpodW50ZXIy",
            ),
            (
                fixture(&["authorization: token ", "9944b09199c62bcf"]),
                "9944b09199c62bcf",
            ),
            (fixture(&["Proxy-Authorization: Basic ", "YTpi"]), "YTpi"),
            (
                fixture(&["-H 'Authorization: Basic ", "Zm9vOmJhcg=='"]),
                "Zm9vOmJhcg",
            ),
            (
                fixture(&["\"authorization\": \"Token ", "s3cr3tT0k\""]),
                "s3cr3tT0k",
            ),
        ];
        let out = redact_secrets(&positives[0].0);
        assert_eq!(out, "Authorization: Basic [REDACTED_SECRET]");
        let negatives = strs(&[
            "Basic authentication required",
            "Authorization: required",
            "Authorization: Basic",
            "Authorization: Digest username=x",
            "token abcdefghijklmnop",
            "Unauthorizationx: Basic abc",
        ]);
        assert_pattern("auth_scheme", &positives, &negatives);
    }

    #[test]
    fn jwt_cases() {
        let positives = [
            (
                jwt("hbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0", "SflKxwRJSMe"),
                "SflKxwRJSMe",
            ),
            (
                fixture(&["key ", &jwt("abcdefgh", "ijklmnop", "qrstuvwx")]),
                "qrstuvwx",
            ),
            (
                fixture(&[
                    "(",
                    &jwt("0_1-2_3-4", "56789abcd", "efgh-ij_k"),
                    ")",
                ]),
                "efgh-ij_k",
            ),
            (
                jwt("AAAAAAAAAAAA", "BBBBBBBBBBBB", "CCCCCCCCCCCC"),
                "CCCCCCCC",
            ),
            (
                fixture(&[
                    "id_tok ",
                    &jwt("hdr12345", "pay12345", "sig12345"),
                ]),
                "sig12345",
            ),
        ];
        let negatives = vec![
            fixture(&["eyJ", "abcdefgh.", "ijklmnop"]),
            fixture(&["eyJ", "abcdefgh.", "short.", "qrstuvwx"]),
            fixture(&["eyX", "abcdefgh.", "ijklmnop.", "qrstuvwx"]),
            fixture(&["keyJ", "abcdefgh.", "ijklmnop.", "qrstuvwx"]),
            fixture(&["eyJ", "abc+defgh.", "ijklmnop.", "qrstuvwx"]),
            "eyJ is the base64 prefix of a JSON object".to_owned(),
        ];
        assert_pattern("jwt", &positives, &negatives);
    }

    #[test]
    fn secret_assignment_cases() {
        let positives = [
            (fixture(&["api_key=", "ABCDEFGHIJ"]), "ABCDEFGHIJ"),
            (
                fixture(&["refresh_token: \"rt_", "abc1234567\""]),
                "abc1234567",
            ),
            (fixture(&["password = ", "hunter2hunter2"]), "hunter2"),
            (fixture(&["CLIENT_SECRET='", "s3cr3tvalue'"]), "s3cr3tvalue"),
            (fixture(&["token:", "abcdefgh12"]), "abcdefgh12"),
            (fixture(&["apiKey=", "QWERTYUIOP"]), "QWERTYUIOP"),
            (fixture(&["my_password=", "abcdefghij"]), "abcdefghij"),
            (fixture(&["{\"password\":\"", "hunter2hunter2\"}"]), "hunt"),
            (fixture(&["user[password]=", "hunter2hunter2"]), "hunt"),
            (fixture(&["passwd: \"correct horse ", "battery\""]), "horse"),
        ];
        let out = redact_secrets(&positives[1].0);
        assert_eq!(out, "refresh_token: \"[REDACTED_SECRET]\"");
        let negatives = strs(&[
            "password short",
            "passwords=abcdefghij",
            "token_count=1234567890",
            "secret santa list is ready",
            "token = ",
            "tokenizer=abcdefghij",
            "keyword=abcdefghij",
            "max_tokens: 4096000000",
        ]);
        assert_pattern("secret_assignment", &positives, &negatives);
    }

    #[test]
    fn every_secret_key_name_is_recognised() {
        // One positive per core alternative and prefix form; deleting an
        // alternative turns this red.
        for key in [
            "api_key",
            "apikey",
            "access_key",
            "aws_secret_access_key",
            "private_key",
            "token",
            "secret",
            "password",
            "passwd",
            "passphrase",
            "DB_PASSWORD",
            "clientSecret",
            "x.auth.token",
        ] {
            let input = fixture(&[key, "=s3cr3tvalue1"]);
            let out = redact_secrets(&input);
            assert_eq!(out, fixture(&[key, "=", REDACTED]), "key {key}");
        }
    }

    #[test]
    fn assignment_value_rules() {
        for (input, want) in [
            // Reference parity: `,` and `&` belong to the value.
            ("password=hunt,er2hunter2", "password=[REDACTED_SECRET]"),
            ("token=abc&defghijkl", "token=[REDACTED_SECRET]"),
            // In a query string the value ends at `&`.
            (
                "a=1&token=abcdefghij&next=x",
                "a=1&token=[REDACTED_SECRET]&next=x",
            ),
            // Placeholders are fixed points.
            ("token=redacted", "token=redacted"),
            ("x?token=redacted&page=2", "x?token=redacted&page=2"),
            ("token=[REDACTED_SECRET]", "token=[REDACTED_SECRET]"),
        ] {
            assert_eq!(redact_secrets(input), want, "input {input:?}");
        }
    }

    #[test]
    fn cli_secret_flag_cases() {
        let positives = [
            (fixture(&["mysql --password ", "hunter2 -h db"]), "hunter2"),
            (fixture(&["tool --api-key ", "abc123"]), "abc123"),
            (fixture(&["x -token ", "t0k3n"]), "t0k3n"),
            (fixture(&["--db-passwd '", "two words'"]), "two words"),
            (fixture(&["run --SECRET \"", "s p a c e\""]), "s p a c e"),
            (fixture(&["cmd --passphrase\t", "pp1"]), "pp1"),
        ];
        let out = redact_secrets(&positives[0].0);
        assert_eq!(out, "mysql --password [REDACTED_SECRET] -h db");
        let negatives = strs(&[
            "--password",
            "--password\nnext line",
            "--token-file /etc/tok",
            "--passwords abc",
            "x--password abc",
            "password hunter2",
        ]);
        assert_pattern("cli_secret_flag", &positives, &negatives);
    }

    #[cfg(any(feature = "json", feature = "url"))]
    #[test]
    fn sensitive_key_cases() {
        let re = &*SENSITIVE_KEY;
        for key in [
            "password",
            "DB_PASSWORD",
            "clientSecret",
            "x-amz-security-token",
            "aws_secret_access_key",
            "api-key",
        ] {
            assert!(re.is_match(key), "missed {key}");
            assert!(is_sensitive_key(key));
        }
        for key in [
            "token_count",
            "tokens",
            "max_tokens",
            "keyword",
            "password_hint",
            "user",
        ] {
            assert!(!re.is_match(key), "false hit {key}");
            assert!(!is_sensitive_key(key));
        }
        for header in [
            "Authorization",
            "cookie",
            "Proxy-Authorization",
            "Set-Cookie",
        ] {
            assert!(is_sensitive_key(header), "missed header {header}");
        }
    }

    #[cfg(feature = "url")]
    #[test]
    fn url_cases() {
        let positives = [
            (
                "cb https://x.ai/cb?code=ABC123XYZ&state=s1".to_owned(),
                "ABC123XYZ",
            ),
            (
                "http://idp.example.com/t?access_token=TOK999".to_owned(),
                "TOK999",
            ),
            ("HTTPS://idp.example.com/t?state=ST4T3".to_owned(), "ST4T3"),
            (
                "see https://a.example/p?Password=PW123456 now".to_owned(),
                "PW123456",
            ),
            (
                "https://a.example/cb#id_token=FRAG7777".to_owned(),
                "FRAG7777",
            ),
            (
                "https://a.example/q?client_secret=CS_42424242".to_owned(),
                "CS_42424242",
            ),
            ("ftp://files.example.com/x?token=abc".to_owned(), "abc"),
            ("https://[2001:db8::1]:8443/cb?code=C0D3".to_owned(), "C0D3"),
        ];
        let negatives = strs(&[
            "www.example.com/cb?code=abc",
            "http:/broken.example.com",
            "mailto:ops@example.com",
            "https//missing-colon.example.com",
            "://no-scheme.example.com",
            "9ftp://x.example.com",
        ]);
        assert_pattern("url", &positives, &negatives);
    }

    #[cfg(feature = "json")]
    #[test]
    fn redact_json_string_values_walks_nested_values() {
        let secret = fixture(&["ghp_", "0123456789abcdefghijABCD"]);
        let mut value = serde_json::json!({
            "msg": "ok",
            "nested": { "list": ["plain", format!("t {secret}")] },
            "n": 3,
        });
        redact_json_string_values(&mut value);
        let text = value.to_string();
        assert!(!text.contains(&secret), "leaked: {text}");
        assert!(text.contains(REDACTED), "not redacted: {text}");
        assert!(text.contains("\"plain\""), "benign value lost: {text}");
        assert_eq!(value["n"], 3);
    }

    #[cfg(feature = "json")]
    #[test]
    fn redact_json_sensitive_keys_redact_whole_subtree() {
        let mut value = serde_json::json!({
            "Authorization": "Basic YTpi",
            "creds": { "db_password": ["short", ""], "port": 5432 },
            "Set-Cookie": "sid=1",
            "state": "running",
        });
        redact_json_string_values(&mut value);
        assert_eq!(value["Authorization"], REDACTED);
        assert_eq!(value["creds"]["db_password"][0], REDACTED);
        assert_eq!(value["creds"]["db_password"][1], "");
        assert_eq!(value["creds"]["port"], 5432);
        assert_eq!(value["Set-Cookie"], REDACTED);
        assert_eq!(value["state"], "running");
    }
}
