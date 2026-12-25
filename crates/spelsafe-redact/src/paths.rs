// SPDX-License-Identifier: Apache-2.0
//! Folding the user's home directory and account name out of paths.
//!
//! One path has many spellings: `C:\Users\John Smith` is also
//! `c:/Users/John Smith`, `/mnt/c/Users/John Smith`, `C:\\Users\\…` in a
//! JSON string and `C%3A/Users/John%20Smith` in a `file:` URL. The known home
//! and names are therefore compiled into patterns that accept all of them,
//! and the text around a match decides whether it is a whole path segment.

use crate::REDACTED_USER_SEGMENT;
use regex::Regex;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::slice;
use std::sync::LazyLock;

/// A username this long is folded anywhere in a path; a shorter one only
/// directly under a user directory, because segments of one or two letters
/// are too common.
const MIN_USERNAME_CHARS: usize = 3;

/// Replacement for the home directory.
const HOME: &str = "~";

/// One path separator, plain or percent-encoded.
const SEPARATOR: &str = r"(?:[/\\]|%2[Ff]|%5[Cc])";

/// The home directories and usernames [`redact_user_paths`] folds.
///
/// Construct one with [`UserPathEnv::from_env`] from an injected
/// [`spelsafe_env::HostEnv`], or with [`UserPathEnv::from_lookup`] to scrub for
/// another environment (or to test the folding without a snapshot). Build it
/// once and keep it: construction compiles the patterns.
#[derive(Clone, Debug, Default)]
pub struct UserPathEnv {
    homes: Vec<String>,
    usernames: Vec<String>,
    /// Derived from the two fields above. Empty when nothing is known.
    folds: Vec<Fold>,
}

impl PartialEq for UserPathEnv {
    fn eq(&self, other: &Self) -> bool {
        (&self.homes, &self.usernames) == (&other.homes, &other.usernames)
    }
}

impl Eq for UserPathEnv {}

impl UserPathEnv {
    /// Build from an environment lookup: the homes in `HOME` and
    /// `USERPROFILE`, and the usernames in `USERNAME` and `USER`.
    ///
    /// Values are trimmed. A home that is empty, has no separator or is a
    /// filesystem root (`/`) is ignored. The name of a home directly under
    /// `home` or `Users` counts as a username too.
    #[must_use]
    pub fn from_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Self {
        let homes: Vec<String> = ["HOME", "USERPROFILE"]
            .into_iter()
            .filter_map(|var| normalize_home(&lookup(var)?))
            .collect();
        let usernames = ["USERNAME", "USER"]
            .into_iter()
            .filter_map(lookup)
            .chain(homes.iter().filter_map(|home| account_of(home)))
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .collect();
        Self::new(homes, usernames)
    }

    /// Build from an injected [`spelsafe_env::HostEnv`].
    ///
    /// Reads the same variable names `from_lookup` does (`HOME`,
    /// `USERPROFILE`, `USERNAME`, `USER`). A value that is not UTF-8
    /// counts as unset.
    #[must_use]
    pub fn from_env(env: &spelsafe_env::HostEnv) -> Self {
        Self::from_lookup(&|var| {
            env.var_os(var)
                .and_then(|value| value.to_str().map(str::to_owned))
        })
    }

    fn new(homes: Vec<String>, usernames: Vec<String>) -> Self {
        // The regex takes the first alternative that matches, so a home or a
        // name must come before the ones it starts with.
        let longest_first = |text: &&str| std::cmp::Reverse(text.len());
        let mut home_paths: Vec<&str> =
            homes.iter().map(String::as_str).collect();
        home_paths.sort_unstable_by_key(longest_first);
        let homes_spelled: Vec<String> =
            home_paths.into_iter().map(home_spelling).collect();
        let mut names: Vec<&str> =
            usernames.iter().flat_map(|name| name_forms(name)).collect();
        names.sort_unstable_by_key(longest_first);
        let (long, short): (Vec<_>, Vec<_>) = names
            .into_iter()
            .partition(|name| name.chars().count() >= MIN_USERNAME_CHARS);
        let spelled = |names: Vec<&str>| -> Vec<String> {
            names.into_iter().map(spelling).collect()
        };
        let folds = [
            Fold::new(Place::Home, "", &homes_spelled),
            Fold::new(Place::Segment, "", &spelled(long)),
            Fold::new(
                Place::UserDirectory,
                &format!("(?:users|home){SEPARATOR}+"),
                &spelled(short),
            ),
        ];
        Self {
            folds: folds.into_iter().flatten().collect(),
            homes,
            usernames,
        }
    }

    /// Collapse a home directory to `~` and whole path segments equal to a
    /// username to `<user>`, in any spelling and either case. With no home
    /// and no username known, a `/home/<name>` / `/Users/<name>` backstop
    /// applies instead.
    #[must_use]
    pub fn redact<'a>(&self, input: &'a str) -> Cow<'a, str> {
        // With the environment known its own patterns are authoritative, and
        // the backstop would over-redact (`/Users/Shared`).
        let folds = if self.folds.is_empty() {
            slice::from_ref(&*BACKSTOP)
        } else {
            &self.folds
        };
        let mut text = Cow::Borrowed(input);
        for fold in folds {
            if let Some(folded) = fold.apply(&text) {
                text = Cow::Owned(folded);
            }
        }
        text
    }
}

/// Collapse the home directory to `~` and whole path segments equal to the
/// OS username to `<user>`, using `paths`.
///
/// Run this AFTER [`redact_secrets`](crate::redact_secrets) (or use
/// [`redact_text`](crate::redact_text)): the `<user>` brackets end a URL
/// match, so folding first would hide the rest of a URL from the secret
/// scrub.
#[must_use]
pub fn redact_user_paths<'a>(
    input: &'a str,
    paths: &UserPathEnv,
) -> Cow<'a, str> {
    paths.redact(input)
}

/// Where a match has to stand to be folded.
#[derive(Clone, Copy, Debug)]
enum Place {
    /// A home directory: whole segments.
    Home,
    /// A username: a whole segment next to a separator, so that a name that
    /// is also a word (`runner`, `git`) survives in prose.
    Segment,
    /// A username below the directory that the pattern itself starts with.
    UserDirectory,
    /// Whatever the pattern matches.
    Anywhere,
}

/// One pattern, whose group `name` (or `last`) is the part to replace.
#[derive(Clone, Debug)]
struct Fold {
    pattern: Regex,
    place: Place,
}

impl Fold {
    /// Match any of `names` after `prefix`, in either case: the file systems
    /// of Windows and macOS ignore it, and elsewhere two accounts rarely
    /// differ in nothing else. `None` without names, or when the environment
    /// holds a value too large to compile, which counts as not known.
    fn new(place: Place, prefix: &str, names: &[String]) -> Option<Self> {
        if names.is_empty() {
            return None;
        }
        let names = names.join("|");
        Regex::new(&format!("(?i){prefix}(?P<name>{names})"))
            .ok()
            .map(|pattern| Self { pattern, place })
    }

    /// Replace every match that stands in the right place, or `None` when
    /// there is none. Places are judged on `text` as it came in, so
    /// back-to-back homes never collapse to `~~`.
    fn apply(&self, text: &str) -> Option<String> {
        let replacement = match self.place {
            Place::Home => HOME,
            _ => REDACTED_USER_SEGMENT,
        };
        let mut out = String::new();
        let (mut copied, mut at) = (0, 0);
        while let Some(found) = self.pattern.captures_at(text, at) {
            let name = found.name("name").or_else(|| found.name("last"));
            let (Some(whole), Some(name)) = (found.get(0), name) else {
                break;
            };
            if self.accepts(&text[..whole.start()], &text[name.end()..]) {
                out.push_str(&text[copied..name.start()]);
                out.push_str(replacement);
                copied = name.end();
                at = copied;
            } else {
                let first = whole.as_str().chars().next();
                at = whole.start() + first.map_or(1, char::len_utf8);
            }
        }
        (copied > 0).then(|| out + &text[copied..])
    }

    fn accepts(&self, before: &str, after: &str) -> bool {
        match self.place {
            Place::Home => starts_segment(before) && ends_segment(after),
            Place::Segment => {
                starts_segment(before)
                    && ends_segment(after)
                    && (ends_with_separator(before)
                        || starts_with_separator(after))
            }
            Place::UserDirectory => {
                ends_with_separator(before) && ends_segment(after)
            }
            Place::Anywhere => true,
        }
    }
}

/// Backstop for headless contexts where neither a home nor a username is
/// known. Case-sensitive (`/Users`, `/home`) unless a drive or a backslash
/// shows a Windows path, so it won't mangle REST `/users/` paths.
///
/// A name that another separator follows may hold spaces and an apostrophe.
/// Otherwise it stops at whitespace, quotes, brackets and `:;,`, and never
/// ends in a `.`, so JSON and prose around the path survive.
static BACKSTOP: LazyLock<Fold> = LazyLock::new(|| Fold {
    pattern: crate::compile(&format!(
        concat!(
            r"(?:{sep}(?:Users|home)",
            r"|(?:(?-u:\b)[A-Za-z](?::|%3[Aa]){sep}+|\\)(?i:users)){sep}+",
            r#"(?:(?P<name>[^/\\\s"'<>:;,.]"#,
            r#"(?:[^/\\"<>:;,\r\n\t]{{0,62}}?[^/\\\s"'<>:;,])??){sep}"#,
            r#"|(?P<last>[^/\\\s"'<>:;,]*[^/\\\s"'<>:;,.]))"#,
        ),
        sep = SEPARATOR,
    )),
    place: Place::Anywhere,
});

/// Trimmed home without trailing separators; `None` when nothing
/// path-like is left (empty, a bare word, or the root `/`).
fn normalize_home(raw: &str) -> Option<String> {
    let home = raw.trim().trim_end_matches(is_separator);
    home.contains(is_separator).then(|| home.to_owned())
}

/// The account a home directly under `home` or `Users` belongs to.
fn account_of(home: &str) -> Option<String> {
    let (parent, name) = home.rsplit_once(is_separator)?;
    let parent = parent.rsplit(is_separator).next()?;
    ["home", "users"]
        .iter()
        .any(|dir| dir.eq_ignore_ascii_case(parent))
        .then(|| name.to_owned())
}

/// The forms an account name takes in a path: as given, without its Windows
/// domain (`CORP\alice`), and without its realm (`alice@corp.example.com`).
/// A form with no letter or digit is no name.
fn name_forms(name: &str) -> impl Iterator<Item = &str> {
    let account = name.rsplit('\\').next().unwrap_or(name);
    let local = account.split('@').next().unwrap_or(account);
    let has_word = |form: &&str| form.contains(char::is_alphanumeric);
    [name, account, local].into_iter().filter(has_word)
}

/// A pattern for every spelling of a home directory. A drive is a letter
/// and a colon, also after a separator (a `file:` URL's path), or a directory
/// of one letter at the root: `/c` (MSYS), `/mnt/c` (WSL), `/cygdrive/c`.
fn home_spelling(home: &str) -> String {
    let path = home.trim_start_matches(is_separator);
    let rooted = path.len() < home.len();
    let mut chars = path.chars();
    let drive = chars.next().filter(char::is_ascii_alphabetic);
    let rest = match chars.next() {
        Some(':') => Some(chars.as_str()),
        Some('/') if rooted => Some(&path[1..]),
        _ => None,
    };
    if let (Some(drive), Some(rest)) = (drive, rest) {
        return format!(
            "(?:{drive}(?::|%3A)|{SEPARATOR}(?:(?:mnt|cygdrive)\
             {SEPARATOR}+)?{drive}){}",
            spelling(rest)
        );
    }
    // One leading separator only, or `file:///home/x` would lose all three.
    let root = if rooted { SEPARATOR } else { "" };
    format!("{root}{}", spelling(path))
}

/// A pattern for `text` with either kind of separator, repeated (as in a
/// JSON string) or not, and any other punctuation percent-encoded or not.
fn spelling(text: &str) -> String {
    let mut pattern = String::new();
    let mut after_separator = false;
    for c in text.chars() {
        let separator = is_separator(c);
        if c.is_ascii_alphanumeric() {
            pattern.push(c);
        } else if !separator {
            let mut encoded = String::new();
            for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                // Writing to a `String` cannot fail.
                let _ = write!(encoded, "%{byte:02X}");
            }
            let plain = regex::escape(c.encode_utf8(&mut [0; 4]));
            pattern.extend(["(?:", &plain, "|", &encoded, ")"]);
        } else if !after_separator {
            pattern.extend([SEPARATOR, "+"]);
        }
        after_separator = separator;
    }
    pattern
}

const fn is_separator(c: char) -> bool {
    matches!(c, '/' | '\\')
}

/// True for any char that can't continue a path/username segment:
/// alphanumerics and `_`/`-`/`.` continue one (`/Users/bob` won't fold
/// into `/Users/bobby`), everything else ends it (so `/Users/bob: denied`
/// still collapses).
fn is_segment_boundary(c: char) -> bool {
    !(c.is_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// True when a segment can start after `before`: at the start of the text,
/// or after a boundary char, plain or percent-encoded.
fn starts_segment(before: &str) -> bool {
    let escape = last_three(before).is_some_and(|last| {
        last.strip_prefix('%')
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    escape || before.chars().next_back().is_none_or(is_segment_boundary)
}

/// True when the text after a candidate segment ends it: a boundary
/// char, the end of input, or sentence-final dots (`/home/alice.`).
fn ends_segment(after: &str) -> bool {
    let rest = after.trim_start_matches('.');
    if rest.len() == after.len() {
        after.chars().next().is_none_or(is_segment_boundary)
    } else {
        rest.chars().next().is_none_or(char::is_whitespace)
    }
}

fn ends_with_separator(before: &str) -> bool {
    before.ends_with(is_separator)
        || last_three(before).is_some_and(is_encoded_separator)
}

fn starts_with_separator(after: &str) -> bool {
    after.starts_with(is_separator)
        || after.get(..3).is_some_and(is_encoded_separator)
}

fn is_encoded_separator(escape: &str) -> bool {
    ["%2f", "%5c"]
        .iter()
        .any(|encoded| encoded.eq_ignore_ascii_case(escape))
}

fn last_three(text: &str) -> Option<&str> {
    text.get(text.len().checked_sub(3)?..)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fold `input` for an environment given directly.
    fn fold<'a>(
        input: &'a str,
        home: Option<&str>,
        usernames: &[&str],
    ) -> Cow<'a, str> {
        let owned = |values: &[&str]| {
            values.iter().map(|value| (*value).to_owned()).collect()
        };
        UserPathEnv::new(owned(home.as_slice()), owned(usernames))
            .redact(input)
    }

    fn env(pairs: &[(&str, &str)]) -> UserPathEnv {
        UserPathEnv::from_lookup(&|var| {
            pairs
                .iter()
                .find(|(name, _)| *name == var)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn home_and_username_segments_collapse() {
        let home = Some("/Users/alice");
        let out = fold("/Users/alice/work/alice/file", home, &["alice"]);
        assert_eq!(out, "~/work/<user>/file");
    }

    #[test]
    fn home_prefix_matches_whole_segment_only() {
        // "/Users/bob" must not collapse inside "/Users/bobby".
        let out = fold("/Users/bobby/x", Some("/Users/bob"), &[]);
        assert_eq!(out, "/Users/bobby/x");
    }

    #[test]
    fn home_and_username_collapse_before_punctuation() {
        let home = Some("/Users/alice");
        for (input, want) in [
            ("open '/Users/alice'", "open '~'"),
            ("/Users/alice: permission denied", "~: permission denied"),
            ("/Users/alice, retrying", "~, retrying"),
            ("path /Users/alice ok", "path ~ ok"),
            ("Saved report to /Users/alice.", "Saved report to ~."),
            ("/Users/alice... done", "~... done"),
        ] {
            assert_eq!(fold(input, home, &[]), want, "input: {input}");
        }
        assert_eq!(
            fold("/data/alice: denied", None, &["alice"]),
            "/data/<user>: denied"
        );
        // A longer segment must not fold to the shorter name.
        for input in ["/Users/alicia/x", "/Users/alice.bak/x"] {
            assert_eq!(fold(input, home, &[]), input);
        }
    }

    #[test]
    fn adjacent_homes_never_merge() {
        let home = Some("/home/runner");
        let out = fold("/home/runner/home/runner", home, &["runner"]);
        assert_eq!(out, "~/home/<user>");
        assert_eq!(fold("x/home/runner y", home, &[]), "x/home/runner y");
    }

    #[test]
    fn username_folds_only_in_path_context() {
        for (input, want) in [
            ("test runner finished", "test runner finished"),
            ("git push failed", "git push failed"),
            ("/srv/runner/x", "/srv/<user>/x"),
            ("C:\\runner", "C:\\<user>"),
            ("runner/cache", "<user>/cache"),
            ("cd /srv/git.", "cd /srv/<user>."),
            ("/srv/git.old/x", "/srv/git.old/x"),
            ("/srv/runners/x", "/srv/runners/x"),
        ] {
            assert_eq!(
                fold(input, None, &["runner", "git"]),
                want,
                "input {input:?}"
            );
        }
    }

    #[test]
    fn backstop_anonymizes_when_env_unset() {
        let out = fold("/Users/realname/secret/file", None, &[]);
        assert_eq!(out, "/Users/<user>/secret/file");
    }

    #[test]
    fn backstop_keeps_surrounding_text_intact() {
        for (input, want) in [
            (
                r#"{"cwd":"/home/alice","ok":true}"#,
                r#"{"cwd":"/home/<user>","ok":true}"#,
            ),
            (
                "failed to open /home/alice: permission denied",
                "failed to open /home/<user>: permission denied",
            ),
            (
                "copied /home/alice to /srv/backup",
                "copied /home/<user> to /srv/backup",
            ),
            ("/home/alice\nsecond line", "/home/<user>\nsecond line"),
            ("Saved to /home/alice.", "Saved to /home/<user>."),
            ("/home/john.doe/x", "/home/<user>/x"),
            ("/home/a/home/b/x", "/home/<user>/home/<user>/x"),
        ] {
            assert_eq!(fold(input, None, &[]), want, "input {input:?}");
        }
    }

    #[test]
    fn backstop_pattern_cases() {
        for input in [
            "/Users/bob/x",
            "/home/alice",
            "C:\\Users\\bob\\Desktop",
            "/mnt/home/carol/f",
            "\\home\\dave",
        ] {
            let out = fold(input, None, &[]);
            assert!(out.contains(REDACTED_USER_SEGMENT), "{out}");
        }
        for input in [
            "/users/123/profile",
            "/api/homes/4",
            "/Users",
            "/home/",
            "Users/bob",
            "/HOME/x",
            "/home/ x",
            "/home/.",
            "/home/../x",
        ] {
            assert_eq!(fold(input, None, &[]), input);
        }
    }

    #[test]
    fn backstop_is_skipped_when_env_known() {
        // Regression guard: when env is known the regex backstop must NOT
        // run. The backstop *would* collapse `/Users/Shared`, so it must
        // survive here.
        let out = fold("/Users/Shared/cfg", Some("/Users/alice"), &["alice"]);
        assert_eq!(out, "/Users/Shared/cfg");
    }

    #[test]
    fn clean_input_is_borrowed() {
        let out = fold("/srv/data/file", Some("/Users/alice"), &["alice"]);
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn lookup_is_read_and_normalized() {
        let e = env(&[("HOME", " /opt/alice/ \n"), ("USER", " bob ")]);
        assert_eq!(e.homes, ["/opt/alice"]);
        assert_eq!(e.usernames, ["bob"]);
        assert_eq!(e.redact("/opt/alice/x"), "~/x");

        let e = env(&[("HOME", ""), ("USERPROFILE", "C:\\Users\\bob")]);
        assert_eq!(e.homes, ["C:\\Users\\bob"]);
        assert_eq!(e.usernames, ["bob"], "the directory names the account");

        // HOME=/ would turn every `/` into `~`.
        let e = env(&[("HOME", "/"), ("USER", "alice")]);
        assert_eq!(e.homes, [] as [String; 0]);
        for text in ["fetch https://example.com/a failed", "ratio 3 / 4 // x"]
        {
            assert_eq!(e.redact(text), text);
        }
        assert_eq!(env(&[("HOME", "alice")]).homes, [] as [String; 0]);
    }

    #[test]
    fn equality_is_of_what_is_known() {
        assert_eq!(env(&[]), UserPathEnv::default());
        assert_eq!(env(&[("USER", "alice")]), env(&[("USER", "alice")]));
        assert_ne!(env(&[("USER", "alice")]), env(&[("USER", "bob")]));
        assert_ne!(env(&[("HOME", "/a/b")]), env(&[("HOME", "/a/c")]));
    }

    /// A value that names nobody leaves the backstop on.
    #[test]
    fn a_name_without_a_letter_is_not_known() {
        for name in ["", " ", ".", "..", "@"] {
            let e = env(&[("USER", name)]);
            assert_eq!(e.redact("/home/alice/x"), "/home/<user>/x");
            assert_eq!(e.redact("/a/./b/../c"), "/a/./b/../c");
        }
    }

    #[test]
    fn public_function_uses_injected_paths() {
        let paths = env(&[("HOME", "/home/alice"), ("USER", "alice")]);
        let input = "/home/alice/f";
        let out = redact_user_paths(input, &paths);
        assert_eq!(out, "~/f");
        assert_eq!(out, paths.redact(input));
    }

    #[test]
    fn snapshot_supplies_the_variables() {
        let host = spelsafe_env::HostEnv::builder()
            .var("HOME", "/home/alice")
            .var("USER", "alice")
            .build()
            .expect("snapshot");
        let paths = UserPathEnv::from_env(&host);
        assert_eq!(paths.redact("/home/alice/x"), "~/x");
        assert_eq!(redact_user_paths("/home/alice/x", &paths), "~/x");
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_value_is_unset() {
        use std::os::unix::ffi::OsStringExt as _;
        let host = spelsafe_env::HostEnv::builder()
            .var("HOME", std::ffi::OsString::from_vec(b"/tmp/\xff".to_vec()))
            .var("USER", "alice")
            .build()
            .expect("snapshot");
        let paths = UserPathEnv::from_env(&host);
        // Non-UTF-8 HOME counts as unset, so a lossy `/tmp/\u{FFFD}` prefix
        // is not collapsed to `~`. USER still skips the backstop.
        assert_eq!(paths.redact("/tmp/\u{FFFD}/x"), "/tmp/\u{FFFD}/x");
    }
}
