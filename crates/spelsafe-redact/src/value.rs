// SPDX-License-Identifier: Apache-2.0
//! Where a secret value ends.
//!
//! The key-context rows find where a value starts; a regex cannot say where
//! it stops, because that depends on the opening quote, on how often the
//! text was escaped, and on brackets. A [`Scan`] does, and takes too much
//! rather than too little when the text is ambiguous.
//!
//! A value is searched for after every key, and a search that fails has read
//! to the end of the line or the text. [`Scan`] remembers those, so that all
//! the searches of one text together read it a fixed number of times.

use std::ops::{Range, RangeInclusive};

/// A secret value found in a text.
#[derive(Debug, PartialEq, Eq)]
pub struct Value<'t> {
    /// The bytes the placeholder replaces, quotes included.
    pub range: Range<usize>,
    /// The value without its quotes.
    pub secret: &'t str,
    /// What is written in front of the placeholder.
    pub open: &'t str,
    /// What is written after it.
    pub close: &'t str,
}

impl<'t> Value<'t> {
    /// An unquoted value: the first `len` bytes of `text`.
    pub fn unquoted(text: &'t str, len: usize) -> Self {
        Self {
            range: 0..len,
            secret: &text[..len],
            open: "",
            close: "",
        }
    }

    /// This value in a text that starts `by` bytes earlier.
    pub const fn shifted(mut self, by: usize) -> Self {
        self.range.start += by;
        self.range.end += by;
        self
    }
}

/// What ends an unquoted word, besides white space.
#[derive(Clone, Copy)]
pub enum WordEnd {
    /// Nothing else.
    Space,
    /// A `&`: the word is the value of a query pair.
    Query,
    /// A `,` or `;` that the function says joins the next key to the word
    /// (`abc,password=`); it is given the text from that character on.
    Key(fn(&str) -> bool),
}

/// A quote character and how many backslashes escape it: none in plain
/// text, one in a JSON string, three in a JSON string inside another.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Quote {
    mark: char,
    escapes: usize,
}

/// Most backslashes looked for in front of a quote: five strings inside one
/// another. Every count needs searches of its own, so it is bounded; a value
/// in a deeper string is taken to be unclosed.
const MAX_ESCAPES: usize = 31;

impl Quote {
    /// The quote `text` opens with.
    fn opening(text: &str) -> Option<Self> {
        let escapes = text.len() - text.trim_start_matches('\\').len();
        let mark = text[escapes..].chars().next()?;
        is_quote(mark).then_some(Self { mark, escapes })
    }

    /// Bytes the quote takes, with its backslashes.
    const fn len(self) -> usize {
        self.escapes + 1
    }

    /// Where the value in `body` (the text after the opening quote) ends,
    /// and where the text after the closing quote starts. `None` when it
    /// is never closed, or not `within` the reach given.
    ///
    /// `body` runs to the end of the scanned text, so a position is known by
    /// the bytes left after it.
    fn close(
        self,
        body: &str,
        within: Reach,
        unclosed: &mut Unclosed,
    ) -> Option<(usize, usize)> {
        if self.escapes > MAX_ESCAPES {
            return None;
        }
        let stops = within.stops(self.mark);
        let mut first = None;
        let mut from = 0;
        let end = loop {
            let Some(found) = body[from..].find(stops) else {
                break body.len();
            };
            let mark = from + found;
            let next = mark + 1;
            if !body[mark..].starts_with(self.mark) {
                break mark;
            }
            let run = trailing_backslashes(&body[..mark]);
            // Every search that gets past a mark `reopened` cannot step
            // over reads it, and with its backslashes all in `body`, what
            // follows depends on the mark alone, not on where the search
            // began.
            let read_by_all = body[..mark - run]
                .chars()
                .next_back()
                .is_some_and(|before| !self.may_be_stepped_over(before, run));
            if read_by_all {
                let left = body.len() - mark;
                if unclosed.holds(self, within, left) {
                    return None;
                }
                first.get_or_insert(left);
            }
            // Fewer backslashes than opened it: the string around this one
            // ended first.
            let Some(extra) = run.checked_sub(self.escapes) else {
                return Some((mark - run, mark - run));
            };
            // Escaping once more turns `"` with n backslashes into 2n + 1,
            // and one literal backslash into 2n + 2.
            if extra % (2 * self.len()) != 0 {
                from = next;
                continue;
            }
            if self.escapes == 0
                && let Some(skip) = self.reopened(&body[next..])
            {
                from = next + skip;
                continue;
            }
            return Some((mark - self.escapes, next));
        };
        if let Some(first) = first {
            unclosed.add(self, within, body.len() - end..=first);
        }
        None
    }

    /// The quote a shell switches to in a close-switch-reopen idiom.
    const fn other(self) -> char {
        if self.mark == '"' { '\'' } else { '"' }
    }

    /// Whether a mark behind `before` and `run` backslashes can lie inside
    /// one of the idioms of `reopened`, and so be stepped over by one search
    /// and read by another: a mark behind the same mark, behind the other
    /// quote, or behind the same mark and one backslash.
    const fn may_be_stepped_over(self, before: char, run: usize) -> bool {
        self.escapes == 0
            && match run {
                0 => before == self.mark || before == self.other(),
                1 => before == self.mark,
                _ => false,
            }
    }

    /// Bytes to skip when the text after a closing quote goes on with the
    /// same value: a doubled quote (SQL, YAML, CSV), or a shell's
    /// close-escape-reopen (`'it'\''s'`, `'it'"'"'s'`).
    fn reopened(self, after: &str) -> Option<usize> {
        let mark = self.mark;
        let other = self.other();
        let idioms: [&[char]; 3] =
            [&[mark], &['\\', mark, mark], &[other, mark, other, mark]];
        idioms
            .into_iter()
            .find(|idiom| {
                let start = after.chars().take(idiom.len());
                start.eq(idiom.iter().copied())
            })
            .map(<[char]>::len)
    }
}

/// How far to look for what closes a quote or a bracket.
///
/// The scan itself stops there: measuring the line first would read the
/// rest of it once per value, which is quadratic.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Line,
    Text,
}

impl Reach {
    /// The characters a search for `mark` halts at.
    const fn stops(self, mark: char) -> [char; 3] {
        match self {
            Self::Line => [mark, '\r', '\n'],
            Self::Text => [mark; 3],
        }
    }
}

/// The latest search for each kind of quote that found no closing one, with
/// the part of the text it read, in bytes left.
#[derive(Default)]
struct Unclosed(Vec<(Quote, Reach, RangeInclusive<usize>)>);

impl Unclosed {
    /// Whether a search that reaches the mark with `left` bytes left is
    /// known to fail.
    fn holds(&self, quote: Quote, within: Reach, left: usize) -> bool {
        self.0.iter().any(|(known, reach, read)| {
            *known == quote && *reach == within && read.contains(&left)
        })
    }

    /// Remember a failed search.
    fn add(
        &mut self,
        quote: Quote,
        within: Reach,
        read: RangeInclusive<usize>,
    ) {
        self.0
            .retain(|(known, reach, _)| *known != quote || *reach != within);
        self.0.push((quote, within, read));
    }
}

const QUOTES_AND_BREAKS: [char; 5] = ['"', '\'', '`', '\r', '\n'];

const fn is_quote(c: char) -> bool {
    matches!(c, '"' | '\'' | '`')
}

/// How many backslashes `text` ends with.
fn trailing_backslashes(text: &str) -> usize {
    text.len() - text.trim_end_matches('\\').len()
}

/// `text` up to its first line break.
fn first_line(text: &str) -> &str {
    text.split(['\r', '\n']).next().unwrap_or(text)
}

/// What `text` opens a quoted value with: the quote, its backslashes and a
/// string prefix (`b'…'`, `rb"…"`). Empty when the value is not quoted.
pub fn opening(text: &str) -> &str {
    let prefix = string_prefix_len(text);
    let len = Quote::opening(&text[prefix..]).map_or(0, |q| prefix + q.len());
    &text[..len]
}

/// Bytes of the string prefix `text` starts with.
fn string_prefix_len(text: &str) -> usize {
    match text.len() - text.trim_start_matches(is_prefix_letter).len() {
        len @ ..=2 => len,
        _ => 0,
    }
}

fn is_prefix_letter(c: char) -> bool {
    "bBfFrRuU".contains(c)
}

/// Whether an argument that was opened with `open` ends where `after`
/// starts.
pub fn ends_argument(after: &str, open: &str) -> bool {
    let quote = open.trim_start_matches(is_prefix_letter);
    if quote.is_empty() {
        ends_word(after)
    } else {
        after.starts_with(quote)
    }
}

/// Whether an unquoted word ends where `after` starts: at the end, a space,
/// or a quote that closes the text around the word.
pub fn ends_word(after: &str) -> bool {
    let mut rest = after.trim_start_matches('\\').chars();
    match rest.next() {
        Some(c) if is_quote(c) => closes_surrounding_text(rest.as_str()),
        Some(_) => after.starts_with(char::is_whitespace),
        None => after.is_empty(),
    }
}

/// Whether `after` can follow a complete string or literal: punctuation,
/// then nothing, a space, an escaped line break or a quote. Text such as
/// `,cd` or `'cd` goes on with the value in front of it.
pub fn is_boundary(after: &str) -> bool {
    let rest = after.trim_start_matches(|c: char| ",;:()[]{}>&".contains(c));
    let punctuated = rest.len() < after.len();
    let unescaped = rest.trim_start_matches('\\');
    let escaped = unescaped.len() < rest.len();
    unescaped.chars().next().is_none_or(|c| {
        if is_quote(c) {
            punctuated || closes_surrounding_text(&unescaped[1..])
        } else if escaped {
            "nrt".contains(c)
        } else {
            c.is_whitespace()
        }
    })
}

/// Whether a quote followed by `after` ends a string, judged by what may
/// follow one. Two quotes in front of a letter (`ab''cd`) are an empty
/// string inside a word.
fn closes_surrounding_text(after: &str) -> bool {
    let mut rest = after.chars();
    rest.next().is_none_or(|c| {
        c.is_whitespace()
            || ",;:)]}>&\\".contains(c)
            || is_quote(c) && !rest.next().is_some_and(char::is_alphanumeric)
    })
}

/// Bytes of the JSON or Python literal `text` starts with, or of the word
/// HTTP libraries print for a header they hide.
fn literal_len(text: &str) -> Option<usize> {
    const WORDS: [&str; 7] = [
        "true",
        "false",
        "null",
        "True",
        "False",
        "None",
        "Sensitive",
    ];
    // Every quote a key can have ends the word. One that did not would let
    // it run over all the keys behind this one, once per key.
    let word = text
        .split(|c: char| c.is_whitespace() || ",]}\"'`\\".contains(c))
        .next()?;
    let known = WORDS.contains(&word) || word.parse::<f64>().is_ok();
    (known && is_boundary(&text[word.len()..])).then_some(word.len())
}

/// The YAML block scalar (`|`, `>-`, `|2+ # note`) `text` starts with: the
/// lines indented deeper than its key, up to the line break behind the last
/// of them. `before` is what stands in front of the key. The line breaks may
/// be escaped (`\n`), as in a document that was put into a JSON string.
///
/// `None` when no such line follows: a lone `|` or `>` is an ordinary value.
pub fn block_scalar<'t>(before: &str, text: &'t str) -> Option<Value<'t>> {
    let header = text.strip_prefix(['|', '>'])?;
    let header = header
        .trim_start_matches(|c: char| "+-".contains(c) || c.is_ascii_digit())
        .trim_start_matches([' ', '\t']);
    // A `|` ends the note as well: the next key on this line may have one,
    // and reading on past it once per key would be quadratic.
    let header = header.strip_prefix('#').map_or(header, |note| {
        note.trim_start_matches(|c: char| !"|>\\\r\n".contains(c))
    });
    let escaped = header.starts_with('\\');
    let mut lines = strip_line_break(header, escaped)?;
    let indent = indent_of_key(before);
    let start = text.len() - lines.len();
    let mut end = None;
    loop {
        let len = line_len(lines, escaped);
        let line = &lines[..len];
        let content = line.trim_start_matches([' ', '\t']);
        if !content.is_empty() {
            if len - content.len() <= indent {
                break;
            }
            end = Some(text.len() - lines.len() + len);
        }
        let Some(next) = strip_line_break(&lines[len..], escaped) else {
            break;
        };
        lines = next;
    }
    end.map(|end| Value {
        range: 0..end,
        secret: text[start..end].trim(),
        open: "",
        close: "",
    })
}

/// Columns in front of the YAML key that `before` ends at, list dashes
/// included. A key that does not start its line has none.
fn indent_of_key(before: &str) -> usize {
    let outer = before.strip_suffix(is_quote).unwrap_or(before);
    let line = outer.trim_end_matches([' ', '-']);
    let starts_line = line.is_empty()
        || line.ends_with(['\r', '\n'])
        || [r"\n", r"\r"].iter().any(|eol| line.ends_with(eol));
    if starts_line {
        outer.len() - line.len()
    } else {
        0
    }
}

/// Bytes of `text` up to its first line break. In `escaped` text an escaped
/// line break ends the line too, and so does the quote that closes the
/// string around it.
fn line_len(text: &str, escaped: bool) -> usize {
    if !escaped {
        return first_line(text).len();
    }
    let mut from = 0;
    while let Some(found) = text[from..].find(['\\', '"', '\r', '\n']) {
        let mark = from + found;
        let Some(escape) = text[mark..].strip_prefix('\\') else {
            return mark;
        };
        if escape.starts_with(['n', 'r']) {
            return mark;
        }
        let letter = escape.chars().next().map_or(0, char::len_utf8);
        from = mark + 1 + letter;
    }
    text.len()
}

/// What follows the line break `text` starts with.
fn strip_line_break(text: &str, escaped: bool) -> Option<&str> {
    let breaks = if escaped {
        [r"\r\n", r"\n", r"\r"]
    } else {
        ["\r\n", "\n", "\r"]
    };
    breaks.iter().find_map(|eol| text.strip_prefix(eol))
}

/// `rest` from its next word on, if that word can belong to a passphrase.
fn next_phrase_word(rest: &str) -> Option<&str> {
    let text = rest.trim_start_matches([' ', '\t']);
    if text.len() == rest.len() {
        return None;
    }
    let word = text.split(char::is_whitespace).next()?;
    let name = word
        .trim_start_matches(|c: char| c.is_alphanumeric() || "_-.".contains(c))
        .trim_start_matches(['\\', '"', '\'', ']']);
    let starts_something_else = word.is_empty()
        || word.starts_with(|c: char| "-([{\"'`\\|&<>#;".contains(c))
        || name.starts_with(['=', ':']);
    (!starts_something_else).then_some(text)
}

/// Whether the mark between `before` and `after` sits inside a word
/// (`it's`) and is not the quote of a prefixed string (`b'it'`).
fn is_apostrophe(before: &str, after: &str) -> bool {
    let word = || before.chars().rev().take_while(|c| c.is_alphanumeric());
    let prefix = word().take(3).count() <= 2 && word().all(is_prefix_letter);
    !prefix && after.starts_with(char::is_alphanumeric)
}

/// One pass over a text: finds where the value after each key ends.
///
/// Every text handed to a method is the rest of the scanned text from some
/// point on, and those points only move forward.
#[derive(Default)]
pub struct Scan {
    unclosed: Unclosed,
    /// How far [`Scan::follow`] has read.
    followed: usize,
    /// The quotes open there, outermost first.
    open: Vec<Quote>,
    /// Whether the text was cut off at its end, so that a quote left open
    /// may close past it.
    cut_off: bool,
    /// The run [`Scan::run_ends_in`] read last, as the bytes left at its
    /// start and at its end, and whether its end passed the test.
    run: Option<(usize, usize, bool)>,
}

impl Scan {
    /// A scan of a text, cut off at its end or not.
    pub fn new(cut_off: bool) -> Self {
        Self {
            cut_off,
            ..Self::default()
        }
    }

    /// Whether `text` starts with a run of characters other than `;` and
    /// white space, and what follows the run passes `follows`. A text that
    /// starts inside the run read last ends where it ends, so its answer is
    /// kept and no character is read twice. One scan asks with one `follows`.
    pub fn run_ends_in(
        &mut self,
        text: &str,
        follows: fn(&str) -> bool,
    ) -> bool {
        let left = text.len();
        if let Some((start, end, passed)) = self.run
            && left <= start
            && left > end
        {
            return passed;
        }
        let run = text
            .find(|c: char| c == ';' || c.is_whitespace())
            .unwrap_or(left);
        let passed = run > 0 && follows(&text[run..]);
        self.run = Some((left, left - run, passed));
        passed
    }

    /// The quoted value `text` starts with, or `None` when it starts with
    /// no quote. An unclosed one runs to the end of the line.
    pub fn quoted<'t>(&mut self, text: &'t str) -> Option<Value<'t>> {
        let open = opening(text);
        let prefix = string_prefix_len(open);
        let quote = Quote::opening(&open[prefix..])?;
        let start = open.len();
        let body = &text[start..];
        let closed = quote.close(body, Reach::Text, &mut self.unclosed);
        // The end of the string around it cuts an escaped one off, but a
        // quote that does not end that string either (`\"ab"cd`) leaves
        // this one unclosed. What was read up to there goes as well, so
        // that no text is searched twice.
        let unclosed_from = closed.map_or(Some(0), |(end, after)| {
            let outer = body[end..].trim_start_matches('\\');
            let goes_on = after == end
                && outer
                    .strip_prefix(is_quote)
                    .is_some_and(|after| !closes_surrounding_text(after));
            goes_on.then_some(end)
        });
        if let Some(from) = unclosed_from {
            // In a text that was cut off, the closing quote may be past
            // the cut, so every line of what is left goes.
            let secret = if self.cut_off {
                body
            } else {
                &body[..from + first_line(&body[from..]).len()]
            };
            return Some(Value {
                range: 0..start + secret.len(),
                secret,
                open,
                close: "",
            });
        }
        let (end, after) = closed?;
        let mut value = Value {
            range: 0..start + after,
            secret: &body[..end],
            open,
            close: if after == end { "" } else { &open[prefix..] },
        };
        // `"ab"cd` is one shell word.
        let rest = &body[after..];
        if rest.starts_with(char::is_alphanumeric) {
            value.range.end += self.word_len(rest, WordEnd::Space);
            value.secret = &text[start..value.range.end];
        }
        Some(value)
    }

    /// The JSON scalar, array or object `text` starts with, or `None` when
    /// it starts with other text: YAML and debug output also quote their
    /// keys. An unclosed array or object runs to the end of the text, as a
    /// truncated document does.
    pub fn json<'t>(&mut self, text: &'t str) -> Option<Value<'t>> {
        let len = if text.starts_with(['[', '{']) {
            let len =
                self.balanced_len(text, Reach::Text).unwrap_or(text.len());
            if is_boundary(&text[len..]) {
                len
            } else {
                len + self.word_len(&text[len..], WordEnd::Space)
            }
        } else {
            literal_len(text)?
        };
        Some(Value::unquoted(text, len))
    }

    /// The unquoted value `text` starts with.
    ///
    /// `end` says what besides white space ends a word of it. `phrase` lets
    /// it hold spaces: it then runs on until the end of the line or a word
    /// that starts something else (a flag, a quote, a bracket, the next
    /// `key=` or `key:`). A query value is never a phrase.
    pub fn bare<'t>(
        &mut self,
        text: &'t str,
        end: WordEnd,
        phrase: bool,
    ) -> Value<'t> {
        let mut len = self.word_len(text, end);
        if phrase && !matches!(end, WordEnd::Query) {
            while let Some(word) = next_phrase_word(&text[len..]) {
                len = text.len() - word.len() + self.word_len(word, end);
            }
        }
        Value::unquoted(text, len)
    }

    /// Bytes of the unquoted word `text` starts with.
    ///
    /// A quote ends it only where it closes the text around the word
    /// (`"token=abc"`); one inside it (`hun"ter2`, `b'abc'`) does not.
    /// Brackets that open inside it take everything up to their partner, or
    /// the rest of the line (`Some("two words")`).
    fn word_len(&mut self, text: &str, end: WordEnd) -> usize {
        let mut at = 0;
        while let Some(c) = text[at..].chars().next() {
            let next = at + c.len_utf8();
            let ends = match end {
                WordEnd::Space => false,
                WordEnd::Query => c == '&',
                WordEnd::Key(joins) => {
                    matches!(c, ',' | ';') && joins(&text[at..])
                }
            };
            if c.is_whitespace() || ends {
                break;
            }
            at = if is_quote(c) {
                if closes_surrounding_text(&text[next..]) {
                    return at - trailing_backslashes(&text[..at]);
                }
                let quote = Quote {
                    mark: c,
                    escapes: 0,
                };
                quote
                    .close(&text[next..], Reach::Line, &mut self.unclosed)
                    .map_or(next, |(_, after)| next + after)
            } else if matches!(c, '(' | '[' | '{') {
                let rest = &text[at..];
                at + self
                    .balanced_len(rest, Reach::Line)
                    .unwrap_or_else(|| first_line(rest).len())
            } else {
                next
            };
        }
        at
    }

    /// The header value `text` starts with: the rest of the line, or up to
    /// the quote that closes the text around the header
    /// (`-H 'Cookie: a=b'`). `before` is everything in front of the header.
    ///
    /// A quote after `=`, a separator or a bracket opens a string inside
    /// the value (`realm="x"`), which is stepped over. Any other quote is
    /// part of the value unless it was open before the header.
    pub fn header<'t>(&mut self, before: &str, text: &'t str) -> Value<'t> {
        self.follow(before);
        let mut at = 0;
        let len = loop {
            let Some(found) = text[at..].find(QUOTES_AND_BREAKS) else {
                break text.len();
            };
            let mark = at + found;
            at = mark + 1;
            let Some(c) = text[mark..].chars().next().filter(|c| is_quote(*c))
            else {
                // `…; token:` has its value on the next line.
                let line = &text[..mark];
                if line.strip_suffix('\r').unwrap_or(line).ends_with(':') {
                    continue;
                }
                break mark;
            };
            let escapes = trailing_backslashes(&text[..mark]);
            let quote = Quote { mark: c, escapes };
            let start = mark - escapes;
            let opens = text[..start]
                .chars()
                .next_back()
                .is_none_or(|c| c.is_whitespace() || "=:,([{".contains(c));
            if opens {
                let Some((_, after)) =
                    quote.close(&text[at..], Reach::Line, &mut self.unclosed)
                else {
                    break mark + first_line(&text[mark..]).len();
                };
                at += after;
            } else if self.open.contains(&quote)
                && closes_surrounding_text(&text[at..])
            {
                break start;
            }
        };
        Value::unquoted(text, len)
    }

    /// Read on to the end of `before`, the text up to a header, keeping
    /// track of the quotes its line has open.
    fn follow(&mut self, before: &str) {
        while let Some(found) = before[self.followed..].find(QUOTES_AND_BREAKS)
        {
            let mark = self.followed + found;
            self.followed = mark + 1;
            let Some(c) =
                before[mark..].chars().next().filter(|c| is_quote(*c))
            else {
                self.open.clear();
                continue;
            };
            let quote = Quote {
                mark: c,
                escapes: trailing_backslashes(&before[..mark]),
            };
            if let Some(outer) = self.open.iter().position(|q| *q == quote) {
                self.open.truncate(outer);
            } else if quote.escapes <= MAX_ESCAPES
                && !is_apostrophe(&before[..mark], &before[mark + 1..])
            {
                self.open.push(quote);
            }
        }
        self.followed = before.len();
    }

    /// Bytes up to and including the partner of the bracket `text` starts
    /// with. Brackets inside quoted strings do not count. `None` when it is
    /// never closed, or not `within` the reach given.
    fn balanced_len(&mut self, text: &str, within: Reach) -> Option<usize> {
        let [quote, cr, lf] = within.stops('"');
        let mut depth = 0_usize;
        let mut at = 0;
        while let Some(found) = text[at..]
            .find(['(', '[', '{', ')', ']', '}', quote, '\'', cr, lf])
        {
            let mark = at + found;
            let c = text[mark..].chars().next()?;
            at = mark + 1;
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(at);
                    }
                }
                '\r' | '\n' => return None,
                _ => {
                    let quote = Quote {
                        mark: c,
                        escapes: trailing_backslashes(&text[..mark]),
                    };
                    let (_, after) = quote.close(
                        &text[at..],
                        within,
                        &mut self.unclosed,
                    )?;
                    at += after;
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::Scan;

    /// Every text over `alphabet` of up to `len` characters.
    fn texts(alphabet: &[char], len: usize) -> Vec<String> {
        let mut all = vec![String::new()];
        let mut last = vec![String::new()];
        for _ in 0..len {
            last = last
                .iter()
                .flat_map(|t| alphabet.iter().map(move |c| format!("{t}{c}")))
                .collect();
            all.extend(last.iter().cloned());
        }
        all
    }

    fn pair_follows(after: &str) -> bool {
        after.starts_with(";a=")
    }

    fn space_follows(after: &str) -> bool {
        after.starts_with(char::is_whitespace)
    }

    /// A text that starts with `;` or white space holds no run, so the
    /// answer is no whatever follows it.
    #[test]
    fn a_text_with_no_run_never_passes() {
        assert!(!Scan::default().run_ends_in(";a=", pair_follows));
        assert!(!Scan::default().run_ends_in("  x", space_follows));
        assert!(
            !Scan::default().run_ends_in("\u{3000}\u{3000}", space_follows)
        );
        assert!(Scan::default().run_ends_in("x;a=", pair_follows));
    }

    /// The memo of [`Scan::run_ends_in`] keeps only the run it read last,
    /// so every state it can be in is "asked at offset `i`". Asking at `i`
    /// and then at any later `j` covers them all; each answer must be the
    /// one a scan with no memo gives. Wide characters (`é`, U+3000) check
    /// that bytes left is measured on character boundaries.
    #[test]
    fn a_remembered_run_answers_as_a_fresh_read_does() {
        let alphabet = [';', 'a', '=', ' ', 'é', '\u{3000}'];
        for follows in [pair_follows, space_follows] {
            for text in texts(&alphabet, 6) {
                let starts: Vec<usize> = text
                    .char_indices()
                    .map(|(at, _)| at)
                    .chain([text.len()])
                    .collect();
                for (n, &first) in starts.iter().enumerate() {
                    for &later in &starts[n..] {
                        let mut scan = Scan::default();
                        scan.run_ends_in(&text[first..], follows);
                        let again = scan.run_ends_in(&text[later..], follows);
                        let fresh = Scan::default()
                            .run_ends_in(&text[later..], follows);
                        assert_eq!(
                            again, fresh,
                            "{text:?} at {first}, then {later}"
                        );
                    }
                }
            }
        }
    }
}
