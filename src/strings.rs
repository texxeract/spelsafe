// SPDX-License-Identifier: Apache-2.0
//! Centralized user-facing strings with named-placeholder interpolation.
//!
//! User-facing text belongs in
//! one place, not scattered as literals. This module gives you a message
//! [`Catalog`] (the i18n seam — swap the catalog to swap the language) and
//! [`render`], a `{name}` interpolation that leaves a missing argument
//! **visible** instead of silently dropping it (the failure mode of hand-rolled
//! `format!`/string-building).
//!
//! ```
//! use spelsafe::strings::{render, Catalog, StaticCatalog};
//!
//! assert_eq!(render("Alarm set for {time}", &[("time", "7 AM")]), "Alarm set for 7 AM");
//! // a missing argument stays loud, never silently blank:
//! assert_eq!(render("Hi {name}", &[]), "Hi {name}");
//! // `{{` / `}}` are literal braces:
//! assert_eq!(render("{{literal}}", &[]), "{literal}");
//!
//! static EN: &[(&str, &str)] = &[("greeting", "Hello, {who}!")];
//! let cat = StaticCatalog(EN);
//! assert_eq!(cat.get("greeting", &[("who", "world")]), "Hello, world!");
//! ```

/// Render `template`, substituting each `{name}` with the value of the matching
/// `(name, value)` pair. Unknown placeholders are left in place (so a missing
/// argument is loud, not silent); `{{` and `}}` are literal braces.
#[must_use]
pub fn render(template: &str, args: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '{' => {
                let mut key = String::new();
                let mut closed = false;
                for nc in chars.by_ref() {
                    if nc == '}' {
                        closed = true;
                        break;
                    }
                    key.push(nc);
                }
                if !closed {
                    out.push('{');
                    out.push_str(&key);
                } else if let Some((_, v)) = args.iter().find(|(k, _)| *k == key.trim()) {
                    out.push_str(v);
                } else {
                    out.push('{');
                    out.push_str(&key);
                    out.push('}');
                }
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            _ => out.push(c),
        }
    }
    out
}

/// A named set of message templates — the i18n seam. Implement it (or use
/// [`StaticCatalog`]) so a project's strings live in one catalog that can be
/// swapped wholesale for another language.
pub trait Catalog {
    /// The raw template for `key`, if the catalog defines it.
    fn template(&self, key: &str) -> Option<&str>;

    /// Render `key`'s template with `args`. A missing key yields a visible
    /// `[missing:<key>]` marker rather than an empty string.
    #[must_use]
    fn get(&self, key: &str, args: &[(&str, &str)]) -> String {
        self.template(key)
            .map_or_else(|| format!("[missing:{key}]"), |t| render(t, args))
    }
}

/// A [`Catalog`] backed by a static slice of `(key, template)` pairs — the
/// simplest centralized catalog for a binary or library.
#[derive(Debug, Clone, Copy)]
pub struct StaticCatalog(pub &'static [(&'static str, &'static str)]);

impl Catalog for StaticCatalog {
    fn template(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, template)| *template)
    }
}
