# spelsafe-redact

Removes secrets, home directories and user names from text, URLs and JSON before they are
logged or sent.

```rust
let line = "Authorization: Bearer abcdefghijklmnop1234";
assert_eq!(
    spelsafe_redact::redact_secrets(line),
    "Authorization: Bearer [REDACTED_SECRET]",
);
```

- Finds private keys, JWTs, bearer tokens, URL passwords, tokens with a known issuer's prefix, and
  values behind names such as `password=` or `--token`.
- Text without a secret comes back unchanged and without a copy.
- Reports what it removed, on request, with a keyed fingerprint instead of the value.

**It is a safety net, not a guarantee.** A bare password in a sentence cannot be recognised. The
[documentation](https://docs.rs/spelsafe-redact) lists what it finds, what it cannot find, and
where it removes too much on purpose.

## Part of spelsafe

Behind the feature `redact` of `spelsafe`, as `spelsafe::redact`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-redact) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE` and `NOTICE`).
