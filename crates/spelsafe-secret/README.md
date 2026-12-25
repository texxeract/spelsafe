# spelsafe-secret

Types for secrets that wipe themselves from memory, never print their value and cannot be
serialized by accident.

```rust
use spelsafe_secret::{SecretString, ct_eq};

let token = SecretString::new("hunter2");
assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
assert_eq!(token.expose_secret(), "hunter2"); // reading it is always explicit
assert!(ct_eq(b"abc", b"abc")); // comparison in constant time
```

- Wraps vetted crates (`zeroize`, `subtle`, `argon2`); it contains no cryptography of its own.
- On Unix the memory is locked so that it is not swapped to disk. **On Windows and WebAssembly it
  is not**, and the first secret writes a warning to stderr.
- The feature `argon2` adds the Argon2id parameters recommended by OWASP.
- No `unsafe` code: the system calls are in
  [`spelsafe-secret-sys`](https://crates.io/crates/spelsafe-secret-sys).

## Part of spelsafe

Behind the feature `secret` of `spelsafe`, as `spelsafe::secret`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-secret) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
