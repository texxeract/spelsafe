# spelsafe-error

One error type with stable machine codes, and an envelope that carries it across FFI, JNI
and IPC boundaries as JSON.

```rust
use spelsafe_error::{Error, WireError};

let error = Error::NotFound { what: "wallet".into() };
assert_eq!(error.code(), "NOT_FOUND");
assert!(!error.recoverable());

let wire = WireError::from(&error); // serde: {"code": …, "message": …, "recoverable": …}
assert_eq!(wire.code, "NOT_FOUND");
```

Branch on the code, never on the message: the message is for people and may change.
Errors of other systems keep their own code in `Error::External`.

## Part of spelsafe

Always part of `spelsafe`, as `spelsafe::error`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-error) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
