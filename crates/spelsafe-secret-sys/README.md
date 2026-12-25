# spelsafe-secret-sys

The system calls that lock memory pages, for
[`spelsafe-secret`](https://crates.io/crates/spelsafe-secret). **You probably want that crate**:
this one exists so that all of its `unsafe` code stands in one small place.

```rust
use spelsafe_secret_sys::{LockSupport, lock_support, mlock_raw, munlock_raw};

let buffer = vec![0u8; 64];
if lock_support() != LockSupport::Unsupported
    && mlock_raw(buffer.as_ptr(), buffer.len()).is_ok()
{
    munlock_raw(buffer.as_ptr(), buffer.len()).expect("a locked range can be unlocked");
}
```

- Locks only on Unix and with the feature `mlock`. Elsewhere the calls return `Ok(())` and do
  nothing, so ask `lock_support()` first.
- A wrong pointer gives an error, not undefined behaviour: the kernel checks the range and the
  memory is never read.

## Part of spelsafe

Used by the feature `secret` of `spelsafe`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-secret-sys) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
