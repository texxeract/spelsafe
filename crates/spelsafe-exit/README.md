# spelsafe-exit

An exit status that `main` returns. `std::process::exit` ends the program without running
destructors, so temporary files, locks and buffers are left behind; returning a value runs them
all.

```rust
use spelsafe_exit::{Exit, code};

fn run(config_ok: bool) -> Exit {
    // Guards, temporary files and buffered writers held here are dropped on the way out.
    if config_ok { Exit::SUCCESS } else { Exit::from_code(code::CONFIG_ERROR) }
}

assert_eq!(run(false).code(), 78); // readable, so exit statuses can be tested
```

- `Exit` implements `Termination`: write `fn main() -> Exit`.
- `code` names the usual values: `sysexits.h` for 64 to 78, and 128 + N for signals.
- With the feature `spelsafe-error`, `Exit::from(&error)` picks the status from the error's code.

## Part of spelsafe

Behind the feature `exit` of `spelsafe`, as `spelsafe::exit`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-exit) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
