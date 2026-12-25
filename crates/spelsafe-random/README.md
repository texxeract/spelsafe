# spelsafe-random

Random bytes from the operating system's secure generator, for keys, nonces and tokens.

```rust
fn main() -> spelsafe_error::Result<()> {
    let key: [u8; 32] = spelsafe_random::array()?;
    let token: Vec<u8> = spelsafe_random::bytes(16)?;
    assert_eq!((key.len(), token.len()), (32, 16));
    Ok(())
}
```

- There is no generator of its own and no weaker fallback: if the system cannot deliver, you get
  an error.
- A predictable source for tests exists only behind the feature `testing` and can never be the
  default.
- Runs natively, in the browser (WebAssembly) and on WASI.

## Part of spelsafe

Behind the feature `random` of `spelsafe`, as `spelsafe::random`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-random) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
