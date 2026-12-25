# spelsafe-stream

A buffered writer for stdout, pipes and sockets that tells you when the reader has gone.
`BufWriter` drops such an error silently, and the output is lost without a sign.

```rust
use spelsafe_stream::{SafeBufWriter, StreamOptions};

fn main() -> spelsafe_stream::Result<()> {
    let mut out = SafeBufWriter::with_options(Vec::new(), StreamOptions::new().capacity(0));
    let result = out.write(b"hello")?;
    assert_eq!(result.bytes_written(), 5);
    out.finish() // flushes and reports; dropping the writer cannot
}
```

- With `BrokenPipePolicy::TruncateGracefully` a closed pipe (`| head`) is a result that says how
  many bytes arrived.
- `SafeBufWriter::for_stdout` first checks what stdout is and can refuse a file.
- `open_dedicated_channel` opens a pipe of its own for output that must never reach the terminal,
  such as key material.

## Part of spelsafe

Behind the feature `stream` of `spelsafe`, as `spelsafe::stream`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-stream) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
