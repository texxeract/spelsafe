# spelsafe-write

Writes a file completely or not at all, with the permissions you name, and safe against a
power loss.

```rust
use spelsafe_write::{Durability, Mode, WriteOptions};

fn main() -> spelsafe_write::Result<()> {
    let key = std::env::temp_dir().join(format!("spelsafe-write-{}", std::process::id()));
    spelsafe_write::write(&key, Mode::SECRET, b"hunter2")?; // 0o600, whatever the umask

    WriteOptions::new(Mode::DATA).durability(Durability::Fsync).write(&key, b"public now")?;
    assert_eq!(std::fs::read(&key).unwrap(), b"public now");
    std::fs::remove_file(&key).ok();
    Ok(())
}
```

- Temporary file, `fsync`, rename, `fsync` of the directory: a reader sees the old file or the new
  one, never half of it.
- The mode is set before the file appears under its name.
- Across file systems it fails with an error instead of falling back to a plain copy.
- A symlink at the destination is replaced, not followed; `symlink()` repoints a link atomically.

## Part of spelsafe

Behind the feature `write` of `spelsafe`, as `spelsafe::write`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-write) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
