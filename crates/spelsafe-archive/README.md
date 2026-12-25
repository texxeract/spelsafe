# spelsafe-archive

Keeps what a file held *before* a generator, formatter or script replaces it, so the old
content can be brought back.

```rust
use spelsafe_archive::Archive;

fn main() -> spelsafe_archive::Result<()> {
    let dir = std::env::temp_dir().join(format!("spelsafe-archive-{}", std::process::id()));
    let archive = Archive::new(dir.join("archive"))?;
    let config = dir.join("app.toml");

    archive.replace_in_kind(&config, b"port = 80\n")?;
    let old = archive.replace_in_kind(&config, b"port = 8080\n")?.expect("the first version");

    archive.restore(&config, &old.hash)?;
    assert_eq!(std::fs::read(&config).unwrap(), b"port = 80\n");
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}
```

- Content is stored once per BLAKE3 hash; the index is append-only.
- The replacement is atomic, through [`spelsafe-write`](https://crates.io/crates/spelsafe-write).
  If the old content cannot be archived, nothing is written.
- Owner-only files are refused until you call `Archive::with_secrets()`: an archive keeps a
  second copy.
- Symlinks are refused, and a restore never brings back setuid, setgid or sticky bits.
- Unix only.

The crate also installs a `spelsafe-archive` command that does the same from a shell.

## Part of spelsafe

Behind the feature `archive` of `spelsafe`, as `spelsafe::archive`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-archive) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
