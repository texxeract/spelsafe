# spelsafe-env

Reads the process environment once, in `main`, and passes that copy to everything else:
directories, settings and child programs.

```rust
use spelsafe_env::HostEnv;

fn main() -> spelsafe_error::Result<()> {
    // A program calls HostEnv::capture(). A test builds its own and never calls set_var.
    let env = HostEnv::builder()
        .var("HOME", "/home/u")
        .var("XDG_CONFIG_HOME", "relative/is/ignored")
        .build()?;
    assert_eq!(env.config_home()?, std::path::Path::new("/home/u/.config"));
    Ok(())
}
```

- XDG directories count only when they are absolute; `HOME` must be absolute.
- A child started with `HostEnv::command` gets exactly the captured variables.
- Programs are looked up only in absolute `PATH` entries, never in the current directory.
- Values are used byte for byte, and `Debug` prints names only, never values.

## Part of spelsafe

Always part of `spelsafe`, as `spelsafe::env`. It also works on its own.
[`spelsafe`](https://crates.io/crates/spelsafe) puts strings, paths, errors and logging behind one
import.

[Documentation](https://docs.rs/spelsafe-env) · [Source](https://github.com/texxeract/spelsafe)

## License

Apache License, Version 2.0 (see `LICENSE`).
