// SPDX-License-Identifier: Apache-2.0
//! Regenerate `parity/fixtures.json` from the core `spelsafe` crate.
//!
//! Run `cargo run -p spelsafe-parity` after any intentional change to the core
//! behavior; the committed file is the shared contract the Python and TS/JS
//! parity suites assert against. The `oracle` test fails if it drifts.

use std::path::Path;

/// The committed fixture path, resolved relative to this crate's manifest.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../parity/fixtures.json");

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fixtures = spelsafe_parity::generate()?;
    let json = serde_json::to_string_pretty(&fixtures)?;
    if let Some(parent) = Path::new(FIXTURES).parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(FIXTURES, format!("{json}\n"))?;
    Ok(())
}
