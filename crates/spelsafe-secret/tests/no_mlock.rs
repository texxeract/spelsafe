// SPDX-License-Identifier: Apache-2.0

//! Feature-off degradation: built without the `mlock` feature, nothing is
//! locked, nothing fails, and nothing is printed (`LockSupport::Disabled` is a
//! silent opt-out; the loud `Unsupported` arm is covered in `degrade.rs`).
//!
//! Run with `cargo test -p spelsafe-secret --no-default-features`; the `mutants`
//! recipe does. Under `--all-features` this file compiles to nothing.

#![cfg(not(all(unix, feature = "mlock")))]

#[cfg(target_os = "linux")]
use spelsafe_secret::{SecretBytes, SecretString};

#[cfg(target_os = "linux")]
#[test]
fn constructing_secrets_locks_nothing() {
    let vmlck = || {
        std::fs::read_to_string("/proc/self/status")
            .expect("status")
            .lines()
            .find_map(|l| l.strip_prefix("VmLck:").map(str::to_owned))
            .expect("VmLck line")
    };
    let before = vmlck();
    let bytes = SecretBytes::new(vec![7u8; 1 << 16]);
    let cloned = bytes.clone();
    let string = SecretString::new("z".repeat(1 << 16));
    assert_eq!(vmlck(), before, "feature off: no page may be pinned");
    assert_eq!(bytes, cloned);
    assert_eq!(string.len(), 1 << 16);
}
