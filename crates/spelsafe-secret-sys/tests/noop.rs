// SPDX-License-Identifier: Apache-2.0

//! Feature-off degradation: without the `mlock` feature the primitives are
//! successful no-ops on every platform, and lock nothing.

#![cfg(not(all(unix, feature = "mlock")))]

use spelsafe_secret_sys::{mlock_raw, munlock_raw, page_size};

#[test]
fn primitives_succeed_without_touching_the_range() {
    // An address no allocation owns: a real syscall would fail on it.
    let nowhere = std::ptr::dangling::<u8>();
    assert!(mlock_raw(nowhere, 4096).is_ok());
    assert!(munlock_raw(nowhere, 4096).is_ok());
}

#[test]
fn the_nominal_page_size_is_a_power_of_two() {
    assert!(page_size().is_power_of_two());
}
