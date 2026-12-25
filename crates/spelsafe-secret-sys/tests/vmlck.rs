// SPDX-License-Identifier: Apache-2.0

//! `mlock_raw` / `munlock_raw` against the kernel's own page accounting.
//!
//! Own test binary: `VmLck` is a process-global counter, so these cannot share
//! a process with anything else that locks memory.

#![cfg(all(target_os = "linux", feature = "mlock"))]

mod support;

use spelsafe_secret_sys::{mlock_raw, munlock_raw, page_size};

const ENOMEM: i32 = 12;

#[test]
fn mlock_raw_raises_vmlck_and_munlock_raw_restores_it() {
    let _g = support::serial();
    let test = "mlock_raw_raises_vmlck_and_munlock_raw_restores_it";
    if !support::mlock_available(test) {
        return;
    }
    let buf = vec![0u8; support::region_len()];
    let before = support::vmlck_kb();

    mlock_raw(buf.as_ptr(), buf.len()).expect("mlock_raw");
    let locked = support::vmlck_kb();
    support::assert_rose("mlock_raw", before, locked);

    munlock_raw(buf.as_ptr(), buf.len()).expect("munlock_raw");
    assert_eq!(
        support::vmlck_kb(),
        before,
        "munlock_raw must release exactly the pages mlock_raw pinned"
    );
}

/// `Vec::new().as_ptr()` is a dangling address. The kernel rounds an unaligned
/// start down to a page and a zero length up to one page, so without the early
/// return an empty range would be refused with `ENOMEM`.
#[test]
fn empty_range_is_a_no_op_even_at_an_unmapped_address() {
    assert!(mlock_raw(std::ptr::dangling::<u8>(), 0).is_ok());
    assert!(munlock_raw(std::ptr::dangling::<u8>(), 0).is_ok());
}

#[test]
fn page_size_is_the_size_the_kernel_reports() {
    let reported = support::page_kb() * 1024;
    assert_eq!(u64::try_from(page_size()), Ok(reported));
}

#[test]
fn mlock_raw_reports_the_kernel_error_for_an_unmapped_range() {
    let err = mlock_raw(std::ptr::dangling::<u8>(), 4096).expect_err("unmapped range");
    assert_eq!(err.raw_os_error(), Some(ENOMEM));
}

#[test]
fn munlock_raw_reports_the_kernel_error_for_an_unmapped_range() {
    let err = munlock_raw(std::ptr::dangling::<u8>(), 4096).expect_err("unmapped range");
    assert_eq!(err.raw_os_error(), Some(ENOMEM));
}
