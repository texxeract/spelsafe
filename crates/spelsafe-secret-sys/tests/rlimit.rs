// SPDX-License-Identifier: Apache-2.0

//! The failure path: with `RLIMIT_MEMLOCK` at zero, `mlock_raw` must return an
//! error rather than claim success.
//!
//! Own test binary because `setrlimit` is process-global and would starve any
//! test that locked memory in parallel.

#![cfg(all(target_os = "linux", feature = "mlock"))]
#![allow(unsafe_code)]

mod support;

use spelsafe_secret_sys::mlock_raw;

const EPERM: i32 = 1;
const ENOMEM: i32 = 12;

#[test]
fn mlock_raw_fails_when_rlimit_memlock_is_zero() {
    let test = "mlock_raw_fails_when_rlimit_memlock_is_zero";
    if support::has_cap_ipc_lock() {
        support::skip(
            test,
            "CAP_IPC_LOCK bypasses RLIMIT_MEMLOCK (run unprivileged)",
        );
        return;
    }
    if !support::mlock_available(test) {
        return;
    }

    let mut prev = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `prev` is a valid out-pointer for the duration of the call.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut prev) },
        0
    );
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: prev.rlim_max,
    };
    // SAFETY: `zero` is a valid in-pointer; lowering the soft limit is permitted.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const zero) },
        0
    );

    let buf = vec![0u8; support::region_len()];
    let result = mlock_raw(buf.as_ptr(), buf.len());

    // SAFETY: restores the value read above, before any assertion can unwind.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const prev) },
        0
    );

    let err = result.expect_err("mlock must fail with RLIMIT_MEMLOCK == 0");
    assert!(
        matches!(err.raw_os_error(), Some(EPERM | ENOMEM)),
        "unexpected error: {err}"
    );
    assert!(
        mlock_raw(buf.as_ptr(), buf.len()).is_ok(),
        "limit restored, lock works again"
    );
    spelsafe_secret_sys::munlock_raw(buf.as_ptr(), buf.len()).expect("munlock");
}
