// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! `VmLck` positive controls, isolated into their own test binary.
//!
//! # Why these are not unit tests
//!
//! `VmLck` in `/proc/self/status` is a **process-global** counter. These tests
//! work by reading it, performing one mlock-ing operation, and reading it
//! again, so any *other* thread that mlocks or munlocks inside that window
//! corrupts the measurement. Rust runs a crate's unit tests as parallel
//! threads of a single process, and `spelsafe-secret`'s other tests construct and
//! drop `SecretBytes` / `SecretString` constantly (every `rng` test, most
//! `secret` tests), each one moving the same counter.
//!
//! That is not a hypothetical. Measured on this tree:
//!
//! | configuration | failures |
//! |---|---|
//! | as unit tests, parallel | 2 / 12 |
//! | as unit tests, parallel (with a shared mutex over just these tests) | 3 / 25 |
//! | as unit tests, single-threaded | 0 / 25 |
//! | **these tests only**, parallel, mutex held | **0 / 25** |
//!
//! The mutex alone is insufficient because the *interfering* tests are the
//! ones that do not hold it, and requiring every future test that touches a
//! secret to remember a lock is exactly the kind of rule that decays.
//!
//! Cargo compiles each file under `tests/` into its own binary and runs it as
//! a separate **process**, which is the isolation a process-global counter
//! actually requires. The mutex in `support` then covers parallelism *within*
//! this file.
//!
//! # Assertions demand a rise, not merely "no fall"
//!
//! The first version of these tests asserted `after >= before` after locking,
//! which holds for code that locks nothing. Every lock check below now requires
//! `VmLck` to rise by the pages the buffer fully contains, and every release
//! check requires it to fall. They are mutation-tested; see `MUTANTS.md`. A
//! test that cannot lock memory in this environment prints `SKIP`, or fails
//! outright when `SPELSAFE_REQUIRE_MLOCK` is set.

#![cfg(all(target_os = "linux", feature = "mlock"))]

#[path = "../../spelsafe-secret-sys/tests/support/mod.rs"]
mod support;

use spelsafe_secret::{SecretBytes, SecretString};

/// Free-function round-trip: `VmLck` rises on mlock and returns on munlock.
#[test]
fn mlock_raises_vmlck_and_munlock_restores_it() {
    let _g = support::serial();
    if !support::mlock_available("mlock_raises_vmlck_and_munlock_restores_it") {
        return;
    }
    let buf = vec![0u8; support::region_len()];
    let before = support::vmlck_kb();

    spelsafe_secret::mlock(&buf).expect("mlock");
    support::assert_rose("mlock", before, support::vmlck_kb());

    spelsafe_secret::munlock(&buf).expect("munlock");
    assert_eq!(
        support::vmlck_kb(),
        before,
        "munlock must release what mlock pinned"
    );
}

/// `SecretBytes::new` mlocks its backing buffer; drop releases exactly that.
#[test]
fn secret_bytes_new_locks_and_drop_releases() {
    let _g = support::serial();
    if !support::mlock_available("secret_bytes_new_locks_and_drop_releases") {
        return;
    }
    let before = support::vmlck_kb();
    let secret = SecretBytes::new(vec![0xABu8; support::region_len()]);
    support::assert_rose("SecretBytes::new", before, support::vmlck_kb());

    drop(secret);
    assert_eq!(support::vmlck_kb(), before, "SecretBytes drop must munlock");
}

/// `from_slice` and `From<Vec<u8>>` are separate construction paths.
#[test]
fn secret_bytes_from_slice_and_from_vec_lock() {
    let _g = support::serial();
    if !support::mlock_available("secret_bytes_from_slice_and_from_vec_lock") {
        return;
    }
    let data = vec![0x11u8; support::region_len()];
    let before = support::vmlck_kb();

    let from_slice = SecretBytes::from_slice(&data);
    support::assert_rose("SecretBytes::from_slice", before, support::vmlck_kb());
    drop(from_slice);
    assert_eq!(support::vmlck_kb(), before);

    let from_vec: SecretBytes = data.into();
    support::assert_rose("SecretBytes::from(Vec)", before, support::vmlck_kb());
    drop(from_vec);
    assert_eq!(support::vmlck_kb(), before);
}

/// `SecretString` on every construction path, and its drop.
#[test]
fn secret_string_constructors_lock_and_drop_releases() {
    let _g = support::serial();
    if !support::mlock_available("secret_string_constructors_lock_and_drop_releases") {
        return;
    }
    let text = "x".repeat(support::region_len());
    let before = support::vmlck_kb();

    let a = SecretString::new(text.clone());
    support::assert_rose("SecretString::new", before, support::vmlck_kb());
    drop(a);
    assert_eq!(
        support::vmlck_kb(),
        before,
        "SecretString drop must munlock"
    );

    let b: SecretString = text.clone().into();
    support::assert_rose("SecretString::from(String)", before, support::vmlck_kb());
    drop(b);
    assert_eq!(support::vmlck_kb(), before);

    let c: SecretString = text.as_str().into();
    support::assert_rose("SecretString::from(&str)", before, support::vmlck_kb());
    drop(c);
    assert_eq!(support::vmlck_kb(), before);
}

/// A clone is a fresh heap allocation and must be independently mlocked: with
/// the original still alive and locked, `VmLck` must RISE by the clone's pages.
#[test]
fn secret_bytes_clone_is_independently_mlocked() {
    let _g = support::serial();
    if !support::mlock_available("secret_bytes_clone_is_independently_mlocked") {
        return;
    }
    let original = SecretBytes::new(vec![0xCCu8; support::region_len()]);

    let before_clone = support::vmlck_kb();
    let cloned = original.clone();
    let after_clone = support::vmlck_kb();
    support::assert_rose("SecretBytes::clone", before_clone, after_clone);
    assert_ne!(
        original.expose_secret().as_ptr(),
        cloned.expose_secret().as_ptr(),
        "a clone must own a distinct buffer"
    );

    drop(cloned);
    let with_original_only = support::vmlck_kb();
    assert!(
        with_original_only < after_clone,
        "dropping the clone must release the clone's pages"
    );
    assert!(with_original_only > 0, "the original must stay locked");
    drop(original);
    assert!(
        support::vmlck_kb() < with_original_only,
        "dropping the original must release it"
    );
}

#[test]
fn secret_string_clone_is_independently_mlocked() {
    let _g = support::serial();
    if !support::mlock_available("secret_string_clone_is_independently_mlocked") {
        return;
    }
    let original = SecretString::new("y".repeat(support::region_len()));

    let before_clone = support::vmlck_kb();
    let cloned = original.clone();
    let after_clone = support::vmlck_kb();
    support::assert_rose("SecretString::clone", before_clone, after_clone);

    drop(cloned);
    let with_original_only = support::vmlck_kb();
    assert!(
        with_original_only < after_clone,
        "dropping the clone must release the clone's pages"
    );
    assert!(with_original_only > 0, "the original must stay locked");
    drop(original);
    assert!(
        support::vmlck_kb() < with_original_only,
        "dropping the original must release it"
    );
}

/// Two live secrets of 32 bytes whose buffers lie in one page, and nothing
/// else locked. Small allocations are packed, so a handful always holds a pair.
fn two_secrets_on_one_page() -> (SecretBytes, SecretBytes) {
    let page = usize::try_from(support::page_kb() * 1024).expect("page size");
    let page_of = |s: &SecretBytes| {
        let start = s.expose_secret().as_ptr() as usize;
        let (first, last) = (start / page, (start + s.len() - 1) / page);
        (first == last).then_some(first)
    };
    let mut many: Vec<_> = (0..64u8).map(|i| SecretBytes::new(vec![i; 32])).collect();
    while let Some(one) = many.pop() {
        let shared = page_of(&one);
        if let Some(at) = many
            .iter()
            .position(|s| shared.is_some() && page_of(s) == shared)
        {
            return (one, many.swap_remove(at));
        }
    }
    panic!("64 small buffers must not need 64 pages");
}

/// `munlock(2)` works in whole pages, so dropping one small secret must not
/// unlock the page a live one shares.
#[test]
fn dropping_a_secret_keeps_the_page_of_its_neighbour_locked() {
    let _g = support::serial();
    if !support::mlock_available("dropping_a_secret_keeps_the_page_of_its_neighbour_locked") {
        return;
    }
    let before = support::vmlck_kb();
    let (dropped, live) = two_secrets_on_one_page();
    let one_page = before + support::page_kb();
    assert_eq!(support::vmlck_kb(), one_page, "only the pair is left");

    drop(dropped);
    assert_eq!(
        support::vmlck_kb(),
        one_page,
        "the live secret lost its lock"
    );
    drop(live);
    assert_eq!(
        support::vmlck_kb(),
        before,
        "the last one releases the page"
    );
}

/// A `munlock` without a matching `mlock` must not release a secret's page.
#[test]
fn an_unpaired_munlock_does_not_unlock_a_live_secret() {
    let _g = support::serial();
    if !support::mlock_available("an_unpaired_munlock_does_not_unlock_a_live_secret") {
        return;
    }
    let before = support::vmlck_kb();
    let secret = SecretString::new("a token");
    let locked = support::vmlck_kb();
    assert!(locked > before);
    let part = &secret.expose_secret().as_bytes()[..1];
    spelsafe_secret::munlock(part).expect("no-op");
    assert_eq!(support::vmlck_kb(), locked);
    drop(secret);
    assert_eq!(support::vmlck_kb(), before);
}

/// A secret that is zeroized early gives its pages back then, and dropping it
/// afterwards does not take a neighbour's lock with it.
#[test]
fn zeroizing_a_secret_early_releases_its_pages() {
    use zeroize::Zeroize as _;
    let _g = support::serial();
    if !support::mlock_available("zeroizing_a_secret_early_releases_its_pages") {
        return;
    }
    let before = support::vmlck_kb();
    let mut bytes = SecretBytes::new(vec![0xEEu8; support::region_len()]);
    let mut text = SecretString::new("z".repeat(support::region_len()));
    support::assert_rose("two secrets", before, support::vmlck_kb());
    bytes.zeroize();
    text.zeroize();
    assert!(bytes.is_empty() && text.is_empty());
    assert_eq!(support::vmlck_kb(), before, "zeroize must munlock");
    drop((bytes, text));
    assert_eq!(support::vmlck_kb(), before);

    let (mut wiped, live) = two_secrets_on_one_page();
    let locked = support::vmlck_kb();
    wiped.zeroize();
    drop(wiped);
    assert_eq!(support::vmlck_kb(), locked, "the live secret lost its lock");
    drop(live);
}

/// Locks from many threads over shared pages all come back.
#[test]
fn concurrent_secrets_release_every_page() {
    let _g = support::serial();
    if !support::mlock_available("concurrent_secrets_release_every_page") {
        return;
    }
    let before = support::vmlck_kb();
    std::thread::scope(|scope| {
        for thread in 0..4u8 {
            scope.spawn(move || {
                for _ in 0..500 {
                    let kept = SecretBytes::new(vec![thread; 40]);
                    drop(SecretBytes::new(vec![thread; 40]));
                    assert_eq!(kept.expose_secret(), [thread; 40]);
                }
            });
        }
    });
    assert_eq!(support::vmlck_kb(), before);
}

/// Empty secrets own no pages: constructing one must not move `VmLck`.
#[test]
fn empty_secrets_lock_nothing() {
    let _g = support::serial();
    let before = support::vmlck_kb();
    let b = SecretBytes::new(Vec::new());
    let s = SecretString::new("");
    assert_eq!(support::vmlck_kb(), before);
    drop((b, s));
    assert_eq!(support::vmlck_kb(), before);
}

/// `random_secret_bytes` builds on `SecretBytes::new`, so its buffer is locked.
#[test]
fn random_secret_bytes_are_locked() {
    let _g = support::serial();
    if !support::mlock_available("random_secret_bytes_are_locked") {
        return;
    }
    let before = support::vmlck_kb();
    let secret = spelsafe_secret::random_secret_bytes(support::region_len()).expect("csprng");
    support::assert_rose("random_secret_bytes", before, support::vmlck_kb());
    drop(secret);
    assert_eq!(support::vmlck_kb(), before);
}
