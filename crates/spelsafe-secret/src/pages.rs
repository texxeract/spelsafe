// SPDX-License-Identifier: Apache-2.0

//! Which pages the live locks cover, so that releasing one lock cannot unlock
//! another's.
//!
//! `mlock(2)` works in whole pages and does not nest: one `munlock(2)` undoes
//! every `mlock(2)` of a page. Small secrets share pages, so unlocking a
//! dropped secret's region directly would also unlock whatever lives beside it.
//! Every lock this crate takes is therefore recorded here, and a page goes back
//! to the kernel only when the last recorded lock over it is released.
//!
//! Locks are recorded by exact region. A release that matches no recorded lock
//! does nothing: the buffer of a refused `mlock(2)` was never counted, and
//! counting it down would release a neighbour's page.

use std::collections::BTreeMap;
use std::io;
use std::ops::Range;
use std::sync::{Mutex, PoisonError};

use spelsafe_secret_sys::{LockSupport, lock_support, mlock_raw, munlock_raw, page_size};

/// Every lock held by this process through this crate. The mutex is held across
/// the system call: otherwise one thread's release could reach the kernel after
/// another thread's lock of the same page.
static HELD: Mutex<Held> = Mutex::new(Held::new());

/// Lock the pages of `region` and record it. An empty region is a no-op.
pub(crate) fn lock(region: &[u8]) -> io::Result<()> {
    let os = || mlock_raw(region.as_ptr(), region.len());
    if lock_support() != LockSupport::Supported {
        return os();
    }
    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    held.lock(span(region), page_size(), os)
}

/// Release one recorded lock of exactly `region`, unlocking the pages that no
/// other recorded lock covers.
pub(crate) fn unlock(region: &[u8]) -> io::Result<()> {
    if lock_support() != LockSupport::Supported {
        return munlock_raw(region.as_ptr(), region.len());
    }
    let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
    held.unlock(span(region), page_size(), |pages| {
        munlock_raw(std::ptr::without_provenance(pages.start), pages.len())
    })
}

/// The addresses `region` occupies.
fn span(region: &[u8]) -> Range<usize> {
    let Range { start, end } = region.as_ptr_range();
    start.addr()..end.addr()
}

/// The recorded locks. The operating system is passed in by the caller, which
/// keeps the bookkeeping testable without locking anything.
struct Held {
    /// How many times each region, as `(start, end)`, is locked.
    regions: BTreeMap<(usize, usize), usize>,
    /// How many of those locks cover each page, by page number.
    pages: BTreeMap<usize, usize>,
}

impl Held {
    const fn new() -> Self {
        Self {
            regions: BTreeMap::new(),
            pages: BTreeMap::new(),
        }
    }

    /// Run `os` to lock `region`, and record the lock if that succeeded. An
    /// empty region covers no page, so there is nothing to record.
    fn lock(
        &mut self,
        region: Range<usize>,
        page: usize,
        os: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if region.is_empty() {
            return os();
        }
        os()?;
        for number in pages_of(&region, page) {
            *self.pages.entry(number).or_insert(0) += 1;
        }
        *self.regions.entry((region.start, region.end)).or_insert(0) += 1;
        Ok(())
    }

    /// Forget one lock of `region` and pass every run of pages it was the last
    /// to cover to `os`, as addresses. All runs are released even when one
    /// fails; the first error is returned.
    fn unlock(
        &mut self,
        region: Range<usize>,
        page: usize,
        mut os: impl FnMut(Range<usize>) -> io::Result<()>,
    ) -> io::Result<()> {
        if !release(&mut self.regions, (region.start, region.end)).existed {
            return Ok(());
        }
        let mut result = Ok(());
        let mut run: Option<Range<usize>> = None;
        for number in pages_of(&region, page) {
            if release(&mut self.pages, number).last {
                let start = number * page;
                run = Some(run.map_or(start, |run| run.start)..start + page);
            } else if let Some(run) = run.take() {
                result = result.and(os(run));
            }
        }
        if let Some(run) = run {
            result = result.and(os(run));
        }
        result
    }
}

/// What [`release`] found.
struct Released {
    existed: bool,
    last: bool,
}

/// Count `key` down by one, removing it at zero.
fn release<K: Ord>(counts: &mut BTreeMap<K, usize>, key: K) -> Released {
    let Some(count) = counts.get_mut(&key) else {
        return Released {
            existed: false,
            last: false,
        };
    };
    *count -= 1;
    let last = *count == 0;
    if last {
        counts.remove(&key);
    }
    Released {
        existed: true,
        last,
    }
}

/// The numbers of the pages that the non-empty `region` touches. The size of a
/// page is a power of two.
const fn pages_of(region: &Range<usize>, page: usize) -> Range<usize> {
    region.start >> page.trailing_zeros()..region.end.div_ceil(page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const PAGE: usize = 0x1000;

    /// The bookkeeping over a fake kernel that remembers what is locked.
    #[derive(Default)]
    struct Bench {
        held: RefCell<Option<Held>>,
        released: RefCell<Vec<(usize, usize)>>,
    }

    impl Bench {
        fn lock(&self, region: Range<usize>) {
            let mut held = self.held.borrow_mut();
            held.get_or_insert_with(Held::new)
                .lock(region, PAGE, || Ok(()))
                .expect("lock");
        }

        /// Unlock `region` and return the address runs given back, as
        /// `(start, end)`.
        fn unlock(&self, region: Range<usize>) -> Vec<(usize, usize)> {
            let mut held = self.held.borrow_mut();
            held.get_or_insert_with(Held::new)
                .unlock(region, PAGE, |run| {
                    self.released.borrow_mut().push((run.start, run.end));
                    Ok(())
                })
                .expect("unlock");
            self.released.take()
        }

        fn is_empty(&self) -> bool {
            let held = self.held.borrow();
            held.as_ref()
                .is_none_or(|held| held.regions.is_empty() && held.pages.is_empty())
        }
    }

    #[test]
    fn a_shared_page_is_released_by_its_last_lock_only() {
        let bench = Bench::default();
        bench.lock(0x5010..0x5030);
        bench.lock(0x5800..0x5820);
        assert_eq!(bench.unlock(0x5010..0x5030), []);
        assert_eq!(bench.unlock(0x5800..0x5820), [(0x5000, 0x6000)]);
        assert!(bench.is_empty());
    }

    #[test]
    fn only_the_pages_nothing_else_covers_are_released() {
        let bench = Bench::default();
        // Pages 1..=5, with neighbours on pages 1, 3 and 5.
        bench.lock(0x1800..0x5800);
        for neighbour in [0x1000..0x1010, 0x3000..0x3010, 0x5900..0x5910] {
            bench.lock(neighbour);
        }
        assert_eq!(
            bench.unlock(0x1800..0x5800),
            [(0x2000, 0x3000), (0x4000, 0x5000)]
        );
    }

    #[test]
    fn adjacent_pages_are_released_in_one_call() {
        let bench = Bench::default();
        bench.lock(0x1000..0x4000);
        assert_eq!(bench.unlock(0x1000..0x4000), [(0x1000, 0x4000)]);
    }

    #[test]
    fn a_region_ending_on_a_page_boundary_does_not_touch_the_next_page() {
        let bench = Bench::default();
        bench.lock(0x1ff0..0x2000);
        bench.lock(0x2000..0x2001);
        assert_eq!(bench.unlock(0x1ff0..0x2000), [(0x1000, 0x2000)]);
        assert_eq!(bench.unlock(0x2000..0x2001), [(0x2000, 0x3000)]);
    }

    #[test]
    fn an_empty_region_covers_no_page() {
        let bench = Bench::default();
        bench.lock(0x1010..0x1010);
        assert!(bench.is_empty());
        assert_eq!(bench.unlock(0x1010..0x1010), []);
    }

    #[test]
    fn a_region_locked_twice_stays_locked_until_released_twice() {
        let bench = Bench::default();
        bench.lock(0x1000..0x1020);
        bench.lock(0x1000..0x1020);
        assert_eq!(bench.unlock(0x1000..0x1020), []);
        assert_eq!(bench.unlock(0x1000..0x1020), [(0x1000, 0x2000)]);
        assert_eq!(bench.unlock(0x1000..0x1020), [], "a third has no effect");
    }

    #[test]
    fn a_release_that_matches_no_lock_leaves_a_neighbour_locked() {
        let bench = Bench::default();
        bench.lock(0x1000..0x1020);
        for stranger in [0x1000..0x1010, 0x1800..0x1820, 0x1010..0x1020] {
            assert_eq!(bench.unlock(stranger), []);
        }
        assert_eq!(bench.unlock(0x1000..0x1020), [(0x1000, 0x2000)]);
    }

    #[test]
    fn a_refused_lock_is_reported_and_not_recorded() {
        let mut held = Held::new();
        held.lock(0x1000..0x1020, PAGE, || Ok(())).expect("lock");
        let refused = held.lock(0x1800..0x1820, PAGE, || {
            Err(io::ErrorKind::OutOfMemory.into())
        });
        assert_eq!(
            refused.expect_err("refused").kind(),
            io::ErrorKind::OutOfMemory
        );
        held.unlock(0x1800..0x1820, PAGE, |run| panic!("released {run:?}"))
            .expect("no-op");
        assert_eq!(held.pages.get(&1), Some(&1), "the neighbour stays counted");

        // Nor does a refused buffer that is still alive keep the page locked.
        let _ = held.lock(0x1800..0x1820, PAGE, || {
            Err(io::ErrorKind::OutOfMemory.into())
        });
        let mut released = Vec::new();
        held.unlock(0x1000..0x1020, PAGE, |run| {
            released.push((run.start, run.end));
            Ok(())
        })
        .expect("unlock");
        assert_eq!(released, [(0x1000, 0x2000)]);
    }

    #[test]
    fn a_failed_release_is_reported_and_the_other_runs_are_still_released() {
        // Page 2 is held by a neighbour, which splits the release in two.
        for failing in [0x1000, 0x3000] {
            let mut held = Held::new();
            held.lock(0x1000..0x4000, PAGE, || Ok(())).expect("lock");
            held.lock(0x2000..0x2010, PAGE, || Ok(())).expect("lock");
            let mut runs = Vec::new();
            let result = held.unlock(0x1000..0x4000, PAGE, |run| {
                runs.push(run.start);
                if run.start == failing {
                    Err(io::ErrorKind::InvalidInput.into())
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err(), "run at {failing:#x}");
            assert_eq!(runs, [0x1000, 0x3000]);
        }
    }
}
