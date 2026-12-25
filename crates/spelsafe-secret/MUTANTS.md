# Mutation gate: spelsafe-secret and spelsafe-secret-sys

The swap-protection tests assert negative properties (memory
did not reach swap, bytes were zero before the pages were released). A test that cannot
fail looks the same as one that passes, so these crates carry a repeatable mutation gate.

## Running it

```sh
cargo install cargo-mutants --locked
just mutants            # both stages; or `just mutants cargo` / `just mutants hand`
# equivalent: bash scripts/mutants.sh [cargo|hand|all]
```

Run it on a build host. It compiles the two crates once per mutant. Requirements, all
checked by the script before it starts:

- an unprivileged process (no `CAP_IPC_LOCK`) with `ulimit -l` of at least 1024 KiB;
- `SPELSAFE_REQUIRE_MLOCK=1`, which the script sets: a `VmLck` test that cannot lock memory
  fails instead of printing `SKIP`, so a green gate cannot be a skipped gate.

The gate is green only when every unmutated control passes (all features; `spelsafe-secret`
with default features alone; `spelsafe-secret-sys` and `spelsafe-secret` with the `mlock` feature
off), every cargo-mutants survivor is listed in `mutants-justified.txt`, every listed
survivor still survives (a stale justification fails the gate), and every hand-picked
mutant is killed or carries a `survive` marker with a justification below.

## Stage 1: cargo-mutants

`cargo mutants -p spelsafe-secret -p spelsafe-secret-sys --all-features`, tested against both
packages, on a Linux 6.17 host (uid 1000, `ulimit -l` = 8192 KiB). "Before" is the
suite as it stood before `degrade.rs` landed; the other rows are the suite after
`degrade.rs`, and after `pages.rs` added the count of locks on each page:

| | generated | caught | survived | unviable |
|---|---|---|---|---|
| before (earlier tests) | 66 | 35 | 15 | 16 |
| with `degrade.rs` | 65 | 50 | 0 | 15 |
| with `pages.rs` (current) | 100 | 70 | 0 | 30 |

"Unviable" mutants do not compile (`Default::default()` for types with no `Default`,
for example `SecretBytes::from_slice -> Default::default()`); they cannot ship and carry
no signal. Generated counts differ because the `Drop` bodies were refactored and `degrade.rs`
added four functions (`degrade`, `lock_or_degrade`, `lock_region`, `unlock_failed`), all caught.

Survivors before, and what killed each one:

| mutant | killed by |
|---|---|
| `spelsafe_secret_sys::mlock_raw -> Ok(())` | `spelsafe-secret-sys/tests/vmlck.rs` (rise in `VmLck`, kernel error for an unmapped range), `tests/rlimit.rs` |
| `mlock_raw`: `rc == 0` to `!=` | same |
| `spelsafe_secret_sys::munlock_raw -> Ok(())` | `tests/vmlck.rs` (`VmLck` returns to its starting value, error for an unmapped range) |
| `spelsafe_secret::mlock -> Ok(())`, `munlock -> Ok(())` | `spelsafe-secret/tests/vmlck.rs::mlock_raises_vmlck_and_munlock_restores_it` |
| `Drop for SecretBytes` / `SecretString` body to `()` | `secret_*_new_locks_and_drop_releases`: `VmLck` must return to its starting value |
| `Drop`: `len > 0` to `==`, `<`, `>=` (six mutants) | the guard was redundant with the `len == 0` early return in `spelsafe-secret-sys`; removed with the `Drop` refactor, see "Dead contract code" |
| `SecretString::len -> 0`, `is_empty -> true` | `non_empty_secret_string_reports_its_byte_length` |

## Stage 2: hand-picked mutants

cargo-mutants replaces function bodies and operators. It never deletes or reorders a
statement, so it cannot express a missing lock or a wrong order. `scripts/mutants.sh`
applies each of these to a scratch copy, one at a time, and requires a failing test
(not a compile error, and it checks the mutated crate was actually rebuilt).

| mutant | killed by |
|---|---|
| `SecretBytes::new` skips `degrade::lock_region` | `secret_bytes_new_locks_and_drop_releases` and 3 more |
| `SecretString::new` skips `degrade::lock_region` | `secret_string_constructors_lock_and_drop_releases` and 2 more |
| `SecretBytes::clone` bypasses `new` (no lock) | `secret_bytes_clone_is_independently_mlocked`, `degradation` |
| `SecretString::clone` bypasses `new` (no lock) | `secret_string_clone_is_independently_mlocked`, `degradation` |
| zeroize deleted before the unlock step | `secret::tests::scrub_zeroes_the_region_before_unlock_runs` |
| unlock runs before zeroize | same |
| unlock never runs | `scrub_zeroes_the_region_before_unlock_runs`, every release check in `vmlck.rs` |
| unlock covers half the region | `scrub_zeroes_the_region_before_unlock_runs`, release checks |
| `pages` gives a page back whatever else is locked on it | `pages::tests::a_shared_page_is_released_by_its_last_lock_only`, `vmlck.rs::dropping_a_secret_keeps_the_page_of_its_neighbour_locked` |
| `pages` counts a lock the OS refused | `pages::tests::a_refused_lock_is_reported_and_not_recorded` |
| `degrade::lock_or_degrade` panics on a refused lock | `degradation::refused_mlock_warns_once_per_construction_and_keeps_the_value` |
| refused lock silenced (no WARN) | same |
| lock-failed wording changed | `degrade::tests::lock_failed_keeps_the_established_wording`, `degradation` |
| unlock-failed wording changed | `degrade::tests::unlock_failed_keeps_the_established_wording`, `unlock_failed_reaches_the_real_stderr` |
| `Unsupported` arm warns for an empty region | `degrade::tests::unsupported_arm_skips_empty_region` |
| `Unsupported` arm warns on every call, not once | `degrade::tests::unsupported_arm_warns_once_per_once` |
| `Disabled` (feature off) warns | `degrade::tests::disabled_feature_is_a_silent_opt_out` |
| `lock_region` ignores the platform's `lock_support()` | every `VmLck` test, `degradation` |
| `spelsafe_secret_sys::lock_support()` reports `Disabled` on Unix | `lock_support_matches_what_mlock_raw_really_does`, every `VmLck` test |
| `spelsafe-secret`'s `mlock` feature stops forwarding to `spelsafe-secret-sys/mlock` | every `VmLck` test (run with `spelsafe-secret`'s default features alone) |
| `spelsafe-secret-sys` empty-range early return removed | `tests/vmlck.rs::empty_range_is_a_no_op_even_at_an_unmapped_address`, `degradation` |
| `mlock_raw` ignores the kernel's return code | `tests/vmlck.rs`, `tests/rlimit.rs`, `degradation` |
| feature-off `mlock_raw` returns an error | `spelsafe-secret-sys/tests/noop.rs` |
| feature-off `munlock_raw` returns an error | same |
| `SecretBytes` `Drop` drops its call to `degrade::unlock_failed` | **survives, justified below** |
| `SecretString` `Drop` drops its call to `degrade::unlock_failed` | **survives, justified below** |

Totals: 26 hand-picked, 24 killed, 2 justified survivors, 0 unjustified.

### Justified survivors: the `Drop` call sites of `degrade::unlock_failed`

`bytes_drop_swallows_unlock_error` and `string_drop_swallows_unlock_error` delete the
`crate::degrade::unlock_failed(..)` call inside `Drop for SecretBytes` / `SecretString`,
so an `munlock` failure would go unreported. No test can observe that, by construction:
`munlock(2)` on a range this process owns and has just zeroed does not fail in practice
(the failure the kernel documents is `ENOMEM` for an unmapped range, which a live
allocation never is, and `munlock` of a never-locked range succeeds, which is the path
`degradation.rs` exercises). Everything around the call site is pinned:

- `degrade::unlock_failed` itself is killed by `unlock_failed_reaches_the_real_stderr`
  (a child process reads the line from real stderr) and its wording by
  `unlock_failed_keeps_the_established_wording`;
- the helper's propagation of an unlock error is pinned by `scrub_reports_unlock_failure`;
- the syscall wrapper's unmapped-range error is pinned by `spelsafe-secret-sys/tests/vmlck.rs`.

Only the one-line call in each `Drop` is untested. Making it testable would mean an
injectable syscall seam in `Drop` for a branch the kernel never takes. The gate records
both mutants with a `survive` marker, so if a future change makes them observable (and they
die) the gate fails until the entry is removed.

## Fixes made while chasing survivors

**The `Clone` assertion.** `tests/vmlck.rs` asserted `after_clone >= before_clone` after
cloning, which is true for a `Clone` that locks nothing. The hand-picked mutant that makes
`clone` skip `mlock` ran green against the earlier tests (confirmed: 22 + 4 + 1 tests passed).
It now requires `VmLck` to rise by at least the pages the buffer fully contains
(`support::assert_rose`), and the other `>=` lock checks and `<=` release checks in the
file got the same treatment (`> rise` for lock, `== before` for release).

**The ordering test could not fail.** `secret_bytes_zeroize_before_munlock_ordering`
checked that a snapshot taken *before* the drop was non-zero. Zeroize-then-munlock is not
observable from outside `Drop` (the outer `ZeroizeOnDrop` zeroes the allocation either
way), so the test could not detect a swapped order. Both `Drop` impls now call one
routine, `scrub_then_unlock`, which hands the unlock step a view of the buffer at its
original length; the unit test passes an unlock closure that records whether every byte is
already zero. The two ordering mutants above die there and nowhere else.

**Dead contract code.** The `len > 0` guards in the old `Drop` bodies duplicated the
`len == 0` early return in `spelsafe-secret-sys` and are removed; the emptiness guard that
`SecretBytes::new` / `SecretString::new` carried now lives once, in
`degrade::lock_or_degrade`, where it is needed for the `Unsupported` arm (an empty region
must not trigger the one-time unsupported-platform warning) and is killed by
`unsupported_arm_skips_empty_region`. The sys guard is the real
contract and is not dead: `Vec::new().as_ptr()` is the dangling address `0x1`, and the
kernel rounds an unaligned start down to a page and a zero length up to one page, so
without the guard `mlock(0x1, 0)` fails with `ENOMEM` and an empty secret would log a
spurious WARN. `empty_range_is_a_no_op_even_at_an_unmapped_address` and the empty
secrets in `degradation.rs` pin that.

## VmLck tests on the measurement host: not skipped

`ulimit -l` is 8192 KiB and the process is unprivileged (uid 1000, no `CAP_IPC_LOCK`),
so every `VmLck` test, the `RLIMIT_MEMLOCK` test and the zero-limit degradation child
run for real. They were run with `SPELSAFE_REQUIRE_MLOCK=1`, which turns a skip into a
failure. The earlier tests had a silent path the other way: `if mlock(..).is_err() { return; }`
passed without asserting anything when the limit was too small. Without
`SPELSAFE_REQUIRE_MLOCK` the new tests still skip in such an environment, but print
`SKIP <test>: <reason>` to stderr (visible with `--nocapture`). Tests that need the limit
to bite (`rlimit.rs`, `degradation.rs`) also skip, with the same message, for a process
holding `CAP_IPC_LOCK` (for example root), because that capability bypasses the limit.

## Not covered

- Windows `VirtualLock` is not implemented (see `mem.rs`); the feature-off no-op path is
  tested only on this Linux host. The `noop.rs` tests compile for any target without
  `mlock`, but have not been run elsewhere.
- Mutants in `spelsafe-random`, `spelsafe-error` and the `spelsafe` facade are out of scope.
- The `argon2` feature is covered through `--all-features` only.
