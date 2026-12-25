# ADR: `spelsafe-exit` — exit status as a returned value, not a called action

- **Status:** Accepted
- **Crate:** `spelsafe-exit` (a family primitive, alongside `spelsafe-stream` / `spelsafe-write`)

## Context

`std::process::exit` terminates immediately. It runs no destructor, no
explicit teardown, and flushes nothing. Every guarantee the type system was
about to enforce on the way out simply does not happen, and nothing reports
that it did not.

The defining case is a launcher that acquires a scoped resource (a mount, a lock
file, a scratch directory), runs a child, and propagates the child's status:

```rust
let workspace = Workspace::create("session")?;     // acquires the resource
let code = run_child(&workspace)?;                 // wait for the child
std::process::exit(code);                          // release() is never reached
```

`Workspace::release(self)` exists and is documented as undoing the acquisition
and cleaning up temporary state. It is never called on this path. There is no
`impl Drop`, so nothing calls it implicitly either, and the `process::exit` on
the last line means that even adding one could not fix it. The result is one
leaked resource per invocation, which nobody notices until the leftovers pile up.

**Cleanup here is discipline, not structure.** `release()` is a method a
caller has to remember, on a path whose last statement guarantees that
forgetting is unrecoverable.

The second, quieter cost is that the codes themselves are magic numbers.
`exit(1)` at every call site says only "something". There is no shared mapping
from an error to a code, so two binaries can disagree about what a given
failure means to a shell script reading `$?`.

## Forces

1. **Make right easy, wrong hard.** A teardown that must be remembered will
   eventually be skipped — by a tired human, by an automated agent, or by a
   refactor that moves the exit earlier. The correct path has to be the default
   path.
2. **No data loss.** An unflushed writer and an unreleased mount are both
   losses; `process::exit` produces them silently.
3. **A claim must not destroy its own evidence.** An exit code asserts what
   happened. Producing it by a mechanism that skips the code responsible for
   making it true inverts that.
4. **One mapping, not N.** Error-to-code classification already exists as
   `spelsafe_error::Error::code()`. A second classification that could disagree
   with it is worse than none.
5. **Testability.** A function that calls `process::exit` cannot be unit
   tested: the test harness dies with it.

## Options considered

### A. Lint `process::exit` to denied — INSUFFICIENT

Necessary but not sufficient, and premature on its own. A deny with no
supported replacement is an obstacle, not a fix: the legitimate need —
*propagate a child's exit code as my own* — still has to be expressible. A lint
is the enforcement step that follows this crate, not a substitute for it.

### B. Use `std::process::ExitCode` directly — INSUFFICIENT

Correct in shape: returning it from `main` unwinds normally, so teardown runs.
But it is opaque — constructible from a `u8` and never readable back — so it
cannot be asserted on in a test, cannot carry an error-to-code mapping, and
offers no vocabulary beyond `SUCCESS` / `FAILURE`. It is the right mechanism
with none of the meaning.

### C. Depend on `exitcode` / `sysexits` — INSUFFICIENT

Both provide the `sysexits.h` constants and nothing else. They are a table of
numbers; the failure documented above is not caused by a missing table. They
also bring no `spelsafe_error` integration, which is the part that makes the
mapping shared rather than per-binary.

### D. `spelsafe-exit` — exit as a value that is returned — **CHOSEN**

Invert the operation. The problem is not that the code is wrong; it is that
**exit is performed rather than reported**. Make the status a value returned up
through `main`, and teardown needs no gate at all, because the stack unwinds
normally on the way out.

Concretely:

- `Exit` implements `std::process::Termination`, so `fn main() -> Exit` works
  and every `Drop` and explicit teardown between the failure and the exit
  still runs.
- `Exit` is inspectable (`code()`), so exit behaviour is unit-testable — the
  thing `process::exit` structurally prevents.
- `code::*` names the conventional values (`sysexits.h` for 64–78, `128 + N`
  for signals) so a call site states a reason rather than a number.
- `From<&spelsafe_error::Error>` (feature `spelsafe-error`) reuses the existing
  `Error::code()` classification rather than inventing a parallel one.

The launcher case becomes `Ok(Exit::from_code(code))` — the child's status
propagates unchanged, and `release()` becomes reachable.

## Consequences

- **Dependency direction:** nothing in `spelsafe` may depend on `spelsafe-exit`. Exit
  is the outermost layer; a library that reaches for it is misusing it.
  `spelsafe-exit` depends on `spelsafe-error` only, and only behind a feature.
- **Not done, deliberately:**
  - Migrating existing `process::exit` call sites. This crate supplies the
    replacement; migrating is per-project work with its own review.
  - Denying `process::exit` by lint (option A), which should follow migration,
    not precede it.
  - Observing a *child's* exit status. `spelsafe-exit` is first-person, matching
    every other family member. `Exit` is the type a future observation API
    would return, so that door stays open; it is not opened here on a guess.
