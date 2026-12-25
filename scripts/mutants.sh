#!/usr/bin/env bash
# Mutation gate for spelsafe-secret and spelsafe-secret-sys.
#
# Two stages, both required:
#   cargo  cargo-mutants over every mutant it generates for the two crates.
#          Every survivor must be listed in crates/spelsafe-secret/mutants-justified.txt
#          with its reason in crates/spelsafe-secret/MUTANTS.md, and every listed entry
#          must still survive (a stale entry fails the gate, so the list cannot rot).
#   hand   Hand-picked mutants for the properties cargo-mutants cannot express
#          because it never deletes or reorders statements: that each construction
#          path locks, that zeroize runs BEFORE munlock, that the WARN path exists,
#          and that feature-off degradation holds. Each one is applied to a scratch
#          copy, one at a time, and must turn at least one test red.
#
# Usage:  scripts/mutants.sh [cargo|hand|all]      (default: all)
#
# Requirements: cargo-mutants (`cargo install cargo-mutants --locked`), perl, rsync,
# and a process that may lock >= 1 MiB (`ulimit -l`) WITHOUT CAP_IPC_LOCK: the
# rlimit and degradation tests need an unprivileged process to mean anything. The
# gate sets SPELSAFE_REQUIRE_MLOCK=1 so a test that cannot lock memory fails instead of
# printing SKIP, which makes a skipped-and-green run impossible.
#
# Build on a build host, not a laptop that OOMs: this compiles the crates once per
# mutant (about 65 builds for the cargo stage, 26 for the hand stage).
set -euo pipefail

STAGE=${1:-all}
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
JUSTIFIED=$ROOT/crates/spelsafe-secret/mutants-justified.txt
OUT=${MUTANTS_OUT:-$ROOT/target/mutants-gate}
PKGS=(-p spelsafe-secret -p spelsafe-secret-sys)
export SPELSAFE_REQUIRE_MLOCK=1

fail() { echo "MUTANTS_FAIL $*" >&2; exit 1; }

preflight() {
  command -v cargo-mutants >/dev/null || fail "cargo-mutants not installed (cargo install cargo-mutants --locked)"
  local limit
  limit=$(ulimit -l)
  echo "preflight: ulimit -l = $limit KiB, uid = $(id -u)"
  [ "$limit" = unlimited ] || [ "$limit" -ge 1024 ] || fail "ulimit -l $limit KiB is too small to run the VmLck tests"
}

# The unmutated tree must be green in all three build configurations.
controls() {
  echo "== control: all features"
  (cd "$ROOT" && cargo test "${PKGS[@]}" --all-features --locked --no-fail-fast) || fail "control (all features) is red"
  echo "== control: spelsafe-secret-sys, mlock feature off"
  (cd "$ROOT" && cargo test -p spelsafe-secret-sys --locked) || fail "control (sys, feature off) is red"
  echo "== control: spelsafe-secret, default features only (the shipped configuration)"
  (cd "$ROOT" && cargo test -p spelsafe-secret --locked --no-fail-fast) || fail "control (secret, default features) is red"
  echo "== control: spelsafe-secret, mlock feature off"
  (cd "$ROOT" && cargo test -p spelsafe-secret --no-default-features --locked) || fail "control (secret, feature off) is red"
}

stage_cargo() {
  echo "== cargo-mutants"
  rm -rf "$OUT/cargo"
  mkdir -p "$OUT"
  # cargo-mutants exits non-zero (2) when mutants survive; the allowlist compare below
  # is the verdict, so its status is read from the output files instead.
  (cd "$ROOT" && cargo mutants "${PKGS[@]}" --all-features \
      --test-package spelsafe-secret --test-package spelsafe-secret-sys \
      --baseline run --output "$OUT/cargo" -- --locked) || true
  local dir=$OUT/cargo/mutants.out
  [ -f "$dir/outcomes.json" ] || fail "cargo-mutants produced no outcomes.json"
  local missed=$dir/missed.txt timeout=$dir/timeout.txt
  [ ! -s "$timeout" ] || { cat "$timeout"; fail "mutants timed out (a hang is not a kill)"; }
  # Normalise: drop line:col so an unrelated edit above a mutant does not invalidate it.
  norm() { sed -E 's/^([^:]+):[0-9]+:[0-9]+: /\1: /' | sort -u; }
  touch "$JUSTIFIED"
  local got want
  got=$(norm <"$missed")
  want=$(grep -vE '^\s*(#|$)' "$JUSTIFIED" | sort -u || true)
  local unexpected stale
  unexpected=$(comm -23 <(echo "$got") <(echo "$want") | grep -v '^$' || true)
  stale=$(comm -13 <(echo "$got") <(echo "$want") | grep -v '^$' || true)
  [ -z "$unexpected" ] || { echo "$unexpected"; fail "surviving mutants with no justification"; }
  [ -z "$stale" ] || { echo "$stale"; fail "justified mutants that no longer survive (remove them)"; }
  python3 - "$dir/outcomes.json" <<'PY'
import json, sys
o = json.load(open(sys.argv[1]))
print({k: o[k] for k in ("total_mutants", "caught", "missed", "timeout", "unviable", "success") if k in o})
PY
}

# id | file | perl -0 substitution | configuration [| survive]
# A trailing `survive` records a JUSTIFIED survivor (see MUTANTS.md): the gate then
# requires that it still survives, so a justification cannot go stale.
HAND_MUTANTS=(
  "bytes_new_does_not_lock|crates/spelsafe-secret/src/secret.rs|s/crate::degrade::lock_region\\(\"SecretBytes\", s\\.expose_secret\\(\\)\\);/let _ = ();/|ALL"
  "string_new_does_not_lock|crates/spelsafe-secret/src/secret.rs|s/crate::degrade::lock_region\\(\"SecretString\", s\\.expose_secret\\(\\)\\.as_bytes\\(\\)\\);/let _ = ();/|ALL"
  "bytes_clone_does_not_lock|crates/spelsafe-secret/src/secret.rs|s/Self::new\\(self\\.expose_secret\\(\\)\\.to_vec\\(\\)\\)/Self(Secret::new(self.expose_secret().to_vec()))/|ALL"
  "string_clone_does_not_lock|crates/spelsafe-secret/src/secret.rs|s/Self::new\\(self\\.expose_secret\\(\\)\\.to_owned\\(\\)\\)/Self(Secret::new(self.expose_secret().to_owned()))/|ALL"
  "scrub_skips_zeroize_before_unlock|crates/spelsafe-secret/src/secret.rs|s/    buf\\.as_mut_slice\\(\\)\\.zeroize\\(\\);\\n//|ALL"
  "scrub_unlocks_before_zeroize|crates/spelsafe-secret/src/secret.rs|s/(    buf\\.as_mut_slice\\(\\)\\.zeroize\\(\\);\\n)(    let unlocked = unlock\\(&buf\\);\\n)/\$2\$1/|ALL"
  "scrub_never_unlocks|crates/spelsafe-secret/src/secret.rs|s/let unlocked = unlock\\(&buf\\);/let unlocked = { let _ = unlock; Ok(()) };/|ALL"
  "scrub_unlocks_half_the_region|crates/spelsafe-secret/src/secret.rs|s/let unlocked = unlock\\(&buf\\);/let unlocked = unlock(&buf[..buf.len() \\/ 2]);/|ALL"
  "bytes_drop_swallows_unlock_error|crates/spelsafe-secret/src/secret.rs|s/crate::degrade::unlock_failed\\(\"SecretBytes\", &e\\);/let _ = \\&e;/|ALL|survive"
  "string_drop_swallows_unlock_error|crates/spelsafe-secret/src/secret.rs|s/crate::degrade::unlock_failed\\(\"SecretString\", &e\\);/let _ = \\&e;/|ALL|survive"
  "page_counts_ignored|crates/spelsafe-secret/src/pages.rs|s/if release\\(&mut self\\.pages, number\\)\\.last \\{/if { release(\\&mut self.pages, number); true } {/|ALL"
  "refused_lock_is_counted|crates/spelsafe-secret/src/pages.rs|s/        os\\(\\)\\?;\\n(        for number in pages_of.*?)        Ok\\(\\(\\)\\)\\n/\$1        os()\\n/s|ALL"
  "lock_failure_panics|crates/spelsafe-secret/src/degrade.rs|s/degrade\\(sink, &Degradation::LockFailed \\{ what, cause: &e \\}\\);/panic!(\"{e}\");/|ALL"
  "lock_failure_silenced|crates/spelsafe-secret/src/degrade.rs|s/degrade\\(sink, &Degradation::LockFailed \\{ what, cause: &e \\}\\);/let _ = (\\&e, what);/|ALL"
  "lock_failed_wording_changed|crates/spelsafe-secret/src/degrade.rs|s/mlock failed for \\{what\\}/mlock ok for {what}/|ALL"
  "unlock_failed_wording_changed|crates/spelsafe-secret/src/degrade.rs|s/munlock on \\{what\\} drop/munlock of {what} drop/|ALL"
  "unsupported_warns_for_empty_region|crates/spelsafe-secret/src/degrade.rs|s/    if region\\.is_empty\\(\\) \\{\\n        return;\\n    \\}\\n//|ALL"
  "unsupported_warns_on_every_call|crates/spelsafe-secret/src/degrade.rs|s/unsupported_once\\.call_once\\(/Once::new().call_once(/|ALL"
  "disabled_feature_warns|crates/spelsafe-secret/src/degrade.rs|s/LockSupport::Disabled => \\{\\}/LockSupport::Disabled => degrade(sink, \\&Degradation::Unsupported { os: \"x\" }),/|ALL"
  "lock_region_ignores_platform_support|crates/spelsafe-secret/src/degrade.rs|s/spelsafe_secret_sys::lock_support\\(\\),/spelsafe_secret_sys::LockSupport::Disabled,/|ALL"
  "lock_support_misreports_supported|crates/spelsafe-secret-sys/src/lib.rs|s/(cfg!\\(all\\(unix, feature = \"mlock\"\\)\\) \\{\\n\\s+)LockSupport::Supported/\$1LockSupport::Disabled/|ALL"
  "feature_propagation_dropped|crates/spelsafe-secret/Cargo.toml|s/mlock = \\[\"spelsafe-secret-sys\\/mlock\"\\]/mlock = []/|SECRET_DEFAULT"
  "sys_empty_range_guard_removed|crates/spelsafe-secret-sys/src/lib.rs|s/    if len == 0 \\{\\n        return Ok\\(\\(\\)\\);\\n    \\}\\n(    \\/\\/ SAFETY: .mlock\\(2\\).)/\$1/|ALL"
  "sys_mlock_ignores_kernel_error|crates/spelsafe-secret-sys/src/lib.rs|s/(let rc = unsafe \\{ libc::mlock\\(ptr\\.cast\\(\\), len\\) \\};\\n    )if rc == 0/\$1if true/|ALL"
  "noop_mlock_errors_when_feature_off|crates/spelsafe-secret-sys/src/lib.rs|s/pub const fn mlock_raw\\(_ptr: \\*const u8, _len: usize\\) -> io::Result<\\(\\)> \\{\\n    Ok\\(\\(\\)\\)/pub fn mlock_raw(_ptr: *const u8, _len: usize) -> io::Result<()> {\\n    Err(io::Error::from(io::ErrorKind::Unsupported))/|SYS_OFF"
  "noop_munlock_errors_when_feature_off|crates/spelsafe-secret-sys/src/lib.rs|s/pub const fn munlock_raw\\(_ptr: \\*const u8, _len: usize\\) -> io::Result<\\(\\)> \\{\\n    Ok\\(\\(\\)\\)/pub fn munlock_raw(_ptr: *const u8, _len: usize) -> io::Result<()> {\\n    Err(io::Error::from(io::ErrorKind::Unsupported))/|SYS_OFF"
)

run_tests() { # configuration
  case $1 in
    ALL) cargo test "${PKGS[@]}" --all-features --locked --no-fail-fast ;;
    SYS_OFF) cargo test -p spelsafe-secret-sys --locked --no-fail-fast ;;
    # Default features of spelsafe-secret alone: `--all-features` would enable
    # spelsafe-secret-sys/mlock directly and mask a broken feature forward.
    SECRET_DEFAULT) cargo test -p spelsafe-secret --locked --no-fail-fast ;;
    *) fail "unknown configuration $1" ;;
  esac
}

stage_hand() {
  echo "== hand-picked mutants"
  local scratch=$OUT/hand
  # A fresh target dir too: cargo trusts mtimes, and artifacts left over from a previous
  # mutant run can be newer than a re-synced (older) source file and be reused as-is.
  rm -rf "$scratch" "$OUT/hand-target"
  mkdir -p "$scratch"
  rsync -a --exclude /target --exclude /.jj --exclude /.git --exclude /mutants.out "$ROOT/" "$scratch/"
  export CARGO_TARGET_DIR=$OUT/hand-target
  local rc=0 killed=0 survived=0 justified=0 errors=0
  for spec in "${HAND_MUTANTS[@]}"; do
    IFS='|' read -r id file expr config expect <<<"$spec"
    local target=$scratch/$file original=$ROOT/$file
    cp "$original" "$target"
    touch "$target"
    LC_ALL=C perl -0pi -e "$expr" "$target"
    if cmp -s "$original" "$target"; then
      echo "MUT_ERR $id: substitution did not apply"; errors=$((errors + 1)); rc=1; continue
    fi
    local log=$OUT/hand-$id.log status=0
    (cd "$scratch" && run_tests "$config") >"$log" 2>&1 || status=$?
    cp "$original" "$target"
    # Cargo decides freshness from mtimes: a restored file keeps the original's old
    # mtime when rsync preserved it, and cargo would then reuse the MUTATED artifact.
    touch "$target"
    local crate=${file#crates/}
    crate=${crate%%/*}
    if ! grep -q "Compiling $crate " "$log"; then
      echo "MUT_ERR $id: $crate was not rebuilt, so the result is meaningless -- see $log"
      errors=$((errors + 1)); rc=1; continue
    fi
    if [ "$status" -eq 0 ] && [ "${expect:-}" = survive ]; then
      echo "MUT_JUSTIFIED $id"; justified=$((justified + 1))
    elif [ "${expect:-}" = survive ]; then
      echo "MUT_STALE $id: now killed, drop its justification"; errors=$((errors + 1)); rc=1
    elif [ "$status" -eq 0 ]; then
      echo "MUT_SURVIVED $id"; survived=$((survived + 1)); rc=1
    elif grep -qE '^test result: FAILED|^test .* \.\.\. FAILED|panicked at' "$log"; then
      echo "MUT_KILLED $id"; killed=$((killed + 1))
    else
      echo "MUT_ERR $id: red without a failing test (compile error?) -- see $log"; errors=$((errors + 1)); rc=1
    fi
  done
  echo "hand-picked: total=${#HAND_MUTANTS[@]} killed=$killed survived=$survived justified=$justified errors=$errors"
  [ "$rc" -eq 0 ] || fail "hand-picked stage"
}

preflight
case $STAGE in
  cargo) controls; stage_cargo ;;
  hand) controls; stage_hand ;;
  all) controls; stage_cargo; stage_hand ;;
  *) fail "usage: $0 [cargo|hand|all]" ;;
esac
echo MUTANTS_OK
