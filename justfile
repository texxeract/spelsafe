# Developer workflow for spelsafe. `just` lists the recipes.
set dotenv-load := true

version := `grep -m1 '^version' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/'`

# List recipes.
default:
    @just --list

# The full gate: formatting, strict lints, and every test.
ci:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    cargo test --workspace --all-features --locked

# Mutation gate for spelsafe-secret + spelsafe-secret-sys (swap-protection tests must be able to fail).
# Stage is cargo | hand | all. Needs cargo-mutants and an unprivileged process with
# `ulimit -l` >= 1024; survivors must be justified in crates/spelsafe-secret/MUTANTS.md.
mutants stage="all":
    bash scripts/mutants.sh {{stage}}

# Mutation gate for spelsafe-redact: the value and path modules whole, and the functions of
# lib.rs that decide what is redacted and what is reported. A surviving mutant fails it
# unless crates/spelsafe-redact/mutants-justified.txt lists it, and a listed one that no longer
# survives fails it too. One that times out does not: in the scanners it is a cursor that no
# longer advances, and the suite hangs on it. Outcomes land in target/ci/mutants.out.
mutants-redact:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p target/ci
    out=target/ci/mutants.out
    survived=target/ci/survived.txt
    : > "$survived"
    run() {
        # 0: all caught, 2: some survived, 3: some timed out. Anything else is not a verdict.
        local status=0
        cargo mutants -p spelsafe-redact --all-features --baseline run --output target/ci "$@" \
            -- --locked || status=$?
        case $status in 0 | 2 | 3) ;; *) exit "$status" ;; esac
        [ -s $out/caught.txt ] || { echo "no mutant was caught: nothing ran"; exit 1; }
        if [ -f $out/missed.txt ]; then
            sed -E 's/:[0-9]+:[0-9]+:/:/' $out/missed.txt >> "$survived"
        fi
    }
    run --file crates/spelsafe-redact/src/value.rs --file crates/spelsafe-redact/src/paths.rs
    run --file crates/spelsafe-redact/src/lib.rs \
        -F 'removed_span|Fingerprint|hex_value|hex_lower|\bapply\b|rewrite' \
        -F 'redact_secrets_into|run_table|fold_after_scrub|with_hits' \
        -F 'scrub_|_value|is_|redact_json'
    # An entry `timing: <mutant>` may be found or not; every other entry must be found, and
    # nothing unlisted may survive.
    export LC_ALL=C
    entries=$(grep -vE '^[[:space:]]*(#|$)' crates/spelsafe-redact/mutants-justified.txt || true)
    must=$(grep -v '^timing: ' <<< "$entries" | sort -u || true)
    may=$(sed -n 's/^timing: //p' <<< "$entries" | sort -u)
    found=$(sort -u "$survived")
    gone=$(comm -23 <(echo "$must") <(echo "$found"))
    unlisted=$(comm -13 <(printf '%s\n' "$must" "$may" | sort -u) <(echo "$found"))
    if [ -n "$gone$unlisted" ]; then
        echo "survivors differ from crates/spelsafe-redact/mutants-justified.txt:"
        [ -z "$gone" ] || sed 's/^/listed, no longer survives: /' <<< "$gone"
        [ -z "$unlisted" ] || sed 's/^/survives, not listed: /' <<< "$unlisted"
        exit 1
    fi

# Atomic, repeatable release: clean-tree check, bump manifest, GPG-commit,
# sign-tag, push. A release can never be half-done.
release new_version:
    #!/usr/bin/env bash
    set -euo pipefail
    git diff --quiet && git diff --cached --quiet || { echo "dirty tree — commit/stash first"; exit 1; }
    sed -i -E 's/^(version = ")[^"]+(")/\1{{new_version}}\2/' Cargo.toml
    # The bump changes the `spelsafe` entry in each lockfile (the workspace and the two
    # standalone binding crates). Refresh them, workspace members only, so the
    # --locked gate below sees a consistent tree; no registry pin moves.
    cargo update --workspace
    cargo update --workspace --manifest-path spelsafe-py/Cargo.toml
    cargo update --workspace --manifest-path spelsafe-wasm/Cargo.toml
    just ci
    git commit -S -am "release: v{{new_version}}"
    git tag -s "v{{new_version}}" -m "v{{new_version}}"
    git push && git push --tags
    echo "released v{{new_version}}"
