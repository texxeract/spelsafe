# SPDX-License-Identifier: Apache-2.0
"""Python↔Rust parity tests for the spelsafe PyO3 bindings.

The oracle is the Rust public-API suite (``spelsafe/tests/public_api.rs``) plus the
documented core semantics: for identical inputs the Python surface must produce
the SAME ``WireError.code``, the SAME rendered string, and the SAME resolved
path components as Rust. The attack vectors are enumerated explicitly
(missing placeholder, unknown-code round-trip, non-ASCII, path traversal).
"""

import pytest

import spelsafe


# ── Errors ───────────────────────────────────────────────────────────


def test_stable_code_constants_match_rust():
    # These strings are the stable machine codes Rust's Error::code() returns.
    assert spelsafe.IO == "IO"
    assert spelsafe.NOT_FOUND == "NOT_FOUND"
    assert spelsafe.INVALID_INPUT == "INVALID_INPUT"
    assert spelsafe.PERMISSION == "PERMISSION"
    assert spelsafe.CONFIG == "CONFIG"
    assert spelsafe.SERIALIZATION == "SERIALIZATION"
    assert spelsafe.NETWORK == "NETWORK"
    assert set(spelsafe.CODES) == {
        "IO",
        "NOT_FOUND",
        "INVALID_INPUT",
        "PERMISSION",
        "CONFIG",
        "SERIALIZATION",
        "NETWORK",
    }


def test_wire_error_fields_and_defaults():
    w = spelsafe.WireError("NOT_FOUND", "not found: wallet", False)
    assert w.code == "NOT_FOUND"
    assert w.message == "not found: wallet"
    assert w.recoverable is False
    # recoverable defaults to False (mirrors the Rust envelope construction).
    assert spelsafe.WireError("X", "y").recoverable is False


def test_wire_error_equality_is_by_value():
    a = spelsafe.WireError("NETWORK", "dns", True)
    b = spelsafe.WireError("NETWORK", "dns", True)
    c = spelsafe.WireError("NETWORK", "dns", False)
    assert a == b
    assert a != c


def test_wire_error_json_envelope_matches_rust_shape():
    # Rust emits {"code":..,"message":..,"recoverable":..}. INVALID_INPUT is the
    # code Rust assigns Error::InvalidInput (see public_api.rs).
    w = spelsafe.WireError("INVALID_INPUT", "invalid input: bad phone", False)
    js = w.to_json()
    assert '"code":"INVALID_INPUT"' in js
    assert '"recoverable":false' in js
    # round-trip is lossless and matched by code, never by message.
    back = spelsafe.WireError.from_json(js)
    assert back == w
    assert back.code == spelsafe.INVALID_INPUT


def test_wire_error_from_json_rejects_garbage_with_typed_error():
    with pytest.raises(spelsafe.SpelsafeError) as excinfo:
        spelsafe.WireError.from_json("{not json")
    assert excinfo.value.code == spelsafe.SERIALIZATION


def test_unknown_error_code_round_trips_unchanged():
    # Attack vector: an unknown/foreign code (e.g. from an External error or a
    # future service) must pass through untouched — the envelope never rejects
    # or rewrites a code it does not recognize.
    w = spelsafe.WireError("TOTALLY_MADE_UP_CODE", "from some service", True)
    back = spelsafe.WireError.from_json(w.to_json())
    assert back.code == "TOTALLY_MADE_UP_CODE"
    assert back.recoverable is True


def test_spelsafe_error_carries_typed_envelope():
    err = spelsafe.SpelsafeError("PERMISSION", "permission denied: vault", False)
    assert err.code == "PERMISSION"
    assert err.message == "permission denied: vault"
    assert err.recoverable is False
    # `.wire` exposes the same data as a WireError value.
    assert err.wire == spelsafe.WireError("PERMISSION", "permission denied: vault", False)
    assert isinstance(err, Exception)


# ── Strings ──────────────────────────────────────────────────────────


def test_render_substitutes_named_placeholders():
    assert spelsafe.render("Alarm set for {time}", {"time": "7:00 AM"}) == "Alarm set for 7:00 AM"


def test_render_missing_arg_stays_loud():
    # Attack vector: a missing placeholder must remain visible, never silently
    # dropped to an empty string.
    assert spelsafe.render("Hi {name}", {}) == "Hi {name}"
    assert spelsafe.render("Hi {name}") == "Hi {name}"


def test_render_tolerates_whitespace_in_placeholder():
    assert spelsafe.render("v{ ver }", {"ver": "1"}) == "v1"


def test_render_literal_braces():
    assert spelsafe.render("{{x}} {y}", {"y": "z"}) == "{x} z"


def test_render_unbalanced_brace_is_preserved():
    assert spelsafe.render("a{b", {}) == "a{b"


def test_render_non_ascii_round_trips():
    # Attack vector: non-ASCII in both template and args must render byte-exactly.
    assert spelsafe.render("café {drink}", {"drink": "☕"}) == "café ☕"
    assert spelsafe.render("{greet}, {who}", {"greet": "こんにちは", "who": "世界"}) == "こんにちは, 世界"


def test_catalog_is_the_i18n_seam():
    cat = spelsafe.Catalog({"greeting": "Hello, {who}!", "bye": "Goodbye"})
    assert cat.get("greeting", {"who": "world"}) == "Hello, world!"
    assert cat.get("bye") == "Goodbye"
    # missing key yields the visible marker (identical to Rust).
    assert cat.get("missing") == "[missing:missing]"
    assert "greeting" in cat
    assert len(cat) == 2
    assert cat.template("greeting") == "Hello, {who}!"
    assert cat.template("nope") is None


def test_catalog_set_mutates():
    cat = spelsafe.Catalog()
    cat.set("k", "v={v}")
    assert cat.get("k", {"v": "1"}) == "v=1"


# ── Paths ────────────────────────────────────────────────────────────


def test_app_paths_are_app_scoped():
    p = spelsafe.AppPaths("spelsafe-demo")
    assert p.app_name == "spelsafe-demo"
    for d in (
        p.config_dir(),
        p.data_dir(),
        p.cache_dir(),
        p.state_dir(),
        p.runtime_dir(),
    ):
        assert d.endswith("spelsafe-demo"), f"{d!r} should be scoped to the app"
    assert p.log_dir().endswith("logs")


def test_app_paths_ensure_creates_directory(tmp_path):
    target = str(tmp_path / "nested" / "deep")
    made = spelsafe.AppPaths.ensure(target)
    assert made == target
    import os

    assert os.path.isdir(made)
    # idempotent
    assert spelsafe.AppPaths.ensure(target) == target


def test_app_name_path_traversal_behaves_identically_to_rust():
    # Attack vector: a traversal-looking app name is refused as INVALID_INPUT
    # on every accessor, in Python and in Rust.
    p = spelsafe.AppPaths("../../etc")
    assert p.app_name == "../../etc"
    with pytest.raises(spelsafe.SpelsafeError) as excinfo:
        p.config_dir()
    assert excinfo.value.code == spelsafe.INVALID_INPUT


# ── Logging ──────────────────────────────────────────────────────────


def test_logging_init_is_typed_and_single_shot():
    # A bad filter is rejected as INVALID_INPUT *before* any global install,
    # exactly like Rust's log::init_with.
    with pytest.raises(spelsafe.SpelsafeError) as bad:
        spelsafe.init_with("foo=notalevel", False)
    assert bad.value.code == spelsafe.INVALID_INPUT

    # The first process-wide init succeeds; subsequent ones are refused with
    # CONFIG rather than panicking (mirrors the Rust suite).
    spelsafe.init()
    with pytest.raises(spelsafe.SpelsafeError) as again:
        spelsafe.init()
    assert again.value.code == spelsafe.CONFIG
    with pytest.raises(spelsafe.SpelsafeError) as again_json:
        spelsafe.init_with("info,myapp=debug", True)
    assert again_json.value.code == spelsafe.CONFIG


def test_module_version_is_exposed():
    assert spelsafe.__version__ == "0.1.0"
