# SPDX-License-Identifier: Apache-2.0
"""Python leg of spelsafe's redaction surface: the same Rust table pass, with keyed hits.

Fake credentials are joined at runtime so no realistic token appears
contiguously in the source (secret scanners would flag it).
"""

import hashlib
import hmac

import pytest

import spelsafe

TOKEN = "".join(["abcdefghij", "klmnop1234"])
REDACTED = "[REDACTED_SECRET]"
KEY = bytes([0x5A] * 32)
KEY_HEX = KEY.hex()
FP = spelsafe.Fingerprinter.from_hex(KEY_HEX)


def keyed(text: str) -> str:
    return hmac.new(KEY, text.encode("utf-8"), hashlib.sha256).hexdigest()


def unkeyed(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_redact_secrets_scrubs_bearer():
    out = spelsafe.redact_secrets(f"Authorization: Bearer {TOKEN}")
    assert out == f"Authorization: Bearer {REDACTED}"


def test_fingerprint_is_hmac_sha256_under_the_key():
    assert FP.fingerprint("x") == keyed("x")
    assert FP.fingerprint("x") != unkeyed("x")
    other = spelsafe.Fingerprinter.from_hex(bytes([0x5B] * 32).hex())
    assert other.fingerprint("x") != FP.fingerprint("x")


def test_with_hits_reports_rule_and_value_fingerprint():
    out, hits = spelsafe.redact_secrets_with_hits(f"DB_PASSWORD=\"{TOKEN}\"", FP)
    assert out == f"DB_PASSWORD=\"{REDACTED}\""
    assert [(h.rule, h.fingerprint) for h in hits] == [("secret_assignment", keyed(TOKEN))]


@pytest.mark.parametrize(
    "text",
    [
        f"Authorization: Bearer {TOKEN}",
        f"authorization: bearer\t{TOKEN}",
        f"api_key = \"{TOKEN}\"",
        f"--password {TOKEN}",
    ],
)
def test_one_secret_one_fingerprint_across_contexts(text):
    out, hits = spelsafe.redact_secrets_with_hits(text, FP)
    assert TOKEN not in out
    assert len(hits) == 1
    assert hits[0].fingerprint == keyed(TOKEN)


def test_pin_is_not_recoverable_without_the_key():
    pin = "4821"
    out, hits = spelsafe.redact_secrets_with_hits(f"login --password {pin}", FP)
    assert pin not in out
    assert len(hits) == 1
    candidates = [f"{n:04d}" for n in range(10_000)]
    assert [c for c in candidates if unkeyed(c) == hits[0].fingerprint] == []
    # Control: the keyed enumeration finds it, so the search could succeed.
    assert [c for c in candidates if keyed(c) == hits[0].fingerprint] == [pin]


def test_with_hits_text_equals_plain_text():
    for text in [
        f"api_key={TOKEN} then Bearer {TOKEN}",
        f"https://u:{TOKEN}@h.example/p?code={TOKEN}&x=1",
        "model=grok-3",
        "",
    ]:
        out, _ = spelsafe.redact_secrets_with_hits(text, FP)
        assert out == spelsafe.redact_secrets(text)


def test_hits_follow_table_order():
    _, hits = spelsafe.redact_secrets_with_hits(f"api_key={TOKEN} then Bearer {TOKEN}", FP)
    assert [h.rule for h in hits] == ["bearer_token", "secret_assignment"]


@pytest.mark.parametrize(
    "text",
    [
        "just a normal log line",
        "the bearer of bad news",
        f"api_key={REDACTED}",
        "https://api.example.com/v1/health?region=us-east-1",
    ],
)
def test_clean_text_has_no_hits(text):
    out, hits = spelsafe.redact_secrets_with_hits(text, FP)
    assert out == text
    assert hits == []


def test_hit_is_frozen_value():
    _, a = spelsafe.redact_secrets_with_hits(f"api_key={TOKEN}", FP)
    _, b = spelsafe.redact_secrets_with_hits(f"token: '{TOKEN}'", FP)
    assert a == b
    assert hash(a[0]) == hash(b[0])
    assert len({a[0], b[0]}) == 1
    assert TOKEN not in repr(a[0])
    assert repr(a[0]) == f"Hit(rule=\"secret_assignment\", fingerprint=\"{keyed(TOKEN)}\")"
    with pytest.raises(AttributeError):
        a[0].rule = "x"


def test_fingerprinter_needs_a_key():
    with pytest.raises(TypeError):
        spelsafe.Fingerprinter()
    with pytest.raises(TypeError):
        spelsafe.redact_secrets_with_hits("x")
    for bad in ["", "5a" * 31, "g" * 64]:
        with pytest.raises(spelsafe.SpelsafeError) as err:
            spelsafe.Fingerprinter.from_hex(bad)
        assert err.value.wire.code == spelsafe.INVALID_INPUT
        assert bad not in str(err.value) or bad == ""
    assert repr(FP) == "Fingerprinter(..)"


def test_from_environ_pops_the_key(monkeypatch):
    monkeypatch.setenv("SPELSAFE_TEST_FP_KEY", KEY_HEX + "\n")
    fp = spelsafe.Fingerprinter.from_environ("SPELSAFE_TEST_FP_KEY")
    assert fp.fingerprint("x") == keyed("x")
    import os

    assert "SPELSAFE_TEST_FP_KEY" not in os.environ
    with pytest.raises(spelsafe.SpelsafeError) as err:
        spelsafe.Fingerprinter.from_environ("SPELSAFE_TEST_FP_KEY")
    assert err.value.wire.code == spelsafe.NOT_FOUND


def test_redact_text_folds_any_spelling_of_a_windows_profile(monkeypatch):
    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.delenv("USER", raising=False)
    monkeypatch.setenv("USERPROFILE", "C:\\Users\\John Smith")
    monkeypatch.setenv("USERNAME", "John Smith")
    assert spelsafe.redact_text("c:/users/john smith/x") == "~/x"
    assert spelsafe.redact_text("/srv/John%20Smith/x") == "/srv/<user>/x"


def test_redact_text_folds_paths_from_process_env(monkeypatch):
    monkeypatch.setenv("HOME", "/home/alice")
    monkeypatch.setenv("USER", "alice")
    text = f"token={TOKEN} at /home/alice/x"
    assert spelsafe.redact_text(text) == f"token={REDACTED} at ~/x"
    out, hits = spelsafe.redact_text_with_hits(text, FP)
    assert out == f"token={REDACTED} at ~/x"
    assert [(h.rule, h.fingerprint) for h in hits] == [("secret_assignment", keyed(TOKEN))]
    out, hits = spelsafe.redact_text_with_hits("/home/alice/x", FP)
    assert out == "~/x"
    assert hits == []
