// SPDX-License-Identifier: Apache-2.0
//! JS/TS↔Rust parity tests for the spelsafe wasm-bindgen bindings.
//
// Same oracle as the Rust (`spelsafe/tests/public_api.rs`) and Python
// (`spelsafe-py/tests/test_parity.py`) suites: for identical inputs the TS/JS
// surface must produce the SAME WireError.code, the SAME JSON envelope, and the
// SAME rendered string. The attack vectors are enumerated explicitly.
//
// Run: node --test spelsafe-wasm/tests/*.test.cjs

const test = require("node:test");
const assert = require("node:assert/strict");

const spelsafe = require("../pkg/spelsafe_wasm.js");

// ── Errors ───────────────────────────────────────────────────────────

test("stable code constants are derived from Rust and match", () => {
  const c = spelsafe.codes();
  assert.equal(c.IO, "IO");
  assert.equal(c.NOT_FOUND, "NOT_FOUND");
  assert.equal(c.INVALID_INPUT, "INVALID_INPUT");
  assert.equal(c.PERMISSION, "PERMISSION");
  assert.equal(c.CONFIG, "CONFIG");
  assert.equal(c.SERIALIZATION, "SERIALIZATION");
  assert.equal(c.NETWORK, "NETWORK");
});

test("WireError exposes typed fields", () => {
  const w = new spelsafe.WireError("NOT_FOUND", "not found: wallet", false);
  assert.equal(w.code, "NOT_FOUND");
  assert.equal(w.message, "not found: wallet");
  assert.equal(w.recoverable, false);
});

test("WireError.toJson is the identical envelope Rust and Python emit", () => {
  const w = new spelsafe.WireError("INVALID_INPUT", "invalid input: bad phone", false);
  assert.equal(
    w.toJson(),
    '{"code":"INVALID_INPUT","message":"invalid input: bad phone","recoverable":false}',
  );
  // round-trip is lossless and matched by code, never by message.
  const back = spelsafe.WireError.fromJson(w.toJson());
  assert.equal(back.code, spelsafe.codes().INVALID_INPUT);
  assert.equal(back.message, w.message);
  assert.equal(back.recoverable, w.recoverable);
});

test("WireError.toObject is a plain {code,message,recoverable} object", () => {
  const w = new spelsafe.WireError("NETWORK", "dns", true);
  assert.deepEqual(w.toObject(), {
    code: "NETWORK",
    message: "dns",
    recoverable: true,
  });
});

test("unknown error code round-trips unchanged (attack vector)", () => {
  // A foreign/unknown code must pass through untouched — never rejected or
  // rewritten.
  const w = new spelsafe.WireError("TOTALLY_MADE_UP_CODE", "from some service", true);
  const back = spelsafe.WireError.fromJson(w.toJson());
  assert.equal(back.code, "TOTALLY_MADE_UP_CODE");
  assert.equal(back.recoverable, true);
});

test("WireError.fromJson throws on garbage", () => {
  assert.throws(() => spelsafe.WireError.fromJson("{not json"), /SERIALIZATION/);
});

// ── Strings ──────────────────────────────────────────────────────────

test("render substitutes named placeholders", () => {
  assert.equal(spelsafe.render("Alarm set for {time}", { time: "7:00 AM" }), "Alarm set for 7:00 AM");
});

test("render missing arg stays loud (attack vector)", () => {
  assert.equal(spelsafe.render("Hi {name}", {}), "Hi {name}");
  assert.equal(spelsafe.render("Hi {name}", undefined), "Hi {name}");
  assert.equal(spelsafe.render("Hi {name}", null), "Hi {name}");
});

test("render tolerates whitespace in placeholder", () => {
  assert.equal(spelsafe.render("v{ ver }", { ver: "1" }), "v1");
});

test("render literal braces", () => {
  assert.equal(spelsafe.render("{{x}} {y}", { y: "z" }), "{x} z");
});

test("render unbalanced brace is preserved", () => {
  assert.equal(spelsafe.render("a{b", {}), "a{b");
});

test("render non-ASCII round-trips byte-exactly (attack vector)", () => {
  assert.equal(spelsafe.render("café {drink}", { drink: "☕" }), "café ☕");
  assert.equal(
    spelsafe.render("{greet}, {who}", { greet: "こんにちは", who: "世界" }),
    "こんにちは, 世界",
  );
});

test("render throws INVALID_INPUT on a non-object args", () => {
  assert.throws(() => spelsafe.render("x {y}", 42), /INVALID_INPUT/);
});

test("Catalog is the i18n seam", () => {
  const cat = new spelsafe.Catalog({ greeting: "Hello, {who}!", bye: "Goodbye" });
  assert.equal(cat.get("greeting", { who: "world" }), "Hello, world!");
  assert.equal(cat.get("bye", {}), "Goodbye");
  // missing key yields the visible marker (identical to Rust).
  assert.equal(cat.get("missing", {}), "[missing:missing]");
  assert.equal(cat.has("greeting"), true);
  assert.equal(cat.size, 2);
  assert.equal(cat.template("greeting"), "Hello, {who}!");
  assert.equal(cat.template("nope"), undefined);
});

test("Catalog.set mutates", () => {
  const cat = new spelsafe.Catalog({});
  cat.set("k", "v={v}");
  assert.equal(cat.get("k", { v: "1" }), "v=1");
});
