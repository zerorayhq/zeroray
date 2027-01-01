// The CA pin shown with an enrollment token (FR-CON-02, ADR-0094, issue #430).
import { test } from "node:test";
import assert from "node:assert/strict";
import { caFingerprints, caPin, rayPinVariable } from "./caPin.ts";

const cur = "3f0c9a1b5e7d2c4a6f8e0b1d3c5a7e9f2b4d6c8a0e1f3a5c7e9b1d3f5a7c9e0b";
const next = "a".repeat(64);

test("FR-CON-02: a ray token shows the ray setting with the fingerprints separated by commas", () => {
  assert.deepEqual(caPin({ kind: "ray", ca_fingerprints: [cur] }), { kind: "ray", line: `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=${cur}` });
  assert.deepEqual(caPin({ kind: "ray", ca_fingerprints: [cur, next] }), { kind: "ray", line: `${rayPinVariable}=${cur},${next}` });
});

test("FR-CON-02: a data plane token shows the first fingerprint as the join pin", () => {
  assert.deepEqual(caPin({ kind: "dataplane", ca_fingerprints: [cur, next] }), { kind: "dataplane", pin: cur });
});

test("FR-CON-02: a token without fingerprints (older control plane) shows nothing", () => {
  assert.equal(caPin({ kind: "ray" }), null);
  assert.equal(caPin({ kind: "ray", ca_fingerprints: null }), null);
  assert.equal(caPin({ kind: "ray", ca_fingerprints: [] }), null);
  assert.equal(caPin({ kind: "dataplane" }), null);
  assert.equal(caPin({ kind: "other", ca_fingerprints: [cur] }), null);
});

test("FR-CON-02: fingerprints are lower-cased, deduplicated, checked and capped at two", () => {
  assert.deepEqual(caFingerprints({ ca_fingerprints: [cur.toUpperCase(), cur, "not-hex", 7, next, "b".repeat(64)] }), [cur, next]);
  assert.deepEqual(caFingerprints({ ca_fingerprints: ["abc"] }), []);
});
