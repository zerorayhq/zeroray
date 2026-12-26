import { test } from "node:test";
import assert from "node:assert/strict";
import { encode, endReason, parseMessage, ProtocolError, reconnectable } from "./protocol.ts";

// IF-7 section 2: lengths count code points, as the Go codec does
// (internal/dataplane/remote/guac), also outside the BMP (FR-ACC-03).
test("encode counts code points FR-ACC-03", () => {
  assert.equal(encode("name", "Grüße 🌍", ""), "4.name,7.Grüße 🌍,0.;");
  assert.equal(encode("size", 1280, 720, 96), "4.size,4.1280,3.720,2.96;");
});

test("parseMessage reads several instructions FR-ACC-03", () => {
  const ins = parseMessage("4.name,7.Grüße 🌍;0.,4.ping,3.123;4.sync,1.5;");
  assert.deepEqual(ins, [
    { opcode: "name", args: ["Grüße 🌍"] },
    { opcode: "", args: ["ping", "123"] },
    { opcode: "sync", args: ["5"] },
  ]);
});

test("parseMessage rejects malformed input FR-ACC-03", () => {
  for (const bad of ["4.size", "x.size;", "9.size;", "4.size:1.1;", "4.sync,1.1;4.s"]) {
    assert.throws(() => parseMessage(bad), ProtocolError, bad);
  }
});

// IF-7 section 5: close codes map to reasons the portal translates.
test("close codes map to end reasons FR-ACC-03", () => {
  assert.equal(endReason(4403), "revoked");
  assert.equal(endReason(4412), "recording_failed");
  assert.equal(endReason(4408), "idle_timeout");
  assert.equal(endReason(1006), "connection_lost");
  assert.equal(reconnectable(endReason(4502)), true);
  assert.equal(reconnectable(endReason(4403)), false);
  // #376: a per-user rate limit after the upgrade can be retried.
  assert.equal(endReason(4429), "rate_limited");
  assert.equal(reconnectable(endReason(4429)), true);
});
