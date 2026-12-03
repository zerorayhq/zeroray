import assert from "node:assert/strict";
import { test } from "node:test";
import { displayableCode, displayableRequestId, errorMessage } from "./errors.ts";

test("known error codes map to specific messages, others to the generic one", () => {
  assert.equal(errorMessage("rate_limited"), "error.rateLimited");
  assert.equal(errorMessage("login_failed"), "error.loginFailed");
  assert.equal(errorMessage("login_expired"), "error.loginExpired");
  assert.equal(errorMessage("something_else"), "error.body");
  assert.equal(errorMessage(null), "error.body");
});

test("FR-IDN-05: a handoff ticket opened in another browser has its own message", () => {
  assert.equal(errorMessage("handoff_binding_mismatch"), "error.handoffBindingMismatch");
});

test("FR-IDN-04: a forced login without a new authentication has its own message", () => {
  assert.equal(errorMessage("reauthentication_failed"), "error.reauthenticationFailed");
});

test("FR-IDN-04: an invalid prompt at /.zeroray/login has its own message", () => {
  assert.equal(errorMessage("prompt_invalid"), "error.promptInvalid");
});

test("only well-formed codes and request IDs from the URL are shown", () => {
  assert.equal(displayableCode("ticket_expired"), "ticket_expired");
  assert.equal(displayableCode("<script>"), undefined);
  assert.equal(displayableRequestId("req-01JD8Q4K2M7N9P3R5T"), "req-01JD8Q4K2M7N9P3R5T");
  assert.equal(displayableRequestId("a b"), undefined);
  assert.equal(displayableRequestId("x".repeat(129)), undefined);
});
