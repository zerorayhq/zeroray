// Field errors of a 400/422 problem reach the form with their text
// (FR-ADM-01, IF-1 Problem.errors[] items carry `pointer` and `detail`, #142).
import { test } from "node:test";
import assert from "node:assert/strict";
import { problemFieldText, serverErrors } from "./serverErrors.ts";

const fields = [{ path: "name" }, { path: "policy.access_approver_idp_id" }, { path: "target" }];

test("FR-ADM-01: a field error keeps the detail text of the problem item", () => {
  const r = serverErrors(fields, [
    { pointer: "/name", detail: "is already used by another application" },
    { pointer: "/policy/access_approver_idp_id", detail: "names no identity provider" },
  ]);
  assert.deepEqual(r.byField, {
    name: { kind: "server", message: "is already used by another application" },
    "policy.access_approver_idp_id": { kind: "server", message: "names no identity provider" },
  });
  assert.deepEqual(r.other, []);
});

test("FR-ADM-01: a pointer below a field maps to that field", () => {
  const r = serverErrors(fields, [{ pointer: "/target/port", detail: "must be between 1 and 65535" }]);
  assert.deepEqual(r.byField, { target: { kind: "server", message: "must be between 1 and 65535" } });
});

test("FR-ADM-01: errors for no form field are listed with pointer and detail", () => {
  const r = serverErrors(fields, [
    { pointer: "/unknown", detail: "is not allowed" },
    { pointer: "", detail: "the body is invalid" },
    { pointer: "/a~1b", detail: "escaped" },
  ]);
  assert.deepEqual(r.byField, {});
  assert.deepEqual(r.other, ["unknown: is not allowed", "the body is invalid", "a/b: escaped"]);
});

test("FR-ADM-01: the code stands in for a missing detail", () => {
  assert.equal(problemFieldText({ pointer: "/name", code: "too_long" }), "name: too_long");
  assert.equal(problemFieldText({ pointer: "/name", detail: "too long" }), "name: too long");
});
