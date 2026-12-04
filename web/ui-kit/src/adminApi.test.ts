// Problem documents of the Admin API become ApiError with their
// field-level errors intact (IF-1 Problem.errors[] items carry `pointer`
// and `detail`; FR-ADM-01, #142).
import { test } from "node:test";
import assert from "node:assert/strict";
import { problemErrors, problemToError } from "./adminApi.ts";

test("FR-ADM-01: Problem.errors[] keeps pointer and detail", () => {
  const e = problemToError(422, {
    type: "urn:zeroray:problem:validation-failed",
    title: "Validation failed",
    status: 422,
    code: "validation_failed",
    request_id: "req-1",
    errors: [{ pointer: "/duration_seconds", detail: "must be a multiple of 60 from 900 to 3600" }],
  });
  assert.equal(e.status, 422);
  assert.equal(e.code, "validation_failed");
  assert.equal(e.requestId, "req-1");
  assert.deepEqual(e.errors, [{ pointer: "/duration_seconds", detail: "must be a multiple of 60 from 900 to 3600" }]);
});

test("FR-ADM-01: malformed errors members are dropped, not thrown", () => {
  assert.equal(problemErrors(undefined), undefined);
  assert.equal(problemErrors("x"), undefined);
  assert.deepEqual(problemErrors([null, 3, "x", {}, { pointer: 1, detail: "only detail" }]), [{ detail: "only detail" }]);
  assert.deepEqual(problemToError(500, "not json").errors, []);
});
