// Access request and temporary grant logic of the admin UI (FR-ADM-05,
// FR-POL-08, FR-POL-10, priority L, ADR-0069).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  allows,
  approvalBody,
  approvalDurationProblem,
  decisionProblem,
  durationParts,
  durationSeconds,
  remainingSeconds,
  sortAccessRequests,
  sortTemporaryGrants,
} from "./model.ts";

test("FR-ADM-05: durations split into hours and minutes and back", () => {
  assert.deepEqual(durationParts(14400), { hours: 4, minutes: 0 });
  assert.deepEqual(durationParts(5400), { hours: 1, minutes: 30 });
  assert.deepEqual(durationParts(-5), { hours: 0, minutes: 0 });
  assert.equal(durationSeconds(2, 15), 8100);
  assert.equal(durationSeconds(null, 45), 2700);
  assert.equal(durationSeconds(1.5, 0), null);
  assert.equal(durationSeconds(-1, 0), null);
});

test("FR-ADM-05: an approver may only shorten a request, to at least 15 minutes", () => {
  assert.equal(approvalDurationProblem(14400, 14400), null);
  assert.equal(approvalDurationProblem(7200, 14400), null);
  assert.equal(approvalDurationProblem(900, 14400), null);
  assert.equal(approvalDurationProblem(840, 14400), "tooShort");
  assert.equal(approvalDurationProblem(14460, 14400), "tooLong");
  assert.equal(approvalDurationProblem(7230, 14400), "invalid");
  assert.equal(approvalDurationProblem(null, 14400), "invalid");
});

test("FR-ADM-05: the approval sends the duration only when shortened and a trimmed comment", () => {
  assert.deepEqual(approvalBody(14400, 14400, ""), {});
  assert.deepEqual(approvalBody(7200, 14400, "  Two hours are enough. "), { duration_seconds: 7200, comment: "Two hours are enough." });
  assert.deepEqual(approvalBody(14400, 14400, "ok"), { comment: "ok" });
});

test("FR-ADM-05: the queue lists pending requests first, oldest decision deadline first", () => {
  const rows = [
    { id: "a", status: "approved", decision_deadline: "2026-12-01T00:00:00Z" },
    { id: "b", status: "pending", decision_deadline: "2026-12-04T10:00:00Z" },
    { id: "c", status: "rejected", decision_deadline: "2026-12-02T00:00:00Z" },
    { id: "d", status: "pending", decision_deadline: "2026-12-04T08:00:00Z" },
  ];
  assert.deepEqual(sortAccessRequests(rows).map((r) => r.id), ["d", "b", "a", "c"]);
});

test("FR-POL-10: the grant list shows active grants first, the one ending first at the top", () => {
  const rows = [
    { id: "r", status: "revoked", not_after: "2026-12-03T09:00:00Z" },
    { id: "late", status: "active", not_after: "2026-12-03T12:00:00Z" },
    { id: "e", status: "expired", not_after: "2026-12-02T09:00:00Z" },
    { id: "soon", status: "active", not_after: "2026-12-03T10:00:00Z" },
  ];
  assert.deepEqual(sortTemporaryGrants(rows).map((r) => r.id), ["soon", "late", "r", "e"]);
});

test("FR-POL-10: the time remaining is counted to not_after and never negative", () => {
  const now = Date.parse("2026-12-03T10:00:00Z");
  assert.equal(remainingSeconds("2026-12-03T12:30:00Z", now), 9000);
  assert.equal(remainingSeconds("2026-12-03T09:00:00Z", now), 0);
  assert.equal(remainingSeconds(null, now), null);
});

test("FR-ADM-05: decision problem codes are recognised and actions follow allowed_actions", () => {
  assert.equal(decisionProblem("self_decision_forbidden"), "self_decision_forbidden");
  assert.equal(decisionProblem("person_key_missing"), "person_key_missing");
  assert.equal(decisionProblem("approval_requires_user"), "approval_requires_user");
  assert.equal(decisionProblem("forbidden"), null);
  assert.equal(decisionProblem(undefined), null);
  assert.equal(allows({ allowed_actions: ["approve", "reject"] }, "approve"), true);
  assert.equal(allows({ allowed_actions: [] }, "approve"), false);
  assert.equal(allows({}, "revoke"), false);
});
