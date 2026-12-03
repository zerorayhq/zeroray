// Access request and temporary grant logic of the admin UI (FR-ADM-05,
// FR-POL-08, FR-POL-10, priority L, ADR-0069).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  allows,
  approvalBody,
  approvalDurationProblem,
  approverIdpWarning,
  canApprove,
  decisionProblem,
  decisionsBlocked,
  effectiveApproverIdp,
  durationParts,
  durationSeconds,
  remainingSeconds,
  sentLength,
  shorten,
  sortPendingQueue,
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

test("FR-ADM-05: the pending queue lists the oldest decision deadline first", () => {
  // As the API returns them: newest first.
  const rows = [
    { id: "new", status: "pending", decision_deadline: "2026-12-04T23:00:00Z" },
    { id: "b", status: "pending", decision_deadline: "2026-12-04T10:00:00Z" },
    { id: "tie", status: "pending", decision_deadline: "2026-12-04T10:00:00Z" },
    { id: "old", status: "pending", decision_deadline: "2026-12-04T08:00:00Z" },
  ];
  assert.deepEqual(sortPendingQueue(rows).map((r) => r.id), ["old", "b", "tie", "new"]);
  assert.deepEqual(rows[0]?.id, "new", "the input is not changed");
});

test("FR-ADM-05: comment length is counted on the trimmed text in code points", () => {
  assert.equal(sentLength("  ok \n"), 2);
  assert.equal(sentLength("\u{1F600}".repeat(3)), 3);
  assert.equal(sentLength(" ".repeat(600)), 0);
  assert.equal(sentLength(`  ${"a".repeat(500)}  `), 500);
});

test("FR-ADM-05: a shortened justification never splits a surrogate pair", () => {
  assert.equal(shorten("abc", 5), "abc");
  assert.equal(shorten("abcdef", 4), "abc…");
  const emoji = "\u{1F600}";
  const cut = shorten("a".repeat(138) + emoji + "tail", 140);
  assert.equal(cut, "a".repeat(138) + emoji + "…");
  assert.ok(!/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(cut));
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

// Approver identity provider (ADR-0069 decision 5, amendment #147).
const company = { id: "idp-company", display_name: "Company login", enabled: true, admin_client: { client_id: "zeroray-admin" } };
const partner = { id: "idp-partner", display_name: "Partner login", enabled: true, admin_client: { client_id: "zeroray-admin" } };
const portalOnly = { id: "idp-portal", display_name: "Contractors", enabled: true };
const disabled = { ...partner, id: "idp-disabled", enabled: false };

test("FR-ADM-05: the approver identity provider codes are explained in words", () => {
  assert.equal(decisionProblem("approver_idp_not_configured"), "approver_idp_not_configured");
  assert.equal(decisionProblem("approver_idp_mismatch"), "approver_idp_mismatch");
});

test("FR-ADM-05: decisions_blocked_reason is read leniently; absent and unknown mean null", () => {
  assert.equal(decisionsBlocked({ decisions_blocked_reason: "approver_idp_not_configured" }), "approver_idp_not_configured");
  assert.equal(decisionsBlocked({ decisions_blocked_reason: "approver_idp_mismatch" }), "approver_idp_mismatch");
  assert.equal(decisionsBlocked({ decisions_blocked_reason: "person_key_missing" }), "person_key_missing");
  assert.equal(decisionsBlocked({ decisions_blocked_reason: null }), null);
  assert.equal(decisionsBlocked({}), null);
  assert.equal(decisionsBlocked({ decisions_blocked_reason: "something_new" }), null);
  assert.equal(decisionsBlocked(undefined), null);
});

test("FR-ADM-05: a provider can approve only while enabled and with an admin client", () => {
  assert.equal(canApprove(company), true);
  assert.equal(canApprove(portalOnly), false);
  assert.equal(canApprove(disabled), false);
  assert.equal(canApprove({ ...company, admin_client: null }), false);
});

test("FR-ADM-05: the effective approver provider follows contracts.EffectiveApproverIdp", () => {
  // Unset: the only provider that can approve, none when there are several or none.
  assert.equal(effectiveApproverIdp(null, [company, portalOnly])?.id, "idp-company");
  assert.equal(effectiveApproverIdp(null, [company, partner]), null);
  assert.equal(effectiveApproverIdp(null, [company, disabled])?.id, "idp-company");
  assert.equal(effectiveApproverIdp("", [portalOnly]), null);
  // Set: that provider while it can approve; never another one in its place.
  assert.equal(effectiveApproverIdp("idp-partner", [company, partner])?.id, "idp-partner");
  assert.equal(effectiveApproverIdp("idp-disabled", [company, disabled]), null);
  assert.equal(effectiveApproverIdp("idp-portal", [company, portalOnly]), null);
  assert.equal(effectiveApproverIdp("idp-gone", [company]), null);
});

test("FR-ADM-05: the settings warning names why no provider can decide", () => {
  assert.equal(approverIdpWarning(null, [company, portalOnly]), null);
  assert.equal(approverIdpWarning(null, [company, partner]), "ambiguous");
  // A disabled provider with an admin client does not make the unset rule ambiguous.
  assert.equal(approverIdpWarning(null, [company, disabled]), null);
  assert.equal(approverIdpWarning(null, []), null);
  assert.equal(approverIdpWarning("idp-partner", [company, partner]), null);
  assert.equal(approverIdpWarning("idp-disabled", [company, disabled]), "disabled");
  assert.equal(approverIdpWarning("idp-portal", [company, portalOnly]), "noAdminClient");
  assert.equal(approverIdpWarning("idp-gone", [company]), "missing");
});
