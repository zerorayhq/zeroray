// Role-aware UI for the fourth role, Access Approver (FR-ADM-05, priority L,
// ADR-0069 decision 5): it may only list, approve and reject access requests
// and list and revoke temporary grants; its landing page is the queue.
import { test } from "node:test";
import assert from "node:assert/strict";
import { can, homePath, roles } from "./auth.ts";
import { operations, type OperationId } from "./generated/operations.ts";
import { navigation, pendingBadgeHref } from "./nav.ts";

const approverOps: OperationId[] = [
  "listAccessRequests",
  "getAccessRequest",
  "approveAccessRequest",
  "rejectAccessRequest",
  "listTemporaryGrants",
  "getTemporaryGrant",
  "revokeTemporaryGrant",
  "getCurrentPrincipal",
  "adminLogout",
];

test("FR-ADM-05: the Access Approver is one of the roles", () => {
  assert.ok((roles as readonly string[]).includes("Access Approver"));
});

test("FR-ADM-05: an Access Approver may use exactly the access request and temporary grant operations", () => {
  for (const op of Object.keys(operations) as OperationId[]) {
    assert.equal(can(["Access Approver"], op), approverOps.includes(op), op);
  }
});

test("FR-ADM-05: an Access Approver's navigation holds only access requests and temporary grants", () => {
  const visible = navigation.flatMap((g) => g.items).filter((i) => can(["Access Approver"], i.op)).map((i) => i.href);
  assert.deepEqual(visible, ["/access-requests", "/temporary-grants"]);
});

test("FR-ADM-05: only roles that may decide get the pending badge's decide permission", () => {
  assert.equal(can(["Policy Administrator"], "approveAccessRequest"), true);
  assert.equal(can(["Access Approver"], "approveAccessRequest"), true);
  assert.equal(can(["System Administrator"], "approveAccessRequest"), false);
  assert.equal(can(["Auditor"], "approveAccessRequest"), false);
  assert.ok(navigation.flatMap((g) => g.items).some((i) => i.href === pendingBadgeHref && i.op === "listAccessRequests"));
});

test("FR-ADM-05: the landing page is the dashboard, or the queue for an Access Approver", () => {
  assert.equal(homePath(["System Administrator"]), "/");
  assert.equal(homePath(["Auditor"]), "/");
  assert.equal(homePath(["Access Approver"]), "/access-requests");
  assert.equal(homePath(["Access Approver", "Policy Administrator"]), "/");
});
