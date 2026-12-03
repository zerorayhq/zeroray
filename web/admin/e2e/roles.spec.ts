// Role-aware UI for all three roles (FR-ADM-02, section 5.9): controls a
// role may not use are absent, and direct navigation to a page the role may
// not open shows the permission page. The expectations come from the
// contract's x-zeroray-roles (src/generated/operations.ts).
import { operations, type OperationId } from "../src/generated/operations.ts";
import { expect, ready, roles, store, test, type Role } from "./fixtures.ts";

type Area = { key: string; list: OperationId; create?: OperationId; remove?: OperationId; update?: OperationId };

const areas: Area[] = [
  { key: "identity-providers", list: "listIdentityProviders", create: "createIdentityProvider", remove: "deleteIdentityProvider", update: "updateIdentityProvider" },
  { key: "applications", list: "listApplications", create: "createApplication", remove: "deleteApplication", update: "updateApplication" },
  { key: "policies", list: "listPolicies", create: "createPolicy", remove: "deletePolicy", update: "updatePolicy" },
  { key: "webhook-endpoints", list: "listWebhookEndpoints", create: "createWebhookEndpoint", remove: "deleteWebhookEndpoint", update: "updateWebhookEndpoint" },
  { key: "ray-groups", list: "listRayGroups", create: "createRayGroup", remove: "deleteRayGroup", update: "updateRayGroup" },
  { key: "rays", list: "listRays", remove: "deleteRay", update: "updateRay" },
  { key: "enrollment-tokens", list: "listEnrollmentTokens", create: "createEnrollmentToken", remove: "deleteEnrollmentToken" },
  { key: "certificates", list: "listCertificates", create: "createCertificate", remove: "deleteCertificate", update: "updateCertificate" },
  { key: "sessions", list: "listSessions" },
  { key: "audit-events", list: "listAuditEvents" },
  { key: "siem-destinations", list: "listSiemDestinations", create: "createSiemDestination", remove: "deleteSiemDestination", update: "updateSiemDestination" },
  { key: "admin-role-mappings", list: "listAdminRoleMappings", create: "createAdminRoleMapping", remove: "deleteAdminRoleMapping", update: "updateAdminRoleMapping" },
  { key: "api-tokens", list: "listApiTokens", create: "createApiToken", remove: "deleteApiToken" },
  { key: "issues", list: "listIssues" },
  { key: "recordings", list: "listRecordings", remove: "deleteRecording" },
  // Time-limited access (FR-ADM-05, priority L, ADR-0069).
  { key: "access-requests", list: "listAccessRequests" },
  { key: "temporary-grants", list: "listTemporaryGrants" },
];

const can = (role: Role, op: OperationId) => (operations[op].roles as readonly string[]).includes(role);

for (const role of roles) {
  test.describe(role, () => {
    test.use({ role });

    test(`navigation shows exactly the areas a ${role} may open`, async ({ page }) => {
      await page.goto("/");
      await ready(page);
      await expect(page.getByTestId("principal-roles")).toContainText(role === "Auditor" ? "Auditor" : role.split(" ")[0]!);
      for (const a of areas) {
        await expect(page.getByTestId(`nav-${a.key}`), a.key).toHaveCount(can(role, a.list) ? 1 : 0);
      }
      await expect(page.getByTestId("nav-settings")).toHaveCount(1);
    });

    test(`list and detail pages offer only the controls a ${role} may use`, async ({ page }) => {
      for (const a of areas) {
        await page.goto(`/${a.key}`);
        await ready(page);
        if (!can(role, a.list)) {
          await expect(page.getByTestId("permission-page"), a.key).toBeVisible();
          continue;
        }
        await expect(page.getByTestId(`list-${a.key}`), a.key).toBeVisible();
        await expect(page.getByTestId("create"), `${a.key} create`).toHaveCount(a.create && can(role, a.create) ? 1 : 0);
        const [first] = await store(page, a.key);
        await page.goto(`/${a.key}/${first!.id}`);
        await expect(page.getByTestId(`detail-${a.key}`), `${a.key} detail`).toBeVisible();
        await expect(page.getByTestId("delete"), `${a.key} delete`).toHaveCount(a.remove && can(role, a.remove) ? 1 : 0);
        if (a.update && a.key !== "policies") {
          await expect(page.getByTestId("form-update"), `${a.key} edit form`).toHaveCount(can(role, a.update) ? 1 : 0);
        }
        if (a.key === "policies") {
          await expect(page.getByTestId("policy-readonly")).toHaveCount(can(role, "updatePolicy") ? 0 : 1);
          await expect(page.getByTestId("save")).toHaveCount(can(role, "updatePolicy") ? 1 : 0);
        }
        if (a.key === "applications") {
          await expect(page.getByTestId("assignment-save")).toHaveCount(can(role, "assignApplicationPolicy") ? 1 : 0);
        }
        if (a.key === "rays") {
          await expect(page.getByTestId("action-revoke")).toHaveCount(can(role, "revokeRay") ? 1 : 0);
        }
        if (a.key === "sessions") {
          await expect(page.getByTestId("action-terminate")).toHaveCount(can(role, "terminateSession") ? 1 : 0);
        }
        if (a.key === "access-requests") {
          // The first stored request is pending and someone else's.
          await expect(page.getByTestId("approve"), "FR-ADM-05 approve").toHaveCount(can(role, "approveAccessRequest") ? 1 : 0);
          await expect(page.getByTestId("reject"), "FR-ADM-05 reject").toHaveCount(can(role, "rejectAccessRequest") ? 1 : 0);
        }
        if (a.key === "temporary-grants") {
          await expect(page.getByTestId("action-revoke"), "FR-ADM-05 revoke").toHaveCount(can(role, "revokeTemporaryGrant") ? 1 : 0);
        }
        if (a.key === "recordings") {
          await expect(page.getByTestId("replay-start")).toHaveCount(can(role, "replayRecording") ? 1 : 0);
          await expect(page.getByTestId("export")).toHaveCount(can(role, "exportRecording") ? 1 : 0);
        }
      }
    });

    test(`direct navigation to forbidden create pages shows the permission page for a ${role}`, async ({ page }) => {
      for (const a of areas.filter((x) => x.create)) {
        await page.goto(`/${a.key}/new`);
        await ready(page);
        if (can(role, a.create!)) await expect(page.getByTestId(`create-${a.key}`), a.key).toBeVisible();
        else await expect(page.getByTestId("permission-page"), a.key).toBeVisible();
      }
    });

    test(`settings are writable only for a System Administrator (${role})`, async ({ page }) => {
      await page.goto("/settings");
      await ready(page);
      await expect(page.getByTestId("settings-form")).toHaveCount(can(role, "updateSettings") ? 1 : 0);
      await expect(page.getByTestId("readonly-fields")).toHaveCount(can(role, "updateSettings") ? 0 : 1);
    });
  });
}
