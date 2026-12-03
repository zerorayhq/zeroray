// Approver identity provider in the admin UI (FR-ADM-05, priority L,
// ADR-0069 decision 5, amendment #147, UI flows 2 and 5): the setting with
// its warnings, the notice above the queue for each decisions_blocked_reason
// without decision buttons, and the 403 codes of approve and reject, all
// against the stateful fake Admin API, which applies the rule like
// contracts.EffectiveApproverIdp (every e2e principal signs in through the
// seeded provider "Company login").
import { changeBehindTheScenes, expect, expectAccessible, field, fill, ready, settled, store, storedSettings, test, type Item } from "./fixtures.ts";

type Page = import("@playwright/test").Page;

const company = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71";
const partner = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b01";
const offline = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b02";
const contractors = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6b03";
const alice = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e01";
const settingPath = "policy.access_approver_idp_id";

/** Adds an identity provider to this test's world (fake hook). */
async function seedIdp(page: Page, id: string, displayName: string, opts: { enabled?: boolean; adminClient?: boolean } = {}): Promise<void> {
  const res = await page.request.post("/__e2e/seed/identity-provider", {
    data: { id, display_name: displayName, enabled: opts.enabled ?? true, admin_client: opts.adminClient ?? true },
  });
  expect(res.status()).toBe(204);
}

/** The principals of this test's world sign in without a person identifier (fake hook). */
async function withoutPersonKey(page: Page): Promise<void> {
  expect((await page.request.post("/__e2e/person-key-missing")).status()).toBe(204);
}

async function chooseApproverIdp(page: Page, id: string | null): Promise<void> {
  await page.getByTestId("settings-form").getByTestId(`field-${settingPath}`).selectOption(id ?? "");
}

const approverSetting = async (page: Page) => ((await storedSettings(page)).policy as Item).access_approver_idp_id;

test.describe("System Administrator", () => {
  test.use({ role: "System Administrator" });

  test("FR-ADM-05: the approver identity provider can be chosen and cleared", async ({ page }) => {
    await page.goto("/settings");
    await ready(page);
    await settled(page);
    const select = field(page, settingPath);
    // Unset by default, offered as "Not set"; one provider allows admin login, so no warning.
    await expect(select).toHaveValue("");
    await expect(select.locator("option[value='']")).toHaveText("Not set");
    await expect(page.getByTestId("approver-idp-warning")).toHaveCount(0);
    await fill(page, settingPath, company);
    await page.getByTestId("save").click();
    await expect(page.getByTestId("settings-saved")).toBeVisible();
    expect(await approverSetting(page)).toBe(company);
    await expect(field(page, settingPath)).toHaveValue(company);
    // Clearing sends null; the stored setting is unset again.
    await chooseApproverIdp(page, null);
    await page.getByTestId("save").click();
    await expect(field(page, settingPath)).toHaveValue("");
    await expect.poll(() => approverSetting(page)).toBeUndefined();
  });

  test("FR-ADM-05: the setting warns while no provider can decide", async ({ page }) => {
    await seedIdp(page, partner, "Partner login");
    await seedIdp(page, offline, "Offline directory", { enabled: false });
    await seedIdp(page, contractors, "Contractors", { adminClient: false });
    await page.goto("/settings");
    await ready(page);
    await settled(page);
    const warning = page.getByTestId("approver-idp-warning");
    // Unset while two enabled providers allow admin login.
    await expect(warning).toHaveAttribute("data-warning", "ambiguous");
    await expect(warning).toContainText("More than one enabled identity provider allows admin login");
    // The warning follows the value chosen in the form, before saving.
    await chooseApproverIdp(page, partner);
    await expect(warning).toHaveCount(0);
    await chooseApproverIdp(page, offline);
    await expect(warning).toHaveAttribute("data-warning", "disabled");
    await expect(warning).toContainText("Offline directory");
    await chooseApproverIdp(page, contractors);
    await expect(warning).toHaveAttribute("data-warning", "noAdminClient");
    await expect(warning).toContainText("Contractors");
    // A disabled provider is accepted by the API (decisions then fail closed) and stays warned about.
    await chooseApproverIdp(page, offline);
    await page.getByTestId("save").click();
    await expect(page.getByTestId("settings-saved")).toBeVisible();
    expect(await approverSetting(page)).toBe(offline);
    await expect(page.getByTestId("approver-idp-warning")).toHaveAttribute("data-warning", "disabled");
    await expectAccessible(page);
  });

  test("FR-ADM-05: the warning reads every page of identity providers", async ({ page }) => {
    await seedIdp(page, partner, "Partner login");
    // One provider per page: the second provider that allows admin login is on page 2.
    expect((await page.request.post("/__e2e/page-size", { data: { limit: 1 } })).status()).toBe(204);
    await page.goto("/settings");
    await ready(page);
    await expect(page.getByTestId("approver-idp-warning")).toHaveAttribute("data-warning", "ambiguous");
  });

  test("FR-ADM-05: the warning says when not every identity provider could be checked", async ({ page }) => {
    // One provider per page and 21 more providers: the 20-page cap leaves some unchecked.
    for (let i = 0; i < 21; i++) {
      await seedIdp(page, `0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7${String(i).padStart(3, "0")}`, `Portal ${i}`, { adminClient: false });
    }
    expect((await page.request.post("/__e2e/page-size", { data: { limit: 1 } })).status()).toBe(204);
    await page.goto("/settings");
    await ready(page);
    const warning = page.getByTestId("approver-idp-warning");
    await expect(warning).toHaveAttribute("data-warning", "incomplete");
    await expect(warning).toContainText("not all of them were checked");
    // A chosen provider not among the loaded pages is not reported as missing.
    await changeBehindTheScenes(page, "settings", { policy: { access_approver_idp_id: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e7020" } });
    await page.reload();
    await ready(page);
    await expect(warning).toHaveAttribute("data-warning", "incomplete");
  });

  test("FR-ADM-05: the approver identity provider cannot be deleted while chosen", async ({ page }) => {
    await seedIdp(page, partner, "Partner login");
    await changeBehindTheScenes(page, "settings", { policy: { access_approver_idp_id: partner } });
    await page.goto(`/identity-providers/${partner}`);
    await ready(page);
    await page.getByTestId("delete").click();
    const response = page.waitForResponse((r) => r.request().method() === "DELETE" && r.url().includes(`/identity-providers/${partner}`));
    await page.getByTestId("delete-confirm").click();
    const refused = await response;
    expect(refused.status()).toBe(409);
    expect(((await refused.json()) as Item).code).toBe("in_use");
    await expect(page.getByTestId("api-error").getByTestId("error-detail")).toHaveAttribute("data-code", "in_use");
    expect((await store(page, "identity-providers")).some((i) => i.id === partner)).toBe(true);
  });
});

test.describe("Policy Administrator", () => {
  test.use({ role: "Policy Administrator" });

  const noButtons = async (page: Page) => {
    const rows = page.getByTestId("list-table").locator("tbody tr");
    await expect(rows).toHaveCount(4);
    await expect(page.getByTestId("list-table").getByTestId("approve")).toHaveCount(0);
    await expect(page.getByTestId("list-table").getByTestId("reject")).toHaveCount(0);
  };

  test("FR-ADM-05: no notice while the caller may decide", async ({ page }) => {
    // A second provider without an admin client does not block decisions.
    await seedIdp(page, contractors, "Contractors", { adminClient: false });
    await page.goto("/access-requests");
    await ready(page);
    await expect(page.getByTestId("list-table").getByTestId("approve").first()).toBeVisible();
    await settled(page);
    await expect(page.getByTestId("decisions-blocked")).toHaveCount(0);
  });

  test("FR-ADM-05: approver_idp_not_configured shows its notice and no decision buttons", async ({ page }) => {
    await seedIdp(page, partner, "Partner login");
    await page.goto("/access-requests");
    await ready(page);
    const text = page.getByTestId("decisions-blocked-text");
    await expect(text).toHaveAttribute("data-reason", "approver_idp_not_configured");
    await expect(text).toContainText("No approver identity provider can be determined");
    await noButtons(page);
    // A Policy Administrator may read the settings: the notice links there.
    await page.getByTestId("decisions-blocked-settings").click();
    await expect(page.getByTestId("settings")).toBeVisible();
    // Read-only, the setting says "Not set" and carries the same warning.
    await expect(page.getByTestId("readonly-fields")).toContainText("Not set");
    await expect(page.getByTestId("approver-idp-warning")).toHaveAttribute("data-warning", "ambiguous");
  });

  test("FR-ADM-05: approver_idp_mismatch names the approver provider for a caller who may read it", async ({ page }) => {
    await seedIdp(page, partner, "Partner login");
    await changeBehindTheScenes(page, "settings", { policy: { access_approver_idp_id: partner } });
    await page.goto("/access-requests");
    await ready(page);
    const text = page.getByTestId("decisions-blocked-text");
    await expect(text).toHaveAttribute("data-reason", "approver_idp_mismatch");
    await expect(text).toContainText("Sign in through Partner login");
    await expect(page.getByTestId("decisions-blocked-settings")).toHaveCount(0);
    await noButtons(page);
    // The detail page of a pending request says why instead of the generic text.
    await page.goto(`/access-requests/${alice}`);
    await ready(page);
    await expect(page.getByTestId("decisions-blocked-text")).toHaveAttribute("data-reason", "approver_idp_mismatch");
    await expect(page.getByTestId("no-decision")).toHaveCount(0);
    await expect(page.getByTestId("approve")).toHaveCount(0);
  });

  test("FR-ADM-05: person_key_missing shows its notice and no decision buttons", async ({ page }) => {
    await withoutPersonKey(page);
    await page.goto("/access-requests");
    await ready(page);
    const text = page.getByTestId("decisions-blocked-text");
    await expect(text).toHaveAttribute("data-reason", "person_key_missing");
    await expect(text).toContainText("did not provide a person identifier");
    await noButtons(page);
    await expectAccessible(page);
  });

  test("FR-ADM-05: a refusal in a dialog opened from a queue row keeps the dialog and its error", async ({ page }) => {
    await page.goto("/access-requests");
    await ready(page);
    const aliceRow = page.getByTestId("list-table").locator("tbody tr", { hasText: "Alice Novak" });
    await aliceRow.getByTestId("approve").click();
    const dialog = page.getByTestId("approve-dialog");
    await expect(dialog).toBeVisible();
    await seedIdp(page, partner, "Partner login");
    await dialog.getByTestId("approve-confirm").click();
    await expect(dialog.getByTestId("error-code")).toHaveAttribute("data-code", "approver_idp_not_configured");
    // The notice above the queue appears at once; the dialog stays open with the error.
    await expect(page.getByTestId("decisions-blocked-text")).toHaveAttribute("data-reason", "approver_idp_not_configured");
    await settled(page);
    await expect(dialog).toBeVisible();
    await expect(dialog.getByTestId("error-code")).toBeVisible();
    await expect(dialog.getByTestId("approve-confirm")).toBeVisible();
    // Closing the dialog reloads the rows, which then offer no decision.
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByTestId("list-table").getByTestId("approve")).toHaveCount(0);
    await expect(page.getByTestId("list-table").getByTestId("reject")).toHaveCount(0);
    expect((await store(page, "access-requests")).find((r) => r.id === alice)!.status).toBe("pending");
  });

  test("FR-ADM-05: approve and reject explain the approver identity provider refusals", async ({ page }) => {
    await page.goto(`/access-requests/${alice}`);
    await ready(page);
    await page.getByTestId("approve").click();
    // Another provider starts to allow admin login while the dialog is open.
    await seedIdp(page, partner, "Partner login");
    await page.getByTestId("approve-confirm").click();
    const approveDialog = page.getByTestId("approve-dialog");
    await expect(approveDialog.getByTestId("error-code")).toHaveAttribute("data-code", "approver_idp_not_configured");
    await expect(approveDialog.getByTestId("api-error")).toContainText("nobody can approve or reject access requests at the moment");
    await expect(approveDialog.getByTestId("api-error")).not.toContainText("No approver identity provider can be determined.");
    await approveDialog.getByRole("button", { name: "Cancel" }).click();
    expect((await store(page, "access-requests")).find((r) => r.id === alice)!.status).toBe("pending");

    await page.goto(`/access-requests/${alice}`);
    await ready(page);
    await expect(page.getByTestId("decisions-blocked-text")).toHaveAttribute("data-reason", "approver_idp_not_configured");
    // Reopen the decision on a fresh world state: the setting names the
    // seeded provider again, then another one while the reject dialog is open.
    await changeBehindTheScenes(page, "settings", { policy: { access_approver_idp_id: company } });
    await page.reload();
    await ready(page);
    await page.getByTestId("reject").click();
    await changeBehindTheScenes(page, "settings", { policy: { access_approver_idp_id: partner } });
    await page.getByTestId("reject-confirm").click();
    const rejectDialog = page.getByTestId("reject-dialog");
    await expect(rejectDialog.getByTestId("error-code")).toHaveAttribute("data-code", "approver_idp_mismatch");
    await expect(rejectDialog.getByTestId("api-error")).toContainText("Sign in through the approver identity provider");
    expect((await store(page, "access-requests")).find((r) => r.id === alice)!.status).toBe("pending");
  });
});

test.describe("Access Approver", () => {
  test.use({ role: "Access Approver" });

  test("FR-ADM-05: approver_idp_mismatch does not name the provider for a caller who may not read it", async ({ page }) => {
    await seedIdp(page, partner, "Partner login");
    await changeBehindTheScenes(page, "settings", { policy: { access_approver_idp_id: partner } });
    await page.goto("/access-requests");
    await ready(page);
    const text = page.getByTestId("decisions-blocked-text");
    await expect(text).toHaveAttribute("data-reason", "approver_idp_mismatch");
    await expect(text).toContainText("Sign in through the approver identity provider");
    await expect(text).not.toContainText("Partner login");
    await expect(page.getByTestId("decisions-blocked-settings")).toHaveCount(0);
    await expect(page.getByTestId("list-table").getByTestId("approve")).toHaveCount(0);
    await expect(page.getByTestId("list-table").getByTestId("reject")).toHaveCount(0);
  });

  test("FR-ADM-05: the three notices have distinct texts in the UI language", async ({ page }) => {
    await page.goto("/access-requests");
    await ready(page);
    await settled(page);
    await expect(page.getByTestId("decisions-blocked")).toHaveCount(0);
    const texts: string[] = [];
    // person_key_missing, then approver_idp_not_configured (it comes first in the order of the checks), then mismatch.
    await withoutPersonKey(page);
    await page.reload();
    await ready(page);
    await expect(page.getByTestId("decisions-blocked-text")).toHaveAttribute("data-reason", "person_key_missing");
    texts.push(await page.getByTestId("decisions-blocked").innerText());
    await seedIdp(page, partner, "Partner login");
    await page.reload();
    await ready(page);
    await expect(page.getByTestId("decisions-blocked-text")).toHaveAttribute("data-reason", "approver_idp_not_configured");
    texts.push(await page.getByTestId("decisions-blocked").innerText());
    await changeBehindTheScenes(page, "settings", { policy: { access_approver_idp_id: partner } });
    await page.reload();
    await ready(page);
    await expect(page.getByTestId("decisions-blocked-text")).toHaveAttribute("data-reason", "approver_idp_mismatch");
    texts.push(await page.getByTestId("decisions-blocked").innerText());
    expect(new Set(texts).size).toBe(3);
  });
});
