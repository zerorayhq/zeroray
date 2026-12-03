// Time-limited access in the admin UI (FR-ADM-05, FR-POL-08 to FR-POL-10,
// priority L, ADR-0069 "UI flows, Admin UI" and the WS7 acceptance
// criteria): the pending queue with its badge, approve with a shortened
// duration, reject with a comment, revoke with a reason, no buttons on the
// caller's own request, the refusals the API answers with, the Access
// Approver's two pages, the policy rule, the dry-run fields, the setting and
// the identity provider field, all against the stateful fake Admin API.
import { changeBehindTheScenes, expect, expectAccessible, failNext, field, fill, ready, settled, store, storedSettings, test, type Item } from "./fixtures.ts";

const alice = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e01";
const policyAdminOwn = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e04";
const approverOwn = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e05";
const carol = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e06";
const aliceGrant = "0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9f01";

type Page = import("@playwright/test").Page;

const row = (page: Page, text: string) => page.getByTestId("list-table").locator("tbody tr", { hasText: text });

/** Every list of this test's world answers at most `limit` rows per page (fake hook). */
async function pageSize(page: Page, limit: number): Promise<void> {
  expect((await page.request.post("/__e2e/page-size", { data: { limit } })).status()).toBe(204);
}

/** Adds pending requests created before the seeded ones, with later deadlines (fake hook). */
async function seedPending(page: Page, count: number): Promise<void> {
  expect((await page.request.post("/__e2e/seed/pending-requests", { data: { count } })).status()).toBe(204);
}

test.describe("Policy Administrator", () => {
  test.use({ role: "Policy Administrator" });

  test("FR-ADM-05: the queue opens on pending requests, oldest deadline first, with the badge", async ({ page }) => {
    await page.goto("/access-requests");
    await ready(page);
    await expect(page.getByTestId("filter-status")).toHaveValue("pending");
    await expect(page.getByTestId("pending-badge")).toHaveText("4");
    await expect(page.getByTestId("pending-summary")).toBeVisible();
    const rows = page.getByTestId("list-table").locator("tbody tr");
    await expect(rows).toHaveCount(4);
    // Deadlines: the approver's own request 20 h, Carol 21 h, Alice 22 h, the caller's own 23 h.
    await expect(rows.nth(0)).toContainText("E2E Access Approver");
    await expect(rows.nth(1)).toContainText("Carol Svoboda");
    await expect(rows.nth(2)).toContainText("Alice Novak");
    await expect(rows.nth(3)).toContainText("E2E Policy Administrator");
    // The justification is shown as plain text.
    await expect(rows.nth(1)).toContainText("Ticket OPS-1450.");
    // Nobody decides their own request: no buttons on the caller's row.
    await expect(rows.nth(3).getByTestId("approve")).toHaveCount(0);
    await expect(rows.nth(3).getByTestId("reject")).toHaveCount(0);
    await expect(rows.nth(2).getByTestId("approve")).toHaveCount(1);
    await expect(page.getByTestId("list-incomplete")).toHaveCount(0);
  });

  test("FR-ADM-05: the queue order holds across pages of the newest-first API", async ({ page }) => {
    // One row per page: the API order (newest first) is the reverse of the deadline order.
    await pageSize(page, 1);
    await page.goto("/access-requests");
    await ready(page);
    const rows = page.getByTestId("list-table").locator("tbody tr");
    await expect(rows).toHaveCount(4);
    await expect(rows.nth(0)).toContainText("E2E Access Approver");
    await expect(rows.nth(1)).toContainText("Carol Svoboda");
    await expect(rows.nth(2)).toContainText("Alice Novak");
    await expect(rows.nth(3)).toContainText("E2E Policy Administrator");
    // The whole queue is loaded: no "Load more" and no notice.
    await expect(page.getByTestId("load-more")).toHaveCount(0);
    await expect(page.getByTestId("list-incomplete")).toHaveCount(0);
    // Other statuses page in the API's order.
    await page.getByTestId("filter-status").selectOption("");
    await page.getByTestId("apply-filters").click();
    await expect(rows).toHaveCount(1);
    await expect(page.getByTestId("load-more")).toBeVisible();
  });

  test("FR-ADM-05: a queue longer than the cap says the list is incomplete", async ({ page }) => {
    // 4 seeded and 25 more pending requests, one per page: the cap of 20 pages is reached.
    await pageSize(page, 1);
    await seedPending(page, 25);
    await page.goto("/access-requests");
    await ready(page);
    await expect(page.getByTestId("list-incomplete")).toBeVisible();
    await expect(page.getByTestId("list-incomplete")).toContainText("20 newest requests");
    const rows = page.getByTestId("list-table").locator("tbody tr");
    await expect(rows).toHaveCount(20);
    await expect(rows.nth(0)).toContainText("E2E Access Approver");
    await expect(rows.nth(4)).toContainText("Bulk User 001");
    await expect(rows.nth(19)).toContainText("Bulk User 016");
    await expect(page.getByTestId("pending-summary")).toContainText("29");
  });

  test("FR-ADM-05: approve a request with a shortened duration", async ({ page }) => {
    await page.goto("/access-requests");
    await ready(page);
    await row(page, "Alice Novak").getByTestId("approve").click();
    const dialog = page.getByTestId("approve-dialog");
    await expect(dialog).toBeVisible();
    // Defaults to the requested 4 hours.
    await expect(dialog.getByTestId("approve-hours")).toHaveValue("4");
    await expect(dialog.getByTestId("approve-minutes")).toHaveValue("0");
    await dialog.getByTestId("approve-hours").fill("2");
    await dialog.getByTestId("approve-comment").fill("Two hours are enough for the close.");
    await dialog.getByTestId("approve-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    await expect(dialog).toHaveCount(0);
    const request = (await store(page, "access-requests")).find((r) => r.id === alice)!;
    expect(request.status).toBe("approved");
    expect(request.approved_duration_seconds).toBe(7200);
    expect(request.decision_comment).toBe("Two hours are enough for the close.");
    const grant = (await store(page, "temporary-grants")).find((g) => g.access_request_id === alice)!;
    expect(grant.id).toBe(request.temporary_grant_id);
    expect(Date.parse(String(grant.not_after)) - Date.parse(String(grant.not_before))).toBe(7200_000);
    // The request leaves the pending queue and the badge counts down.
    await expect(row(page, "Alice Novak")).toHaveCount(0);
    await expect(page.getByTestId("pending-badge")).toHaveText("3");
    // The detail page links to the new grant.
    await page.goto(`/access-requests/${alice}`);
    await page.getByTestId("grant-link").click();
    await expect(page.getByTestId("detail-temporary-grants")).toBeVisible();
    await expect(page.getByTestId("details")).toContainText("Alice Novak");
  });

  test("FR-ADM-05: the approve dialog allows only a shorter duration of at least 15 minutes", async ({ page }) => {
    await page.goto(`/access-requests/${alice}`);
    await ready(page);
    await page.getByTestId("approve").click();
    const dialog = page.getByTestId("approve-dialog");
    await dialog.getByTestId("approve-hours").fill("5");
    await expect(dialog.getByTestId("approve-duration-error")).toBeVisible();
    await expect(dialog.getByTestId("approve-confirm")).toBeDisabled();
    await dialog.getByTestId("approve-hours").fill("0");
    await dialog.getByTestId("approve-minutes").fill("10");
    await expect(dialog.getByTestId("approve-duration-error")).toBeVisible();
    await expect(dialog.getByTestId("approve-confirm")).toBeDisabled();
    await dialog.getByTestId("approve-minutes").fill("45");
    await expect(dialog.getByTestId("approve-duration-error")).toHaveCount(0);
    await dialog.getByTestId("approve-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    expect((await store(page, "access-requests")).find((r) => r.id === alice)!.approved_duration_seconds).toBe(2700);
    // Decided: no more buttons.
    await expect(page.getByTestId("approve")).toHaveCount(0);
  });

  test("FR-ADM-05: the comment limit counts the trimmed text in characters, not UTF-16 units", async ({ page }) => {
    await page.goto(`/access-requests/${carol}`);
    await ready(page);
    await page.getByTestId("reject").click();
    const dialog = page.getByTestId("reject-dialog");
    const comment = dialog.getByTestId("reject-comment");
    await comment.fill("a".repeat(501));
    await expect(dialog.locator(".ok-error")).toBeVisible();
    await expect(dialog.getByTestId("reject-confirm")).toBeDisabled();
    // Surrounding spaces are not sent, so they do not count.
    await comment.fill(`   ${"a".repeat(500)}   `);
    await expect(dialog.getByTestId("reject-confirm")).toBeEnabled();
    // 300 emoji are 600 UTF-16 units but 300 characters.
    const emoji = "\u{1F600}".repeat(300);
    await comment.fill(emoji);
    await expect(dialog.locator(".ok-error")).toHaveCount(0);
    await dialog.getByTestId("reject-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    expect((await store(page, "access-requests")).find((r) => r.id === carol)!.decision_comment).toBe(emoji);
  });

  test("FR-ADM-05: reject a request with a comment the user sees", async ({ page }) => {
    await page.goto(`/access-requests/${carol}`);
    await ready(page);
    await page.getByTestId("reject").click();
    const dialog = page.getByTestId("reject-dialog");
    await dialog.getByTestId("reject-comment").fill("Please plan the migration in the change window.");
    await dialog.getByTestId("reject-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    await expect(page.getByTestId("details")).toContainText("Please plan the migration in the change window.");
    const request = (await store(page, "access-requests")).find((r) => r.id === carol)!;
    expect(request.status).toBe("rejected");
    expect(request.decision_comment).toBe("Please plan the migration in the change window.");
    expect(request.temporary_grant_id).toBeNull();
    await expect(page.getByTestId("reject")).toHaveCount(0);
  });

  test("FR-ADM-05: the buttons are absent on the caller's own request", async ({ page }) => {
    await page.goto(`/access-requests/${policyAdminOwn}`);
    await ready(page);
    await expect(page.getByTestId("details")).toContainText("E2E Policy Administrator");
    await expect(page.getByTestId("approve")).toHaveCount(0);
    await expect(page.getByTestId("reject")).toHaveCount(0);
    await expect(page.getByTestId("no-decision")).toBeVisible();
  });

  test("FR-ADM-05: refusals of the Admin API are explained in words", async ({ page }) => {
    await page.goto(`/access-requests/${alice}`);
    await ready(page);
    await page.getByTestId("approve").click();
    const dialog = page.getByTestId("approve-dialog");
    const refusals = [
      { status: 403, type: "forbidden", code: "person_key_missing" },
      { status: 403, type: "forbidden", code: "self_decision_forbidden" },
      { status: 403, type: "forbidden", code: "approval_requires_user" },
      { status: 409, type: "conflict", code: "request_not_pending" },
      { status: 409, type: "conflict", code: "request_not_requestable" },
      { status: 409, type: "conflict", code: "access_active" },
      { status: 422, type: "validation-failed", code: "duration_out_of_range" },
    ];
    for (const r of refusals) {
      await failNext(page, "approveAccessRequest", { ...r, detail: `Refused: ${r.code}` });
      await dialog.getByTestId("approve-confirm").click();
      await expect(dialog.getByTestId("error-code"), r.code).toHaveAttribute("data-code", r.code);
      // The UI language text, not the server's English detail.
      await expect(dialog.getByTestId("api-error")).not.toContainText(`Refused: ${r.code}`);
    }
    expect((await store(page, "access-requests")).find((r) => r.id === alice)!.status).toBe("pending");
    await page.getByTestId("approve-dialog").getByRole("button", { name: "Cancel" }).click();
    await page.getByTestId("reject").click();
    await failNext(page, "rejectAccessRequest", { status: 403, type: "forbidden", code: "person_key_missing", detail: "No person key." });
    await page.getByTestId("reject-confirm").click();
    await expect(page.getByTestId("reject-dialog").getByTestId("error-code")).toHaveAttribute("data-code", "person_key_missing");
  });

  test("FR-ADM-05: a request changed meanwhile shows the reload prompt (412)", async ({ page }) => {
    await page.goto(`/access-requests/${alice}`);
    await ready(page);
    await page.getByTestId("approve").click();
    await changeBehindTheScenes(page, `access-requests/${alice}`, { justification: "Changed elsewhere." });
    await page.getByTestId("approve-confirm").click();
    await expect(page.getByTestId("decision-conflict")).toBeVisible();
    await page.getByTestId("decision-reload").click();
    await expect(page.getByTestId("approve-dialog")).toHaveCount(0);
    await expect(page.getByTestId("details")).toContainText("Changed elsewhere.");
    await page.getByTestId("approve").click();
    await page.getByTestId("approve-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    expect((await store(page, "access-requests")).find((r) => r.id === alice)!.status).toBe("approved");
  });

  test("FR-POL-10: revoke a temporary grant with a reason; active grants come first", async ({ page }) => {
    await page.goto("/temporary-grants");
    await ready(page);
    const rows = page.getByTestId("list-table").locator("tbody tr");
    // Active grants first, the one ending first (Petr, 30 minutes) at the top.
    await expect(rows.nth(0)).toContainText("Petr Dvorak");
    await expect(rows.nth(1)).toContainText("Alice Novak");
    await expect(rows.nth(1)).toContainText("Finance ledger");
    await page.goto(`/temporary-grants/${aliceGrant}`);
    await ready(page);
    await page.getByTestId("action-revoke").click();
    const dialog = page.getByTestId("action-dialog-revoke");
    // A reason is required.
    await expect(dialog.getByTestId("action-confirm")).toBeDisabled();
    await dialog.getByTestId("action-reason").fill("Close finished early.");
    await dialog.getByTestId("action-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    await expect(page.getByTestId("action-revoke")).toHaveCount(0);
    const grant = (await store(page, "temporary-grants")).find((g) => g.id === aliceGrant)!;
    expect(grant.status).toBe("revoked");
    expect(grant.revoke_reason).toBe("Close finished early.");
    await expect(page.getByTestId("details")).toContainText("Close finished early.");
  });

  test("FR-POL-10: revoking a grant changed meanwhile shows the reload prompt (412)", async ({ page }) => {
    await page.goto(`/temporary-grants/${aliceGrant}`);
    await ready(page);
    await page.getByTestId("action-revoke").click();
    const dialog = page.getByTestId("action-dialog-revoke");
    await dialog.getByTestId("action-reason").fill("Close finished early.");
    await changeBehindTheScenes(page, `temporary-grants/${aliceGrant}`, { application_name: "Finance ledger (renamed)" });
    await dialog.getByTestId("action-confirm").click();
    await expect(dialog.getByTestId("decision-conflict")).toBeVisible();
    expect((await store(page, "temporary-grants")).find((g) => g.id === aliceGrant)!.status).toBe("active");
    await dialog.getByTestId("decision-reload").click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByTestId("details")).toContainText("Finance ledger (renamed)");
    await page.getByTestId("action-revoke").click();
    await page.getByTestId("action-reason").fill("Close finished early.");
    await page.getByTestId("action-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    expect((await store(page, "temporary-grants")).find((g) => g.id === aliceGrant)!.status).toBe("revoked");
  });

  test("FR-POL-10: a grant that is no longer active and an over-long reason are refused", async ({ page }) => {
    await page.goto(`/temporary-grants/${aliceGrant}`);
    await ready(page);
    await page.getByTestId("action-revoke").click();
    const dialog = page.getByTestId("action-dialog-revoke");
    const reason = dialog.getByTestId("action-reason");
    // The reason is limited to 500 characters before the request.
    await reason.fill("r".repeat(501));
    await expect(dialog.locator(".ok-error")).toBeVisible();
    await expect(dialog.getByTestId("action-confirm")).toBeDisabled();
    await reason.fill(`  ${"r".repeat(500)}  `);
    await expect(dialog.locator(".ok-error")).toHaveCount(0);
    await reason.fill("Close finished early.");
    await failNext(page, "revokeTemporaryGrant", { status: 409, type: "conflict", code: "grant_not_active", detail: "Refused: grant_not_active" });
    await dialog.getByTestId("action-confirm").click();
    await expect(dialog.getByTestId("error-code")).toHaveAttribute("data-code", "grant_not_active");
    await expect(dialog.getByTestId("api-error")).not.toContainText("Refused: grant_not_active");
    expect((await store(page, "temporary-grants")).find((g) => g.id === aliceGrant)!.status).toBe("active");
  });

  test("FR-POL-08: the policy editor adds a temporary access rule and blocks an invalid maximum", async ({ page }) => {
    await page.goto("/policies/new");
    await ready(page);
    await page.getByTestId("field-name").fill("Requestable ledger");
    await page.getByTestId("type_root_all_0").selectOption("rule:temporary_access");
    await expect(page.getByTestId("temporary-access-note")).toBeVisible();
    await page.getByTestId("maxhours_root_all_0").fill("1000");
    await expect(page.getByTestId("save")).toBeDisabled();
    await page.getByTestId("maxhours_root_all_0").fill("4");
    await expect(page.getByTestId("policy-valid")).toBeVisible();
    await page.getByTestId("save").click();
    await expect(page.getByTestId("detail-policies")).toBeVisible();
    const created = (await store(page, "policies")).find((p) => p.name === "Requestable ledger")!;
    expect(created.document).toEqual({ schema: "zeroray.policy/v1", timezone: "UTC", root: { all: [{ rule: "temporary_access", max_hours: 4 }] } });

    // The dry-run reports requestability and, with an assumed grant, the dependence.
    const idp = page.getByTestId("dry-idp");
    await expect(idp.locator("option:not([value=''])").first()).toBeAttached();
    await idp.selectOption({ index: 1 });
    await page.getByTestId("dry-subject").fill("alice");
    await page.getByTestId("dry-run-submit").click();
    await expect(page.getByTestId("dry-requestable")).toHaveText("Yes");
    await expect(page.getByTestId("dry-max-duration")).toHaveText("4 hours");
    await expect(page.getByTestId("dry-depends")).toHaveText("No");
    await page.getByTestId("dry-temporary-access").check();
    await page.getByTestId("dry-run-submit").click();
    await expect(page.getByTestId("dry-depends")).toHaveText("Yes");
    await expect(page.getByTestId("dry-reason")).toHaveText("Allowed");
  });
});

test.describe("Access Approver", () => {
  test.use({ role: "Access Approver" });

  test("FR-ADM-05: an Access Approver sees only access requests and temporary grants", async ({ page }) => {
    await page.goto("/");
    await ready(page);
    // Home is the queue: the URL changes, so its navigation entry is current.
    await expect(page).toHaveURL(/\/access-requests$/);
    await expect(page.getByTestId("nav-access-requests")).toHaveAttribute("aria-current", "page");
    await expect(page.getByTestId("principal-roles")).toHaveText("Access Approver");
    await expect(page.getByTestId("list-access-requests")).toBeVisible();
    const links = page.getByTestId("nav").getByRole("link");
    await expect(links).toHaveCount(2);
    await expect(page.getByTestId("nav-access-requests")).toBeVisible();
    await expect(page.getByTestId("nav-temporary-grants")).toBeVisible();
    await expect(page.getByTestId("pending-badge")).toHaveText("4");
    for (const path of ["/applications", "/policies", "/policies/new", "/settings", "/audit-events", "/recordings", "/identity-providers", "/admin-role-mappings", "/api-tokens", "/sessions"]) {
      await page.goto(path);
      await ready(page);
      await expect(page.getByTestId("permission-page"), path).toBeVisible();
    }
    // The permission page leads back to the queue, not to the dashboard.
    await page.getByTestId("permission-page").getByRole("link").click();
    await expect(page.getByTestId("list-access-requests")).toBeVisible();
  });

  test("FR-ADM-05: an Access Approver approves, rejects and revokes, but never their own request", async ({ page }) => {
    await page.goto(`/access-requests/${approverOwn}`);
    await ready(page);
    await expect(page.getByTestId("approve")).toHaveCount(0);
    await expect(page.getByTestId("no-decision")).toBeVisible();
    // The application is shown by name; an Access Approver may not open applications.
    await expect(page.getByTestId("details").getByRole("link", { name: "Production database host" })).toHaveCount(0);

    await page.goto(`/access-requests/${alice}`);
    await page.getByTestId("approve").click();
    await page.getByTestId("approve-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    const request = (await store(page, "access-requests")).find((r) => r.id === alice)!;
    expect(request.status).toBe("approved");
    // Not shortened: the API default (the requested duration) applies.
    expect(request.approved_duration_seconds).toBe(14400);

    await page.goto("/access-requests");
    await row(page, "Carol Svoboda").getByTestId("reject").click();
    await page.getByTestId("reject-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    expect((await store(page, "access-requests")).find((r) => r.id === carol)!.status).toBe("rejected");

    await page.goto(`/temporary-grants/${aliceGrant}`);
    await page.getByTestId("action-revoke").click();
    await page.getByTestId("action-reason").fill("No longer needed.");
    await page.getByTestId("action-confirm").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
  });

  test("FR-ADM-05: without the application list the application filter takes a checked ID", async ({ page }) => {
    await page.goto("/access-requests");
    await ready(page);
    const filter = page.getByTestId("filter-application_id");
    await expect(filter).toHaveJSProperty("tagName", "INPUT");
    await filter.fill("Finance ledger");
    await page.getByTestId("apply-filters").click();
    await expect(page.locator(".ok-field", { has: filter }).locator(".ok-error")).toHaveText("Enter a complete ID (UUID).");
    await expect(page).toHaveURL(/\/access-requests$/);
    // A hand-edited link is checked too, before any request.
    await page.goto("/access-requests?application_id=finance");
    await ready(page);
    await expect(page.getByTestId("invalid-filters")).toBeVisible();
    // The application of Carol's and the approver's own request.
    await page.goto("/access-requests");
    await ready(page);
    await page.getByTestId("filter-application_id").fill("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a91");
    await page.getByTestId("apply-filters").click();
    const rows = page.getByTestId("list-table").locator("tbody tr");
    await expect(rows).toHaveCount(2);
    await expect(rows.nth(0)).toContainText("E2E Access Approver");
    await expect(rows.nth(1)).toContainText("Carol Svoboda");
  });

  test("FR-ADM-05: the duration hint and error describe the duration fields", async ({ page }) => {
    await page.goto(`/access-requests/${alice}`);
    await ready(page);
    await page.getByTestId("approve").click();
    const group = page.getByTestId("approve-duration");
    const hintId = `approve-hint-${alice}`;
    await expect(group).toHaveAttribute("aria-describedby", hintId);
    await expect(page.locator(`#${hintId}`)).toBeVisible();
    await expect(group).toHaveAccessibleDescription(/At least 15 minutes/);
    await page.getByTestId("approve-hours").fill("9");
    await expect(group).toHaveAttribute("aria-describedby", `${hintId} approve-duration-error-${alice}`);
  });

  for (const scheme of ["light", "dark"] as const) {
    test(`FR-ADM-05: axe finds no violations on the Access Approver's pages and dialogs (${scheme})`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      for (const path of ["/access-requests", `/access-requests/${alice}`, "/temporary-grants", `/temporary-grants/${aliceGrant}`]) {
        await page.goto(path);
        await ready(page);
        await settled(page);
        await expectAccessible(page);
      }
      await page.goto(`/access-requests/${alice}`);
      await ready(page);
      await settled(page);
      await page.getByTestId("approve").click();
      await page.getByTestId("approve-hours").fill("9");
      await expect(page.getByTestId("approve-duration-error")).toBeVisible();
      await expectAccessible(page);
      await page.keyboard.press("Escape");
      await page.getByTestId("reject").click();
      await expect(page.getByTestId("reject-dialog")).toBeVisible();
      await expectAccessible(page);
    });
  }

  test("FR-ADM-05: the approve dialog is usable with the keyboard", async ({ page }) => {
    await page.goto(`/access-requests/${alice}`);
    await ready(page);
    await settled(page);
    await page.getByTestId("approve").focus();
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("approve-dialog")).toBeVisible();
    await page.getByTestId("approve-hours").focus();
    await page.keyboard.press("Control+A");
    await page.keyboard.type("1");
    await page.getByTestId("approve-confirm").focus();
    await page.keyboard.press("Enter");
    await expect(page.getByTestId("action-result")).toBeVisible();
    expect((await store(page, "access-requests")).find((r) => r.id === alice)!.approved_duration_seconds).toBe(3600);
  });
});

for (const role of ["System Administrator", "Auditor"] as const) {
  test.describe(role, () => {
    test.use({ role });

    test(`FR-ADM-05: a ${role} reads requests and grants but decides nothing`, async ({ page }) => {
      await page.goto("/access-requests");
      await ready(page);
      await expect(page.getByTestId("list-table").locator("tbody tr")).toHaveCount(4);
      await expect(page.getByTestId("pending-badge")).toHaveCount(0);
      await expect(page.getByTestId("approve")).toHaveCount(0);
      await page.goto(`/access-requests/${alice}`);
      await ready(page);
      await expect(page.getByTestId("approve")).toHaveCount(0);
      await expect(page.getByTestId("no-decision")).toHaveCount(0);
      await page.goto(`/temporary-grants/${aliceGrant}`);
      await ready(page);
      await expect(page.getByTestId("action-revoke")).toHaveCount(0);
      await expect(page.getByTestId("request-link")).toBeVisible();
    });
  });
}

test.describe("System Administrator settings", () => {
  test.use({ role: "System Administrator" });

  test("FR-POL-09: the access request decision timeout is a system setting", async ({ page }) => {
    await page.goto("/settings");
    await ready(page);
    const input = field(page, "policy.access_request_pending_timeout_seconds");
    await input.fill("60");
    await page.getByTestId("save").click();
    await expect(page.locator(".ok-field", { has: input }).locator(".ok-error")).toBeVisible();
    await input.fill("7200");
    await page.getByTestId("save").click();
    await expect(page.getByTestId("settings-saved")).toBeVisible();
    const settings = await storedSettings(page);
    expect((settings.policy as Item).access_request_pending_timeout_seconds).toBe(7200);
  });

  test("FR-ADM-05: the person identifier claim is for Keycloak only, and Entra ID needs the profile scope", async ({ page }) => {
    await page.goto("/identity-providers/new");
    await ready(page);
    await expect(field(page, "person_id_claim")).toBeVisible();
    await fill(page, "type", "entra");
    await expect(field(page, "person_id_claim")).toHaveCount(0);
    await fill(page, "display_name", "E2E Entra");
    await fill(page, "issuer", "https://login.example.org/tenant/v2.0");
    await fill(page, "client_id", "e2e-entra-client");
    await fill(page, "client_secret", "e2e-entra-value");
    await fill(page, "entra.tenant_id", "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6aaa");
    await fill(page, "scopes", "openid\nemail");
    await page.getByTestId("save").click();
    await expect(page.locator(".ok-field", { has: field(page, "scopes") }).locator(".ok-error")).toBeVisible();
    expect((await store(page, "identity-providers")).some((i) => i.display_name === "E2E Entra")).toBe(false);
    await fill(page, "scopes", "openid\nprofile\nemail");
    await page.getByTestId("save").click();
    await expect(page.getByTestId("detail-identity-providers")).toBeVisible();
    const entra = (await store(page, "identity-providers")).find((i) => i.display_name === "E2E Entra")!;
    expect(entra.person_id_claim).toBeUndefined();

    await page.goto("/identity-providers/new");
    await ready(page);
    await fill(page, "display_name", "E2E Keycloak");
    await fill(page, "issuer", "https://sso.example.org/realms/e2e");
    await fill(page, "client_id", "e2e-client");
    await fill(page, "client_secret", "e2e-client-value");
    await fill(page, "person_id_claim", "zeroray_person_id");
    await page.getByTestId("save").click();
    await expect(page.getByTestId("detail-identity-providers")).toBeVisible();
    expect((await store(page, "identity-providers")).find((i) => i.display_name === "E2E Keycloak")!.person_id_claim).toBe("zeroray_person_id");
  });

  test("FR-ADM-05: role mappings and API tokens can carry the Access Approver role", async ({ page }) => {
    await page.goto("/admin-role-mappings/new");
    await ready(page);
    await fill(page, "idp_id", "@first");
    await fill(page, "group_id", "grp-team-leads");
    await fill(page, "role", "Access Approver");
    await page.getByTestId("save").click();
    await expect(page.getByTestId("detail-admin-role-mappings")).toBeVisible();
    expect((await store(page, "admin-role-mappings")).find((m) => m.group_id === "grp-team-leads")!.role).toBe("Access Approver");
    await page.goto("/api-tokens/new");
    await ready(page);
    await expect(field(page, "role").locator("option[value='Access Approver']")).toHaveCount(1);
  });
});
