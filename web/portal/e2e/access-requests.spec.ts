// Time-limited access requests in the portal (FR-POL-09, FR-POL-08,
// priority L, ADR-0069 UI flows): against the IF-6 fake (e2e/server/requests_test.go).
import type { Page } from "@playwright/test";
import { expect, expectAccessible, signIn, test } from "./fixtures.ts";

async function openRequestForm(page: Page): Promise<void> {
  await signIn(page);
  await page.getByTestId("nav-request-access").click();
  await expect(page.getByRole("heading", { name: "Request access" })).toBeVisible();
  await expect(page.getByTestId("request-form")).toBeVisible();
}

async function openMyRequests(page: Page): Promise<void> {
  await signIn(page);
  await page.getByTestId("nav-my-requests").click();
  await expect(page.getByRole("heading", { name: "My requests" })).toBeVisible();
  await expect(page.getByTestId("request-list")).toBeVisible();
}

test("FR-POL-08: the launcher shows when temporary access ends and links to the request pages", async ({ page }) => {
  await signIn(page);
  const wiki = page.getByRole("link", { name: "Open Wiki" });
  await expect(wiki.getByTestId("temporary-tag")).toContainText("Access until");
  await expect(wiki.getByTestId("temporary-tag")).toContainText("2026");
  // The end time is read once, as part of the tile's accessible name, not
  // again as its description (#142).
  await expect(wiki).toHaveAccessibleName(/Access until /);
  await expect(wiki).toHaveAccessibleDescription("");
  await expect(page.getByTestId("temporary-tag")).toHaveCount(1);
  await expect(page.getByRole("navigation", { name: "Access requests" }).getByRole("link")).toHaveText(["Request access", "My requests"]);
});

test("FR-POL-09: a request with a valid duration is sent and shows as pending, with the hint not to enter secrets", async ({ page }) => {
  await openRequestForm(page);
  const select = page.getByTestId("request-application");
  await expect(select.locator("option")).toHaveText(["Choose an application", "Finance ledger (Web application)", "Production database host (Terminal (SSH))"]);
  await select.selectOption({ label: "Production database host (Terminal (SSH))" });
  // Presets within the maximum of 4 hours only.
  await expect(page.getByTestId("request-max")).toHaveText("You can request up to 4 h.");
  await expect(page.getByRole("radio")).toHaveCount(4);
  await expect(page.getByRole("radio", { name: "8 h" })).toHaveCount(0);
  await select.selectOption({ label: "Finance ledger (Web application)" });
  await expect(page.getByRole("radio", { name: "8 h" })).toBeVisible();
  await expect(page.getByRole("radio", { name: "1 h" })).toBeChecked();
  await page.getByRole("radio", { name: "2 h" }).check();

  const hint = page.getByTestId("request-secrets-hint");
  await expect(hint).toHaveText("Do not enter passwords or other secrets. Approvers see this text, and it is kept in the audit log.");
  const field = page.getByRole("textbox", { name: "Justification" });
  await expect(field).toHaveAccessibleDescription(/Do not enter passwords or other secrets/);
  await field.fill("Month-end close:\nreconcile the November accounts (ticket FIN-2211).");
  await expect(page.getByText("67 of 1000 characters")).toBeVisible();

  const sent = page.waitForRequest((r) => r.url().endsWith("/api/portal/v1/access-requests") && r.method() === "POST");
  await page.getByTestId("request-submit").click();
  const body = (await sent).postDataJSON() as Record<string, unknown>;
  expect(body).toEqual({
    application_id: "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a78",
    duration_seconds: 7200,
    justification: "Month-end close:\nreconcile the November accounts (ticket FIN-2211).",
  });

  await expect(page.getByRole("heading", { name: "My requests" })).toBeVisible();
  await expect(page.getByTestId("requests-message")).toHaveText("Your request was sent. The decision will appear here.");
  const created = page.getByTestId("access-request").first();
  await expect(created).toHaveAttribute("data-status", "pending");
  await expect(created.getByRole("heading")).toHaveText("Finance ledger");
  await expect(created.getByTestId("request-status")).toHaveText("Waiting for a decision");
  await expect(created).toContainText("2 h");
  await expect(created.getByTestId("request-deadline")).toBeVisible();
  await expect(created.getByTestId("request-cancel")).toBeVisible();

  // A pending request takes the application off the requestable list.
  await page.goto("/requests/new");
  await expect(page.getByTestId("request-application").locator("option")).toHaveCount(2);
});

test("FR-POL-09: an out-of-range duration and an empty justification are refused before sending", async ({ page }) => {
  await openRequestForm(page);
  let posts = 0;
  page.on("request", (r) => {
    if (r.method() === "POST" && r.url().includes("/access-requests")) posts++;
  });
  await page.getByTestId("request-submit").click();
  await expect(page.getByText("Choose an application.")).toBeVisible();
  await expect(page.getByTestId("request-justification-error")).toHaveText("Enter a justification.");
  // Focus moves to the first invalid field (#142).
  await expect(page.getByTestId("request-application")).toBeFocused();

  await page.getByTestId("request-application").selectOption({ label: "Production database host (Terminal (SSH))" });
  await page.getByTestId("request-custom").check();
  const minutes = page.getByRole("textbox", { name: "Duration in minutes" });
  await minutes.fill("300");
  await page.getByTestId("request-justification").fill("   ");
  // Record aria-invalid at the moment focus arrives on a field, so the
  // check sees what a screen reader announces (#181 review).
  await page.evaluate(() => {
    const seen: (string | null)[] = [];
    (window as unknown as { focusAriaInvalid: (string | null)[] }).focusAriaInvalid = seen;
    document.addEventListener("focusin", (e) => {
      const el = e.target as HTMLElement;
      if (el.tagName === "INPUT" || el.tagName === "SELECT" || el.tagName === "TEXTAREA") {
        seen.push(el.getAttribute("aria-invalid"));
      }
    });
  });
  await page.getByTestId("request-submit").click();
  await expect(page.getByTestId("request-duration-error")).toHaveText("Enter a duration from 15 minutes up to 4 h.");
  await expect(minutes).toHaveAttribute("aria-invalid", "true");
  await expect(minutes).toBeFocused();
  // Focus lands on a field that already carries its error (#181 review).
  expect(await page.evaluate(() => (window as unknown as { focusAriaInvalid: (string | null)[] }).focusAriaInvalid)).toEqual(["true"]);
  await expect(page.getByTestId("request-justification-error")).toHaveText("Enter a justification.");
  await minutes.fill("10");
  await expect(page.getByTestId("request-duration-error")).toHaveText("Enter a duration from 15 minutes up to 4 h.");
  await minutes.fill("90.5");
  await expect(page.getByTestId("request-duration-error")).toHaveText("Enter the duration as a whole number of minutes.");
  expect(posts).toBe(0);

  // 90 minutes is valid and is sent as 5400 seconds.
  await minutes.fill("90");
  await page.getByTestId("request-justification").fill("Rotate the replica certificates (CHG-77).");
  await expect(page.getByTestId("request-duration-error")).toHaveCount(0);
  const sent = page.waitForRequest((r) => r.url().endsWith("/api/portal/v1/access-requests") && r.method() === "POST");
  await page.getByTestId("request-submit").click();
  expect(((await sent).postDataJSON() as { duration_seconds: number }).duration_seconds).toBe(5400);
  await expect(page.getByTestId("access-request").first()).toContainText("1 h 30 min");
});

test.describe("policy changed after the list was loaded", () => {
  test.use({ scenario: "policy-changed" });

  test("FR-POL-09: a duration the control plane refuses shows the refusal inline (422 duration_out_of_range)", async ({ page }) => {
    await openRequestForm(page);
    await page.getByTestId("request-application").selectOption({ label: "Finance ledger (Web application)" });
    await page.getByRole("radio", { name: "8 h" }).check();
    await page.getByTestId("request-justification").fill("Quarter close.");
    await page.getByTestId("request-submit").click();
    await expect(page.getByTestId("request-refusal")).toHaveText(
      "The duration is longer than this application currently allows. Choose a shorter duration.",
    );
    await expect(page.getByRole("heading", { name: "Request access" })).toBeVisible();
    // A shorter duration is accepted.
    await page.getByRole("radio", { name: "4 h" }).check();
    await page.getByTestId("request-submit").click();
    await expect(page.getByTestId("requests-message")).toBeVisible();
  });
});

test.describe("nothing requestable", () => {
  test.use({ scenario: "no-requestable" });

  test("FR-POL-09: the request page says when nothing can be requested", async ({ page }) => {
    await signIn(page);
    await page.goto("/requests/new");
    await expect(page.getByTestId("requestable-empty")).toHaveText("There are no applications you can request access to right now.");
  });
});

test("FR-POL-09: statuses, the approver's comment and the access window are shown", async ({ page }) => {
  await openMyRequests(page);
  const items = page.getByTestId("access-request");
  await expect(items).toHaveCount(4);
  await expect(items.getByTestId("request-status")).toHaveText(["Waiting for a decision", "Approved", "Rejected", "Expired without a decision"]);
  const approved = items.nth(1);
  await expect(approved.getByTestId("request-comment")).toHaveText("Approved for two hours; ask again if you need more time.");
  await expect(approved.getByTestId("request-grant")).toHaveAttribute("data-grant-status", "active");
  await expect(approved.getByTestId("request-grant")).toContainText("Access active until");
  await expect(approved.getByTestId("request-cancel")).toHaveCount(0);
  await expect(items.nth(2).getByTestId("request-comment")).toHaveText("Please name the ticket you are working on.");
  await expect(items.nth(3).getByTestId("request-comment")).toHaveCount(0);
  await expect(page.getByTestId("request-cancel")).toHaveCount(1);
});

test("FR-POL-09: the user cancels a pending request", async ({ page }) => {
  await openRequestForm(page);
  await page.getByTestId("request-application").selectOption({ label: "Finance ledger (Web application)" });
  await page.getByTestId("request-justification").fill("Check one invoice.");
  await page.getByTestId("request-submit").click();
  const created = page.getByTestId("access-request").first();
  await expect(created).toHaveAttribute("data-status", "pending");
  await created.getByTestId("request-cancel").click();
  await expect(page.getByTestId("requests-message")).toHaveText("The request was cancelled.");
  await expect(created).toHaveAttribute("data-status", "cancelled");
  await expect(created.getByTestId("request-status")).toHaveText("Cancelled");
  await expect(created.getByTestId("request-cancel")).toHaveCount(0);
});

test("FR-POL-09: cancelling a request an approver decided meanwhile says it is no longer pending (409)", async ({ page }) => {
  await openMyRequests(page);
  const race = page.locator('[data-testid="access-request"][data-request-id="0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e02"]');
  await race.getByTestId("request-cancel").click();
  await expect(page.getByTestId("requests-error")).toHaveText("This request is no longer pending. The list was updated.");
  await expect(race).toHaveAttribute("data-status", "approved");
  await expect(race.getByTestId("request-cancel")).toHaveCount(0);
});

for (const colorScheme of ["light", "dark"] as const) {
  test.describe(`accessibility (${colorScheme})`, () => {
    test.use({ colorScheme });

    test(`FR-UI-01: axe finds no violations on the request pages and the launcher (${colorScheme})`, async ({ page }) => {
      await signIn(page);
      await expectAccessible(page);
      await page.goto("/requests/new");
      await expect(page.getByTestId("request-form")).toBeVisible();
      await page.getByTestId("request-application").selectOption({ label: "Finance ledger (Web application)" });
      await page.getByTestId("request-custom").check();
      await page.getByTestId("request-submit").click();
      await expect(page.getByTestId("request-justification-error")).toBeVisible();
      await expectAccessible(page);
      await page.goto("/requests");
      await expect(page.getByTestId("request-list")).toBeVisible();
      await page.locator('[data-request-id="0193b1c0-4a2e-7c11-8f3d-5a6b7c8d9e02"]').getByTestId("request-cancel").click();
      await expect(page.getByTestId("requests-error")).toBeVisible();
      await expectAccessible(page);
    });
  });
}

test.describe("German", () => {
  test.use({ locale: "de-DE" });

  test("FR-UI-01: the request pages are translated and pass axe", async ({ page }) => {
    await page.goto("/");
    await page.locator("#continue").click();
    await expect(page.getByRole("heading", { name: "Anwendungen" })).toBeVisible();
    await page.getByRole("link", { name: "Zugriff anfordern" }).click();
    await expect(page.getByRole("heading", { name: "Zugriff anfordern" })).toBeVisible();
    await expect(page.getByTestId("request-secrets-hint")).toContainText("Geben Sie keine Passwörter");
    await expectAccessible(page);
    await page.getByRole("link", { name: "Meine Anfragen" }).click();
    await expect(page.getByRole("heading", { name: "Meine Anfragen" })).toBeVisible();
    await expect(page.getByTestId("request-status").first()).toHaveText("Wartet auf Entscheidung");
    await expectAccessible(page);
  });
});
