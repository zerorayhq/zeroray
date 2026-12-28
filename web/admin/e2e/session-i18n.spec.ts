// Login, logout and the UI languages (FR-UI-01, FR-ADM-01, ADR-0057): every
// page has help in every shipped language, and switching the language changes
// the whole UI including the help panel.
import { expect, ready, test } from "./fixtures.ts";

test.describe("signed out", () => {
  test.use({ role: null });

  test("sign in through the identity provider and come back to the requested page", async ({ page }) => {
    await page.goto("/rays");
    await expect(page.getByTestId("login-provider")).toHaveText("Sign in with Company login");
    await page.getByTestId("login-provider").click();
    await expect(page.locator("#idp")).toBeVisible();
    await page.getByRole("link", { name: "Auditor" }).click();
    await expect(page.getByTestId("list-rays")).toBeVisible();
    await expect(page.getByTestId("principal-roles")).toContainText("Auditor");
    await page.getByTestId("logout").click();
    await expect(page.getByTestId("login-provider")).toBeVisible();
  });

  test("a cancelled sign-in shows the error on the login page", async ({ page }) => {
    await page.goto("/");
    await page.getByTestId("login-provider").click();
    await page.getByRole("link", { name: "Cancel" }).click();
    await expect(page.getByTestId("login-error")).toBeVisible();
    await expect(page.getByTestId("login-error-request-id")).toHaveText("Request ID: fake-request-1");
  });

  test("a refused sign-in names the reason and the request ID (#395, FR-ADM-02)", async ({ page }) => {
    await page.goto("/?login_error=no_admin_role&request_id=req-395");
    await expect(page.getByTestId("login-error")).toContainText("grant no administrator role");
    await expect(page.getByTestId("login-error-request-id")).toHaveText("Request ID: req-395");
    // The next attempt does not carry the failure along.
    const href = await page.getByTestId("login-provider").getAttribute("href");
    expect(decodeURIComponent(href ?? "")).not.toContain("login_error");
    await page.getByTestId("language").selectOption("cs");
    await expect(page.getByTestId("login-error")).toContainText("neudělují žádnou roli správce");
  });

  test("the login page is available in German", async ({ page }) => {
    await page.goto("/");
    await page.getByTestId("language").selectOption("de");
    await expect(page.getByTestId("login-provider")).toHaveText("Anmelden mit Company login");
    await expect(page.locator("html")).toHaveAttribute("lang", "de");
  });

  test("the login page is available in Czech and Romanian (Moldova) (ADR-0057)", async ({ page }) => {
    await page.goto("/");
    await page.getByTestId("language").selectOption("cs");
    await expect(page.getByTestId("login-provider")).toHaveText("Přihlásit se přes Company login");
    await expect(page.locator("html")).toHaveAttribute("lang", "cs");
    await page.getByTestId("language").selectOption("ro-MD");
    await expect(page.getByTestId("login-provider")).toHaveText("Autentificare cu Company login");
    await expect(page.locator("html")).toHaveAttribute("lang", "ro-MD");
  });
});

const pages: [string, string][] = [
  ["/", "dashboard"],
  ["/issues", "issues"],
  ["/applications", "applications"],
  ["/policies", "policies"],
  ["/webhook-endpoints", "webhook-endpoints"],
  ["/ray-groups", "ray-groups"],
  ["/rays", "rays"],
  ["/enrollment-tokens", "enrollment-tokens"],
  ["/identity-providers", "identity-providers"],
  ["/sessions", "sessions"],
  ["/certificates", "certificates"],
  ["/audit-events", "audit-events"],
  ["/recordings", "recordings"],
  ["/siem-destinations", "siem-destinations"],
  ["/settings", "settings"],
  ["/admin-role-mappings", "admin-role-mappings"],
  ["/api-tokens", "api-tokens"],
];

test("every page has context help in every shipped language", async ({ page }) => {
  await page.goto("/");
  await ready(page);
  // The help panel is open by default.
  await expect(page.getByTestId("help-panel")).toBeVisible();
  // German last, so the UI text checks below run in German.
  for (const language of ["en", "it", "ru", "bg", "cs", "ro-MD", "de"]) {
    await page.getByTestId("language").selectOption(language);
    await expect(page.locator("html")).toHaveAttribute("lang", language);
    for (const [path, help] of pages) {
      await page.goto(path);
      await ready(page);
      const content = page.getByTestId("help-content");
      await expect(content).toHaveAttribute("data-help-page", help);
      await expect(content.locator("h3").first()).toBeVisible();
      await expect(page.getByTestId("help-panel")).toHaveAttribute("lang", language);
    }
  }
  // German UI text, not only the help.
  await expect(page.getByTestId("nav-applications")).toHaveText("Anwendungen");
  await expect(page.getByTestId("logout")).toHaveText("Abmelden");
});
