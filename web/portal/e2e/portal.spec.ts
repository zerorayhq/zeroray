// Portal flows against the IF-6 fake (WS8 acceptance criteria, issue #35).
import type { Page } from "@playwright/test";
import { expect, signIn, test } from "./fixtures.ts";

test.describe("one identity provider", () => {
  test("FR-IDN-05 FR-IDN-01: with one identity provider the portal goes straight to it and on to the launcher (#146)", async ({ page }) => {
    await page.goto("/");
    await expect(page.locator("#idp")).toHaveText("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a71");
    await page.locator("#continue").click();
    await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
    await expect(page.getByTestId("session-button")).toContainText("Alice Novak");
  });

  test("FR-IDN-05: a visit soon after an automatic attempt shows the login page instead of looping", async ({ page }) => {
    await page.goto("/");
    await expect(page.locator("#idp")).toBeVisible();
    // Back without a session, as after a sign-in that did not complete.
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await expect(page.getByTestId("provider")).toHaveCount(1);
    await expect(page.getByTestId("login-email")).toHaveCount(0);
    await page.getByRole("button", { name: "Sign in with Company login" }).click();
    await page.locator("#continue").click();
    await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
  });

  test("FR-ACC-04: the launcher lists exactly the allowed applications and searches them", async ({ page }) => {
    await signIn(page);
    const apps = page.getByTestId("app");
    await expect(apps).toHaveCount(6);
    await expect(apps.locator(".app-name")).toHaveText(["CRM", "Design desktop", "Finance", "Ops bastion", "Payroll", "Wiki"]);
    await expect(page.getByTestId("recorded-tag")).toHaveCount(1);
    await page.getByTestId("search").fill("ledger");
    await expect(apps).toHaveCount(1);
    await expect(apps.first()).toContainText("Finance");
    await page.getByTestId("search").fill("nothing like this");
    await expect(page.getByText("No application matches “nothing like this”.")).toBeVisible();
  });

  test("FR-ACC-03: launching a remote application opens the remote session shell", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Design desktop" }).click();
    await expect(page).toHaveURL(/\/session\/0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a77$/);
    await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
    await expect(page.getByTestId("recording-indicator")).toHaveCount(0);
  });

  test("FR-ACC-02: launching a web application hands off to the application host", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open CRM" }).click();
    await expect(page.locator("#app-home")).toHaveText("crm");
    await expect(page.locator("#ticket")).toHaveText("e2e-ticket");
  });

  test("denied launch shows the access-denied page with reason and request ID", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Finance" }).click();
    await expect(page.getByRole("heading", { name: "Access denied" })).toBeVisible();
    await expect(page.getByText("You are not allowed to open Finance right now.")).toBeVisible();
    await expect(page.getByTestId("denied-reason")).toHaveAttribute("data-reason", "policy_denied");
    await expect(page.getByTestId("request-id")).toContainText("req-e2e-access_denied");
    await page.getByRole("link", { name: "Back to applications" }).click();
    await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
  });

  test("pending decision shows the waiting page, which resolves", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Payroll" }).click();
    await expect(page.getByRole("heading", { name: "Waiting for approval" })).toBeVisible();
    await expect(page.locator("#app-home")).toHaveText("payroll", { timeout: 10_000 });
  });

  test("FR-REC-02: a recorded remote application shows the notice before start and the indicator throughout", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Ops bastion" }).click();
    await expect(page.getByRole("heading", { name: "This session will be recorded" })).toBeVisible();
    await expect(page.getByTestId("recording-notice-text")).toHaveText("This session is recorded for audit purposes.");
    const before = await (await page.request.get("/__e2e/session")).json();
    expect(before.session.launches).toEqual([]);
    await page.getByTestId("recording-accept").click();
    await expect(page.getByTestId("remote-shell")).toBeVisible();
    await expect(page.getByTestId("recording-indicator")).toBeVisible();
    await expect(page.getByTestId("recording-indicator")).toContainText("Recording");
    await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
    await expect(page.getByTestId("recording-indicator")).toBeVisible();
    await page.getByTestId("remote-close").click();
    await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
  });

  test("declining the recording notice does not launch", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Ops bastion" }).click();
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
    const after = await (await page.request.get("/__e2e/session")).json();
    expect(after.session.launches).toEqual([]);
  });

  test("FR-IDN-06: logout ends the session and shows the signed-out page", async ({ page }) => {
    await signIn(page);
    await page.getByTestId("session-button").click();
    await expect(page.getByTestId("session-panel")).toContainText("alice@example.com");
    await page.getByTestId("logout").click();
    await expect(page.getByRole("heading", { name: "You are signed out" })).toBeVisible();
    const after = await (await page.request.get("/__e2e/session")).json();
    expect(after.session.logged_in).toBe(false);
    // The session reset the automatic attempt: the next visit signs in again.
    await page.goto("/");
    await expect(page.locator("#idp")).toBeVisible();
  });

  test("FR-IDN-05: an application opened without a session returns to the application after login (#146)", async ({ page, baseURL }) => {
    const app = new URL("/__app/opened-directly", baseURL).href;
    const binding = "q3cZ8m1Yy0n6E2kT9vB4hW7xL5rJ0dA1sF3gH6jK8lM";
    await page.goto(`/?return_to=${encodeURIComponent(app)}&binding=${binding}`);
    await page.locator("#continue").click();
    await expect(page.locator("#app-home")).toHaveText("opened-directly");
    // The handoff binding reached auth/start with the return address (#147).
    await expect(page.locator("#binding")).toHaveText(binding);
  });

  test("a deep link returns to the requested page after login", async ({ page }) => {
    await page.goto("/launch/0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74");
    await page.locator("#continue").click();
    await expect(page.getByRole("heading", { name: "Access denied" })).toBeVisible();
  });
});

test.describe("two identity providers", () => {
  test.use({ scenario: "two-idps" });

  test("FR-IDN-02: login with two identity providers offers both and routes by email domain", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByTestId("provider")).toHaveCount(2);
    await page.getByTestId("login-email").fill("bob@partner.example");
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.locator("#idp")).toHaveText("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f");
    await page.locator("#continue").click();
    await expect(page.getByTestId("session-button")).toContainText("Bob Partner");
  });

  test("FR-IDN-02: an unknown email domain asks the user to pick a provider", async ({ page }) => {
    await page.goto("/");
    await page.getByTestId("login-email").fill("carol@elsewhere.example");
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.getByRole("alert")).toContainText("No sign-in method matches this address");
    await page.getByRole("button", { name: "Sign in with Partner login" }).click();
    await expect(page.locator("#idp")).toHaveText("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f");
  });

  test("FR-IDN-02: an unrouted login_hint from auth/start fills the email field and goes on to the provider", async ({ page }) => {
    await page.goto("/?login_hint=carol%40elsewhere.example");
    await expect(page.getByTestId("login-email")).toHaveValue("carol@elsewhere.example");
    await page.getByRole("button", { name: "Sign in with Partner login" }).click();
    await expect(page.locator("#login-hint")).toHaveText("carol@elsewhere.example");
  });

  test("FR-IDN-06: logout continues to the identity provider's end-session page", async ({ page }) => {
    await signIn(page, "Partner login");
    await page.getByTestId("session-button").click();
    await page.getByTestId("logout").click();
    await expect(page.locator("#idp-logged-out")).toBeVisible();
  });

  test("FR-IDN-04: prompt=login shows the login page despite a session and goes on to the provider with it", async ({ page, baseURL }) => {
    await signIn(page);
    const back = new URL("/launch/0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74", baseURL).href;
    await page.goto(`/?prompt=login&return_to=${encodeURIComponent(back)}`);
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await page.getByRole("button", { name: "Sign in with Partner login" }).click();
    await expect(page.locator("#idp")).toHaveText("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7f");
    await expect(page.locator("#prompt")).toHaveText("login");
  });
});

test.describe("second factor required", () => {
  test.use({ scenario: "second-factor" });

  test("FR-IDN-04: a denial for a missing second factor offers a new sign-in that returns to the application", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Finance" }).click();
    await expect(page.getByRole("heading", { name: "Access denied" })).toBeVisible();
    await expect(page.getByTestId("denied-reason")).toHaveAttribute("data-reason", "second_factor_required");
    await expect(
      page.getByText("Your sign-in did not use a second factor. Sign in again with your security key or one-time code."),
    ).toBeVisible();
    const signInAgain = page.getByTestId("denied-sign-in");
    await expect(signInAgain).toHaveText("Sign in again");
    const href = new URL((await signInAgain.getAttribute("href")) ?? "", page.url());
    expect(href.pathname).toBe("/api/portal/v1/auth/start");
    expect(href.searchParams.get("prompt")).toBe("login");
    expect(new URL(href.searchParams.get("return_to") ?? "").pathname).toBe("/launch/0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74");
    await signInAgain.click();
    await expect(page.locator("#prompt")).toHaveText("login");
    await page.locator("#continue").click();
    await expect(page.locator("#app-home")).toHaveText("finance");
  });
});

test.describe("logout through the identity provider", () => {
  test.use({ scenario: "idp-logout" });

  test("FR-IDN-06: after the identity provider's end-session page the portal shows the signed-out page", async ({ page }) => {
    await signIn(page);
    await page.getByTestId("session-button").click();
    await page.getByTestId("logout").click();
    await expect(page).toHaveURL(/\/logged-out$/);
    await expect(page.getByRole("heading", { name: "You are signed out" })).toBeVisible();
    // The signed-out page does not start a new sign-in on its own (#146).
    await expect(page.getByTestId("logged-out")).toBeVisible();
    const after = await (await page.request.get("/__e2e/session")).json();
    expect(after.session.logged_in).toBe(false);
    // Signing in again goes straight to the only identity provider.
    await page.getByRole("link", { name: "Sign in again" }).click();
    await expect(page.locator("#idp")).toBeVisible();
  });
});

test.describe("no applications", () => {
  test.use({ scenario: "no-apps" });

  test("FR-ACC-04: the launcher says so when nothing is allowed", async ({ page }) => {
    await signIn(page);
    await expect(page.getByTestId("launcher-empty")).toBeVisible();
  });
});

test.describe("pages without a session", () => {
  test("login callback failure shows the error page", async ({ page }) => {
    await page.goto("/api/portal/v1/auth/callback?state=x");
    await expect(page.getByRole("heading", { name: "Something went wrong" })).toBeVisible();
    await expect(page.getByText("Signing in did not succeed. Try again.")).toBeVisible();
  });

  test("FR-IDN-04: a forced sign-in without a new authentication explains what happened", async ({ page }) => {
    await page.goto("/error?code=reauthentication_failed&request_id=req-1");
    await expect(page.getByRole("heading", { name: "Something went wrong" })).toBeVisible();
    await expect(page.getByText("The identity provider did not ask you to sign in again.", { exact: false })).toBeVisible();
  });

  test("FR-IDN-04: the application host denied page explains a missing second factor", async ({ page }) => {
    await page.goto("/.zeroray/denied?reason=second_factor_required");
    await expect(page.getByTestId("denied-reason")).toHaveAttribute("data-reason", "second_factor_required");
    await expect(page.getByText("Your sign-in did not use a second factor.", { exact: false })).toBeVisible();
    // The new sign-in goes through the data plane's /.zeroray/login, which
    // adds this host's handoff binding (IF-6 appHostLogin, ADR-0065).
    await expect(page.getByTestId("denied-sign-in")).toHaveAttribute("href", "/.zeroray/login?prompt=login");
    await expect(page.getByRole("link", { name: "Back to applications" })).toHaveAttribute("href", "/.zeroray/portal");
  });

  test("FR-IDN-04: the second-factor sign-in returns to the denied path (ADR-0094 item 4)", async ({ page }) => {
    await page.goto(`/.zeroray/denied?reason=second_factor_required&return_to=${encodeURIComponent("/reports/2026?view=month")}`);
    await expect(page.getByTestId("denied-sign-in")).toHaveAttribute(
      "href",
      "/.zeroray/login?prompt=login&return_to=%2Freports%2F2026%3Fview%3Dmonth",
    );
    // A return_to that would leave the host is replaced by "/".
    await page.goto(`/.zeroray/denied?reason=second_factor_required&return_to=${encodeURIComponent("//evil.example/x")}`);
    await expect(page.getByTestId("denied-sign-in")).toHaveAttribute("href", "/.zeroray/login?prompt=login");
  });

  // The page the waiting page retries may move on (the fake portal starts a
  // sign-in without a session), so the tests record every navigation.
  const navigations = (page: Page): URL[] => {
    const seen: URL[] = [];
    page.on("framenavigated", (frame) => {
      if (frame === page.mainFrame()) seen.push(new URL(frame.url()));
    });
    return seen;
  };

  test("FR-POL-05: the waiting page on an application host retries the denied path (ADR-0094 item 4)", async ({ page }) => {
    const seen = navigations(page);
    await page.goto(`/.zeroray/denied?reason=pending&return_to=${encodeURIComponent("/reports/2026?view=month")}`);
    await expect(page.getByTestId("pending")).toBeVisible();
    const origin = new URL(page.url()).origin;
    await expect
      .poll(() => seen.some((u) => u.origin === origin && u.pathname === "/reports/2026" && u.search === "?view=month"), { timeout: 10_000 })
      .toBe(true);
  });

  test("FR-POL-05, FR-IDN-05: the waiting page never retries another host or a reserved path", async ({ page }) => {
    for (const bad of ["//evil.example/x", "https://evil.example/", "javascript:alert(1)", "/.zeroray/logout", "/%2Ezeroray/logout"]) {
      const seen = navigations(page);
      await page.goto(`/.zeroray/denied?reason=pending&return_to=${encodeURIComponent(bad)}`);
      await expect(page.getByTestId("pending")).toBeVisible();
      const origin = new URL(page.url()).origin;
      const start = seen.length;
      await expect.poll(() => seen.slice(start).some((u) => u.origin === origin && u.pathname === "/" && u.search === ""), { timeout: 10_000 }).toBe(true);
      expect(seen.some((u) => u.hostname === "evil.example" || u.pathname.startsWith("/.zeroray/logout") || u.protocol === "javascript:")).toBe(false);
      page.removeAllListeners("framenavigated");
    }
  });

  test("FR-IDN-04: an invalid prompt at /.zeroray/login explains what happened", async ({ page }) => {
    await page.goto("/.zeroray/error?code=prompt_invalid&request_id=req-1");
    await expect(page.getByRole("heading", { name: "Something went wrong" })).toBeVisible();
    await expect(page.getByText("The sign-in link is not valid. Open the application again.")).toBeVisible();
  });

  test("application host denied page renders without the Portal API", async ({ page }) => {
    // Navigations wait for "commit" only (fixtures.ts, issue #84); the status
    // and the rendered page are what this test checks.
    const response = await page.goto("/.zeroray/denied?reason=no_policy&request_id=req-1");
    expect(response?.status()).toBe(403);
    await expect(page.getByRole("heading", { name: "Access denied" })).toBeVisible();
    await expect(page.getByTestId("denied-reason")).toHaveAttribute("data-reason", "no_policy");
    // FR-ACC-01, FR-IDN-06: "/" on an application host is the application; the
    // way back is IF-6 appHostPortal, which keeps the application cookie, and
    // no link on the page signs out (#170, #178).
    await expect(page.getByRole("link", { name: "Back to applications" })).toHaveAttribute("href", "/.zeroray/portal");
    await expect(page.locator("a.brand")).toHaveAttribute("href", "/.zeroray/portal");
    await expect(page.locator('a[href^="/.zeroray/logout"]')).toHaveCount(0);
  });

  test("FR-ACC-01, FR-IDN-06: the application host error page links back to the launcher without signing out", async ({ page }) => {
    await page.goto("/.zeroray/error?code=ticket_invalid&request_id=req-1");
    await expect(page.getByRole("heading", { name: "Something went wrong" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Back to applications" })).toHaveAttribute("href", "/.zeroray/portal");
    await expect(page.locator('a[href^="/.zeroray/logout"]')).toHaveCount(0);
  });

  test("FR-IDN-05: a handoff ticket opened in another browser explains what to do", async ({ page }) => {
    await page.goto("/.zeroray/error?code=handoff_binding_mismatch&request_id=req-1");
    await expect(page.getByRole("heading", { name: "Something went wrong" })).toBeVisible();
    await expect(page.getByText("The sign-in link was opened in another browser or its sign-in data is missing.", { exact: false })).toBeVisible();
  });

  test("a malformed path shows the not-found page instead of crashing", async ({ page }) => {
    await signIn(page);
    await page.goto("/launch/%E0");
    await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
  });
});
