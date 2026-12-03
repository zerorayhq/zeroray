// Language, catalog use and narrow screens (FR-UI-01, FR-ACC-01, ADR-0057).
import { expect, loginReady, signIn, test } from "./fixtures.ts";

test.describe("German browser", () => {
  test.use({ locale: "de-DE" });

  test("FR-UI-01: the portal follows a German browser and sends the language to the API", async ({ page }) => {
    await page.goto("/");
    await page.locator("#continue").click();
    await expect(page.getByRole("heading", { name: "Anwendungen" })).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("lang", "de");
    await page.getByRole("link", { name: "Ops bastion öffnen" }).click();
    await expect(page.getByTestId("recording-notice-text")).toHaveText("Diese Sitzung wird zu Prüfzwecken aufgezeichnet.");
    await page.getByTestId("recording-accept").click();
    await expect(page.getByTestId("recording-indicator")).toContainText("Aufnahme");
  });
});

test.describe("login page", () => {
  // With one identity provider the login page goes straight to it (#146);
  // two providers keep the page on screen.
  test.use({ scenario: "two-idps" });

  test("FR-UI-01: the user can switch the language and the choice is kept", async ({ page }) => {
    await page.goto("/");
    await page.getByTestId("language-switch").selectOption("de");
    await expect(page.getByRole("heading", { name: "Anmelden" })).toBeVisible();
    await loginReady(page);
    await page.reload();
    await expect(page.getByRole("heading", { name: "Anmelden" })).toBeVisible();
    await page.getByTestId("language-switch").selectOption("en");
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  });

  test("FR-UI-01: every shipped language can be chosen (ADR-0057)", async ({ page }) => {
    await page.goto("/");
    const headings: Record<string, string> = { it: "Accedi", ru: "Вход", bg: "Вход", cs: "Přihlášení", "ro-MD": "Autentificare" };
    for (const [lang, heading] of Object.entries(headings)) {
      await page.getByTestId("language-switch").selectOption(lang);
      await expect(page.locator("html")).toHaveAttribute("lang", lang);
      await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
    }
  });

  test.describe("Czech browser", () => {
    test.use({ locale: "cs-CZ" });

    test("FR-UI-01: the portal follows a Czech browser (ADR-0057)", async ({ page }) => {
      await page.goto("/");
      await expect(page.getByRole("heading", { name: "Přihlášení" })).toBeVisible();
      await expect(page.locator("html")).toHaveAttribute("lang", "cs");
    });
  });
});

test.describe("360 px wide screen", () => {
  // Two identity providers keep the login page, the widest one, on screen.
  test.use({ viewport: { width: 360, height: 740 }, scenario: "two-idps" });

  // Every shipped language, since translated labels are often longer than
  // the English ones (FR-ACC-01, FR-UI-01, ADR-0057).
  const deniedTitles: Record<string, string> = {
    en: "Access denied",
    de: "Zugriff verweigert",
    it: "Accesso negato",
    ru: "Доступ запрещён",
    bg: "Достъпът е отказан",
    cs: "Přístup odepřen",
    "ro-MD": "Acces refuzat",
  };
  for (const [lang, deniedTitle] of Object.entries(deniedTitles)) {
    test(`FR-ACC-01: pages fit 360 px without horizontal scrolling (${lang})`, async ({ page }) => {
      const noOverflow = async () => {
        const width = await page.evaluate(() => document.documentElement.scrollWidth);
        expect(width).toBeLessThanOrEqual(360);
      };
      await page.goto("/");
      await page.getByTestId("language-switch").selectOption(lang);
      await expect(page.locator("html")).toHaveAttribute("lang", lang);
      await loginReady(page);
      await noOverflow();
      // signIn() matches English labels; sign in by test id instead.
      await page.getByTestId("provider").first().click();
      await expect(page.locator("#idp")).toBeVisible();
      await page.locator("#continue").click();
      await expect(page.getByTestId("app-list").or(page.getByTestId("launcher-empty"))).toBeVisible();
      await noOverflow();
      await page.getByTestId("session-button").click();
      await expect(page.getByTestId("logout")).toBeInViewport();
      await noOverflow();
      await page.goto("/denied?application=0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a74&reason=context_changed&request_id=req-01JD8Q4K2M7N9P3R5T");
      await expect(page.getByRole("heading", { name: deniedTitle })).toBeVisible();
      await noOverflow();
      // Time-limited access requests (FR-POL-09, ADR-0069).
      await page.goto("/requests/new");
      await expect(page.getByTestId("request-form")).toBeVisible();
      await page.getByTestId("request-application").selectOption({ index: 1 });
      await page.getByTestId("request-custom").check();
      await page.getByTestId("request-submit").click();
      await expect(page.getByTestId("request-justification-error")).toBeVisible();
      await noOverflow();
      await page.goto("/requests");
      await expect(page.getByTestId("request-list")).toBeVisible();
      await noOverflow();
    });
  }
});

// WCAG 2.1 contrast ratio of a tag's text on its own background.
async function tagContrast(page: import("@playwright/test").Page, testId: string): Promise<number> {
  return page.getByTestId(testId).first().evaluate((el) => {
    const rgb = (value: string) => (value.match(/[\d.]+/g) ?? []).slice(0, 3).map(Number);
    const lum = (c: number[]) => {
      const [r, g, b] = c.map((v) => {
        const x = v / 255;
        return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
    };
    const style = getComputedStyle(el);
    const a = lum(rgb(style.color));
    const b = lum(rgb(style.backgroundColor));
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  });
}

for (const colorScheme of ["light", "dark"] as const) {
  test.describe(`${colorScheme} color scheme`, () => {
    test.use({ colorScheme });

    test(`FR-ACC-01: the recorded tag on application tiles has AA text contrast (${colorScheme})`, async ({ page }) => {
      await signIn(page);
      await expect(page.getByTestId("recorded-tag")).toBeVisible();
      expect(await tagContrast(page, "recorded-tag")).toBeGreaterThanOrEqual(4.5);
    });
  });
}
