// Accessibility (WS7 acceptance criteria): automated axe checks (WCAG 2.1 A
// and AA, including colour contrast) on every page in light and dark
// schemes and both languages, and keyboard access to the main flows.
import { expect, expectAccessible, ready, settled, store, test } from "./fixtures.ts";

const pages = [
  "/",
  "/issues",
  "/applications",
  "/applications/new",
  "/policies",
  "/policies/new",
  "/webhook-endpoints",
  "/ray-groups",
  "/rays",
  "/enrollment-tokens/new",
  "/identity-providers/new",
  "/sessions",
  "/certificates",
  "/audit-events",
  "/recordings",
  "/siem-destinations/new",
  "/settings",
  "/admin-role-mappings",
  "/api-tokens/new",
  // Time-limited access (FR-ADM-05, priority L, ADR-0069).
  "/access-requests",
  "/temporary-grants",
];

// One test per page and scheme, so a loaded CI runner stays within the
// per-test timeout.
for (const scheme of ["light", "dark"] as const) {
  for (const path of pages) {
    test(`axe finds no violations on ${path} (${scheme})`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      await page.goto(path);
      await ready(page);
      await settled(page);
      await expectAccessible(page);
    });
  }
}

test("axe finds no violations on detail pages, dialogs and the help panel (German)", async ({ page }) => {
  // Walks seven detail pages and a dialog in one test.
  test.slow();
  await page.goto("/");
  await ready(page);
  await page.getByTestId("language").selectOption("de");
  await expect(page.getByTestId("help-panel")).toBeVisible();
  await settled(page);
  for (const key of ["applications", "rays", "certificates", "sessions", "audit-events", "recordings", "policies"]) {
    const [first] = await store(page, key);
    await page.goto(`/${key}/${first!.id}`);
    await ready(page);
    await settled(page);
    await expectAccessible(page);
  }
  const [group] = await store(page, "ray-groups");
  await page.goto(`/ray-groups/${group!.id}`);
  await ready(page);
  await settled(page);
  await page.getByTestId("delete").click();
  await expect(page.getByTestId("delete-dialog")).toBeVisible();
  await expectAccessible(page);
});

// The new languages (ADR-0057): Cyrillic and Latin scripts with diacritics
// and longer labels; the help panel is open, so its translated text is checked too.
for (const language of ["it", "ru", "bg", "cs", "ro-MD"]) {
  test(`axe finds no violations in ${language} (FR-UI-01, ADR-0057)`, async ({ page }) => {
    test.slow();
    await page.goto("/");
    await ready(page);
    await page.getByTestId("language").selectOption(language);
    await expect(page.locator("html")).toHaveAttribute("lang", language);
    for (const path of ["/", "/applications/new", "/policies/new", "/settings"]) {
      await page.goto(path);
      await ready(page);
      await settled(page);
      await expectAccessible(page);
    }
  });
}

test.describe("login page", () => {
  test.use({ role: null });
  test("axe finds no violations on the login page", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByTestId("login-provider")).toBeVisible();
    await expectAccessible(page);
  });
});

test("the main flows work with the keyboard only", async ({ page }) => {
  await page.goto("/");
  await ready(page);
  // The first Tab reaches the skip link, which moves focus to the content.
  await page.keyboard.press("Tab");
  await expect(page.locator(".skip-link")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#main")).toBeFocused();

  // Navigation links are reachable and open the page.
  await page.getByTestId("nav-ray-groups").focus();
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("list-ray-groups")).toBeVisible();

  // Create a ray group with the keyboard.
  await page.getByTestId("create").focus();
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("create-ray-groups")).toBeVisible();
  await page.getByTestId("field-name").focus();
  await page.keyboard.type("Keyboard group");
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("detail-ray-groups")).toBeVisible();
  expect((await store(page, "ray-groups")).some((g) => g.name === "Keyboard group")).toBe(true);

  // Dialogs take focus and close with Escape.
  await page.getByTestId("delete").focus();
  await page.keyboard.press("Enter");
  await expect(page.getByTestId("delete-dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("delete-dialog")).not.toBeVisible();
});
