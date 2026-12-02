import { expect, test } from "@playwright/test";

// FR-UI-01: covers every test in this block.
test.describe("launcher", () => {
  test("FR-ACC-04: lists the allowed applications", async ({ page }) => {
    await page.goto("/");
  });

  // The application opens on its own host (FR-ACC-02).
  test("opens an application", async ({ page }) => {
    // NFR-SEC-02 is named in the body.
    await page.goto("/app");
  });

  test.skip("FR-REC-01: skipped tests do not count", async () => {});

  test.fixme("FR-REC-02: fixme tests do not count", async () => {});

  // reqtrace:ignore
  test("FR-IDN-03 appears only as data", () => {});

  test.afterEach(async () => {
    // FR-AUD-03 in a hook belongs to no test.
  });
});

test.describe.skip("FR-POL-03: skipped block", () => {
  test("inside a skipped block", () => {});
});

test("FR-ACC-05: outside the block", () => {
  expect(1).toBe(1);
});

function helper() {
  return "FR-AUD-04 in a helper belongs to no test";
}

test.each([1, 2])("FR-AUD-06 table titles are not recognized %s", () => {});
