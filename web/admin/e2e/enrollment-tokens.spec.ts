// The CA pin shown with a new enrollment token (FR-CON-02, ADR-0094, issue
// #430): the ray setting ZERORAY_ENROLLMENT_CA_FINGERPRINTS for a ray token,
// the join pin for a data plane token, nothing for a token of a control
// plane older than ADR-0094. Each value has a labelled copy button whose
// result is announced.
import { expect, expectAccessible, fill, ready, setCaFingerprints, store, test } from "./fixtures.ts";
import type { Page } from "@playwright/test";

const current = "3f0c9a1b5e7d2c4a6f8e0b1d3c5a7e9f2b4d6c8a0e1f3a5c7e9b1d3f5a7c9e0b";
const published = "8d2e4f6a0b1c3d5e7f9a1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e";

async function createToken(page: Page, values: Record<string, string>): Promise<void> {
  await page.goto("/enrollment-tokens/new");
  await ready(page);
  for (const [path, value] of Object.entries(values)) await fill(page, path, value);
  await page.getByTestId("save").click();
  await expect(page.getByTestId("token-dialog")).toBeVisible();
  await expect(page.getByTestId("issued-token")).not.toHaveValue("");
}

test("FR-CON-02: a new ray token shows a copyable ZERORAY_ENROLLMENT_CA_FINGERPRINTS line", async ({ page, browserName, context }) => {
  if (browserName === "chromium") await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await createToken(page, { ray_group_id: "@first", description: "E2E pinned ray" });
  const line = `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=${current},${published}`;
  const field = page.getByTestId("ca-pin-ray");
  await expect(field).toHaveValue(line);
  await expect(field).toHaveAttribute("readonly", "");
  await expect(page.getByTestId("ca-pin-dataplane")).toHaveCount(0);
  // The field has a label and a hint; the copy button has its own name.
  await expect(page.getByLabel("CA pin for the ray", { exact: true })).toHaveValue(line);
  const copy = page.getByRole("button", { name: "Copy the CA pin for the ray" });
  await expect(copy).toBeVisible();
  await expectAccessible(page);
  await copy.click();
  const status = page.getByTestId("ca-pin-ray-copy-status");
  await expect(status).toHaveAttribute("role", "status");
  if (browserName === "chromium") {
    await expect(status).toHaveText("Copied to the clipboard.");
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(line);
  } else {
    // Other engines may refuse the clipboard to automation; either result is announced.
    await expect(status).toHaveText(/Copied to the clipboard\.|Could not copy automatically/);
  }
  await page.getByTestId("token-done").click();
  await expect(page.getByTestId("detail-enrollment-tokens")).toBeVisible();
  // The pin is public and stays on the token's page.
  await expect(page.getByTestId("ca-pin-detail")).toHaveText(line);
  await expect(page.getByTestId("ca-pin-detail-rotation")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Copy the CA pin for the ray" })).toBeVisible();
  const [created] = (await store(page, "enrollment-tokens")).filter((t) => t.description === "E2E pinned ray");
  expect(created?.ca_fingerprints).toEqual([current, published]);
});

test("FR-CON-02: a new data plane token shows the first fingerprint as the join pin", async ({ page }) => {
  await createToken(page, { kind: "dataplane", description: "E2E data plane" });
  await expect(page.getByTestId("ca-pin-dataplane")).toHaveValue(current);
  await expect(page.getByLabel("Join pin for the data plane", { exact: true })).toHaveValue(current);
  await expect(page.getByTestId("token-dialog")).toContainText("dataplane.edge.joinCAFingerprint");
  // The root that signs now; during a rotation the pin moves to the new root before the old root retires.
  await expect(page.getByTestId("token-dialog")).toContainText("During a root rotation, change the pin to the new root before the old root retires");
  await expect(page.getByTestId("ca-pin-ray")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Copy the join pin" })).toBeVisible();
  await page.getByTestId("token-done").click();
  await expect(page.getByTestId("ca-pin-detail")).toHaveText(current);
  // A data plane token lives up to a year: the row says when the pin was recorded and repeats the caveat.
  await expect(page.getByTestId("details")).toContainText("Join pin (recorded when the token was created)");
  await expect(page.getByTestId("ca-pin-detail-rotation")).toContainText("change the join pin to the new root before the old root retires");
});

test("FR-CON-02: a token without CA fingerprints (older control plane) shows nothing extra", async ({ page }) => {
  await setCaFingerprints(page, []);
  await createToken(page, { ray_group_id: "@first", description: "E2E unpinned ray" });
  await expect(page.getByTestId("ca-pin-ray")).toHaveCount(0);
  await expect(page.getByTestId("ca-pin-dataplane")).toHaveCount(0);
  await expect(page.getByTestId("token-dialog")).not.toContainText("ZERORAY_ENROLLMENT_CA_FINGERPRINTS");
  await page.getByTestId("token-done").click();
  await expect(page.getByTestId("detail-enrollment-tokens")).toBeVisible();
  await expect(page.getByTestId("ca-pin-detail")).toHaveCount(0);
});

test("FR-CON-02, FR-UI-01: the CA pin is shown in the UI language", async ({ page }) => {
  await page.goto("/enrollment-tokens");
  await ready(page);
  const picker = page.getByTestId("language");
  await picker.selectOption("cs");
  await page.getByTestId("create").click();
  await fill(page, "ray_group_id", "@first");
  await page.getByTestId("save").click();
  await expect(page.getByTestId("token-dialog")).toBeVisible();
  await expect(page.getByLabel("Připnutí CA pro Ray", { exact: true })).toHaveValue(`ZERORAY_ENROLLMENT_CA_FINGERPRINTS=${current},${published}`);
  await expect(page.getByRole("button", { name: "Kopírovat připnutí CA pro Ray" })).toBeVisible();
});
