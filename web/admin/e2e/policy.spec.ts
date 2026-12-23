// Policy editor (WS7 acceptance criteria; FR-POL-03, FR-POL-06): every
// example of api/schema round-trips through the JSON and tree views and is
// stored unchanged; every invalid example blocks saving.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { changeBehindTheScenes, expect, ready, store, test } from "./fixtures.ts";

const dir = join(import.meta.dirname, "..", "..", "..", "api", "schema", "examples", "policy");
// The temporary_access examples (FR-POL-08, priority L) are staged in a
// subdirectory (ADR-0069 decision 10) and named with it here.
const files = [
  ...readdirSync(dir).filter((f) => f.endsWith(".json")),
  ...readdirSync(join(dir, "temporary-access"))
    .filter((f) => f.endsWith(".json"))
    .map((f) => `temporary-access/${f}`),
];
const base = (f: string) => f.slice(f.lastIndexOf("/") + 1);
const valid = files.filter((f) => !base(f).startsWith("invalid-"));
const invalid = files.filter((f) => base(f).startsWith("invalid-"));

test.use({ role: "Policy Administrator" });

test("the examples are all present", () => {
  expect(valid.length).toBeGreaterThan(10);
  expect(invalid.length).toBeGreaterThan(10);
});

for (const file of valid) {
  test(`${file.startsWith("temporary-access/") ? "FR-POL-08: " : ""}round trip of ${file}`, async ({ page }) => {
    const text = readFileSync(join(dir, file), "utf8");
    const example: unknown = JSON.parse(text);
    await page.goto("/policies/new");
    await ready(page);
    await page.getByTestId("field-name").fill(`Example ${file}`);
    if (file.startsWith("subpolicy-")) await page.getByTestId("field-kind").selectOption("sub_policy");
    await page.getByTestId("tab-json").click();
    await page.getByTestId("policy-json").fill(text);
    await expect(page.getByTestId("policy-valid")).toBeVisible();
    // Through the tree editor and back.
    await page.getByTestId("tab-tree").click();
    await expect(page.getByTestId("node_root")).toBeVisible();
    await page.getByTestId("tab-json").click();
    expect(JSON.parse(await page.getByTestId("policy-json").inputValue())).toEqual(example);
    await page.getByTestId("tab-tree").click();
    await page.getByTestId("save").click();
    await expect(page.getByTestId("detail-policies")).toBeVisible();
    const saved = (await store(page, "policies")).find((p) => p.name === `Example ${file}`);
    expect(saved?.document).toEqual(example);
    // Reloaded from the API, the tree shows the same document.
    await page.reload();
    await page.getByTestId("tab-json").click();
    expect(JSON.parse(await page.getByTestId("policy-json").inputValue())).toEqual(example);
  });
}

for (const file of invalid) {
  test(`${file.startsWith("temporary-access/") ? "FR-POL-08: " : ""}invalid ${file} cannot be saved`, async ({ page }) => {
    const text = readFileSync(join(dir, file), "utf8");
    await page.goto("/policies/new");
    await ready(page);
    await page.getByTestId("field-name").fill(`Invalid ${file}`);
    await page.getByTestId("tab-json").click();
    await page.getByTestId("policy-json").fill(text);
    await expect(page.getByTestId("policy-issues")).toBeVisible();
    await expect(page.getByTestId("save")).toBeDisabled();
    await expect(page.getByTestId("save-blocked")).toBeVisible();
    expect((await store(page, "policies")).some((p) => p.name === `Invalid ${file}`)).toBe(false);
  });
}

test("build a policy in the tree editor, edit, dry-run, see versions and delete it", async ({ page }) => {
  await page.goto("/policies/new");
  await ready(page);
  await page.getByTestId("field-name").fill("Tree built");
  // A new "all of" root starts with an empty group rule, which is invalid.
  await expect(page.getByTestId("node_root_all_0")).toBeVisible();
  await expect(page.getByTestId("save")).toBeDisabled();
  await page.getByTestId("type_root_all_0").selectOption("rule:country");
  await expect(page.getByTestId("save")).toBeDisabled();
  await page.getByTestId("in_root_all_0").fill("cz\nde");
  await expect(page.getByTestId("policy-valid")).toBeVisible();
  await page.getByTestId("save").click();
  await expect(page.getByTestId("detail-policies")).toBeVisible();
  const created = (await store(page, "policies")).find((p) => p.name === "Tree built")!;
  expect(created.document).toEqual({ schema: "zeroray.policy/v1", timezone: "UTC", root: { all: [{ rule: "country", in: ["CZ", "DE"] }] } });

  // A second rule makes version 2.
  await page.getByTestId("addtype_root").selectOption("rule:ip_range");
  await page.getByTestId("add_root").click();
  await page.getByTestId("in_root_all_1").fill("10.0.0.0/8");
  await page.getByTestId("save").click();
  await expect(page.getByTestId("policy-notice")).toBeVisible();
  const updated = (await store(page, "policies")).find((p) => p.id === created.id)!;
  expect(updated.version).toBe(2);
  await expect(page.getByTestId("versions").getByRole("row")).toHaveCount(3);

  // Dry run marks the trace (FR-POL-06).
  const idp = page.getByTestId("dry-idp");
  await expect(idp.locator("option:not([value=''])").first()).toBeAttached();
  await idp.selectOption({ index: 1 });
  await page.getByTestId("dry-subject").fill("alice");
  await page.getByTestId("dry-run-submit").click();
  await expect(page.getByTestId("dry-result")).toBeVisible();

  await page.getByTestId("delete").click();
  await page.getByTestId("delete-confirm").click();
  await expect(page.getByTestId("list-policies")).toBeVisible();
  expect((await store(page, "policies")).some((p) => p.id === created.id)).toBe(false);
});

test("a stale policy save merges both changes (412)", async ({ page }) => {
  const [policy] = await store(page, "policies");
  await page.goto(`/policies/${policy!.id}`);
  await ready(page);
  await page.getByTestId("field-description").fill("Mine");
  await changeBehindTheScenes(page, `policies/${policy!.id}`, { name: "Renamed elsewhere" });
  await page.getByTestId("save").click();
  await expect(page.getByTestId("conflict-dialog")).toBeVisible();
  await page.getByTestId("conflict-keep-mine").click();
  await expect(page.getByTestId("policy-notice")).toBeVisible();
  const saved = (await store(page, "policies")).find((p) => p.id === policy!.id)!;
  expect(saved.name).toBe("Renamed elsewhere");
  expect(saved.description).toBe("Mine");
});

// FR-POL-02 and section 7.3 (issue #280): the browser, minimum browser
// version and OS rules come from User-Agent and Client Hints, which a user
// can forge, so the editor shows the hygiene notice with each of them and
// not with a rule the data plane derives itself.
test("FR-POL-02: browser and OS rules carry the hygiene notice", async ({ page }) => {
  await page.goto("/policies/new");
  await ready(page);
  await expect(page.getByTestId("node_root_all_0")).toBeVisible();
  const note = page.getByTestId("node_root_all_0").getByTestId("hygiene-note");
  for (const rule of ["browser", "browser_min_version", "os"]) {
    await page.getByTestId("type_root_all_0").selectOption(`rule:${rule}`);
    await expect(note, rule).toBeVisible();
    await expect(note, rule).toContainText("can be forged");
  }
  await page.getByTestId("type_root_all_0").selectOption("rule:country");
  await expect(note).toHaveCount(0);
});
