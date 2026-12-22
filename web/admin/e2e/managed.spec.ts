// Resources that an external tool manages (ownership marker managed_by,
// contract change #311, ADR-0085 decision 8; FR-ADM-03, issue #312): the
// list and detail pages show "Managed by <tool>" with the tool's reference,
// and a change or a delete waits for a warning and an explicit
// confirmation. The UI never sends the marker in a merge patch.
import type { Page, Request } from "@playwright/test";
import { changeBehindTheScenes, expect, expectAccessible, fill, ready, settled, store, test } from "./fixtures.ts";

const tool = "kubernetes-operator";
const refs = {
  applications: "prod-cluster/apps/Application/wiki",
  policies: "prod-cluster/apps/AccessPolicy/staff",
  "ray-groups": "prod-cluster/zeroray-rays/RayGroup/prague",
} as const;
type Managed = keyof typeof refs;

/** Marks the first item of a collection in this test's world as managed (fake hook). */
async function markManaged(page: Page, collection: Managed): Promise<{ id: string; name: string }> {
  const res = await page.request.post("/__e2e/seed/managed-by", { data: { collection, managed_by: { tool, id: refs[collection] } } });
  expect(res.status()).toBe(200);
  return (await res.json()) as { id: string; name: string };
}

/** Records the bodies of the Admin API writes (PATCH, PUT) the page sends. */
function recordWrites(page: Page): Record<string, unknown>[] {
  const bodies: Record<string, unknown>[] = [];
  page.on("request", (r: Request) => {
    if ((r.method() === "PATCH" || r.method() === "PUT") && r.url().includes("/api/admin/v1/")) bodies.push((r.postDataJSON() ?? {}) as Record<string, unknown>);
  });
  return bodies;
}

for (const collection of ["applications", "ray-groups"] as const) {
  test(`FR-ADM-03: a managed ${collection} entry shows its tool and asks before a change or a delete`, async ({ page }) => {
    const marked = await markManaged(page, collection);
    const writes = recordWrites(page);

    await page.goto(`/${collection}`);
    await ready(page);
    const row = page.getByTestId("list-table").locator("tr", { hasText: marked.name });
    await expect(row.getByTestId("managed-by")).toContainText(`Managed by ${tool}`);
    await expect(row.getByTestId("managed-by")).toContainText(refs[collection]);
    // Other rows carry no marker.
    await expect(page.getByTestId("managed-by")).toHaveCount(1);

    await page.goto(`/${collection}/${marked.id}`);
    await ready(page);
    const notice = page.getByTestId("managed-notice");
    await expect(notice).toContainText(`Managed by ${tool}`);
    await expect(notice).toContainText(refs[collection]);
    // FR-ADM-08 (issue #316): the context help names the custom resource
    // that declares the entry and says that changes here are corrected.
    const [instance, namespace, kind, name] = refs[collection].split("/");
    const help = notice.getByTestId("managed-help");
    await expect(help).toContainText(`custom resource ${kind} ${name} in the namespace ${namespace}`);
    await expect(help).toContainText(`instance ${instance}`);
    await expect(help).toContainText("corrects changes made here");

    // A change asks first; cancelling sends nothing.
    await fill(page, "name", `${marked.name} changed`);
    await page.getByTestId("save").click();
    const dialog = page.getByTestId("confirm-clear-dialog");
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText(`managed by ${tool}`);
    await page.getByTestId("confirm-clear-cancel").click();
    await expect(dialog).toBeHidden();
    expect(writes).toHaveLength(0);

    // Confirmed, the change is saved and the merge patch has no managed_by.
    await page.getByTestId("save").click();
    await expect(dialog.getByTestId("confirm-clear")).toHaveText("Save anyway");
    await dialog.getByTestId("confirm-clear").click();
    await expect(page.getByTestId("action-result")).toBeVisible();
    expect(writes).toEqual([{ name: `${marked.name} changed` }]);
    const saved = (await store(page, collection)).find((i) => i.id === marked.id)!;
    expect(saved.name).toBe(`${marked.name} changed`);
    expect(saved.managed_by).toEqual({ tool, id: refs[collection] });

    // A delete warns that the tool's next sync undoes it.
    await page.getByTestId("delete").click();
    const del = page.getByTestId("delete-dialog");
    await expect(del.getByTestId("managed-delete-warning")).toContainText(`managed by ${tool}`);
    await expect(del.getByTestId("delete-confirm")).toHaveText("Delete anyway");
    await del.getByTestId("delete-confirm").click();
    await expect(page.getByTestId(`list-${collection}`)).toBeVisible();
    expect((await store(page, collection)).some((i) => i.id === marked.id)).toBe(false);
  });
}

test("FR-ADM-03: a tool that claims a ray group while the admin edits it makes the keep-mine re-save ask first (412)", async ({ page }) => {
  const [group] = await store(page, "ray-groups");
  const writes = recordWrites(page);
  await page.goto(`/ray-groups/${group!.id}`);
  await ready(page);
  await expect(page.getByTestId("managed-notice")).toHaveCount(0);
  await fill(page, "name", "Mine");
  await changeBehindTheScenes(page, `ray-groups/${group!.id}`, { managed_by: { tool, id: refs["ray-groups"] } });
  await page.getByTestId("save").click();
  await expect(page.getByTestId("conflict-dialog")).toBeVisible();
  writes.length = 0;
  await page.getByTestId("conflict-keep-mine").click();
  // The marker of the latest item, not of the stale one, decides.
  const dialog = page.getByTestId("confirm-clear-dialog");
  await expect(dialog).toContainText(`managed by ${tool}`);
  await page.getByTestId("confirm-clear-cancel").click();
  expect(writes).toHaveLength(0);
  await page.getByTestId("save").click();
  await dialog.getByTestId("confirm-clear").click();
  await expect(page.getByTestId("action-result")).toBeVisible();
  expect(writes).toEqual([{ name: "Mine" }]);
  const saved = (await store(page, "ray-groups")).find((i) => i.id === group!.id)!;
  expect(saved.name).toBe("Mine");
  expect(saved.managed_by).toEqual({ tool, id: refs["ray-groups"] });
});

test.describe("policies", () => {
  test.use({ role: "Policy Administrator" });

  test("FR-ADM-03: a tool that claims a policy while the admin edits it makes the keep-mine re-save ask first (412)", async ({ page }) => {
    const [policy] = await store(page, "policies");
    const writes = recordWrites(page);
    await page.goto(`/policies/${policy!.id}`);
    await ready(page);
    await expect(page.getByTestId("managed-notice")).toHaveCount(0);
    await page.getByTestId("field-description").fill("Mine");
    await changeBehindTheScenes(page, `policies/${policy!.id}`, { managed_by: { tool, id: refs.policies } });
    await page.getByTestId("save").click();
    await expect(page.getByTestId("conflict-dialog")).toBeVisible();
    writes.length = 0;
    await page.getByTestId("conflict-keep-mine").click();
    const dialog = page.getByTestId("managed-confirm-dialog");
    await expect(dialog).toContainText(`managed by ${tool}`);
    await page.getByTestId("managed-cancel").click();
    await expect(dialog).toBeHidden();
    expect(writes).toHaveLength(0);
    await expect(page.getByTestId("managed-notice")).toContainText(refs.policies);
    await page.getByTestId("save").click();
    await dialog.getByTestId("managed-confirm").click();
    await expect(page.getByTestId("policy-notice")).toBeVisible();
    expect(writes).toEqual([{ description: "Mine" }]);
    const saved = (await store(page, "policies")).find((i) => i.id === policy!.id)!;
    expect(saved.description).toBe("Mine");
    expect(saved.managed_by).toEqual({ tool, id: refs.policies });
  });

  test("FR-ADM-03: a managed policy shows its tool and asks before a save or a delete", async ({ page }) => {
    const marked = await markManaged(page, "policies");
    const writes = recordWrites(page);

    await page.goto("/policies");
    await ready(page);
    const row = page.getByTestId("list-table").locator("tr", { hasText: marked.name });
    await expect(row.getByTestId("managed-by")).toContainText(`Managed by ${tool}`);
    await expect(row.getByTestId("managed-by")).toContainText(refs.policies);

    await page.goto(`/policies/${marked.id}`);
    await ready(page);
    await expect(page.getByTestId("managed-notice")).toContainText(refs.policies);

    await page.getByTestId("field-description").fill("Changed in the admin UI");
    await page.getByTestId("save").click();
    const dialog = page.getByTestId("managed-confirm-dialog");
    await expect(dialog).toContainText(`managed by ${tool}`);
    await page.getByTestId("managed-cancel").click();
    await expect(dialog).toBeHidden();
    expect(writes).toHaveLength(0);

    await page.getByTestId("save").click();
    await dialog.getByTestId("managed-confirm").click();
    await expect(page.getByTestId("policy-notice")).toBeVisible();
    expect(writes).toEqual([{ description: "Changed in the admin UI" }]);
    const saved = (await store(page, "policies")).find((i) => i.id === marked.id)!;
    expect(saved.description).toBe("Changed in the admin UI");
    expect(saved.managed_by).toEqual({ tool, id: refs.policies });

    await page.getByTestId("delete").click();
    const del = page.getByTestId("delete-dialog");
    await expect(del.getByTestId("managed-delete-warning")).toContainText(`managed by ${tool}`);
    await expect(del.getByTestId("delete-confirm")).toHaveText("Delete anyway");
  });

  test("FR-ADM-03: assigning a policy to a managed application asks first", async ({ page }) => {
    const marked = await markManaged(page, "applications");
    const writes = recordWrites(page);
    await page.goto(`/applications/${marked.id}`);
    await ready(page);
    await expect(page.getByTestId("managed-notice")).toContainText(`Managed by ${tool}`);
    await settled(page);
    const select = page.getByTestId("assignment-select");
    // The seeded application has a policy; the change removes the assignment.
    expect(await select.inputValue()).not.toBe("");
    await select.selectOption("");
    await page.getByTestId("assignment-save").click();
    const dialog = page.getByTestId("managed-confirm-dialog");
    await expect(dialog).toContainText(`managed by ${tool}`);
    await page.getByTestId("managed-cancel").click();
    expect(writes).toHaveLength(0);
    await page.getByTestId("assignment-save").click();
    await dialog.getByTestId("managed-confirm").click();
    await expect(page.getByTestId("assignment-saved")).toBeVisible();
    expect(writes).toEqual([{ policy_id: null }]);
  });
});

test.describe("read-only", () => {
  test.use({ role: "Auditor" });

  test("FR-ADM-03: an Auditor sees the marker on a read-only page, which passes axe", async ({ page }) => {
    const marked = await markManaged(page, "ray-groups");
    await page.goto(`/ray-groups/${marked.id}`);
    await ready(page);
    await expect(page.getByTestId("managed-notice")).toContainText(refs["ray-groups"]);
    await expect(page.getByTestId("save")).toHaveCount(0);
    await settled(page);
    await expectAccessible(page);
  });
});

test("FR-ADM-03: an unmanaged entry shows no marker and saves without the managed warning", async ({ page }) => {
  const [group] = await store(page, "ray-groups");
  await page.goto(`/ray-groups/${group!.id}`);
  await ready(page);
  await expect(page.getByTestId("managed-notice")).toHaveCount(0);
  await fill(page, "name", "Plain rename");
  await page.getByTestId("save").click();
  await expect(page.getByTestId("action-result")).toBeVisible();
  await expect(page.getByTestId("confirm-clear-dialog")).toBeHidden();
});
