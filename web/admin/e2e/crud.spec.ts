// Full CRUD for every Admin API resource the UI manages, through the UI,
// checked against the fake's store (WS7 acceptance criteria; FR-ADM-01,
// FR-ADM-03).
import { changeBehindTheScenes, expect, field, fill, ready, store, storedSettings, test, type Role } from "./fixtures.ts";

type Case = {
  key: string;
  role?: Role;
  create?: Record<string, string | boolean>;
  update?: Record<string, string | boolean>;
  /** Field of the stored item that shows the create and update values. */
  check?: [string, string, string];
  token?: boolean;
};

const cases: Case[] = [
  {
    key: "identity-providers",
    create: { display_name: "E2E login", issuer: "https://sso.example.org/realms/e2e", client_id: "e2e-client", client_secret: "e2e-client-value" },
    update: { display_name: "E2E login renamed" },
    check: ["display_name", "E2E login", "E2E login renamed"],
  },
  {
    key: "applications",
    create: { name: "E2E wiki", slug: "e2e-wiki", "target.host": "wiki.internal.example.org", ray_group_id: "@first" },
    update: { name: "E2E wiki renamed" },
    check: ["name", "E2E wiki", "E2E wiki renamed"],
  },
  {
    key: "ray-groups",
    create: { name: "E2E group", description: "Created by the e2e suite" },
    update: { name: "E2E group renamed" },
    check: ["name", "E2E group", "E2E group renamed"],
  },
  {
    key: "certificates",
    create: { name: "E2E certificate", hostnames: "e2e.example.org", "acme.directory_url": "https://acme.example.org/directory" },
    update: { name: "E2E certificate renamed" },
    check: ["name", "E2E certificate", "E2E certificate renamed"],
  },
  {
    key: "siem-destinations",
    create: { name: "E2E SIEM", host: "siem.example.org" },
    update: { name: "E2E SIEM renamed" },
    check: ["name", "E2E SIEM", "E2E SIEM renamed"],
  },
  {
    key: "webhook-endpoints",
    role: "Policy Administrator",
    create: { name: "E2E webhook", url: "https://hooks.example.org/verdict", hmac_secret: "e2e-hmac-value-with-at-least-32-chars" },
    update: { name: "E2E webhook renamed" },
    check: ["name", "E2E webhook", "E2E webhook renamed"],
  },
  {
    key: "admin-role-mappings",
    create: { idp_id: "@first", group_id: "e2e-auditors", role: "Auditor" },
    update: { group_display_name: "E2E auditors" },
    check: ["group_id", "e2e-auditors", "e2e-auditors"],
  },
  { key: "enrollment-tokens", create: { ray_group_id: "@first", description: "E2E token" }, token: true },
  { key: "api-tokens", create: { name: "E2E automation", role: "Auditor", expires_at: "2027-06-30T12:00" }, token: true },
  { key: "rays", update: { name: "E2E ray renamed" } },
];

for (const c of cases) {
  test.describe(c.key, () => {
    if (c.role) test.use({ role: c.role });

    test(`create, read, update and delete ${c.key}`, async ({ page }) => {
      const before = await store(page, c.key);
      await page.goto(`/${c.key}`);
      await ready(page);
      await expect(page.getByTestId("list-table")).toBeVisible();
      let id: string;
      if (c.create) {
        await page.getByTestId("create").click();
        await expect(page.getByTestId(`create-${c.key}`)).toBeVisible();
        for (const [path, value] of Object.entries(c.create)) await fill(page, path, value);
        await page.getByTestId("save").click();
        if (c.token) {
          // A token is shown once (section 5.5, 5.9).
          await expect(page.getByTestId("token-dialog")).toBeVisible();
          await expect(page.getByTestId("issued-token")).not.toHaveValue("");
          await page.getByTestId("token-done").click();
        }
        await expect(page.getByTestId(`detail-${c.key}`)).toBeVisible();
        const after = await store(page, c.key);
        expect(after).toHaveLength(before.length + 1);
        const created = after.find((i) => !before.some((b) => b.id === i.id));
        expect(created).toBeDefined();
        id = created!.id;
        await expect(page).toHaveURL(new RegExp(`/${c.key}/${id}$`));
        if (c.check) expect(created![c.check[0]]).toBe(c.check[1]);
      } else {
        id = before[0]!.id;
        await page.getByTestId("row-link").first().click();
        await expect(page.getByTestId(`detail-${c.key}`)).toBeVisible();
      }
      if (c.update) {
        for (const [path, value] of Object.entries(c.update)) await fill(page, path, value);
        await page.getByTestId("save").click();
        await expect(page.getByTestId("action-result")).toBeVisible();
        const updated = (await store(page, c.key)).find((i) => i.id === id)!;
        for (const [path, value] of Object.entries(c.update)) {
          expect(path.split(".").reduce<unknown>((o, k) => (o as Record<string, unknown>)?.[k], updated)).toBe(value);
        }
        if (c.check) expect(updated[c.check[0]]).toBe(c.check[2]);
      }
      await page.getByTestId("delete").click();
      await expect(page.getByTestId("delete-dialog")).toBeVisible();
      await page.getByTestId("delete-confirm").click();
      await expect(page.getByTestId(`list-${c.key}`)).toBeVisible();
      expect((await store(page, c.key)).some((i) => i.id === id)).toBe(false);
    });
  });
}

test("a stale save shows the reload-and-merge prompt and keeps both changes (412)", async ({ page }) => {
  const [group] = await store(page, "ray-groups");
  await page.goto(`/ray-groups/${group!.id}`);
  await ready(page);
  await fill(page, "name", "Mine");
  await changeBehindTheScenes(page, `ray-groups/${group!.id}`, { description: "Theirs" });
  await page.getByTestId("save").click();
  const dialog = page.getByTestId("conflict-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.getByTestId("conflict-row-name")).toBeVisible();
  await expect(dialog.getByTestId("conflict-row-description")).toBeVisible();
  await page.getByTestId("conflict-keep-mine").click();
  await expect(page.getByTestId("action-result")).toBeVisible();
  const saved = (await store(page, "ray-groups")).find((i) => i.id === group!.id)!;
  expect(saved.name).toBe("Mine");
  expect(saved.description).toBe("Theirs");
});

test("a stale save can discard my changes and reload (412)", async ({ page }) => {
  const [group] = await store(page, "ray-groups");
  await page.goto(`/ray-groups/${group!.id}`);
  await ready(page);
  await fill(page, "name", "Mine");
  await changeBehindTheScenes(page, `ray-groups/${group!.id}`, { name: "Theirs" });
  await page.getByTestId("save").click();
  await expect(page.getByTestId("conflict-dialog")).toBeVisible();
  await page.getByTestId("conflict-discard").click();
  await expect(page.getByTestId("field-name")).toHaveValue("Theirs");
  expect((await store(page, "ray-groups")).find((i) => i.id === group!.id)!.name).toBe("Theirs");
});

test("a stale delete asks to reload first (412)", async ({ page }) => {
  const [group] = await store(page, "siem-destinations");
  await page.goto(`/siem-destinations/${group!.id}`);
  await ready(page);
  await changeBehindTheScenes(page, `siem-destinations/${group!.id}`, { name: "Renamed elsewhere" });
  await page.getByTestId("delete").click();
  await page.getByTestId("delete-confirm").click();
  await expect(page.getByTestId("delete-conflict")).toBeVisible();
  await page.getByTestId("delete-reload").click();
  await expect(page.locator("#page-title")).toHaveText("Renamed elsewhere");
  expect((await store(page, "siem-destinations")).some((i) => i.id === group!.id)).toBe(true);
});

test("actions: revoke a ray, renew a certificate, terminate a session", async ({ page }) => {
  const [ray] = await store(page, "rays");
  await page.goto(`/rays/${ray!.id}`);
  await ready(page);
  await page.getByTestId("action-revoke").click();
  await expect(page.getByTestId("action-confirm")).toBeDisabled();
  await page.getByTestId("action-reason").fill("Host decommissioned");
  await page.getByTestId("action-confirm").click();
  await expect(page.getByTestId("action-result")).toBeVisible();
  expect((await store(page, "rays"))[0]!.state).toBe("revoked");
  await expect(page.getByTestId("action-revoke")).toHaveCount(0);

  const cert = (await store(page, "certificates")).find((c) => c.source === "acme" || c.source === "self_signed")!;
  await page.goto(`/certificates/${cert.id}`);
  await ready(page);
  await page.getByTestId("action-renew").click();
  await page.getByTestId("action-confirm").click();
  await expect(page.getByTestId("action-result")).toBeVisible();

  const session = (await store(page, "sessions")).find((s) => !s.ended_at)!;
  await page.goto(`/sessions/${session.id}`);
  await ready(page);
  await page.getByTestId("action-terminate").click();
  await page.getByTestId("action-confirm").click();
  await expect(page.getByTestId("action-result")).toBeVisible();
  expect((await store(page, "sessions")).find((s) => s.id === session.id)!.ended_reason).toBe("terminated");
});

test("system settings are saved with If-Match", async ({ page }) => {
  await page.goto("/settings");
  await ready(page);
  await expect(page.getByTestId("settings-form")).toBeVisible();
  await page.getByTestId("field-audit.retention_days").fill("365");
  await page.getByTestId("save").click();
  await expect(page.getByTestId("settings-saved")).toBeVisible();
  expect(((await storedSettings(page)).audit as Record<string, unknown>).retention_days).toBe(365);
});

test.describe("policy assignment", () => {
  test.use({ role: "Policy Administrator" });
  test("a Policy Administrator assigns a policy to an application", async ({ page }) => {
    const [app] = await store(page, "applications");
    await page.goto(`/applications/${app!.id}`);
    await ready(page);
    const box = page.getByTestId("policy-assignment");
    await expect(box).toBeVisible();
    // Address fields are read-only for this role (section 5.9).
    await expect(page.getByTestId("readonly-fields")).toBeVisible();
    await expect(page.getByTestId("form-update")).toHaveCount(0);
    const policy = (await store(page, "policies")).find((p) => p.kind === "policy")!;
    const select = page.getByTestId("assignment-select");
    await select.selectOption(String(app!.policy_id) === policy.id ? "" : policy.id);
    await page.getByTestId("assignment-save").click();
    await expect(page.getByTestId("assignment-saved")).toBeVisible();
    const stored = (await store(page, "applications")).find((a) => a.id === app!.id)!;
    expect(stored.policy_id).toBe(String(app!.policy_id) === policy.id ? null : policy.id);
  });
});

test("FR-ADM-01: field errors of a 422 keep their detail text (#142)", async ({ page }) => {
  // Problem.errors[] items carry `pointer` and `detail` (IF-1); one points at
  // a form field, one at a member the form does not show.
  await page.route("**/api/admin/v1/ray-groups", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    await route.fulfill({
      status: 422,
      contentType: "application/problem+json",
      body: JSON.stringify({
        type: "urn:zeroray:problem:validation-failed",
        title: "Validation failed",
        status: 422,
        code: "validation_failed",
        errors: [
          { pointer: "/name", detail: "is already used by another ray group" },
          { pointer: "/labels/zone", detail: "is not a known label" },
        ],
      }),
    });
  });
  const before = await store(page, "ray-groups");
  await page.goto("/ray-groups");
  await ready(page);
  await page.getByTestId("create").click();
  await fill(page, "name", "E2E duplicate");
  await page.getByTestId("save").click();
  await expect(field(page, "name")).toHaveAccessibleDescription(/is already used by another ray group/);
  await expect(page.getByTestId("server-invalid")).toContainText("labels.zone: is not a known label");
  expect(await store(page, "ray-groups")).toHaveLength(before.length);
});
