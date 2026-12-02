// Session recordings (FR-REC-04): Auditors and System Administrators can
// search and replay recordings in the admin UI, Policy Administrators
// cannot; every replay and export reaches the audited API calls.
import { counters, expect, ready, store, test, type Role } from "./fixtures.ts";

for (const role of ["System Administrator", "Auditor"] as Role[]) {
  test.describe(role, () => {
    test.use({ role });

    test(`a ${role} searches recordings by user, application and time`, async ({ page }) => {
      const [rec] = await store(page, "recordings");
      const user = (rec!.user as { id: string }).id;
      await page.goto("/recordings");
      await ready(page);
      const rows = page.getByTestId("list-table").getByTestId("row-link");
      await expect(rows).toHaveCount(1);
      await page.getByTestId("filter-user_id").fill(user);
      await page.getByTestId("apply-filters").click();
      await expect(rows).toHaveCount(1);
      await page.getByTestId("filter-user_id").fill("0193a3e5-6c1e-7a40-9b6e-000000000000");
      await page.getByTestId("apply-filters").click();
      await expect(rows).toHaveCount(0);
      await page.getByTestId("filter-user_id").fill("");
      await page.getByTestId("filter-from").fill("2026-11-23T08:00");
      await page.getByTestId("filter-to").fill("2026-11-23T10:00");
      await page.getByTestId("apply-filters").click();
      await expect(rows).toHaveCount(1);
      await page.getByTestId("filter-from").fill("2026-11-24T08:00");
      await page.getByTestId("apply-filters").click();
      await expect(rows).toHaveCount(0);
      // An application without recordings.
      await page.getByTestId("filter-from").fill("");
      await page.getByTestId("filter-to").fill("");
      const other = (await store(page, "applications")).find((a) => a.id !== (rec!.application as { id: string }).id)!;
      await page.getByTestId("filter-application_id").selectOption(other.id);
      await page.getByTestId("apply-filters").click();
      await expect(rows).toHaveCount(0);
    });

    test(`a ${role} replays and exports a recording`, async ({ page }) => {
      const [rec] = await store(page, "recordings");
      await page.goto(`/recordings/${rec!.id}`);
      await ready(page);
      await page.getByTestId("replay-start").click();
      const canvas = page.getByTestId("player-canvas");
      await expect(canvas).toBeVisible();
      expect((await counters(page)).replays).toBe(1);
      // Seek to the end: the canvas shows the session's last frame.
      const seek = page.getByTestId("player-seek");
      await seek.focus();
      await page.keyboard.press("End");
      await expect(page.getByTestId("player-time")).not.toHaveText(/^0:00 \//);
      // The player composites asynchronously after image decodes; poll.
      const painted = () => canvas.evaluate((c: HTMLCanvasElement) => {
        const ctx = c.getContext("2d");
        if (!ctx || c.width === 0) return 0;
        const data = ctx.getImageData(0, 0, c.width, c.height).data;
        const first = data.slice(0, 4).join();
        let differing = 0;
        for (let i = 0; i < data.length; i += 4 * 97) if (data.slice(i, i + 4).join() !== first) differing++;
        return differing;
      });
      await expect.poll(painted, { message: "replayed frame has content" }).toBeGreaterThan(0);
      await page.getByTestId("player-play").click();
      await page.getByTestId("player-speed").selectOption("4");

      const download = page.waitForEvent("download");
      await page.getByTestId("export").click();
      expect((await download).suggestedFilename()).toBe(`${rec!.id}.guac`);
      expect((await counters(page)).exports).toBe(1);
    });
  });
}

test.describe("Policy Administrator", () => {
  test.use({ role: "Policy Administrator" });

  test("a Policy Administrator cannot search or replay recordings", async ({ page }) => {
    const [rec] = await store(page, "recordings");
    await page.goto("/");
    await ready(page);
    await expect(page.getByTestId("nav-recordings")).toHaveCount(0);
    await page.goto("/recordings");
    await expect(page.getByTestId("permission-page")).toBeVisible();
    await page.goto(`/recordings/${rec!.id}`);
    await expect(page.getByTestId("permission-page")).toBeVisible();
    await expect(page.getByTestId("replay-start")).toHaveCount(0);
    expect(await counters(page)).toEqual({ replays: 0, exports: 0 });
  });
});
