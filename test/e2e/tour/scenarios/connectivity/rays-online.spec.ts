import { expect, feature } from '../../framework';

type Ray = { id: string; name: string; state: string; version: string; last_seen_at: string | null; ray_group_id: string };

feature('connectivity.rays-online', async ({ admin, step, notRun }) => {
  const a = await admin('auditor');
  const online = (await a.api.list<Ray>('/rays', { state: 'online' }))[0];
  if (!online) notRun('no ray is online');
  await step(1, async () => {
    await a.ui.goto('/rays');
    await a.ui.row(online!.name).first().click();
    await expect(a.page.getByTestId('detail-rays')).toBeVisible();
  });
  await step('expect', async () => {
    const c = await a.api.get<Ray>(`/rays/${online!.id}`);
    expect(c.version).toBeTruthy();
    expect(Date.now() - Date.parse(c.last_seen_at ?? '0'), 'ray last seen').toBeLessThan(5 * 60_000);
    await expect(a.page.getByTestId('detail-rays')).toContainText(c.version);
    const planes = await a.api.list<{ id: string; last_seen_at: string | null }>('/dataplanes');
    expect(planes.some((p) => Date.now() - Date.parse(p.last_seen_at ?? '0') < 5 * 60_000), 'a data plane seen in the last 5 minutes').toBe(true);
    if (planes[0]) expect((await a.api.get<{ id: string }>(`/dataplanes/${planes[0].id}`)).id).toBe(planes[0].id);
  });
});
