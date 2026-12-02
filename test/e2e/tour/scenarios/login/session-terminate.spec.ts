import { expect, feature } from '../../framework';
import type { PortalMe } from '../../framework/api';

feature('login.session-terminate', async ({ admin, user, step, since }) => {
  const u = await step(1, () => user('user-allowed', { fresh: true }));
  const me = await u.api.me<PortalMe>();
  const a = await admin('system-admin');
  await step(2, async () => {
    await a.ui.goto(`/sessions/${me.session.id}`);
    await expect(a.page.getByTestId('detail-sessions')).toBeVisible();
  });
  await step(3, async () => {
    await a.page.getByTestId('action-terminate').click();
    await a.page.getByTestId('action-reason').fill('feature tour: session termination');
    await a.page.getByTestId('action-confirm').click();
    await expect(a.page.getByTestId('action-result')).toBeVisible({ timeout: 30_000 });
  });
  await step('expect', async () => {
    await expect.poll(async () => (await u.api.raw('GET', '/me')).status(), { timeout: 10_000, intervals: [500] }).toBe(401);
    const s = await a.api.get<{ ended_reason: string | null }>(`/sessions/${me.session.id}`);
    expect(s.ended_reason).toBe('terminated');
    await expect
      .poll(async () => (await a.api.auditSince(since, { target_id: me.session.id })).length, { timeout: 30_000 })
      .toBeGreaterThan(0);
  });
});
