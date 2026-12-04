import { expect, feature } from '../../framework';

type Settings = { session?: { idle_timeout_seconds?: number } } & Record<string, unknown>;

feature('login.session-settings', async ({ admin, step, cleanup }) => {
  const a = await admin('system-admin');
  const before = await a.api.get<Settings>('/settings');
  const original = before.session?.idle_timeout_seconds;
  if (typeof original !== 'number') throw new Error('settings have no session.idle_timeout_seconds');
  cleanup('restore session idle timeout', async () => {
    const now = await a.api.get<Settings>('/settings');
    if (now.session?.idle_timeout_seconds !== original) await a.api.patch('/settings', { session: { idle_timeout_seconds: original } });
  });
  await step(1, async () => {
    await a.ui.goto('/settings');
    await expect(a.ui.field('session.idle_timeout_seconds')).toHaveValue(String(original));
  });
  await step(2, async () => {
    await a.ui.fill('session.idle_timeout_seconds', String(original + 60));
    await a.page.getByTestId('save').click();
    await expect(a.page.getByTestId('settings-saved')).toBeVisible({ timeout: 30_000 });
    expect((await a.api.get<Settings>('/settings')).session?.idle_timeout_seconds).toBe(original + 60);
  });
  await step(3, async () => {
    await a.ui.fill('session.idle_timeout_seconds', String(original));
    await a.page.getByTestId('save').click();
    await expect(a.page.getByTestId('settings-saved')).toBeVisible({ timeout: 30_000 });
  });
  await step('expect', async () => {
    // The saved notice of step 2 can still be visible when step 3 clicks
    // save, so wait for the second save to reach the Admin API.
    await expect
      .poll(async () => (await a.api.get<Settings>('/settings')).session?.idle_timeout_seconds, { timeout: 30_000 })
      .toBe(original);
  });
});
