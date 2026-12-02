import { expect, feature } from '../../framework';

feature('login.admin-logout', async ({ admin, step }) => {
  const a = await step(1, async () => {
    const actor = await admin('auditor', { fresh: true });
    await actor.ui.goto('/');
    return actor;
  });
  await step(2, async () => {
    await a.page.getByTestId('logout').click();
    await expect(a.page.getByTestId('principal')).toBeHidden({ timeout: 30_000 });
  });
  await step('expect', async () => {
    await expect.poll(async () => (await a.api.raw('GET', '/me')).status(), { timeout: 10_000 }).toBe(401);
  });
});
