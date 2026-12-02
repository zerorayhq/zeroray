import { expect, feature } from '../../framework';

feature('login.single-sign-on', async ({ user, apps, step }) => {
  const app = apps('http', 'https')[0]!;
  const u = await user('user-allowed');
  const target = (await u.api.applications()).find((a) => a.name === app.name);
  expect(target?.url, `${app.name} in the allowed user's launcher`).toBeTruthy();
  await step(1, async () => {
    // Configuration reaches the data plane asynchronously; retry briefly.
    await expect(async () => {
      await u.page.goto(target!.url!, { waitUntil: 'domcontentloaded' });
      expect(new URL(u.page.url()).hostname).toBe(new URL(target!.url!).hostname);
    }).toPass({ timeout: 60_000 });
  });
  await step('expect', async () => {
    if (app.expect) await expect(u.page.locator('body')).toContainText(app.expect, { timeout: 30_000 });
  });
});
