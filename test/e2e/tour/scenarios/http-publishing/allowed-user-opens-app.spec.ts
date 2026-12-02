import { expect, feature } from '../../framework';
import { firstHttpApp } from './apps';

feature('http-publishing.allowed-user-opens-app', async ({ user, apps, step }) => {
  const app = firstHttpApp(apps('http', 'https'));
  const u = await user('user-allowed');
  await step(1, async () => {
    await u.ui.launcher();
    await expect(u.ui.tile(app.name)).toBeVisible();
  });
  const listed = (await u.api.applications()).find((a) => a.name === app.name);
  await step(2, async () => {
    await expect(async () => {
      await u.ui.launcher();
      await u.ui.tile(app.name).first().click();
      await u.page.waitForURL((url) => url.hostname === new URL(listed!.url!).hostname, { timeout: 20_000 });
    }).toPass({ timeout: 60_000 });
  });
  await step('expect', async () => {
    expect(listed, `${app.name} in the portal API`).toBeTruthy();
    if (app.expect) await expect(u.page.locator('body')).toContainText(app.expect, { timeout: 30_000 });
  });
});
