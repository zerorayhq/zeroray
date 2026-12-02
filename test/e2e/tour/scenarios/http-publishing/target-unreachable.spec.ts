import { expect, feature } from '../../framework';
import { application, assignPolicy, createLike, firstHttpApp } from './apps';

feature('http-publishing.target-unreachable', async ({ admin, user, apps, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const appName = name('closed');
  const pa = await admin('policy-admin');
  const id = await step(1, async () => {
    // Port 9 (discard) is closed on ordinary hosts.
    const created = await createLike(sys, template, appName, { protocol: 'http', port: 9 });
    await assignPolicy(pa, created, template.policy_id!);
    return created;
  });
  cleanup('delete application', () => sys.api.remove(`/applications/${id}`));
  const host = (await sys.api.get<{ hostname: string }>(`/applications/${id}`)).hostname;
  const u = await user('user-allowed');
  await step(2, async () => {
    await expect(async () => {
      await u.page.goto(`https://${host}/`, { waitUntil: 'domcontentloaded', timeout: 30_000 });
      await expect(u.page).toHaveURL(/\/\.zeroray\/error/, { timeout: 5_000 });
    }).toPass({ timeout: 60_000 });
  });
  await step('expect', async () => {
    await expect(u.page.locator('[data-testid="error"], [data-testid="request-id"]').first()).toBeVisible();
  });
});
