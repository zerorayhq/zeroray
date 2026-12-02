import { expect, feature } from '../../framework';
import { application, assignPolicy, createLike, firstHttpApp } from './apps';

feature('http-publishing.publish-new-app', async ({ admin, user, apps, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const appName = name('web');
  const id = await step(1, () => createLike(sys, template, appName));
  cleanup('delete application', () => sys.api.remove(`/applications/${id}`));
  const pa = await admin('policy-admin');
  await step(2, () => assignPolicy(pa, id, template.policy_id!));
  const u = await user('user-allowed');
  const created = await sys.api.get<{ hostname: string }>(`/applications/${id}`);
  await step(3, async () => {
    await expect(async () => {
      await u.ui.launcher();
      await u.ui.tile(appName).first().click();
      await u.page.waitForURL((url) => url.hostname === created.hostname, { timeout: 20_000 });
      expect(u.page.url()).not.toContain('/.zeroray/');
    }).toPass({ timeout: 90_000 });
  });
  const served = await u.page.request.get(`https://${created.hostname}/`, { failOnStatusCode: false });
  await step(4, async () => {
    await sys.ui.goto(`/applications/${id}`);
    await sys.ui.deleteCurrent('applications');
  });
  await step('expect', async () => {
    expect(served.status(), 'status of the new application').toBeLessThan(500);
    await expect.poll(async () => (await u.api.applications()).some((a) => a.id === id), { timeout: 30_000 }).toBe(false);
  });
});
