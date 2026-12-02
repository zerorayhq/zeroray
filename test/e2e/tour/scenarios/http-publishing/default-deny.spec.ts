import { expect, feature } from '../../framework';
import { application, createLike, firstHttpApp } from './apps';

feature('http-publishing.default-deny', async ({ admin, user, apps, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  const appName = name('nopolicy');
  const id = await step(1, () => createLike(sys, template, appName));
  cleanup('delete application', () => sys.api.remove(`/applications/${id}`));
  const u = await user('user-allowed');
  const launch = await step(2, async () => {
    await u.ui.launcher();
    await expect(u.ui.tile(appName)).toHaveCount(0);
    return u.api.launch(id);
  });
  await step('expect', async () => {
    expect((await u.api.applications()).map((a) => a.id)).not.toContain(id);
    expect([403, 404], `launch answered ${launch.status()}`).toContain(launch.status());
  });
});
