import { expect, feature } from '../../framework';
import type { PortalMe } from '../../framework/api';
import { recordShortSession, recordedApp } from './recorded';

feature('recordings.delete-audited', async ({ user, admin, apps, profile, step, since }) => {
  const app = recordedApp(apps('ssh', 'telnet', 'vnc', 'rdp'));
  const u = await user('user-allowed');
  const me = await u.api.me<PortalMe>();
  const appId = await step(1, () => recordShortSession(u, profile.portal_url, app));
  const sys = await admin('system-admin');
  let id: string | undefined;
  await expect
    .poll(async () => {
      const r = (await sys.api.list<{ id: string; state: string }>('/recordings', { user_id: me.user.id, application_id: appId, from: since.toISOString() }))[0];
      id = r?.id;
      return r?.state;
    }, { timeout: 120_000, intervals: [2_000] })
    .toBe('complete');
  await step(2, async () => {
    await sys.ui.goto(`/recordings/${id}`);
    await sys.page.getByTestId('delete').click();
    await sys.page.getByTestId('delete-confirm').click();
    await expect(sys.page.getByTestId('detail-recordings')).toBeHidden({ timeout: 30_000 });
  });
  await step('expect', async () => {
    expect((await sys.api.raw('GET', `/recordings/${id}`)).status()).toBe(404);
    await expect.poll(async () => (await sys.api.auditSince(since, { target_id: id! })).some((e) => /delete/i.test(e.action)), { timeout: 30_000 }).toBe(true);
  });
});
