import { expect, feature } from '../../framework';
import { application, createLike, firstHttpApp } from './apps';

feature('http-publishing.tls-verification-off-audited', async ({ admin, apps, name, step, since, cleanup }) => {
  const sys = await admin('system-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  const id = await step(1, () => createLike(sys, template, name('tls'), { protocol: 'https', port: 443, tlsVerify: true }));
  cleanup('delete application', () => sys.api.remove(`/applications/${id}`));
  await step(2, async () => {
    await sys.ui.fill('http.tls_verify', false);
    await sys.ui.save();
  });
  await step('expect', async () => {
    expect((await sys.api.get<{ http?: { tls_verify?: boolean } }>(`/applications/${id}`)).http?.tls_verify).toBe(false);
    await expect
      .poll(async () => {
        const events = await sys.api.auditSince(since, { target_id: id, class: 'admin' });
        return events.some((e) => JSON.stringify(e.details ?? {}).includes('tls_verify'));
      }, { timeout: 30_000 })
      .toBe(true);
  });
});
