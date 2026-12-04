import { expect, feature } from '../../framework';
import { application, createLike, firstHttpApp } from './apps';

// Emptying an optional field in the admin UI sends null in the merge patch,
// which clears the value (RFC 7396, issue #190).
feature('http-publishing.clear-optional-field', async ({ admin, apps, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  const id = await step(1, () => createLike(sys, template, name('clear'), { protocol: 'https', port: 443 }));
  cleanup('delete application', () => sys.api.remove(`/applications/${id}`));
  const serverName = () =>
    sys.api.get<{ http?: { tls_server_name?: string } }>(`/applications/${id}`).then((a) => a.http?.tls_server_name);
  await step(2, async () => {
    await sys.ui.fill('http.tls_server_name', 'upstream.example.com');
    await sys.ui.save();
    await expect.poll(serverName, { timeout: 30_000 }).toBe('upstream.example.com');
  });
  await step(3, async () => {
    await sys.ui.goto(`/applications/${id}`);
    await sys.ui.fill('http.tls_server_name', '');
    await sys.ui.save();
  });
  await step('expect', async () => {
    await expect.poll(serverName, { timeout: 30_000 }).toBeUndefined();
  });
});
