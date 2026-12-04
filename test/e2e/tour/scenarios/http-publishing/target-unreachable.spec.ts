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
  // A failure while proxying is answered in place with the data plane's
  // error page (internal/dataplane/edge/apphost.go errorPage): 502, the
  // "target unreachable" text and the request ID, on the application host.
  let status = 0;
  let requestId = '';
  await step(2, async () => {
    await expect(async () => {
      const res = await u.page.goto(`https://${host}/`, { waitUntil: 'domcontentloaded', timeout: 30_000 });
      status = res?.status() ?? 0;
      requestId = res?.headers()['x-request-id'] ?? '';
      expect(status).toBe(502);
    }).toPass({ timeout: 60_000 });
  });
  await step('expect', async () => {
    expect(new URL(u.page.url()).hostname, 'the error is answered on the application host').toBe(host);
    expect(status).toBe(502);
    await expect(u.page.locator('main')).toContainText('cannot be reached');
    const shown = (await u.page.locator('main small').textContent())?.trim() ?? '';
    expect(shown, 'the page shows a request ID').not.toBe('');
    if (requestId) expect(shown).toBe(requestId);
  });
});
