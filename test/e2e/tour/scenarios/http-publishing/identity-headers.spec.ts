import { expect, feature } from '../../framework';
import type { PortalMe } from '../../framework/api';
import { echoApp, type Reflection } from '../../framework/kit';
import { application, assignPolicy, createLike } from './apps';

feature('http-publishing.identity-headers', async ({ admin, user, apps, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const template = await application(sys.api, echoApp(apps('http', 'https')).name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const pa = await admin('policy-admin');
  const id = await step(1, async () => {
    const created = await createLike(sys, template, name('hdr'), { identityHeaders: true });
    cleanup('delete application', () => sys.api.remove(`/applications/${created}`));
    await assignPolicy(pa, created, template.policy_id!);
    return created;
  });
  const stored = await sys.api.get<{ hostname: string; http?: { identity_headers?: boolean } }>(`/applications/${id}`);
  const u = await user('user-allowed');
  const me = await u.api.me<PortalMe>();
  let seen: Reflection | undefined;
  await step(2, async () => {
    await expect(async () => {
      await u.page.goto(`https://${stored.hostname}/`, { waitUntil: 'domcontentloaded' });
      expect(new URL(u.page.url()).hostname).toBe(stored.hostname);
      await expect(u.page.getByTestId('echo')).toBeVisible({ timeout: 5_000 });
    }).toPass({ timeout: 90_000 });
    // A client that sends its own identity headers must not get them through.
    const res = await u.page.request.get(`https://${stored.hostname}/kit/echo.json`, {
      headers: { 'X-Zeroray-User': 'uxt-forged-user', 'X-Zeroray-Groups': 'uxt-forged-group' },
      maxRedirects: 0,
    });
    expect(res.status(), 'echo through the proxy').toBe(200);
    seen = (await res.json()) as Reflection;
  });
  await step('expect', async () => {
    expect(stored.http?.identity_headers, 'identity headers on in the Admin API').toBe(true);
    expect(seen!.headers['X-Zeroray-User'], 'X-Zeroray-User at the target').toEqual([me.user.display_name]);
    const groups = seen!.headers['X-Zeroray-Groups'] ?? [];
    expect(groups, 'one X-Zeroray-Groups header at the target').toHaveLength(1);
    expect(groups[0], 'the user is in at least one group').not.toBe('');
    expect(groups[0]).not.toContain('uxt-forged-group');
  });
});
