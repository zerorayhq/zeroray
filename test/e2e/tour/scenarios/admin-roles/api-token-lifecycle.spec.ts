import { request } from '@playwright/test';
import { expect, feature } from '../../framework';

feature('admin-roles.api-token-lifecycle', async ({ admin, profile, name, step, cleanup }) => {
  const a = await admin('system-admin');
  const tokenName = name('token');
  const expires = new Date(Date.now() + 24 * 3600 * 1000).toISOString().slice(0, 16);
  const token = await step(1, async () => {
    await a.ui.create('api-tokens', { name: tokenName, role: 'Auditor', expires_at: expires }, { token: true });
    const value = await a.ui.takeIssuedToken();
    expect(value.length).toBeGreaterThan(20);
    return value;
  });
  const id = a.ui.idFromUrl('api-tokens');
  cleanup('delete API token', () => a.api.remove(`/api-tokens/${id}`));
  const bearer = await request.newContext({
    ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file),
    extraHTTPHeaders: { Authorization: `Bearer ${token}` },
  });
  cleanup('dispose token client', () => bearer.dispose());
  const base = `${profile.admin_url}/api/admin/v1`;
  const list = await step(2, () => bearer.get(`${base}/applications`, { failOnStatusCode: false }));
  const create = await step(3, () => bearer.post(`${base}/ray-groups`, { data: { name: name('denied-group') }, failOnStatusCode: false }));
  await step(4, async () => {
    await a.ui.goto(`/api-tokens/${id}`);
    await a.ui.deleteCurrent('api-tokens');
  });
  await step('expect', async () => {
    expect(list.status(), 'list applications with the Auditor token').toBe(200);
    expect(create.status(), 'create a ray group with the Auditor token').toBe(403);
    await expect.poll(async () => (await bearer.get(`${base}/applications`, { failOnStatusCode: false })).status(), { timeout: 10_000 }).toBe(401);
  });
});
