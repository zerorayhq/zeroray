import { randomUUID } from 'node:crypto';
import { expect, feature } from '../../framework';

// FR-IDN-02, FR-ADM-03, FR-AUD-02: a System Administrator adds, renames and
// removes an identity provider in the admin UI. The provider stays
// disabled and its issuer (.invalid) never resolves, so login is not
// affected; each change is audited with before and after values.
feature('login.identity-provider-changes', async ({ admin, anonymous, profile, name, step, since, cleanup }) => {
  const a = await admin('system-admin');
  const displayName = name('idp');
  const loginOptions = async () => {
    const page = await anonymous();
    const res = await page.request.get(`${profile.portal_url}/api/portal/v1/login-options`);
    expect(res.status()).toBe(200);
    return ((await res.json()) as { providers: { display_name: string }[] }).providers.map((p) => p.display_name);
  };
  const optionsBefore = await loginOptions();

  const id = await step(1, async () =>
    a.ui.create('identity-providers', {
      display_name: displayName,
      type: 'keycloak',
      issuer: `https://idp.tour.invalid/realms/${displayName}`,
      client_id: 'tour-identity-provider-changes',
      // Never used: the provider is disabled and its issuer does not resolve.
      client_secret: randomUUID(),
      enabled: false,
    }),
  );
  cleanup('delete the identity provider', async () => {
    if ((await a.api.raw('GET', `/identity-providers/${id}`)).status() === 200) await a.api.remove(`/identity-providers/${id}`);
  });
  await step(2, async () => {
    await a.ui.fill('display_name', `${displayName}-renamed`);
    await a.ui.save();
    expect((await a.api.get<{ display_name: string }>(`/identity-providers/${id}`)).display_name).toBe(`${displayName}-renamed`);
    await a.ui.deleteCurrent('identity-providers');
  });
  await step('expect', async () => {
    expect((await a.api.raw('GET', `/identity-providers/${id}`)).status()).toBe(404);
    await expect
      .poll(async () => (await a.api.auditSince(since, { target_id: id, class: 'admin' })).map((e) => e.action).sort(), { timeout: 30_000 })
      .toEqual(expect.arrayContaining(['create', 'delete', 'update']));
    const events = await a.api.auditSince(since, { target_id: id, class: 'admin' });
    const update = events.find((e) => e.action === 'update');
    expect(JSON.stringify(update?.details ?? {}), 'before and after of the rename').toContain(`${displayName}-renamed`);
    expect(JSON.stringify(update?.details ?? {}), 'before and after of the rename').toContain(`"${displayName}"`);
    for (const e of events) expect(JSON.stringify(e.details ?? {}), 'no client secret in the audit').not.toMatch(/"client_secret"\s*:\s*"[^"*]/);
    // Login is unaffected: the portal offers the same providers as before.
    expect((await loginOptions()).sort()).toEqual([...optionsBefore].sort());
  });
});
