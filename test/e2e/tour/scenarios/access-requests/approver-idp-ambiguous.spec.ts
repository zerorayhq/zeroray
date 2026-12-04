import { randomUUID } from 'node:crypto';
import { expect, feature } from '../../framework';
import { approveInAdmin, endAccessAtCleanup, requestByApi, requestableApp } from './requests';

type Settings = { policy?: { access_approver_idp_id?: string | null } } & Record<string, unknown>;
type Provider = { id: string; enabled: boolean; admin_client?: { client_id: string } | null };

// FR-ADM-05 (ADR-0069 decision 5, amendment #147): while the approver
// identity provider setting is unset, the only enabled provider with an
// admin client decides. A second such provider makes the choice ambiguous,
// so every decision fails closed until a System Administrator names one.
//
// The second provider exists only while this feature runs (the tour runs one
// feature at a time): enabled with an admin client, so the rule counts it,
// but with an issuer that never resolves, so nobody can sign in through it.
// It is removed at the end, also when the feature fails, after the setting
// is restored. When the feature hits its timeout and skips its cleanup, the
// run's teardown resets the setting and removes the provider; the next
// run's sweeper removes an enabled leftover of a crashed run after an hour.
feature('access-requests.approver-idp-ambiguous', async (ctx) => {
  const { admin, user, anonymous, step, cleanup, name, profile } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const me = await pa.api.me<{ type: string; idp_id?: string | null }>();
  if (me.type !== 'admin_user' || !me.idp_id) ctx.notRun('the policy-admin account must sign in to the admin UI through an identity provider');
  const approverIdp = me.idp_id as string;
  const others = (await sys.api.list<Provider>('/identity-providers')).filter((p) => p.id !== approverIdp && p.enabled && p.admin_client);
  if (others.length > 0) ctx.notRun('another enabled identity provider already allows admin login, so the unset setting is ambiguous before the feature starts');

  const original = (await sys.api.get<Settings>('/settings')).policy?.access_approver_idp_id ?? null;
  const restore = async () => {
    const now = (await sys.api.get<Settings>('/settings')).policy?.access_approver_idp_id ?? null;
    if (now !== original) await sys.api.patch('/settings', { policy: { access_approver_idp_id: original } });
  };
  const portalProviders = async () => {
    const res = await (await anonymous()).request.get(`${profile.portal_url}/api/portal/v1/login-options`);
    return ((await res.json()) as { providers: { id: string }[] }).providers.map((p) => p.id);
  };

  const app = await requestableApp(ctx, sys, pa);
  const u = await user('user-denied');
  endAccessAtCleanup(ctx, u, pa, app.id);
  const requestId = await requestByApi(u, app, 3600);
  if (original !== null) await sys.api.patch('/settings', { policy: { access_approver_idp_id: null } });
  cleanup('restore the approver identity provider', restore);
  const since = new Date();

  let second = '';
  await step(1, async () => {
    const displayName = name('second-admin-idp');
    second = (
      await sys.api.create<{ id: string }>('/identity-providers', {
        display_name: displayName,
        type: 'keycloak',
        issuer: `https://idp.tour.invalid/realms/${displayName}`,
        client_id: 'tour-approver-idp-ambiguous',
        // Never used: the issuer does not resolve.
        client_secret: randomUUID(),
        admin_client: { client_id: 'tour-approver-idp-ambiguous-admin', client_secret: randomUUID() },
        enabled: true,
      })
    ).id;
    // Registered after the restore, so it runs first: the setting is back
    // before the provider is deleted (a provider the setting names cannot be).
    cleanup('delete the second identity provider', async () => {
      try {
        await restore();
      } finally {
        // Deleted even when the restore failed; a provider the setting
        // still names is refused (409 in_use), which the teardown handles.
        await sys.api.remove(`/identity-providers/${second}`);
      }
      // Later features sign in through the portal and the admin UI: wait until neither offers it.
      await expect.poll(portalProviders, { timeout: 60_000, message: 'the second provider gone from the portal login options' }).not.toContain(second);
    });
    expect((await sys.api.get<Settings>('/settings')).policy?.access_approver_idp_id ?? null).toBeNull();
  });
  await step(2, async () => {
    await pa.ui.goto('/access-requests');
    await expect(pa.page.getByTestId('decisions-blocked-text')).toHaveAttribute('data-reason', 'approver_idp_not_configured');
    await pa.ui.goto(`/access-requests/${requestId}`);
    await expect(pa.page.getByTestId('approve')).toHaveCount(0);
    await expect(pa.page.getByTestId('reject')).toHaveCount(0);
    const refused = await pa.api.raw('POST', `/access-requests/${requestId}:approve`, { body: {} });
    expect(refused.status()).toBe(403);
    expect(((await refused.json()) as { code?: string }).code).toBe('approver_idp_not_configured');
  });
  await step(3, async () => {
    await sys.ui.goto('/settings');
    await sys.ui.fill('policy.access_approver_idp_id', approverIdp);
    await sys.page.getByTestId('save').click();
    await expect(sys.page.getByTestId('settings-saved')).toBeVisible({ timeout: 30_000 });
    await expect(sys.page.getByTestId('approver-idp-warning')).toHaveCount(0);
    await approveInAdmin(pa, requestId);
  });
  await step('expect', async () => {
    const request = await pa.api.get<{ status: string; decided_by: { type: string } }>(`/access-requests/${requestId}`);
    expect(request.status).toBe('approved');
    expect(request.decided_by.type).toBe('admin_user');
    expect((await sys.api.get<Settings>('/settings')).policy?.access_approver_idp_id).toBe(approverIdp);
    await expect
      .poll(async () => (await sys.api.auditSince(since, { class: 'admin' })).some((e) => e.action === 'update' && e.target?.type === 'setting'), { timeout: 30_000 })
      .toBe(true);
    await expect.poll(async () => (await sys.api.auditSince(since, { class: 'admin', target_id: second })).some((e) => e.action === 'create'), { timeout: 30_000 }).toBe(true);
  });
});
