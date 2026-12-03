import { expect, feature } from '../../framework';
import { approveInAdmin, endAccessAtCleanup, requestByApi, requestableApp } from './requests';

type Settings = { policy?: { access_approver_idp_id?: string | null } } & Record<string, unknown>;

// FR-ADM-05: approvals only through one identity provider (ADR-0069
// decision 5, amendment #147). While the chosen approver identity provider
// cannot approve (here: disabled), every decision fails closed; choosing the
// provider the approver signed in through allows decisions again.
feature('access-requests.approver-idp', async (ctx) => {
  const { admin, user, step, cleanup, name } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const me = await pa.api.me<{ type: string; idp_id?: string | null }>();
  if (me.type !== 'admin_user' || !me.idp_id) ctx.notRun('the policy-admin account must sign in to the admin UI through an identity provider');
  const approverIdp = me.idp_id as string;

  // The setting is global: restore the original value before the disabled
  // provider is removed (it cannot be deleted while the setting names it).
  const original = (await sys.api.get<Settings>('/settings')).policy?.access_approver_idp_id ?? null;
  const offline = await sys.api.create<{ id: string }>('/identity-providers', {
    display_name: name('approver-idp'),
    type: 'keycloak',
    issuer: `https://idp.tour.invalid/realms/${name('approver-idp')}`,
    client_id: 'tour-approver-idp',
    // Never used: the provider stays disabled and its issuer does not resolve.
    client_secret: crypto.randomUUID(),
    enabled: false,
  });
  cleanup('delete the disabled identity provider', () => sys.api.remove(`/identity-providers/${offline.id}`));
  cleanup('restore the approver identity provider', async () => {
    const now = (await sys.api.get<Settings>('/settings')).policy?.access_approver_idp_id ?? null;
    if (now !== original) await sys.api.patch('/settings', { policy: { access_approver_idp_id: original } });
  });

  const app = await requestableApp(ctx, sys, pa);
  const u = await user('user-denied');
  endAccessAtCleanup(ctx, u, pa, app.id);
  const requestId = await requestByApi(u, app, 3600);
  const since = new Date();

  // Both changes of the setting are admin.update events of the settings with before and after.
  const expectSettingsAudited = () =>
    expect
      .poll(
        async () =>
          (await sys.api.auditSince(since, { class: 'admin' })).filter((e) => e.action === 'update' && e.target?.type === 'setting').length,
        { timeout: 30_000 },
      )
      .toBeGreaterThanOrEqual(2);

  const chooseInSettings = async (id: string) => {
    await sys.ui.goto('/settings');
    await sys.ui.fill('policy.access_approver_idp_id', id);
    await sys.page.getByTestId('save').click();
    await expect(sys.page.getByTestId('settings-saved')).toBeVisible({ timeout: 30_000 });
  };

  await step(1, async () => {
    await chooseInSettings(offline.id);
    await expect(sys.page.getByTestId('approver-idp-warning')).toHaveAttribute('data-warning', 'disabled');
    // The setting is never changed implicitly: the provider it names cannot be deleted.
    const current = await sys.api.raw('GET', `/identity-providers/${offline.id}`);
    const deleted = await sys.api.raw('DELETE', `/identity-providers/${offline.id}`, { headers: { 'If-Match': current.headers().etag ?? '' } });
    expect(deleted.status(), 'delete of the chosen approver identity provider').toBe(409);
    expect(((await deleted.json()) as { code?: string }).code).toBe('in_use');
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
    await chooseInSettings(approverIdp);
    await expect(sys.page.getByTestId('approver-idp-warning')).toHaveCount(0);
    await approveInAdmin(pa, requestId);
  });
  await step('expect', async () => {
    const request = await pa.api.get<{ status: string; decided_by: { type: string } }>(`/access-requests/${requestId}`);
    expect(request.status).toBe('approved');
    expect(request.decided_by.type).toBe('admin_user');
    const settings = await sys.api.get<Settings>('/settings');
    expect(settings.policy?.access_approver_idp_id).toBe(approverIdp);
    await expectSettingsAudited();
  });
});
