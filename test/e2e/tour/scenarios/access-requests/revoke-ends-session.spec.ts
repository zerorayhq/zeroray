import { expect, feature } from '../../framework';
import { approveByApi, endAccessAtCleanup, expectAudited, openApp, refused, requestByApi, requestableApp, revokeInAdmin } from './requests';

// FR-POL-10, FR-ADM-05, FR-AUD-05: revoking a temporary grant ends the
// user's access to the open application within 10 seconds.
feature('access-requests.revoke-ends-session', async (ctx) => {
  const { admin, user, step, since } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const app = await requestableApp(ctx, sys, pa);
  const u = await user('user-denied');
  endAccessAtCleanup(ctx, u, pa, app.id);

  const grantId = await step(1, async () => {
    const requestId = await requestByApi(u, app, 3600);
    const approved = await approveByApi(pa, requestId);
    await openApp(u, app);
    return approved.temporary_grant_id;
  });
  const revokedAt = await step(2, async () => {
    await revokeInAdmin(pa, grantId, 'Revoked by the feature tour.');
    return Date.now();
  });
  await step('expect', async () => {
    await expect.poll(() => refused(u, app), { timeout: 10_000, intervals: [250] }).toBe(true);
    console.log(`tour: access ended ${Date.now() - revokedAt} ms after the revocation`);
    const grant = await pa.api.get<{ status: string; revoke_reason: string | null }>(`/temporary-grants/${grantId}`);
    expect(grant.status).toBe('revoked');
    expect(grant.revoke_reason).toBe('Revoked by the feature tour.');
    await expectAudited(pa, since, app.id, ['request_create', 'request_approve', 'grant_revoke']);
  });
});
