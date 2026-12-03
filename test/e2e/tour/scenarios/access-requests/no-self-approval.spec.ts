import { expect, feature } from '../../framework';
import { endAccessAtCleanup, requestByApi, requestableApp } from './requests';

// FR-ADM-05: nobody decides their own access request, also when they sign in
// to the admin UI through its own client (ADR-0069 decision 5).
feature('access-requests.no-self-approval', async (ctx) => {
  const { admin, user, step } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const app = await requestableApp(ctx, sys, pa);
  // The Policy Administrator's own account, signed in to the portal.
  const self = await user('policy-admin');
  endAccessAtCleanup(ctx, self, pa, app.id);

  const requestId = await step(1, () => requestByApi(self, app, 3600));
  await step(2, async () => {
    await pa.ui.goto(`/access-requests/${requestId}`);
    await expect(pa.page.getByTestId('details')).toBeVisible();
  });
  await step('expect', async () => {
    await expect(pa.page.getByTestId('no-decision')).toBeVisible();
    await expect(pa.page.getByTestId('approve')).toHaveCount(0);
    await expect(pa.page.getByTestId('reject')).toHaveCount(0);
    const request = await pa.api.get<{ allowed_actions: string[]; status: string }>(`/access-requests/${requestId}`);
    expect(request.allowed_actions).toEqual([]);
    for (const action of ['approve', 'reject']) {
      const res = await pa.api.raw('POST', `/access-requests/${requestId}:${action}`, { body: {} });
      const body = (await res.json().catch(() => ({}))) as { code?: string };
      expect(`${res.status()} ${body.code ?? ''}`, `${action} of the caller's own request`).toBe('403 self_decision_forbidden');
    }
    expect((await pa.api.get<{ status: string }>(`/access-requests/${requestId}`)).status).toBe('pending');
  });
});
