import { expect, feature } from '../../framework';
import { endAccessAtCleanup, openApp, requestByApi, requestableApp } from './requests';

// FR-ADM-05: the Access Approver role decides requests and does nothing
// else (ADR-0069 decision 5).
feature('access-requests.approver-role', async (ctx) => {
  const { admin, user, step, profile } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const approver = await admin('access-approver');
  const me = await approver.api.me<{ roles: string[]; type: string }>();
  if (me.roles.length !== 1 || me.roles[0] !== 'Access Approver') {
    ctx.notRun(`the access-approver account holds ${me.roles.join(', ') || 'no role'}; give it only Access Approver`);
  }
  const app = await requestableApp(ctx, sys, pa);
  const u = await user('user-denied');
  endAccessAtCleanup(ctx, u, pa, app.id);

  const shown = await step(1, async () => {
    await approver.ui.goto('/');
    await expect(approver.page).toHaveURL(/\/access-requests$/);
    return approver.ui.navHrefs();
  });
  const requestId = await step(2, async () => {
    const id = await requestByApi(u, app, 7200);
    await approver.ui.goto(`/access-requests/${id}`);
    await approver.page.getByTestId('approve').click();
    await approver.page.getByTestId('approve-dialog').getByTestId('approve-confirm').click();
    await expect(approver.page.getByTestId('action-result')).toBeVisible({ timeout: 30_000 });
    return id;
  });
  await step(3, async () => {
    await approver.page.goto(`${profile.admin_url}/policies`, { waitUntil: 'commit' });
    await approver.ui.ready();
  });
  await step('expect', async () => {
    expect([...shown].sort()).toEqual(['/access-requests', '/temporary-grants']);
    await expect(approver.page.getByTestId('permission-page')).toBeVisible();
    const request = await approver.api.get<{ status: string; approved_duration_seconds: number; decided_by: { type: string } }>(`/access-requests/${requestId}`);
    expect(request.status).toBe('approved');
    expect(request.approved_duration_seconds, 'not shortened: the requested two hours').toBe(7200);
    expect(request.decided_by.type).toBe('admin_user');
    expect((await approver.api.raw('GET', '/applications')).status(), 'an Access Approver reads no applications').toBe(403);
    await openApp(u, app);
  });
});
