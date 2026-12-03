import { expect, feature } from '../../framework';
import { approveInAdmin, endAccessAtCleanup, expectAudited, ownRequest, refused, requestInPortal, requestableApp } from './requests';

// FR-POL-08, FR-POL-09, FR-ADM-05, FR-AUD-05: request in the portal, approval
// with a shorter duration in the admin UI, use, and the audit trail.
feature('access-requests.request-and-approve', async (ctx) => {
  const { admin, user, step, since } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const app = await requestableApp(ctx, sys, pa);
  const u = await user('user-denied');
  endAccessAtCleanup(ctx, u, pa, app.id);
  // Positive control for the end: without a grant the user is refused.
  expect(await refused(u, app), 'refused before any request').toBe(true);

  const requestId = await step(1, () => requestInPortal(u, app, { seconds: 3600 }));
  await step(2, async () => {
    await pa.ui.goto('/access-requests');
    await expect(pa.page.getByTestId('pending-badge')).toBeVisible();
    await expect(pa.page.getByTestId('list-table').locator('tbody tr', { hasText: app.name })).toBeVisible({ timeout: 30_000 });
    await approveInAdmin(pa, requestId, { hours: 0, minutes: 30, comment: 'Approved for 30 minutes by the feature tour.' });
  });
  await step(3, async () => {
    await expect(async () => {
      await u.ui.launcher();
      await u.ui.tile(app.name).first().click();
      await u.page.waitForURL((url) => url.hostname === app.hostname, { timeout: 20_000 });
      expect(u.page.url()).not.toContain('/.zeroray/');
    }).toPass({ timeout: 90_000 });
  });
  await step('expect', async () => {
    const r = await ownRequest(u, app.id);
    expect(r?.status).toBe('approved');
    expect(r?.grant?.status).toBe('active');
    const window = Date.parse(r!.grant!.not_after) - Date.parse(r!.grant!.not_before);
    expect(window, 'the approver shortened the hour to 30 minutes').toBe(30 * 60_000);
    const listed = (await u.api.applications()).find((a) => a.id === app.id);
    expect(listed?.temporary_access_until, 'the launcher entry says when access ends').toBeTruthy();
    expect(Math.abs(Date.parse(listed!.temporary_access_until!) - Date.parse(r!.grant!.not_after))).toBeLessThan(1_000);
    await u.ui.launcher();
    await expect(u.ui.tile(app.name).getByTestId('temporary-tag')).toBeVisible();
    await expectAudited(pa, since, app.id, ['request_create', 'request_approve', 'grant_use']);
  });
});
