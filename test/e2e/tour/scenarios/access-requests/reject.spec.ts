import { expect, feature } from '../../framework';
import { endAccessAtCleanup, expectAudited, ownRequest, refused, rejectInAdmin, requestByApi, requestableApp } from './requests';

// FR-POL-09, FR-ADM-05, FR-AUD-05: a rejection with a comment the user sees.
feature('access-requests.reject', async (ctx) => {
  const { admin, user, step, since, profile } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const app = await requestableApp(ctx, sys, pa);
  const u = await user('user-denied');
  endAccessAtCleanup(ctx, u, pa, app.id);
  const comment = 'Rejected by the feature tour: please name a ticket.';

  const requestId = await step(1, () => requestByApi(u, app, 3600));
  await step(2, () => rejectInAdmin(pa, requestId, comment));
  await step('expect', async () => {
    await u.page.goto(`${profile.portal_url}/requests`, { waitUntil: 'domcontentloaded' });
    const card = u.page.locator(`[data-testid="access-request"][data-request-id="${requestId}"]`);
    await expect(card).toHaveAttribute('data-status', 'rejected', { timeout: 30_000 });
    await expect(card.getByTestId('request-comment')).toHaveText(comment);
    await expect(card.getByTestId('request-cancel')).toHaveCount(0);
    const r = await ownRequest(u, app.id);
    expect(r?.status).toBe('rejected');
    expect(r?.grant).toBeNull();
    expect(await refused(u, app), 'the application stays closed').toBe(true);
    expect((await u.api.applications()).map((a) => a.id)).not.toContain(app.id);
    await expectAudited(pa, since, app.id, ['request_create', 'request_reject']);
  });
});
