import { expect, feature } from '../../framework';
import { approveInAdmin, endAccessAtCleanup, expectAudited, openApp, ownRequest, refused, requestInPortal, requestableApp } from './requests';

// FR-POL-10, FR-AUD-05: a temporary grant ends on its own. The shortest
// duration is 15 minutes (ADR-0069 decision 2), so the feature waits that
// long and runs only where the profile declares long-running.
feature('access-requests.expiry', async (ctx) => {
  const { admin, user, step, since, profile, info } = ctx;
  info.setTimeout(30 * 60_000);
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const app = await requestableApp(ctx, sys, pa);
  // A session of its own: the shared one would sit unused for 15 minutes
  // and could reach the claims refresh in the middle of a later feature.
  const u = await user('user-denied', { fresh: true });
  endAccessAtCleanup(ctx, u, pa, app.id);

  const notAfter = await step(1, async () => {
    const id = await requestInPortal(u, app, { minutes: 15 });
    await approveInAdmin(pa, id);
    const r = await ownRequest(u, app.id);
    expect(r?.grant?.status).toBe('active');
    return Date.parse(r!.grant!.not_after);
  });
  await step(2, async () => {
    await openApp(u, app);
    const wait = notAfter - Date.now();
    console.log(`tour: waiting ${Math.round(wait / 1000)} s for the temporary grant to end`);
    // Keep the session alive while waiting: one request a minute.
    while (Date.now() < notAfter) {
      await u.page.waitForTimeout(Math.min(60_000, Math.max(0, notAfter - Date.now())));
      await u.api.me();
    }
  });
  await step('expect', async () => {
    await expect.poll(() => refused(u, app), { timeout: 10_000, intervals: [250] }).toBe(true);
    console.log(`tour: access ended ${Date.now() - notAfter} ms after not_after`);
    // The grant's status is derived at every read (expired once now >=
    // not_after, ADR-0069), and the expiry job records it within 5 seconds.
    // The portal API states not_after in whole seconds (RFC 3339 without a
    // fraction), so the real end is up to a second after the time this
    // feature waited for, while the data plane already refuses at the whole
    // second (the dependent grant's exp is in seconds too). 15 seconds
    // cover the second, one job interval and a margin.
    await expect.poll(async () => (await ownRequest(u, app.id))?.grant?.status, { timeout: 15_000, intervals: [500] }).toBe('expired');
    await expect.poll(async () => (await u.api.applications()).map((a) => a.id), { timeout: 15_000, intervals: [500] }).not.toContain(app.id);
    await u.page.goto(`${profile.portal_url}/requests`, { waitUntil: 'domcontentloaded' });
    await expect(u.page.locator('[data-testid="request-grant"][data-grant-status="expired"]').first()).toBeVisible({ timeout: 30_000 });
    await expectAudited(pa, since, app.id, ['request_create', 'request_approve', 'grant_use', 'grant_expire']);
  });
});
