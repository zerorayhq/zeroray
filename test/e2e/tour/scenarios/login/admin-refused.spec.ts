// A browser whose admin login is refused ends on the admin UI's sign-in page
// with the reason and the request ID (#395, FR-ADM-02), and the audit event
// names the refused user (#394, FR-IDN-03).
import { expect, feature } from '../../framework';
import type { AuditEvent, PortalMe } from '../../framework/api';

feature('login.admin-refused', async ({ user, admin, profile, since, step }) => {
  // A fresh portal sign-in gives the browser a live identity provider
  // session, so the admin login completes at the provider without a prompt.
  const u = await user('user-allowed', { fresh: true });
  const me = await u.api.me<PortalMe>();
  let requestId = '';
  await step(1, async () => {
    const page = await u.context.newPage();
    await page.goto(`${profile.admin_url}/`);
    await page.getByTestId('login-provider').first().click();
    await page.waitForURL((url) => url.origin === new URL(profile.admin_url).origin && url.searchParams.has('login_error'), { timeout: 60_000 });
    const landed = new URL(page.url());
    expect(landed.pathname, "the browser is back on the admin UI's start page").toBe('/');
    expect(landed.searchParams.get('login_error')).toBe('no_admin_role');
    requestId = landed.searchParams.get('request_id') ?? '';
    await expect(page.getByTestId('login-error')).toContainText('grant no administrator role');
    if (requestId) await expect(page.getByTestId('login-error-request-id')).toContainText(requestId);
    await expect(page.getByTestId('login-provider').first(), 'the page offers to sign in again').toBeVisible();
  });
  const auditor = await admin('auditor');
  let refused: AuditEvent | undefined;
  await step(2, async () => {
    await expect
      .poll(async () => {
        const events = await auditor.api.auditSince(since, { class: 'auth', actor_id: me.user.id });
        refused = events.find((e) => e.action === 'login' && e.outcome === 'failure' && e.details?.reason === 'no_admin_role');
        return Boolean(refused);
      }, { timeout: 60_000, intervals: [2_000] })
      .toBe(true);
  });
  await step('expect', async () => {
    expect(requestId, 'the redirect carries the request ID').not.toBe('');
    const actor = refused!.actor ?? {};
    expect(actor.id, 'the refused user is named by ID').toBe(me.user.id);
    expect(actor.name, 'and by name').toBeTruthy();
    expect(refused!.details?.subject, 'and by provider subject').toBeTruthy();
    expect((refused as AuditEvent & { request_id?: string }).request_id, 'the audit event has the request ID of the redirect').toBe(requestId);
  });
});
