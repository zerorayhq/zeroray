import { expect, feature } from '../../framework';
import { application, firstHttpApp } from './apps';

feature('http-publishing.denied-user-refused', async ({ user, admin, apps, profile, step, since }) => {
  const app = firstHttpApp(apps('http', 'https'));
  const auditor = await admin('auditor');
  const stored = await application(auditor.api, app.name);
  const u = await user('user-denied');
  await step(1, async () => {
    await u.ui.launcher();
    await expect(u.ui.tile(app.name)).toHaveCount(0);
  });
  await step(2, async () => {
    await u.page.goto(`https://${stored.hostname}/`, { waitUntil: 'domcontentloaded' });
    await expect(u.page).toHaveURL(/\/\.zeroray\/denied/, { timeout: 30_000 });
  });
  await step(3, async () => {
    await u.page.goto(`${profile.portal_url}/launch/${stored.id}`, { waitUntil: 'domcontentloaded' });
    // The portal answers either with its denied page or, as for an
    // application that does not exist, with "not available" (error card,
    // 404): both keep the application invisible and unreachable (FR-POL-01).
    await expect(u.page.locator('[data-testid="denied"], [data-testid="denied-reason"], [data-testid="error"]').first()).toBeVisible({ timeout: 30_000 });
    expect(new URL(u.page.url()).hostname, 'the launch stays on the portal').toBe(new URL(profile.portal_url).hostname);
    if ((await u.page.locator('[data-testid="denied"], [data-testid="denied-reason"]').count()) === 0) {
      // The error card must be the refusal, not some other failure (a 500 of the application list).
      // 404 (invisible) or 403 access_denied; never another 403 such as a CSRF refusal.
      const res = await u.api.launch(stored.id);
      const body = (await res.json().catch(() => ({}))) as { code?: string };
      expect(res.status() === 404 || (res.status() === 403 && body.code === 'access_denied'), `launch API answered ${res.status()} ${body.code ?? ''}`).toBe(true);
    }
  });
  await step('expect', async () => {
    expect((await u.api.applications()).map((a) => a.id)).not.toContain(stored.id);
    if (app.expect) await expect(u.page.locator('body')).not.toContainText(app.expect);
    await expect
      .poll(async () => (await auditor.api.auditSince(since, { class: 'access', target_id: stored.id })).filter((e) => e.outcome !== 'allow' && e.outcome !== 'success').length, {
        timeout: 30_000,
      })
      .toBeGreaterThan(0);
  });
});
