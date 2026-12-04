import { expect, feature } from '../../framework';
import { application, firstHttpApp } from './apps';

// IF-6 appHostPortal (#170, #178): the application host's denied page links
// "Back to applications" to /.zeroray/portal, which redirects to the portal
// launcher and, unlike /.zeroray/logout, keeps the application cookie and
// the portal session (FR-ACC-01, FR-IDN-06).
feature('http-publishing.denied-page-back-to-launcher', async ({ user, admin, apps, profile, step }) => {
  const app = firstHttpApp(apps('http', 'https'));
  const auditor = await admin('auditor');
  const stored = await application(auditor.api, app.name);
  const u = await user('user-denied');
  const appCookie = async () =>
    (await u.page.context().cookies(`https://${stored.hostname}/`)).find((c) => c.name === '__Host-zeroray-app')?.value;
  const back = u.page.locator('[data-testid="denied"] a[href="/.zeroray/portal"]');
  const before = await step(1, async () => {
    await u.page.goto(`https://${stored.hostname}/`, { waitUntil: 'domcontentloaded' });
    await expect(u.page).toHaveURL(/\/\.zeroray\/denied/, { timeout: 30_000 });
    await expect(back).toBeVisible({ timeout: 30_000 });
    await expect(u.page.locator('a[href^="/.zeroray/logout"]')).toHaveCount(0);
    return appCookie();
  });
  await step(2, async () => {
    await back.click();
    await expect(u.page).toHaveURL((url) => url.hostname === new URL(profile.portal_url).hostname, { timeout: 30_000 });
  });
  await step('expect', async () => {
    await expect(u.page.locator('[data-testid="app-list"], [data-testid="launcher-empty"]').first()).toBeVisible({ timeout: 30_000 });
    expect((await u.api.raw('GET', '/me')).status(), 'portal session after going back').toBe(200);
    expect(await appCookie(), 'application host cookie after going back').toBe(before);
  });
});
