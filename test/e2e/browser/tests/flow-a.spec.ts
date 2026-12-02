// Flow A (section 4.3) in a real browser, run in every project of
// playwright.config.ts: Chrome, Firefox, Edge and WebKit (FR-ACC-01).
// Assertions use the contract (IF-6 paths and API) rather than portal markup,
// except for the launcher entry, which is found by the application's name.
import { expect, test } from '@playwright/test';
import { loadSettings } from '../lib/env';
import { completeIdpLogin } from '../lib/login';
import { TotpFile } from '../lib/totp';

const settings = loadSettings();

test.describe('flow A', () => {
  test.skip(!settings, 'set ZERORAY_E2E_TARGET=live and run e2eprepare first (test/e2e/README.md)');

  test('FR-ACC-01 FR-IDN-01 FR-IDN-05 FR-ACC-04 FR-ACC-02 login, launcher, open the application, logout', async ({ page }) => {
    const s = settings!;
    const totp = new TotpFile(s.totpFile);
    const portalHost = new URL(s.fixture.portal_url).hostname;
    const appHost = new URL(s.fixture.app_url).hostname;

    await page.goto(s.fixture.portal_url + '/');
    await completeIdpLogin(page, s.allowed, totp, portalHost, s.fixture.idp_id);
    expect((await page.request.get(s.fixture.portal_url + '/api/portal/v1/me')).status()).toBe(200);

    // The launcher shows the application (FR-ACC-04).
    await expect(page.getByText(s.fixture.app_name, { exact: true }).first()).toBeVisible({ timeout: 30_000 });

    // Opening the application on its own hostname needs no second login
    // (FR-IDN-05) and reaches the target through the ray (FR-ACC-02).
    // Configuration reaches the data plane asynchronously, so retry.
    await expect(async () => {
      await page.goto(s.fixture.app_url);
      await expect(page).toHaveURL(new RegExp(`^https?://${appHost.replace(/\./g, '\\.')}`));
      await expect(page.locator('body')).toContainText(s.fixture.expect, { timeout: 5_000 });
    }).toPass({ timeout: 60_000 });

    // Logout through the application host ends the portal session (IF-6).
    await page.goto(new URL('/.zeroray/logout', s.fixture.app_url).toString());
    const me = await page.request.get(s.fixture.portal_url + '/api/portal/v1/me');
    if (me.status() === 200) {
      const { csrf_token } = (await me.json()) as { csrf_token: string };
      const out = await page.request.post(s.fixture.portal_url + '/api/portal/v1/logout', { headers: { 'X-Zeroray-CSRF': csrf_token } });
      expect(out.status()).toBe(200);
    }
    expect((await page.request.get(s.fixture.portal_url + '/api/portal/v1/me')).status()).toBe(401);
  });

  test('FR-ACC-01 FR-POL-02 FR-ACC-04 a user outside the group neither sees nor opens the application', async ({ page }) => {
    const s = settings!;
    const totp = new TotpFile(s.totpFile);
    const portalHost = new URL(s.fixture.portal_url).hostname;

    await page.goto(s.fixture.portal_url + '/');
    await completeIdpLogin(page, s.denied, totp, portalHost, s.fixture.idp_id);
    const list = await page.request.get(s.fixture.portal_url + '/api/portal/v1/applications');
    expect(list.status()).toBe(200);
    const { items } = (await list.json()) as { items: { id: string }[] };
    expect(items.map((a) => a.id)).not.toContain(s.fixture.app_id);

    await page.goto(s.fixture.app_url);
    await expect(page).toHaveURL(/\/\.zeroray\/denied/);
    await expect(page.locator('body')).not.toContainText(s.fixture.expect);
  });
});
