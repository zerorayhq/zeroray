// login.single-node-identity-provider-pages (FR-IDN-01; issues 166 and 167):
// on an installation by deploy/single-node/install.sh, the public Keycloak
// host sends its root to the realm's account console on the same host
// (never to Keycloak's admin console redirect http://localhost:8080/admin/),
// and the login pages show the configured display name instead of the test
// fixture's development wording. Runs in the nightly workflow with profile
// single-node (capability single-node-front).
import { request as httpsRequest } from 'node:https';
import { readFileSync } from 'node:fs';
import type { Page } from '@playwright/test';
import { expect, feature } from '../../framework';

/** The installer's default REALM_DISPLAY_NAME. */
const displayName = 'ZeroRay';

/** One request without following redirects, verified against the profile's CA (or the system roots). */
function headOnce(url: string, ca?: string): Promise<{ status: number; location?: string }> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(url, { method: 'GET', ca, timeout: 20_000 }, (res) => {
      res.resume();
      resolve({ status: res.statusCode ?? 0, location: res.headers.location });
    });
    req.on('timeout', () => req.destroy(new Error(`timeout on ${url}`)));
    req.on('error', reject);
    req.end();
  });
}

/** Every URL the page's main frame navigated to. */
function trackNavigations(page: Page): string[] {
  const seen: string[] = [];
  page.on('framenavigated', (f) => {
    if (f === page.mainFrame()) seen.push(f.url());
  });
  return seen;
}

feature('login.single-node-identity-provider-pages', async ({ anonymous, profile, step }) => {
  const issuer = new URL(profile.idp_issuer);
  const keycloakRoot = `${issuer.origin}/`;
  const accountConsole = `${profile.idp_issuer}/account/`;
  const realmPath = issuer.pathname.replace(/\/+$/, '') + '/';
  const forbidden = (u: string) => {
    const url = new URL(u);
    return url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.pathname.startsWith('/admin');
  };

  const rootPage = await anonymous();
  const rootTrail = trackNavigations(rootPage);
  await step(1, async () => {
    // The front's answer itself: one redirect, to the account console on
    // the public host, over a certificate that verifies (profile CA).
    const ca = profile.ca_file ? readFileSync(profile.ca_file, 'utf8') : undefined;
    const first = await headOnce(keycloakRoot, ca);
    expect(first.status, `status of ${keycloakRoot}`).toBeGreaterThanOrEqual(300);
    expect(first.status, `status of ${keycloakRoot}`).toBeLessThan(400);
    expect(first.location, `redirect of ${keycloakRoot}`).toBe(accountConsole);
    await rootPage.goto(keycloakRoot, { waitUntil: 'load' });
    // The account console forwards a visitor without a session to the
    // realm's login page; wait until the page settles on the realm.
    await rootPage.waitForURL((u) => u.pathname.startsWith(realmPath) && !u.pathname.endsWith('/account/'), { timeout: 30_000 }).catch(() => undefined);
  });

  const loginPage = await anonymous();
  await step(2, async () => {
    await loginPage.goto(profile.portal_url + '/', { waitUntil: 'domcontentloaded' });
    const portalHost = new URL(profile.portal_url).hostname;
    // With one identity provider the portal forwards by itself; with a
    // list, pick the profile's provider.
    const found = await Promise.race([
      loginPage.getByTestId('provider').first().waitFor({ timeout: 20_000 }).then(() => 'list' as const),
      loginPage.waitForURL((u) => u.hostname !== portalHost, { timeout: 20_000, waitUntil: 'commit' }).then(() => 'redirect' as const),
    ]);
    if (found === 'list') {
      const list = loginPage.getByTestId('provider');
      const named = profile.idp_name ? list.filter({ hasText: profile.idp_name }) : list;
      await Promise.all([loginPage.waitForURL((u) => u.hostname !== portalHost), ((await named.count()) > 0 ? named : list).first().click()]);
    }
    await loginPage.waitForURL((u) => u.hostname === issuer.hostname, { timeout: 20_000 });
    await expect(loginPage.locator('form input[name="username"], form input[name="password"]').first()).toBeVisible({ timeout: 20_000 });
  });

  await step('expect', async () => {
    // Root: on the realm under the public Keycloak host, never on
    // localhost or the admin console, at any point of the way.
    const end = new URL(rootPage.url());
    expect(end.origin, 'where the Keycloak root ends').toBe(issuer.origin);
    expect(end.pathname.startsWith(realmPath), `Keycloak root ends on ${end.pathname}, not under ${realmPath}`).toBe(true);
    expect(rootTrail.filter(forbidden), 'pages on localhost or /admin on the way').toEqual([]);
    // Login page: the configured display name, no fixture wording.
    const title = await loginPage.title();
    expect(title, 'login page title').toContain(displayName);
    expect(title, 'login page title').not.toMatch(/development|fixture/i);
    const header = loginPage.locator('#kc-header-wrapper, #kc-header');
    if ((await header.count()) > 0) {
      // The text as served: the theme shows the header in capitals (CSS).
      const text = ((await header.first().textContent()) ?? '').replace(/\s+/g, ' ').trim();
      expect(text, 'login page header').toContain(displayName);
      expect(text, 'login page header').not.toMatch(/development|fixture/i);
    }
    expect(new URL(loginPage.url()).pathname.startsWith(realmPath), `login page ${loginPage.url()} is not on the realm`).toBe(true);
  });
});
