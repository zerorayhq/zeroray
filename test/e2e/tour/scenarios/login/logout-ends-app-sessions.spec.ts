import { expect, feature } from '../../framework';

feature('login.logout-ends-app-sessions', async ({ user, apps, profile, step }) => {
  const app = apps('http', 'https')[0]!;
  const u = await step(1, async () => {
    const actor = await user('user-allowed', { fresh: true });
    const target = (await actor.api.applications()).find((a) => a.name === app.name);
    expect(target?.url, `${app.name} in the launcher`).toBeTruthy();
    await actor.page.goto(target!.url!, { waitUntil: 'domcontentloaded' });
    await expect(actor.page).toHaveURL(new RegExp(`^https://${new URL(target!.url!).hostname.replace(/\./g, '\\.')}`));
    return { actor, url: target!.url! };
  });
  await step(2, async () => {
    await u.actor.ui.launcher();
    await u.actor.ui.logout();
    // ADR-0062: no id_token_hint is sent, so Keycloak asks to confirm the
    // logout on its own page; ZeroRay has ended the session before that.
    const loggedOut = new RegExp(`^${profile.portal_url.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/logged-out`);
    const idpOrigin = new URL(profile.idp_issuer).origin;
    await expect
      .poll(() => u.actor.page.url(), { timeout: 30_000 })
      .toMatch(new RegExp(`${loggedOut.source}|^${idpOrigin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/`));
    if (u.actor.page.url().startsWith(idpOrigin)) {
      await u.actor.page.locator('#kc-logout, form button[type="submit"], form input[type="submit"]').first().click();
    }
    await expect(u.actor.page).toHaveURL(loggedOut, { timeout: 30_000 });
  });
  const again = await step(3, async () => u.actor.page.request.get(u.url, { maxRedirects: 0, failOnStatusCode: false }));
  await step('expect', async () => {
    await expect(u.actor.page.getByTestId('logged-out')).toBeVisible();
    expect((await u.actor.api.raw('GET', '/me')).status()).toBe(401);
    expect(again.status(), 'application response after logout').toBeGreaterThanOrEqual(300);
    expect(again.status()).toBeLessThan(400);
  });
});
