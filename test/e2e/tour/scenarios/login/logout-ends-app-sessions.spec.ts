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
    await expect(u.actor.page).toHaveURL(new RegExp(`${profile.portal_url.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/logged-out`), { timeout: 30_000 });
  });
  const again = await step(3, async () => u.actor.page.request.get(u.url, { maxRedirects: 0, failOnStatusCode: false }));
  await step('expect', async () => {
    await expect(u.actor.page.getByTestId('logged-out')).toBeVisible();
    expect((await u.actor.api.raw('GET', '/me')).status()).toBe(401);
    expect(again.status(), 'application response after logout').toBeGreaterThanOrEqual(300);
    expect(again.status()).toBeLessThan(400);
  });
});
