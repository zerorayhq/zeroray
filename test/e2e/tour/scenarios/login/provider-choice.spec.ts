import { randomUUID } from 'node:crypto';
import { expect, feature } from '../../framework';

type Options = { providers: { id: string; display_name: string }[] };

// FR-IDN-02: with several enabled identity providers the portal offers each
// of them at login. On an installation that has several, the feature only
// reads (level smoke). An installation with one provider gets a second,
// run-scoped one for the duration of the feature, only in a run at level
// full on a mutable profile: enabled, so the portal lists it, but with an
// issuer that never resolves, so nobody can sign in through it. It is
// removed at the end, also when the feature fails; the run's teardown and
// the next run's sweeper remove a leftover.
feature('login.provider-choice', async ({ admin, anonymous, profile, run, name, step, cleanup, notRun }) => {
  const options = async () => {
    const res = await (await anonymous()).request.get(profile.portal_url + '/api/portal/v1/login-options');
    expect(res.status()).toBe(200);
    return ((await res.json()) as Options).providers;
  };
  if ((await options()).length < 2) {
    if (run.level !== 'full' || !profile.mutable) notRun('the installation offers one identity provider; a second one is added only at level full on a mutable profile');
    const sys = await admin('system-admin');
    const displayName = name('second-idp');
    const created = await sys.api.create<{ id: string }>('/identity-providers', {
      display_name: displayName,
      type: 'keycloak',
      issuer: `https://idp.tour.invalid/realms/${displayName}`,
      client_id: 'tour-provider-choice',
      // Never used: the issuer does not resolve.
      client_secret: randomUUID(),
      enabled: true,
    });
    cleanup('delete the second identity provider', async () => {
      await sys.api.remove(`/identity-providers/${created.id}`);
      // Later features sign in through the portal: wait until it offers one provider again.
      await expect.poll(async () => (await options()).map((p) => p.id), { timeout: 60_000, message: 'the second provider gone from the login options' }).not.toContain(created.id);
    });
    // The data plane learns the provider with its next configuration.
    await expect.poll(async () => (await options()).map((p) => p.id), { timeout: 60_000, message: 'the second provider in the login options' }).toContain(created.id);
  }
  const page = await anonymous();
  await step(1, async () => {
    await page.goto(profile.portal_url + '/', { waitUntil: 'domcontentloaded' });
  });
  await step('expect', async () => {
    const providers = await options();
    expect(providers.length).toBeGreaterThan(1);
    for (const p of providers) await expect(page.getByTestId('provider').filter({ hasText: p.display_name })).toBeVisible();
  });
});
