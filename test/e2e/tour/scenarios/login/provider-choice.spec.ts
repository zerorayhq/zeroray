import { expect, feature } from '../../framework';

feature('login.provider-choice', async ({ anonymous, profile, step }) => {
  const page = await anonymous();
  await step(1, async () => {
    await page.goto(profile.portal_url + '/', { waitUntil: 'domcontentloaded' });
  });
  await step('expect', async () => {
    const res = await page.request.get(profile.portal_url + '/api/portal/v1/login-options');
    const { providers } = (await res.json()) as { providers: { display_name: string }[] };
    expect(providers.length).toBeGreaterThan(1);
    for (const p of providers) await expect(page.getByTestId('provider').filter({ hasText: p.display_name })).toBeVisible();
  });
});
