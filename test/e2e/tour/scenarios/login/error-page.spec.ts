import { expect, feature } from '../../framework';

feature('login.error-page', async ({ anonymous, profile, step }) => {
  const page = await anonymous();
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await step(1, async () => {
    await page.goto(`${profile.portal_url}/error?code=login_failed`, { waitUntil: 'domcontentloaded' });
    await expect(page.getByTestId('error')).toBeVisible();
  });
  await step(2, async () => {
    await page.goto(`${profile.portal_url}/.zeroray/error?reason=target_unreachable`, { waitUntil: 'domcontentloaded' });
    await expect(page.locator('[data-testid="error"], [data-testid="request-id"]').first()).toBeVisible();
  });
  await step('expect', async () => {
    expect(errors, 'script errors').toEqual([]);
  });
});
