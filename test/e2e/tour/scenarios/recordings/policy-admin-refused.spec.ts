import { expect, feature } from '../../framework';

feature('recordings.policy-admin-refused', async ({ admin, step }) => {
  const pa = await admin('policy-admin');
  await step(1, () => pa.ui.goto('/recordings'));
  await step('expect', async () => {
    await expect(pa.page.getByTestId('permission-page')).toBeVisible();
    expect((await pa.api.raw('GET', '/recordings')).status()).toBe(403);
  });
});
