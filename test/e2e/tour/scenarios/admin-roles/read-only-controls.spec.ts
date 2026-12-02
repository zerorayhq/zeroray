import { expect, feature } from '../../framework';

feature('admin-roles.read-only-controls', async ({ admin, step, notRun }) => {
  const pa = await admin('policy-admin');
  const [app] = await pa.api.list('/applications', { limit: '1' });
  const au = await admin('auditor');
  const [policy] = await au.api.list('/policies', { kind: 'policy' });
  if (!app || !policy) notRun('the installation has no application or no policy');
  await step(1, async () => {
    await pa.ui.goto(`/applications/${app!.id}`);
    await expect(pa.page.getByTestId('detail-applications')).toBeVisible();
  });
  await step(2, async () => {
    await au.ui.goto(`/policies/${policy!.id}`);
    await expect(au.page.getByTestId('policy-readonly')).toBeVisible();
  });
  await step('expect', async () => {
    await expect(pa.page.getByTestId('readonly-fields')).toBeVisible();
    await expect(pa.page.getByTestId('save')).toHaveCount(0);
    await expect(pa.page.getByTestId('delete')).toHaveCount(0);
    await expect(pa.page.getByTestId('policy-assignment')).toBeVisible();
    await expect(au.page.getByTestId('save')).toHaveCount(0);
    await expect(au.page.getByTestId('delete')).toHaveCount(0);
  });
});
