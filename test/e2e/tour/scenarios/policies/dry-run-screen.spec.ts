import { expect, feature } from '../../framework';
import { testIdp, type Evaluation } from './policy';

feature('policies.dry-run-screen', async ({ admin, profile, step, notRun }) => {
  const pa = await admin('policy-admin');
  const apps = await pa.api.list<{ id: string; policy_id?: string | null }>('/applications');
  const policyId = apps.find((a) => a.policy_id)?.policy_id;
  if (!policyId) notRun('no application has a policy');
  const idp = await testIdp(pa.api, profile);
  const subject = 'uxt-dry-run-user';
  await step(1, async () => {
    await pa.ui.goto(`/policies/${policyId}`);
    await expect(pa.page.getByTestId('dry-run')).toBeVisible();
    await expect(pa.page.getByTestId('versions')).toBeVisible();
  });
  await step(2, async () => {
    const box = pa.page.getByTestId('dry-run');
    const idpField = box.getByTestId('dry-idp');
    if ((await idpField.evaluate((n) => n.tagName.toLowerCase())) === 'select') await idpField.selectOption(idp);
    else await idpField.fill(idp);
    await box.getByTestId('dry-subject').fill(subject);
    await box.getByTestId('dry-run-submit').click();
    await expect(box.getByTestId('dry-result')).toBeVisible({ timeout: 30_000 });
  });
  await step('expect', async () => {
    const api = await pa.api.json<Evaluation>('POST', `/policies/${policyId}:evaluate`, { body: { subject: { idp_id: idp, subject } } });
    const result = pa.page.getByTestId('dry-result');
    if (api.deciding_path) await expect(result).toContainText(api.deciding_path);
    await expect(result.getByTestId('dry-trace').locator('tbody tr')).toHaveCount(api.trace.length);
    await expect(result.locator('.decision')).toContainText(api.decision === 'allow' ? /allow/i : /den/i);
  });
});
