import { expect, feature } from '../../framework';
import { testIdp, type Evaluation } from '../policies/policy';

interface TemporaryEvaluation extends Evaluation {
  requestable_by_policy?: boolean;
  max_duration_hours?: number | null;
  depends_on_temporary_grant?: boolean;
}

// FR-POL-08: the temporary_access rule in the tree editor and the dry-run
// fields (ADR-0069 decision 2).
feature('access-requests.policy-rule', async ({ admin, profile, name, step, cleanup }) => {
  const pa = await admin('policy-admin');
  const idp = await testIdp(pa.api, profile);
  const subject = 'uxt-dry-run-user';
  const id = await step(1, async () => {
    await pa.page.goto(`${profile.admin_url}/policies/new`, { waitUntil: 'commit' });
    await expect(pa.page.getByTestId('create-policies')).toBeVisible({ timeout: 30_000 });
    await pa.page.getByTestId('field-name').fill(name('ar-rule'));
    await pa.page.getByTestId('type_root_all_0').selectOption('rule:temporary_access');
    await expect(pa.page.getByTestId('temporary-access-note')).toBeVisible();
    await pa.page.getByTestId('maxhours_root_all_0').fill('4');
    await expect(pa.page.getByTestId('policy-valid')).toBeVisible({ timeout: 15_000 });
    await pa.page.getByTestId('save').click();
    await expect(pa.page.getByTestId('detail-policies')).toBeVisible({ timeout: 30_000 });
    return pa.ui.idFromUrl('policies');
  });
  cleanup('delete policy', () => pa.api.remove(`/policies/${id}`));
  const dryRun = async (assumeGrant: boolean) => {
    const box = pa.page.getByTestId('dry-run');
    const idpField = box.getByTestId('dry-idp');
    if ((await idpField.evaluate((n) => n.tagName.toLowerCase())) === 'select') await idpField.selectOption(idp);
    else await idpField.fill(idp);
    await box.getByTestId('dry-subject').fill(subject);
    await box.getByTestId('dry-temporary-access').setChecked(assumeGrant);
    await box.getByTestId('dry-run-submit').click();
    await expect(box.getByTestId('dry-result')).toBeVisible({ timeout: 30_000 });
  };
  await step(2, async () => {
    await dryRun(false);
    await expect(pa.page.getByTestId('dry-requestable')).toBeVisible();
    await expect(pa.page.getByTestId('dry-max-duration')).toContainText('4');
    await dryRun(true);
    await expect(pa.page.getByTestId('dry-depends')).toBeVisible();
  });
  await step('expect', async () => {
    const stored = await pa.api.get<{ document: { root: unknown } }>(`/policies/${id}`);
    expect(stored.document.root).toEqual({ all: [{ rule: 'temporary_access', max_hours: 4 }] });
    const evaluate = (assume: boolean) =>
      pa.api.json<TemporaryEvaluation>('POST', `/policies/${id}:evaluate`, { body: { subject: { idp_id: idp, subject }, temporary_access_active: assume } });
    const without = await evaluate(false);
    expect(without.decision).toBe('deny');
    expect(without.requestable_by_policy).toBe(true);
    expect(without.max_duration_hours).toBe(4);
    const withGrant = await evaluate(true);
    expect(withGrant.decision).toBe('allow');
    expect(withGrant.depends_on_temporary_grant).toBe(true);
  });
});
