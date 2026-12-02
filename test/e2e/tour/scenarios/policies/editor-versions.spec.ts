import type { Page } from '@playwright/test';
import { expect, feature } from '../../framework';
import { doc, testIdp } from './policy';

async function createInJson(page: Page, base: string, name: string, kind: 'policy' | 'sub_policy', document: unknown): Promise<string> {
  await page.goto(`${base}/policies/new`, { waitUntil: 'commit' });
  await expect(page.getByTestId('create-policies')).toBeVisible({ timeout: 30_000 });
  await page.getByTestId('field-name').fill(name);
  await page.getByTestId('field-kind').selectOption(kind);
  await page.getByTestId('tab-json').click();
  await page.getByTestId('policy-json').fill(JSON.stringify(document, null, 2));
  await expect(page.getByTestId('policy-valid')).toBeVisible({ timeout: 15_000 });
  await page.getByTestId('save').click();
  await expect(page.getByTestId('detail-policies')).toBeVisible({ timeout: 30_000 });
  const m = /\/policies\/([0-9a-f-]{36})/.exec(page.url());
  if (!m) throw new Error('no policy ID after saving');
  return m[1]!;
}

feature('policies.editor-versions', async ({ admin, profile, name, step, since, cleanup }) => {
  const pa = await admin('policy-admin');
  const idp = await testIdp(pa.api, profile);
  const subId = await step(1, () => createInJson(pa.page, profile.admin_url, name('sub'), 'sub_policy', doc({ rule: 'country', in: ['CZ', 'SK'] })));
  cleanup('delete sub-policy', () => pa.api.remove(`/policies/${subId}`));
  const v1 = doc({
    all: [
      { rule: 'group', idp, in: [name('group')] },
      { not: { rule: 'ip_range', in: ['192.0.2.0/24'] } },
      { any: [{ ref: subId }, { rule: 'user', idp, in: [name('user')] }] },
    ],
  });
  const id = await step(2, () => createInJson(pa.page, profile.admin_url, name('policy'), 'policy', v1));
  cleanup('delete policy', () => pa.api.remove(`/policies/${id}`));
  await step(3, async () => {
    const v2 = doc({ ...v1.root as object, label: 'changed by the feature tour' });
    await pa.page.getByTestId('tab-json').click();
    await pa.page.getByTestId('policy-json').fill(JSON.stringify(v2, null, 2));
    await pa.page.getByTestId('save').click();
    await expect.poll(async () => (await pa.api.get<{ version: number }>(`/policies/${id}`)).version, { timeout: 30_000 }).toBe(2);
  });
  await step(4, async () => {
    await pa.ui.goto(`/policies/${id}`);
    const versions = pa.page.getByTestId('versions');
    await expect(versions.locator('tbody tr')).toHaveCount(2);
    await versions.getByRole('button').filter({ hasText: '1' }).first().click();
    await expect(pa.page.getByTestId('version-dialog')).toContainText('192.0.2.0/24');
  });
  await step(5, async () => {
    await pa.page.keyboard.press('Escape');
    await pa.ui.goto(`/policies/${id}`);
    await pa.page.getByTestId('delete').click();
    await pa.page.getByTestId('delete-confirm').click();
    await expect(pa.page.getByTestId('list-policies')).toBeVisible({ timeout: 30_000 });
    await pa.ui.goto(`/policies/${subId}`);
    await pa.page.getByTestId('delete').click();
    await pa.page.getByTestId('delete-confirm').click();
    await expect(pa.page.getByTestId('list-policies')).toBeVisible({ timeout: 30_000 });
  });
  await step('expect', async () => {
    const v = await pa.api.raw('GET', `/policies/${id}/versions/1`);
    expect([404, 200]).toContain(v.status());
    expect((await pa.api.raw('GET', `/policies/${id}`)).status()).toBe(404);
    expect((await pa.api.raw('GET', `/policies/${subId}`)).status()).toBe(404);
    await expect.poll(async () => (await pa.api.auditSince(since, { target_id: id, class: 'admin' })).length, { timeout: 30_000 }).toBeGreaterThanOrEqual(3);
  });
});
