import { expect, feature } from '../../framework';

feature('audit.chain-verifies', async ({ admin, step }) => {
  const a = await admin('auditor');
  await step(1, async () => {
    await a.ui.goto('/audit-events');
    await a.page.getByTestId('verify-run').click();
    await expect(a.page.getByTestId('verify-result')).toBeVisible({ timeout: 120_000 });
  });
  await step('expect', async () => {
    const v = await a.api.get<{ valid: boolean; checked_events: number; broken_at: unknown }>('/audit-events:verify');
    expect(v).toMatchObject({ valid: true, broken_at: null });
    expect(v.checked_events).toBeGreaterThan(0);
    await expect(a.page.getByTestId('verify-result')).toHaveClass(/success/);
  });
});
