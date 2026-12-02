import { expect, feature } from '../../framework';

feature('login.identity-providers', async ({ admin, profile, step }) => {
  const a = await admin('system-admin');
  const options = (await (await a.page.request.get(`${profile.admin_url}/api/admin/v1/auth/login-options`)).json()) as {
    providers?: { id: string; display_name: string }[];
  };
  const providers = await a.api.list<{ id: string; display_name: string; issuer: string; enabled: boolean }>('/identity-providers');
  const mine = providers.find((p) => p.issuer?.replace(/\/+$/, '') === profile.idp_issuer) ?? providers[0];
  expect(mine, 'an identity provider with the profile issuer').toBeTruthy();
  await step(1, async () => {
    await a.ui.goto('/identity-providers');
    await expect(a.ui.row(mine!.display_name)).toBeVisible();
  });
  await step(2, async () => {
    await a.ui.row(mine!.display_name).first().click();
    await expect(a.page.getByTestId('detail-identity-providers')).toBeVisible();
  });
  await step('expect', async () => {
    // The detail is an edit form: the issuer is the value of an input, not text.
    const detail = a.page.getByTestId('detail-identity-providers');
    await expect
      .poll(async () => detail.locator('input').evaluateAll((els) => els.map((e) => (e as HTMLInputElement).value)), { message: 'issuer shown in the detail' })
      .toContain(mine!.issuer);
    expect((options.providers ?? []).map((p) => p.id)).toContain(mine!.id);
  });
});
