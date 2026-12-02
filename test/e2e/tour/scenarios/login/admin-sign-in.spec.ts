import { expect, feature } from '../../framework';
import type { Role } from '../../framework/catalogue';
import { roleNames } from '../../framework/product';

feature('login.admin-sign-in', async ({ admin, variant, step }) => {
  const role = variant!.value as Role;
  const a = await step(1, async () => {
    const actor = await admin(role, { fresh: true });
    await actor.ui.goto('/');
    return actor;
  });
  await step(2, async () => {
    await expect(a.page.getByTestId('principal')).toBeVisible();
    await expect(a.page.getByTestId('principal-roles')).toBeVisible();
  });
  await step('expect', async () => {
    const me = await a.api.me<{ roles: string[]; type: string }>();
    expect(me.type).toBe('admin_user');
    expect(me.roles).toContain(roleNames[role]);
  });
});
