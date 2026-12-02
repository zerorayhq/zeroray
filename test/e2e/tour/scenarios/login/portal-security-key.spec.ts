import { expect, feature } from '../../framework';
import type { PortalMe } from '../../framework/api';

feature('login.portal-security-key', async ({ user, step }) => {
  const u = await step(1, async () => {
    const actor = await user('user-allowed', { fresh: true });
    expect(actor.factor, 'second factor the identity provider asked for').toBe('webauthn');
    return actor;
  });
  const me = await u.api.me<PortalMe>();
  await step(2, async () => {
    await u.ui.launcher();
    await expect(u.page.getByTestId('session-button')).toContainText(me.user.display_name);
  });
  await step('expect', async () => {
    expect(me.user.id).toBeTruthy();
    expect(me.session.amr ?? [], 'amr of the portal session').toContain('hwk');
  });
});
