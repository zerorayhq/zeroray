import { expect, feature } from '../../framework';

type Settings = { break_glass?: { enabled?: boolean | null } };

// FR-ADM-02, section 5.2: the local break-glass System Administrator signs in
// with user name, password and one-time code while the setting
// break_glass.enabled is on, which the feature turns on for its run only.
// Every sign-in is audited, and turning the setting off ends the
// break-glass sessions (administrator guide, section 18). Using the account
// raises an alert by design.
feature('login.break-glass', async ({ admin, breakGlass, since, step, cleanup }) => {
  const sys = await admin('system-admin');
  const before = (await sys.api.get<Settings>('/settings')).break_glass?.enabled === true;
  cleanup('restore the break-glass setting', async () => {
    if (((await sys.api.get<Settings>('/settings')).break_glass?.enabled === true) !== before) {
      await sys.api.patch('/settings', { break_glass: { enabled: before } });
    }
  });
  await step(1, async () => {
    await sys.api.patch('/settings', { break_glass: { enabled: true } });
    expect((await sys.api.get<Settings>('/settings')).break_glass?.enabled).toBe(true);
  });
  const bg = await step(2, async () => {
    const actor = await breakGlass();
    await actor.ui.goto('/');
    await expect(actor.page.getByTestId('principal')).toBeVisible();
    return actor;
  });
  const me = await bg.api.me<{ type: string; roles: string[] }>();
  await step(3, async () => {
    await sys.api.patch('/settings', { break_glass: { enabled: false } });
  });
  await step('expect', async () => {
    expect(me.type, 'principal type of the emergency session').toBe('break_glass');
    expect(me.roles).toContain('System Administrator');
    await expect
      .poll(
        async () =>
          (await sys.api.auditSince(since, { class: 'auth', action: 'login' })).some(
            (e) => e.outcome === 'success' && e.details?.method === 'break_glass_account',
          ),
        { timeout: 30_000, message: 'audited break-glass sign-in (auth login, method break_glass_account)' },
      )
      .toBe(true);
    // Turning the setting off ends every break-glass session.
    await expect.poll(async () => (await bg.api.raw('GET', '/me')).status(), { timeout: 30_000, message: 'break-glass session after the setting is off' }).toBe(401);
  });
});
