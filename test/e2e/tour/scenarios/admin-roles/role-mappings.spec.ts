import { expect, feature } from '../../framework';

feature('admin-roles.role-mappings', async ({ admin, profile, name, step, since, cleanup }) => {
  const a = await admin('system-admin');
  const idps = await a.api.list<{ id: string; issuer: string }>('/identity-providers');
  const idp = idps.find((p) => p.issuer?.replace(/\/+$/, '') === profile.idp_issuer) ?? idps[0]!;
  const group = name('auditors');
  const id = await step(1, async () => {
    const created = await a.ui.create('admin-role-mappings', { idp_id: idp.id, group_id: group, role: 'Auditor' });
    return created;
  });
  cleanup('delete role mapping', () => a.api.remove(`/admin-role-mappings/${id}`));
  await step(2, async () => {
    await a.ui.fill('group_display_name', `${group} display`);
    await a.ui.save();
  });
  await step(3, async () => {
    await a.ui.deleteCurrent('admin-role-mappings');
  });
  await step('expect', async () => {
    expect((await a.api.raw('GET', `/admin-role-mappings/${id}`)).status()).toBe(404);
    await expect
      .poll(async () => (await a.api.auditSince(since, { target_id: id, class: 'admin' })).length, { timeout: 30_000 })
      .toBeGreaterThanOrEqual(3);
    const events = await a.api.auditSince(since, { target_id: id, class: 'admin' });
    const update = events.find((e) => /update/i.test(e.action));
    expect(update, 'audit entry of the update').toBeTruthy();
    expect(JSON.stringify(update!.details ?? {})).toContain('display');
  });
});
