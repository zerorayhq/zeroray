import { expect, feature } from '../../framework';

feature('connectivity.ray-groups', async ({ admin, name, step, since, cleanup }) => {
  const a = await admin('system-admin');
  const groupName = name('group');
  const id = await step(1, () => a.ui.create('ray-groups', { name: groupName, description: 'feature tour' }));
  cleanup('delete ray group', () => a.api.remove(`/ray-groups/${id}`));
  expect((await a.api.get(`/ray-groups/${id}`)).name).toBe(groupName);
  await step(2, async () => {
    await a.ui.fill('name', `${groupName}-renamed`);
    await a.ui.save();
    expect((await a.api.get(`/ray-groups/${id}`)).name).toBe(`${groupName}-renamed`);
  });
  await step(3, () => a.ui.deleteCurrent('ray-groups'));
  await step('expect', async () => {
    expect((await a.api.raw('GET', `/ray-groups/${id}`)).status()).toBe(404);
    await expect
      .poll(async () => JSON.stringify((await a.api.auditSince(since, { target_id: id, class: 'admin' })).map((e) => e.details ?? {})), { timeout: 30_000 })
      .toContain(`${groupName}-renamed`);
  });
});
