import { expect, feature } from '../../framework';
import type { Role } from '../../framework/catalogue';
import { operations } from '../../framework/product';
import { checkOperations, extraRoles, inMatrix } from './rbac';

feature('admin-roles.rbac-write', async ({ admin, variant, step, notRun }) => {
  const role = variant!.value as Role;
  const a = await admin(role);
  const extra = await extraRoles(a.api, role, role === 'system-admin' ? a.api : (await admin('system-admin')).api);
  if (extra && extra.explained) notRun(extra.message);
  if (extra) throw new Error(extra.message);
  const ops = operations().filter((op) => inMatrix(op) && op.method !== 'GET');
  const wrong = await step(1, () => checkOperations(a.api, role, ops));
  await step('expect', async () => {
    expect(wrong, `${ops.length} write operations checked`).toEqual([]);
  });
});
