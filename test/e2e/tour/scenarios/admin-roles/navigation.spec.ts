import { expect, feature } from '../../framework';
import type { Role } from '../../framework/catalogue';
import { allowed, navigation, operations } from '../../framework/product';
import { extraRoles } from './rbac';

feature('admin-roles.navigation', async ({ admin, variant, step, notRun }) => {
  const role = variant!.value as Role;
  const ops = new Map(operations().map((o) => [o.id, o]));
  const pages = navigation();
  const permitted = pages.filter((p) => allowed(ops.get(p.op)!, role)).map((p) => p.href);
  const a = await admin(role);
  const extra = await extraRoles(a.api, role, role === 'system-admin' ? a.api : (await admin('system-admin')).api);
  if (extra && extra.explained) notRun(extra.message);
  if (extra) throw new Error(extra.message);
  const shown = await step(1, async () => {
    await a.ui.goto('/');
    return a.ui.navHrefs();
  });
  const problems: string[] = [];
  await step(2, async () => {
    for (const p of pages) {
      await a.ui.goto(p.href);
      if (p.href === '/' && !permitted.includes('/')) {
        // The root is the role's home page (web/admin/src/auth.ts homePath):
        // a role without the dashboard, such as the Access Approver, is sent
        // to its first permitted page rather than shown the permission page.
        const landedOn = () => new URL(a.page.url()).pathname;
        await expect.poll(() => permitted.includes(landedOn()), { timeout: 10_000 }).toBe(true).catch(() => undefined);
        if (!permitted.includes(landedOn())) problems.push(`/: landed on ${landedOn()}, which ${role} may not open`);
        continue;
      }
      if (permitted.includes(p.href)) {
        if ((await a.page.getByTestId('permission-page').count()) > 0) problems.push(`${p.href}: permission page for a permitted role`);
        if (!(await a.page.locator('#page-title').isVisible())) problems.push(`${p.href}: no page heading`);
        const help = a.page.getByTestId('help-content');
        if ((await help.count()) === 0) {
          await a.page.getByTestId('help-toggle').click();
        }
        if (((await help.textContent()) ?? '').trim().length < 20) problems.push(`${p.href}: no help content`);
      } else if ((await a.page.getByTestId('permission-page').count()) === 0) {
        problems.push(`${p.href}: no permission page for ${role}`);
      }
    }
  });
  await step('expect', async () => {
    expect([...shown].sort(), 'navigation entries').toEqual([...permitted].sort());
    expect(problems).toEqual([]);
  });
});
