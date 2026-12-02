import { expect, feature } from '../../framework';
import { navigation } from '../../framework/product';
import { axeViolations } from './axe';

feature('ui-quality.admin-accessibility', async ({ admin, step }) => {
  const a = await admin('system-admin');
  const problems: string[] = [];
  await step(1, async () => {
    for (const p of navigation()) {
      await a.ui.goto(p.href);
      for (const v of await axeViolations(a.page)) problems.push(`${p.href}: ${v}`);
    }
  });
  await step('expect', async () => {
    expect(problems).toEqual([]);
  });
});
