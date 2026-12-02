import { expect, feature } from '../../framework';
import { axeViolations } from './axe';

feature('ui-quality.portal-accessibility', async ({ user, step }) => {
  const u = await user('user-allowed');
  const problems: string[] = [];
  await step(1, async () => {
    await u.ui.launcher();
    for (const v of await axeViolations(u.page)) problems.push(`launcher: ${v}`);
    await u.page.getByTestId('session-button').click();
    for (const v of await axeViolations(u.page)) problems.push(`session panel: ${v}`);
  });
  await step('expect', async () => {
    expect(problems).toEqual([]);
  });
});
