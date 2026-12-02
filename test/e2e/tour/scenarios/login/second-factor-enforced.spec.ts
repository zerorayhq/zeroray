import { expect, feature } from '../../framework';
import { signIn } from '../../framework/idp';
import { accountFor, loadSecrets } from '../../framework/secrets';

feature('login.second-factor-enforced', async ({ profile, browser, step, notRun }) => {
  const found = accountFor(loadSecrets(), 'user-allowed', browser);
  if (!found) notRun('no account for user-allowed');
  const result = await step(1, () => signIn({ browser, profile, account: found!.account, surface: 'portal', passwordOnly: true }));
  await step('expect', async () => {
    expect(result.factor, `pages after the password: ${result.trail.join(' > ')}`).not.toBe('none');
  });
});
