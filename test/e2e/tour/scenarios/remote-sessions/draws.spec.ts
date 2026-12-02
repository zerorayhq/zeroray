import { expect, feature } from '../../framework';
import { openRemote } from './remote';

feature('remote-sessions.draws', async ({ user, apps, profile, variant, step, notRun }) => {
  const protocol = variant!.value as 'ssh' | 'telnet' | 'vnc' | 'rdp';
  const app = apps(protocol)[0];
  if (!app) notRun(`the profile names no existing ${protocol} application`);
  const u = await user('user-allowed');
  const listed = (await u.api.applications()).find((a) => a.name === app!.name);
  if (!listed) throw new Error(`${app!.name} is not in the allowed user's launcher`);
  const launched = await step(1, () => openRemote(u.page, profile.portal_url, listed.id));
  await step(2, async () => {
    await expect(u.page).toHaveURL(/\/(session|launch)\//);
  });
  await step('expect', async () => {
    expect(launched.error, `${protocol} session to ${app!.name}`).toBe('');
    await expect(u.page.getByTestId('remote-display')).toBeVisible({ timeout: 15_000 });
  });
});
