import { expect, feature } from '../../framework';
import { recordedApp } from './recorded';

feature('recordings.notice-and-indicator', async ({ user, apps, profile, step }) => {
  const app = recordedApp(apps('ssh', 'telnet', 'vnc', 'rdp'));
  const u = await user('user-allowed');
  const listed = (await u.api.applications()).find((a) => a.name === app.name);
  if (!listed) throw new Error(`${app.name} is not in the allowed user's launcher`);
  await step(1, async () => {
    await u.page.goto(`${profile.portal_url}/launch/${listed.id}`, { waitUntil: 'commit' });
    await expect(u.page.locator('[data-testid="recording-notice"], [data-testid="remote-notice"]').first()).toBeVisible({ timeout: 30_000 });
  });
  const noticeText = await u.page.locator('[data-testid="recording-notice-text"], [data-testid="remote-notice"]').first().textContent();
  await step(2, async () => {
    await u.page.locator('[data-testid="recording-accept"], [data-testid="remote-notice-accept"]').first().click();
  });
  await step('expect', async () => {
    expect((noticeText ?? '').trim().length, 'notice text').toBeGreaterThan(10);
    await expect(u.page.getByTestId('recording-indicator')).toBeVisible({ timeout: 60_000 });
  });
});
