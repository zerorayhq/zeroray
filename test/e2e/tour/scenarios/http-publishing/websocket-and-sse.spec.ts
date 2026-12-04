import { expect, feature } from '../../framework';
import { echoApp } from '../../framework/kit';

feature('http-publishing.websocket-and-sse', async ({ user, apps, step }) => {
  const app = echoApp(apps('http', 'https'));
  const u = await user('user-allowed');
  const listed = (await u.api.applications()).find((a) => a.name === app.name);
  if (!listed?.url) throw new Error(`${app.name} is not in the allowed user's launcher`);
  const live = new URL('/kit/live', listed.url).toString();
  let frames = 0;
  u.page.on('websocket', (ws) => ws.on('framereceived', () => frames++));
  await step(1, async () => {
    await expect(async () => {
      await u.page.goto(live, { waitUntil: 'domcontentloaded' });
      expect(new URL(u.page.url()).pathname).toBe('/kit/live');
      await expect(u.page.getByTestId('ws-status')).toBeVisible({ timeout: 5_000 });
    }).toPass({ timeout: 90_000 });
  });
  await step('expect', async () => {
    await expect(u.page.getByTestId('ws-status'), 'WebSocket echo through the proxy').toHaveText('ok', { timeout: 30_000 });
    await expect(u.page.getByTestId('sse-status'), 'server-sent events through the proxy').toHaveText('ok', { timeout: 30_000 });
    expect(frames, 'WebSocket frames from the target').toBeGreaterThanOrEqual(3);
  });
});
