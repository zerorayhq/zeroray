import { randomBytes } from 'node:crypto';
import { expect, feature } from '../../framework';

feature('policies.webhook-endpoints', async ({ admin, name, step, since, cleanup }) => {
  const pa = await admin('policy-admin');
  const hookName = name('hook');
  const secret = randomBytes(24).toString('hex');
  const id = await step(1, () => pa.ui.create('webhook-endpoints', { name: hookName, url: 'https://uxt-webhook.invalid/verdict', hmac_secret: secret }));
  cleanup('delete webhook endpoint', () => pa.api.remove(`/webhook-endpoints/${id}`));
  const stored = await pa.api.raw('GET', `/webhook-endpoints/${id}`);
  await step(2, async () => {
    await pa.ui.fill('name', `${hookName}-renamed`);
    await pa.ui.save();
  });
  const renamed = await pa.api.get(`/webhook-endpoints/${id}`);
  await step(3, () => pa.ui.deleteCurrent('webhook-endpoints'));
  await step('expect', async () => {
    expect(await stored.text()).not.toContain(secret);
    expect(renamed.name).toBe(`${hookName}-renamed`);
    expect((await pa.api.raw('GET', `/webhook-endpoints/${id}`)).status()).toBe(404);
    await expect.poll(async () => (await pa.api.auditSince(since, { target_id: id, class: 'admin' })).length, { timeout: 30_000 }).toBeGreaterThanOrEqual(3);
    const events = await pa.api.auditSince(since, { target_id: id });
    expect(JSON.stringify(events)).not.toContain(secret);
  });
});
