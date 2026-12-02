import { expect, feature } from '../../framework';

feature('siem.destinations', async ({ admin, name, step, since, cleanup }) => {
  const a = await admin('system-admin');
  const id = await step(1, () =>
    a.ui.create('siem-destinations', { name: name('siem'), enabled: false, host: 'uxt-siem.invalid', port: '6514', transport: 'tcp_tls', format: 'cef' }),
  );
  cleanup('delete SIEM destination', () => a.api.remove(`/siem-destinations/${id}`));
  const created = await a.api.get<{ format: string; enabled: boolean }>(`/siem-destinations/${id}`);
  await step(2, async () => {
    await a.ui.fill('format', 'kv');
    await a.ui.save();
  });
  const changed = await a.api.get<{ format: string }>(`/siem-destinations/${id}`);
  await step(3, () => a.ui.deleteCurrent('siem-destinations'));
  await step('expect', async () => {
    expect(created).toMatchObject({ format: 'cef', enabled: false });
    expect(changed.format).toBe('kv');
    expect((await a.api.raw('GET', `/siem-destinations/${id}`)).status()).toBe(404);
    await expect.poll(async () => (await a.api.auditSince(since, { target_id: id, class: 'admin' })).length, { timeout: 30_000 }).toBeGreaterThanOrEqual(3);
  });
});
