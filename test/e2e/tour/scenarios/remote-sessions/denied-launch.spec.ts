import { expect, feature } from '../../framework';

feature('remote-sessions.denied-launch', async ({ user, admin, apps, step, since }) => {
  const app = apps('ssh', 'telnet', 'vnc', 'rdp')[0]!;
  const auditor = await admin('auditor');
  const stored = (await auditor.api.list<{ id: string; name: string }>('/applications')).find((a) => a.name === app.name);
  if (!stored) throw new Error(`application ${app.name} does not exist`);
  const u = await user('user-denied');
  const res = await step(1, () => u.api.launch(stored.id));
  await step('expect', async () => {
    expect(res.status()).toBe(403);
    const problem = (await res.json()) as { code?: string; reason?: string };
    expect(problem).toMatchObject({ code: 'access_denied', reason: 'policy_denied' });
    await expect
      .poll(async () => (await auditor.api.auditSince(since, { class: 'access', target_id: stored.id })).length, { timeout: 30_000 })
      .toBeGreaterThan(0);
  });
});
