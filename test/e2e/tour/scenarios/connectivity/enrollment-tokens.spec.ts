import { expect, feature } from '../../framework';

feature('connectivity.enrollment-tokens', async ({ admin, name, step, cleanup }) => {
  const a = await admin('system-admin');
  const group = await a.api.create<{ id: string }>('/ray-groups', { name: name('enroll-group') });
  cleanup('delete ray group', () => a.api.remove(`/ray-groups/${group.id}`));
  const description = name('enroll-token');
  const token = await step(1, async () => {
    await a.ui.create('enrollment-tokens', { ray_group_id: group.id, description }, { token: true });
    return a.ui.takeIssuedToken();
  });
  const id = a.ui.idFromUrl('enrollment-tokens');
  cleanup('delete enrollment token', () => a.api.remove(`/enrollment-tokens/${id}`));
  const stored = await a.api.get<{ state: string; use_count: number; ca_fingerprints?: string[] }>(`/enrollment-tokens/${id}`);
  await step(2, () => a.ui.deleteCurrent('enrollment-tokens'));
  await step('expect', async () => {
    expect(token.length).toBeGreaterThan(20);
    expect(stored.state).toBe('active');
    expect(stored.use_count).toBe(0);
    expect(JSON.stringify(stored)).not.toContain(token);
    // The roots the ray pins (ADR-0094): the current root, then a published one.
    expect(stored.ca_fingerprints?.length ?? 0).toBeGreaterThanOrEqual(1);
    expect(stored.ca_fingerprints?.length ?? 0).toBeLessThanOrEqual(2);
    for (const fp of stored.ca_fingerprints ?? []) expect(fp).toMatch(/^[0-9a-f]{64}$/);
    const after = await a.api.raw('GET', `/enrollment-tokens/${id}`);
    if (after.status() === 200) expect(((await after.json()) as { state: string }).state).toBe('revoked');
    else expect(after.status()).toBe(404);
  });
});
