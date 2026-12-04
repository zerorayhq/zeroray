// connectivity.data-plane-revocation (FR-ADM-03): the kit hook adds a data
// plane replica for the purpose (kit/k3d-hook.sh dataplane-add); System
// Administrator revokes it. The control plane closes its edge link and
// refuses it from then on, so it stops reporting; the revocation is audited.
// The replica is then removed (dataplane-remove) and its record deleted.
import { expect, feature } from '../../framework';
import { kitHook } from '../../framework/kit';

type DataPlane = { id: string; name: string; state: string; last_seen_at: string | null; revoked_at?: string | null };

feature('connectivity.data-plane-revocation', async ({ admin, profile, since, step, cleanup }) => {
  const a = await admin('system-admin');
  const pod = (await kitHook(profile, ['dataplane-add'])).trim();
  let removed = false;
  cleanup('remove the added data plane replica', async () => {
    if (!removed) await kitHook(profile, ['dataplane-remove', pod]);
    const dp = (await a.api.list<DataPlane>('/dataplanes')).find((d) => d.name === pod);
    if (dp) {
      if (dp.state !== 'revoked') await a.api.raw('POST', `/dataplanes/${dp.id}:revoke`, { body: { reason: 'Feature tour cleanup.' } });
      await a.api.remove(`/dataplanes/${dp.id}`);
    }
  });
  let dp: DataPlane | undefined;
  await expect
    .poll(
      async () => {
        dp = (await a.api.list<DataPlane>('/dataplanes')).find((d) => d.name === pod);
        return dp?.state;
      },
      { timeout: 120_000, intervals: [1_000], message: `the added replica ${pod} is online` },
    )
    .toBe('online');
  await step(1, async () => {
    const res = await a.api.raw('POST', `/dataplanes/${dp!.id}:revoke`, { body: { reason: 'Feature tour: disposable replica.' } });
    expect(res.status(), 'revokeDataPlane').toBe(200);
  });
  const revokedAt = Date.now();
  await step('expect', async () => {
    const got = await a.api.get<DataPlane>(`/dataplanes/${dp!.id}`);
    expect(got.state).toBe('revoked');
    expect(got.revoked_at).toBeTruthy();
    // Refused from now on: it reports no more, although its pod still runs
    // (a report already on its way when the link closed may still land).
    await new Promise((r) => setTimeout(r, 5_000));
    const seen = (await a.api.get<DataPlane>(`/dataplanes/${dp!.id}`)).last_seen_at;
    await new Promise((r) => setTimeout(r, Math.max(0, 30_000 - (Date.now() - revokedAt))));
    const later = await a.api.get<DataPlane>(`/dataplanes/${dp!.id}`);
    expect(later.last_seen_at, 'last report of the revoked replica 30 seconds later').toBe(seen);
    expect(later.state).toBe('revoked');
    await expect
      .poll(
        async () =>
          (await a.api.auditSince(since, { class: 'admin', action: 'invoke' })).some(
            (e) => e.target?.id === dp!.id && e.details?.operation === 'revoke',
          ),
        { timeout: 30_000, message: 'audited revocation (admin invoke, target dataplane, operation revoke)' },
      )
      .toBe(true);
    // The removed replica's record can then be deleted.
    await kitHook(profile, ['dataplane-remove', pod]);
    removed = true;
    await a.api.remove(`/dataplanes/${dp!.id}`);
    expect((await a.api.raw('GET', `/dataplanes/${dp!.id}`)).status()).toBe(404);
  });
});
