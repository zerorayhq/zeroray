// connectivity.ray-pinned-enrollment (FR-CON-02, NFR-SEC-03, ADR-0094): an
// enrollment token lists the fingerprints of the component CA roots that may
// issue the ray's certificate. A ray that gets them
// (ZERORAY_ENROLLMENT_CA_FINGERPRINTS) enrolls and comes online with a
// tunnel, which needs its certificate and the tunnel server's to chain to a
// pinned root; a ray that gets the fingerprint of another CA refuses the
// enrollment response for good and never comes online.
import { randomBytes } from 'node:crypto';
import { expect, feature } from '../../framework';
import { kitHook } from '../../framework/kit';
import { cleanupRays, createGroup, issueToken, raysOf, startContainer, waitOnline, type Ray } from './kitray';

feature('connectivity.ray-pinned-enrollment', async ({ admin, profile, name, step, cleanup }) => {
  const a = await admin('system-admin');
  const group = await createGroup(a.api, name('pin'), cleanup);
  cleanupRays(a.api, group, cleanup);
  const foreignGroup = await createGroup(a.api, name('pin-foreign'), cleanup);
  cleanupRays(a.api, foreignGroup, cleanup);

  const issued = await step(1, async () => {
    const t = await issueToken(a.api, group, name('pin-token'));
    expect(t.caFingerprints.length, 'ca_fingerprints of the new token (one or two roots)').toBeGreaterThanOrEqual(1);
    expect(t.caFingerprints.length).toBeLessThanOrEqual(2);
    for (const f of t.caFingerprints) expect(f, 'lower-case hex SHA-256').toMatch(/^[0-9a-f]{64}$/);
    return t;
  });

  const foreignName = name('ray-foreign');
  const { ray, seconds } = await step(2, async () => {
    const started = Date.now();
    await startContainer(profile, name('ray'), issued.token, cleanup, issued.caFingerprints);
    const [online] = await waitOnline(a.api, group, 1, 120_000);
    const took = (Date.now() - started) / 1000;
    // A fingerprint that no root of this installation has.
    let foreign = randomBytes(32).toString('hex');
    while (issued.caFingerprints.includes(foreign)) foreign = randomBytes(32).toString('hex');
    const second = await issueToken(a.api, foreignGroup, name('pin-foreign-token'));
    await startContainer(profile, foreignName, second.token, cleanup, [foreign]);
    return { ray: online!, seconds: took };
  });

  await step('expect', async () => {
    expect(seconds, 'seconds from the start of the pinned ray until it is online with a tunnel').toBeLessThanOrEqual(60);
    const got = await a.api.get<Ray>(`/rays/${ray.id}`);
    expect(got.ray_group_id).toBe(group);
    expect(got.certificate?.serial, 'client certificate of the pinned ray').toBeTruthy();
    // The ray with the foreign pin refuses the response for good.
    let log = '';
    await expect
      .poll(
        async () => {
          log = await kitHook(profile, ['ray-logs', foreignName], { timeoutMs: 30_000 }).catch((e: Error) => e.message);
          return log.includes('enrollment refused');
        },
        { timeout: 90_000, intervals: [2_000], message: 'the ray with a foreign CA fingerprint logs "enrollment refused"' },
      )
      .toBe(true);
    // Give it time to retry; it must never come online.
    await new Promise((r) => setTimeout(r, 20_000));
    const foreignOnline = (await raysOf(a.api, foreignGroup)).filter((r) => r.state === 'online' || (r.tunnels?.length ?? 0) > 0);
    if (foreignOnline.length > 0) console.log(`tour: ray with the foreign pin, log (end):\n${log.trim()}`);
    expect(foreignOnline.map((r) => r.name), 'online rays of the group whose ray has a foreign CA fingerprint').toEqual([]);
  });
});
