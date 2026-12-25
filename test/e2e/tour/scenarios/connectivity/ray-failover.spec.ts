// connectivity.ray-failover (FR-CON-03): two kit rays in one run-scoped
// group serve one application, each through its own sample target (whoami,
// which names its container in the answer; the kit hook's ray-target-host
// maps that name to the ray). The data plane balances new tunnel streams to
// the least-loaded ray, and its upstream connections are kept alive per
// grant, so one client's sequential requests stay on one stream: the
// feature sends its requests in concurrent bursts, which open several
// streams. A data plane replica balances only across the rays it holds a
// tunnel to (section 5.4), so the tour first waits until both rays hold
// tunnels to min(replicas, tunnels per ray) distinct data plane replicas,
// which is every replica on k3d's two (ADR-0080); before that, a replica
// holding only ray B's tunnel sends every stream to ray B (issue #281).
// Both rays' targets must answer before the kill. The tour then
// kills ray A's container, as a crash would, while the bursts go on:
// requests continue within 5 seconds, and from then on only ray B's target
// answers.
import { expect, feature } from '../../framework';
import { application, assignPolicy, firstHttpApp } from '../http-publishing/apps';
import { kitHook } from '../../framework/kit';
import { cleanupRays, createGroup, issueToken, startContainer, waitOnEveryReplica, webApp } from './kitray';

/** Concurrent requests per burst. */
const BURST = 6;

feature('connectivity.ray-failover', async ({ admin, user, apps, profile, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const group = await createGroup(sys.api, name('failover'), cleanup);
  const app = await webApp(sys.api, group, name('failover-app'), cleanup);
  cleanupRays(sys.api, group, cleanup);
  const [rayA, rayB] = [name('ray-a'), name('ray-b')];
  const target: Record<string, string> = {};
  for (const r of [rayA, rayB]) {
    const issued = await issueToken(sys.api, group, `${r} token`);
    await startContainer(profile, r, issued.token, cleanup);
    target[r] = (await kitHook(profile, ['ray-target-host', r])).trim();
    if (!target[r]) throw new Error(`no target host name for ray ${r}`);
  }
  const ray = (host: string) => (host === target[rayA] ? 'A' : host === target[rayB] ? 'B' : host ? `other(${host})` : 'failed');
  await assignPolicy(pa, app.id, template.policy_id);
  const u = await user('user-allowed');
  const url = `https://${app.hostname}/`;
  /** The answering container's host name, or '' when the request failed. */
  const ask = async (): Promise<string> => {
    const res = await u.page.request.get(url, { maxRedirects: 0, failOnStatusCode: false, timeout: 3_000 }).catch(() => undefined);
    if (!res || res.status() !== 200) return '';
    return /Hostname:\s*(\S+)/.exec(await res.text())?.[1] ?? '';
  };
  const burst = () => Promise.all(Array.from({ length: BURST }, ask));
  const tally = (hosts: string[]) => {
    const n: Record<string, number> = {};
    for (const h of hosts) n[ray(h)] = (n[ray(h)] ?? 0) + 1;
    return Object.entries(n).map(([k, v]) => `${k} ${v}`).join(', ');
  };

  const before = await step(1, async () => {
    const rays = await waitOnEveryReplica(sys.api, group, 2, 120_000).catch(async (err: unknown) => {
      // The rays' own view of their tunnels (redials, refusals) for the report.
      for (const [label, name] of [['A', rayA], ['B', rayB]] as const) {
        const log = await kitHook(profile, ['ray-logs', name], { timeoutMs: 30_000 }).catch((e: Error) => e.message);
        console.log(`tour: ray ${label} log (end):\n${log.trim()}`);
      }
      throw err;
    });
    console.log(`tour: ray tunnels before the bursts: ${rays.map((r) => `${r.name === rayA ? 'A' : r.name === rayB ? 'B' : r.name} on ${(r.tunnels ?? []).map((t) => t.dataplane_replica).sort().join(', ')}`).join('; ')}`);
    await expect(async () => {
      await u.page.goto(url, { waitUntil: 'domcontentloaded' });
      expect(await ask(), 'the application answers through the group').not.toBe('');
    }).toPass({ timeout: 120_000 });
    const hosts: string[] = [];
    for (let i = 0; i < 10; i++) hosts.push(...(await burst()));
    console.log(`tour: answers before the kill (${hosts.length} requests in bursts of ${BURST}): ${tally(hosts)}`);
    return hosts;
  });

  const samples: { t: number; host: string }[] = [];
  const killedAt = await step(2, async () => {
    expect(before.filter((h) => h === target[rayA]).length, "answers from ray A's target before the kill").toBeGreaterThan(0);
    expect(before.filter((h) => h === target[rayB]).length, "answers from ray B's target before the kill").toBeGreaterThan(0);
    const at = Date.now();
    await kitHook(profile, ['ray-kill', rayA]);
    const end = Date.now() + 20_000;
    while (Date.now() < end) {
      const t = Date.now() - at;
      for (const host of await burst()) samples.push({ t, host });
      await new Promise((r) => setTimeout(r, 200));
    }
    return at;
  });

  await step('expect', async () => {
    const failures = samples.filter((s) => s.host === '');
    const lastFailure = failures.length > 0 ? failures[failures.length - 1]!.t : 0;
    const late = samples.filter((s) => s.t > 5_000);
    console.log(
      `tour: ${failures.length} of ${samples.length} requests failed after the kill of ray A at ${new Date(killedAt).toISOString()}; ` +
        `last failure after ${lastFailure} ms; answers after 5 s: ${tally(late.map((s) => s.host))}`,
    );
    expect(lastFailure, 'milliseconds after the kill until requests continued on the other ray').toBeLessThanOrEqual(5_000);
    expect(late.length, 'requests more than 5 seconds after the kill').toBeGreaterThan(0);
    expect([...new Set(late.map((s) => ray(s.host)))], 'rays answering more than 5 seconds after the kill').toEqual(['B']);
  });
});
