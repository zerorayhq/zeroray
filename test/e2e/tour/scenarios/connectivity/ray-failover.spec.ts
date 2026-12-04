// connectivity.ray-failover (FR-CON-03): two kit rays in one run-scoped
// group serve one application, each through its own sample target (whoami,
// which names its container in the answer). The tour kills one ray
// container, as a crash would, while the allowed user keeps requesting the
// application: requests continue on the other ray within 5 seconds.
import { expect, feature } from '../../framework';
import { application, assignPolicy, firstHttpApp } from '../http-publishing/apps';
import { kitHook } from '../../framework/kit';
import { cleanupRays, createGroup, issueToken, startContainer, waitOnline, webApp } from './kitray';

feature('connectivity.ray-failover', async ({ admin, user, apps, profile, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const group = await createGroup(sys.api, name('failover'), cleanup);
  const app = await webApp(sys.api, group, name('failover-app'), cleanup);
  cleanupRays(sys.api, group, cleanup);
  const [rayA, rayB] = [name('ray-a'), name('ray-b')];
  for (const r of [rayA, rayB]) {
    const issued = await issueToken(sys.api, group, `${r} token`);
    await startContainer(profile, r, issued.token, cleanup);
  }
  await assignPolicy(pa, app.id, template.policy_id);
  const u = await user('user-allowed');
  const url = `https://${app.hostname}/`;
  /** The answering container's name, or '' when the request failed. */
  const ask = async (): Promise<string> => {
    const res = await u.page.request.get(url, { maxRedirects: 0, failOnStatusCode: false, timeout: 3_000 }).catch(() => undefined);
    if (!res || res.status() !== 200) return '';
    return /Hostname:\s*(\S+)/.exec(await res.text())?.[1] ?? '';
  };

  const before = await step(1, async () => {
    await waitOnline(sys.api, group, 2, 120_000);
    await expect(async () => {
      await u.page.goto(url, { waitUntil: 'domcontentloaded' });
      expect(await ask(), 'the application answers through the group').not.toBe('');
    }).toPass({ timeout: 120_000 });
    const seen = new Set<string>();
    for (let i = 0; i < 40 && seen.size < 2; i++) {
      const h = await ask();
      if (h) seen.add(h);
    }
    return seen;
  });

  const samples: { t: number; host: string }[] = [];
  const killedAt = await step(2, async () => {
    const at = Date.now();
    await kitHook(profile, ['ray-kill', rayA]);
    const end = Date.now() + 20_000;
    while (Date.now() < end) {
      samples.push({ t: Date.now() - at, host: await ask() });
      await new Promise((r) => setTimeout(r, 200));
    }
    return at;
  });

  await step('expect', async () => {
    const failures = samples.filter((s) => s.host === '');
    const lastFailure = failures.length > 0 ? failures[failures.length - 1]!.t : 0;
    console.log(`tour: ${failures.length} of ${samples.length} requests failed after the kill at ${new Date(killedAt).toISOString()}; last failure after ${lastFailure} ms; rays answering before: ${before.size}`);
    expect(lastFailure, 'milliseconds after the kill until requests continued on the other ray').toBeLessThanOrEqual(5_000);
    const late = new Set(samples.filter((s) => s.t > 5_000).map((s) => s.host));
    expect([...late], 'containers answering more than 5 seconds after the kill').toHaveLength(1);
    expect(late.has(''), 'a request failed more than 5 seconds after the kill').toBe(false);
  });
});
