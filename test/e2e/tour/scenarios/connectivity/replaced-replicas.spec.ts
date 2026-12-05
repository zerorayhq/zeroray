// connectivity.replaced-replicas (FR-ADM-04, #171, ADR-0030): replicas that
// a rolling restart replaced leave the dashboard as soon as their successors
// report, without a component_down issue, while a replica stopped without a
// replacement shows as down. The kit hook restarts the data plane and the
// control plane (kit/k3d-hook.sh restart) and adds and removes a data plane
// replica (dataplane-add, dataplane-remove).
//
// The rollout returns once the new pods are ready, while the old pods are
// still terminating (up to their 30 s grace period) and still report: until
// they stop, they are listed as healthy. A replaced replica is hidden once
// it has not reported for ReportStale (30 s) and has a successor, so the
// feature waits for the old names to leave and checks that none of them is
// ever shown as down on the way out (#171: they used to stay "down" until
// ReplicaRetention); another state on the way out (degraded) is logged.
//
// The stopped replica stays listed as down until the registry drops it
// (ReplicaRetention, 15 minutes by default); connectivity.dashboard runs
// before this feature in a run.
import { expect, feature } from '../../framework';
import { kitHook } from '../../framework/kit';

type Component = { kind: string; name?: string; state: string; version?: string };
type Dashboard = { components: Component[] };
type Issue = { id: string; title: string; category?: string };

const server = (d: Dashboard) => d.components.filter((c) => c.kind === 'controlplane' || c.kind === 'dataplane');

feature('connectivity.replaced-replicas', async ({ admin, profile, step, cleanup }) => {
  const a = await admin('auditor');
  const before = server(await a.api.get<Dashboard>('/dashboard'));
  // The healthy replicas are the ones the restart replaces; a replica that
  // was already down (for example the one connectivity.data-plane-revocation
  // removed) is not part of this check.
  const oldNames = before.filter((c) => c.state === 'healthy').map((c) => c.name ?? '').filter(Boolean);
  const count = (kind: string) => before.filter((c) => c.kind === kind && c.state === 'healthy').length;

  await step(1, async () => {
    await kitHook(profile, ['restart', 'dataplane']);
    await kitHook(profile, ['restart', 'controlplane']);
  });

  let now: Component[] = [];
  // Old replicas seen down, and in another state than healthy, while they leave.
  const seenDown = new Set<string>();
  const seenOther = new Set<string>();
  await step(2, async () => {
    // The admin session survives the restart (sessions are in the database).
    // The Admin API port-forward reconnects to the new pod, so a request can
    // fail at the network level for a few seconds after the restart.
    await expect
      .poll(
        async () => {
          let res;
          try {
            res = await a.api.raw('GET', '/dashboard');
          } catch {
            return 'unreachable';
          }
          if (res.status() !== 200) return `HTTP ${res.status()}`;
          now = server((await res.json()) as Dashboard);
          const old = now.filter((c) => oldNames.includes(c.name ?? ''));
          for (const c of old) {
            if (c.state === 'down') seenDown.add(`${c.kind} ${c.name}`);
            else if (c.state !== 'healthy') seenOther.add(`${c.kind} ${c.name} ${c.state}`);
          }
          const fresh = now.filter((c) => c.state === 'healthy' && c.version && !oldNames.includes(c.name ?? ''));
          if (!['controlplane', 'dataplane'].every((k) => fresh.filter((c) => c.kind === k).length >= count(k))) return 'waiting for the new replicas';
          return old.length === 0 ? 'replaced' : `old replicas still listed: ${old.map((c) => c.name).join(' ')}`;
        },
        { timeout: 240_000, intervals: [2_000], message: 'the new replicas report and the replaced ones leave' },
      )
      .toBe('replaced');
    await a.ui.goto('/');
    await expect(a.page.getByTestId('components')).toBeVisible();
  });

  await step('expect', async () => {
    if (seenOther.size > 0) console.log(`tour: replaced replicas seen on the way out: ${[...seenOther].join(', ')}`);
    expect([...seenDown], 'replaced replicas shown as down before they left').toEqual([]);
    const listed = server(await a.api.get<Dashboard>('/dashboard'));
    expect(listed.filter((c) => oldNames.includes(c.name ?? '')).map((c) => `${c.kind} ${c.name} ${c.state}`), 'replaced replicas still listed').toEqual([]);
    const text = (await a.page.getByTestId('components').textContent()) ?? '';
    for (const n of oldNames) expect(text, `the dashboard page lists the replaced replica ${n}`).not.toContain(n);
    for (const c of listed.filter((x) => !oldNames.includes(x.name ?? ''))) {
      expect(c.version, `${c.kind} ${c.name} version`).toBeTruthy();
    }
    const issues = await a.api.list<Issue>('/issues', { state: 'open' });
    expect(issues.filter((i) => oldNames.some((n) => i.title.includes(n))).map((i) => i.title), 'open issues about replaced replicas').toEqual([]);

    // A replica stopped without a replacement shows as down.
    const pod = (await kitHook(profile, ['dataplane-add'])).trim();
    let removed = false;
    cleanup('remove the added data plane replica', async () => {
      if (!removed) await kitHook(profile, ['dataplane-remove', pod]);
    });
    await expect
      .poll(async () => server(await a.api.get<Dashboard>('/dashboard')).find((c) => c.name === pod)?.state, {
        timeout: 120_000,
        intervals: [2_000],
        message: `the added replica ${pod} reports`,
      })
      .toBe('healthy');
    await kitHook(profile, ['dataplane-remove', pod]);
    removed = true;
    await expect
      .poll(async () => server(await a.api.get<Dashboard>('/dashboard')).find((c) => c.name === pod)?.state, {
        timeout: 120_000,
        intervals: [2_000],
        message: `the stopped replica ${pod} shows as down`,
      })
      .toBe('down');
  });
});
