// connectivity.dashboard (FR-ADM-04): the dashboard and the open issues.
//
// Every kind of server component has a healthy replica and none is down,
// except a data plane replica that the kit hook removed without a
// replacement (connectivity.replaced-replicas, connectivity.data-plane-
// revocation) less than ReplicaRetention ago: the registry lists such a
// replica as down for that long by design. The hook records those replicas
// in the state directory (removed-replicas); exactly those are tolerated,
// and logged, so that a re-run or a --grep within 15 minutes passes without
// depending on the order of the spec files.
import { expect, feature } from '../../framework';
import { recentlyRemovedReplicas } from '../../framework/kit';

type Dashboard = {
  components: { kind: string; name?: string; state: string; version?: string }[];
  rays: { total: number; online: number; offline: number };
  open_issues: { critical: number; warning: number; info: number };
  sessions: { active: number };
};

feature('connectivity.dashboard', async ({ admin, step }) => {
  const a = await admin('auditor');
  await step(1, async () => {
    await a.ui.goto('/');
    await expect(a.page.getByTestId('dashboard')).toBeVisible();
  });
  const d = await a.api.get<Dashboard>('/dashboard');
  const issues = await a.api.list<{ id: string; title: string }>('/issues', { state: 'open' });
  await step(2, async () => {
    await a.ui.goto('/issues');
    await expect(a.page.getByTestId('list-issues')).toBeVisible();
  });
  await step('expect', async () => {
    await a.ui.goto('/');
    await expect(a.page.getByTestId('components')).toBeVisible();
    await expect(a.page.getByTestId('stat-sessions')).toBeVisible();
    await expect(a.page.getByTestId('stat-rays')).toContainText(String(d.rays.total));
    await expect(a.page.getByTestId('stat-critical')).toContainText(String(d.open_issues.critical));
    expect(d.rays.online, 'online rays').toBeGreaterThan(0);
    // Every kind of server component has a healthy replica and none is
    // down: replicas replaced by a restart are not listed (#171, ADR-0030).
    // A ray that is not running may be down; that is not a fault of the
    // dashboard.
    const server = (x: Dashboard) => x.components.filter((c) => c.kind === 'controlplane' || c.kind === 'dataplane');
    for (const kind of ['controlplane', 'dataplane']) {
      const of = d.components.filter((c) => c.kind === kind);
      expect(
        of.filter((c) => c.state === 'healthy').length,
        `healthy ${kind} replicas (all: ${of.map((c) => `${c.name ?? '?'} ${c.state}`).join(', ') || 'none'})`,
      ).toBeGreaterThan(0);
    }
    const removed = recentlyRemovedReplicas();
    const down = server(d).filter((c) => c.state === 'down');
    for (const c of down.filter((x) => x.kind === 'dataplane' && removed.has(x.name ?? ''))) {
      console.log(`tour: tolerated down data plane replica ${c.name}, removed by the kit hook at ${removed.get(c.name ?? '')!.toISOString()}`);
    }
    expect(
      down.filter((c) => !(c.kind === 'dataplane' && removed.has(c.name ?? ''))).map((c) => `${c.kind} ${c.name ?? ''}`),
      'server components down (other than data plane replicas the kit hook removed within ReplicaRetention)',
    ).toEqual([]);
    // A data plane replica sends its version within seconds of connecting;
    // poll briefly so a replica that just started does not fail the check.
    await expect
      .poll(
        async () =>
          server(await a.api.get<Dashboard>('/dashboard'))
            .filter((c) => !c.version && !(c.state === 'down' && removed.has(c.name ?? '')))
            .map((c) => `${c.kind} ${c.name ?? ''}`),
        { message: 'control plane and data plane replicas without a version', timeout: 30_000 },
      )
      .toEqual([]);
    await a.ui.goto('/issues');
    for (const i of issues.slice(0, 10)) await expect(a.ui.row(i.title).first()).toBeVisible();
  });
});
