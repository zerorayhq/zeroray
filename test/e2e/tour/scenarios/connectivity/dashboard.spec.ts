import { expect, feature } from '../../framework';

type Dashboard = {
  components: { kind: string; name?: string; state: string }[];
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
    // A replica replaced by a restart stays in the registry as down until
    // its retention ends (ADR-0030, 15 minutes by default), and a ray that
    // is not running is down: neither is a fault of the dashboard. Every
    // kind of server component must have a healthy replica.
    for (const kind of ['controlplane', 'dataplane']) {
      const of = d.components.filter((c) => c.kind === kind);
      expect(
        of.filter((c) => c.state === 'healthy').length,
        `healthy ${kind} replicas (all: ${of.map((c) => `${c.name ?? '?'} ${c.state}`).join(', ') || 'none'})`,
      ).toBeGreaterThan(0);
    }
    await a.ui.goto('/issues');
    for (const i of issues.slice(0, 10)) await expect(a.ui.row(i.title).first()).toBeVisible();
  });
});
