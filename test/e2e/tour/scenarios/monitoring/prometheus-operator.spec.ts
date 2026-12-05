// monitoring.prometheus-operator (FR-MON-04, FR-MON-05): with the Prometheus
// Operator and Grafana in the cluster and the chart's monitoring switches on,
// Prometheus scrapes every control plane and data plane replica, loads the
// shipped rule groups, and Grafana provisions both shipped dashboards, whose
// policy decision panels show the allowed and the denied access of this
// feature. Runs in the nightly workflow (profile k3d-monitoring).
//
// The operator's side is read through Prometheus' HTTP API and Grafana's
// HTTP API (anonymous viewing), next to their pages for the evidence.
import { expect, feature } from '../../framework';
import { firstHttpApp } from '../http-publishing/apps';
import { allPanels, byLabel, getJson, prometheusSource, provisionedDashboard, shippedDashboards, shippedRuleGroups, shownValues, type Dashboard } from './monitoring';

const decisions = 'zeroray_controlplane_policy_decisions_total';
/** Components of the chart with an observability listener, as their ServiceMonitor or PodMonitor is named. */
const components = ['zeroray-controlplane', 'zeroray-dataplane'];

interface Target {
  scrapePool: string;
  health: 'up' | 'down' | 'unknown';
  lastError: string;
  labels: Record<string, string>;
}

/** The ZeroRay dashboard's components (Admin API getDashboard, IF-1): the replicas the control plane knows. */
interface ZeroRayDashboard {
  components: { kind: string; name?: string; state: string }[];
}

interface RuleGroup {
  name: string;
  rules: { name: string; health: string; lastError?: string }[];
}

feature('monitoring.prometheus-operator', async ({ admin, user, anonymous, apps, profile, step }) => {
  const prometheus = profile.prometheus_url;
  const grafana = profile.grafana_url;
  const app = firstHttpApp(apps('http', 'https'));
  const operator = await anonymous();
  const req = operator.request;

  const auditor = await admin('auditor');
  await step(1, async () => {
    await operator.goto(`${prometheus}/targets`, { waitUntil: 'domcontentloaded' });
    // Discovery, the first scrape and a rule reload take up to a few scrape
    // intervals after the install. Each component has as many targets as
    // the ZeroRay dashboard lists healthy replicas of it, and all are up.
    await expect
      .poll(
        async () => {
          const body = await getJson<{ data: { activeTargets: Target[] } }>(req, `${prometheus}/api/v1/targets?state=active`);
          const replicas = (await auditor.api.get<ZeroRayDashboard>('/dashboard')).components.filter((c) => c.state === 'healthy');
          return components.map((c) => {
            const mine = body.data.activeTargets.filter((t) => t.scrapePool.includes(`/${c}/`));
            const down = mine.filter((t) => t.health !== 'up');
            const want = replicas.filter((r) => `zeroray-${r.kind}` === c).length;
            if (down.length > 0) return `${c}: ${down.map((t) => `${t.labels.pod ?? t.labels.instance} ${t.health} ${t.lastError}`).join('; ')}`;
            if (want === 0 || mine.length !== want) return `${c}: ${mine.length} targets up for ${want} healthy replicas`;
            return `${c}: every replica up`;
          });
        },
        { timeout: 4 * 60_000, intervals: [5_000] },
      )
      .toEqual(components.map((c) => `${c}: every replica up`));
    await operator.reload({ waitUntil: 'domcontentloaded' });
    await expect(operator.getByText(/zeroray-controlplane/).first()).toBeVisible({ timeout: 30_000 });
  });

  // Counters before the accesses: the expectation compares against them.
  const before = await byLabel(req, prometheus, `sum by (outcome) (${decisions})`, 'outcome');
  await step(2, async () => {
    const allowed = await user('user-allowed');
    await allowed.ui.launcher();
    const listed = (await allowed.api.applications()).find((a) => a.name === app.name);
    expect(listed?.url, `${app.name} in the allowed user's portal API`).toBeTruthy();
    await expect(async () => {
      await allowed.ui.launcher();
      await allowed.ui.tile(app.name).first().click();
      await allowed.page.waitForURL((url) => url.hostname === new URL(listed!.url!).hostname, { timeout: 20_000 });
    }).toPass({ timeout: 60_000 });
    if (app.expect) await expect(allowed.page.locator('body')).toContainText(app.expect, { timeout: 30_000 });

    const denied = await user('user-denied');
    await denied.page.goto(listed!.url!, { waitUntil: 'domcontentloaded' });
    await expect(denied.page).toHaveURL(/\/\.zeroray\/denied/, { timeout: 30_000 });
  });

  const provisioned: Dashboard[] = [];
  await step(3, async () => {
    for (const shipped of shippedDashboards()) {
      provisioned.push(await provisionedDashboard(req, grafana, shipped.uid));
      await operator.goto(`${grafana}/d/${shipped.uid}`, { waitUntil: 'domcontentloaded' });
      await expect(operator.getByText(shipped.title).first()).toBeVisible({ timeout: 30_000 });
    }
  });

  await step('expect', async () => {
    // Rule groups of the PrometheusRule.
    const groups = shippedRuleGroups();
    await expect
      .poll(async () => (await getJson<{ data: { groups: RuleGroup[] } }>(req, `${prometheus}/api/v1/rules`)).data.groups.map((g) => g.name), {
        timeout: 2 * 60_000,
        intervals: [5_000],
      })
      .toEqual(expect.arrayContaining(groups));
    // Every rule of those groups has been evaluated without an error.
    await expect
      .poll(
        async () =>
          (await getJson<{ data: { groups: RuleGroup[] } }>(req, `${prometheus}/api/v1/rules`)).data.groups
            .filter((g) => groups.includes(g.name))
            .flatMap((g) => g.rules.filter((r) => r.health !== 'ok' || r.lastError).map((r) => `${g.name}/${r.name}: ${r.health} ${r.lastError ?? ''}`.trim())),
        { message: 'rules not evaluated or failing', timeout: 2 * 60_000, intervals: [5_000] },
      )
      .toEqual([]);

    // Both dashboards, as provisioned, are the shipped ones.
    expect(provisioned.map((d) => d.title)).toEqual(shippedDashboards().map((d) => d.title));

    // One allow and one deny more than before the accesses, once scraped.
    await expect
      .poll(
        async () => {
          const now = await byLabel(req, prometheus, `sum by (outcome) (${decisions})`, 'outcome');
          return { allow: (now.allow ?? 0) - (before.allow ?? 0) >= 1, deny: (now.deny ?? 0) - (before.deny ?? 0) >= 1 };
        },
        { timeout: 3 * 60_000, intervals: [5_000] },
      )
      .toEqual({ allow: true, deny: true });

    // The policy decision panels of both provisioned dashboards, queried
    // through Grafana's default Prometheus data source as the panels do,
    // show an allow and a deny rate.
    const source = await prometheusSource(req, grafana);
    for (const d of provisioned) {
      const panels = allPanels(d.panels).filter((p) => p.targets?.some((t) => t.expr?.includes(decisions)));
      expect(panels.length, `policy decision panels of ${d.title}`).toBeGreaterThan(0);
      for (const p of panels) {
        const expr = p.targets!.find((t) => t.expr?.includes(decisions))!.expr!;
        await expect
          .poll(async () => (await shownValues(req, grafana, source, expr, 'outcome')).filter((o) => o === 'allow' || o === 'deny'), {
            message: `${d.title} / ${p.title}`,
            timeout: 2 * 60_000,
            intervals: [5_000],
          })
          .toEqual(['allow', 'deny']);
      }
    }
  });
});
