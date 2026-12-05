// monitoring.prometheus-operator (FR-MON-04, FR-MON-05): with the Prometheus
// Operator and Grafana in the cluster and the chart's monitoring switches on,
// Prometheus scrapes every control plane and data plane replica, loads the
// shipped rule groups, and Grafana provisions both shipped dashboards, whose
// policy decision panels show the allowed and the denied access of this
// feature. Runs in the nightly workflow (profile k3d-monitoring).
//
// The operator's side is read through Prometheus' HTTP API and Grafana's
// HTTP API (anonymous viewing), next to their pages for the evidence. The
// rule group names and the dashboard UIDs are the shipped ones of
// deploy/grafana, the same files the chart carries (deploy/deploy_test.go).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { APIRequestContext } from '@playwright/test';
import { parse } from 'yaml';
import { expect, feature } from '../../framework';
import { repoRoot } from '../../framework/paths';
import { firstHttpApp } from '../http-publishing/apps';

const grafanaDir = join(repoRoot, 'deploy/grafana');
const decisions = 'zeroray_controlplane_policy_decisions_total';
/** Components of the chart with an observability listener, as their ServiceMonitor or PodMonitor is named. */
const components = ['zeroray-controlplane', 'zeroray-dataplane'];

interface Target {
  scrapePool: string;
  health: 'up' | 'down' | 'unknown';
  lastError: string;
  labels: Record<string, string>;
}

interface Dashboard {
  uid: string;
  title: string;
  panels?: Panel[];
}

interface Panel {
  title?: string;
  targets?: { expr?: string }[];
  panels?: Panel[];
}

function shippedRuleGroups(): string[] {
  const doc = parse(readFileSync(join(grafanaDir, 'zeroray-alerts.yaml'), 'utf8')) as { groups: { name: string }[] };
  return doc.groups.map((g) => g.name);
}

function shippedDashboards(): Dashboard[] {
  return ['zeroray-overview.json', 'zeroray-security.json'].map((f) => JSON.parse(readFileSync(join(grafanaDir, f), 'utf8')) as Dashboard);
}

function allPanels(panels: Panel[] = []): Panel[] {
  return panels.flatMap((p) => [p, ...allPanels(p.panels)]);
}

async function getJson<T>(req: APIRequestContext, url: string, init?: { data?: unknown }): Promise<T> {
  const res = init ? await req.post(url, { data: init.data, failOnStatusCode: false }) : await req.get(url, { failOnStatusCode: false });
  const text = await res.text();
  if (res.status() !== 200) throw new Error(`${init ? 'POST' : 'GET'} ${url}: HTTP ${res.status()} ${text.slice(0, 300)}`);
  return JSON.parse(text) as T;
}

/** The value of each outcome series of an instant Prometheus query (missing series count as 0). */
async function byOutcome(req: APIRequestContext, prometheus: string, query: string): Promise<Record<string, number>> {
  const body = await getJson<{ data: { result: { metric: Record<string, string>; value: [number, string] }[] } }>(
    req,
    `${prometheus}/api/v1/query?query=${encodeURIComponent(query)}`,
  );
  const out: Record<string, number> = {};
  for (const r of body.data.result) out[r.metric.outcome ?? ''] = Number(r.value[1]);
  return out;
}

feature('monitoring.prometheus-operator', async ({ user, anonymous, apps, profile, step }) => {
  const prometheus = profile.prometheus_url;
  const grafana = profile.grafana_url;
  const app = firstHttpApp(apps('http', 'https'));
  const operator = await anonymous();
  const req = operator.request;

  let targets: Target[] = [];
  await step(1, async () => {
    await operator.goto(`${prometheus}/targets`, { waitUntil: 'domcontentloaded' });
    // Discovery, the first scrape and a rule reload take up to a few scrape
    // intervals after the install.
    await expect
      .poll(
        async () => {
          const body = await getJson<{ data: { activeTargets: Target[] } }>(req, `${prometheus}/api/v1/targets?state=active`);
          targets = body.data.activeTargets.filter((t) => components.some((c) => t.scrapePool.includes(`/${c}/`)));
          return components.map((c) => {
            const mine = targets.filter((t) => t.scrapePool.includes(`/${c}/`));
            const down = mine.filter((t) => t.health !== 'up');
            return mine.length === 0 ? `${c}: no target` : down.length > 0 ? `${c}: ${down.map((t) => `${t.labels.pod ?? t.labels.instance} ${t.health} ${t.lastError}`).join('; ')}` : `${c}: up`;
          });
        },
        { timeout: 4 * 60_000, intervals: [5_000] },
      )
      .toEqual(components.map((c) => `${c}: up`));
    await operator.reload({ waitUntil: 'domcontentloaded' });
    await expect(operator.getByText(/zeroray-controlplane/).first()).toBeVisible({ timeout: 30_000 });
  });

  // Counters before the accesses: the expectation compares against them.
  const before = await byOutcome(req, prometheus, `sum by (outcome) (${decisions})`);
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
      // The sidecar picks up the ConfigMap within its watch interval.
      await expect
        .poll(async () => (await req.get(`${grafana}/api/dashboards/uid/${shipped.uid}`, { failOnStatusCode: false })).status(), { timeout: 2 * 60_000, intervals: [5_000] })
        .toBe(200);
      const got = await getJson<{ dashboard: Dashboard }>(req, `${grafana}/api/dashboards/uid/${shipped.uid}`);
      provisioned.push(got.dashboard);
      await operator.goto(`${grafana}/d/${shipped.uid}`, { waitUntil: 'domcontentloaded' });
      await expect(operator.getByText(shipped.title).first()).toBeVisible({ timeout: 30_000 });
    }
  });

  await step('expect', async () => {
    // Rule groups of the PrometheusRule.
    const groups = shippedRuleGroups();
    await expect
      .poll(async () => (await getJson<{ data: { groups: { name: string }[] } }>(req, `${prometheus}/api/v1/rules`)).data.groups.map((g) => g.name), {
        timeout: 2 * 60_000,
        intervals: [5_000],
      })
      .toEqual(expect.arrayContaining(groups));

    // Both dashboards, as provisioned, are the shipped ones.
    expect(provisioned.map((d) => d.title)).toEqual(shippedDashboards().map((d) => d.title));

    // One allow and one deny more than before the accesses, once scraped.
    await expect
      .poll(
        async () => {
          const now = await byOutcome(req, prometheus, `sum by (outcome) (${decisions})`);
          return { allow: (now.allow ?? 0) - (before.allow ?? 0) >= 1, deny: (now.deny ?? 0) - (before.deny ?? 0) >= 1 };
        },
        { timeout: 3 * 60_000, intervals: [5_000] },
      )
      .toEqual({ allow: true, deny: true });

    // The policy decision panels of both provisioned dashboards, queried
    // through Grafana's default Prometheus data source as the panels do,
    // show an allow and a deny rate.
    const settings = await getJson<{ datasources: Record<string, { uid: string; type: string; isDefault?: boolean }> }>(req, `${grafana}/api/frontend/settings`);
    const sources = Object.values(settings.datasources).filter((d) => d.type === 'prometheus');
    const source = sources.find((d) => d.isDefault) ?? sources[0];
    expect(source, 'a Prometheus data source in Grafana').toBeTruthy();
    for (const d of provisioned) {
      const panels = allPanels(d.panels).filter((p) => p.targets?.some((t) => t.expr?.includes(decisions)));
      expect(panels.length, `policy decision panels of ${d.title}`).toBeGreaterThan(0);
      for (const p of panels) {
        const expr = p.targets!.find((t) => t.expr?.includes(decisions))!.expr!.replaceAll('$__rate_interval', '10m');
        await expect
          .poll(
            async () => {
              const res = await getJson<{ results: Record<string, { frames?: { schema?: { fields?: { labels?: Record<string, string> }[] }; data?: { values?: unknown[][] } }[] }> }>(
                req,
                `${grafana}/api/ds/query`,
                { data: { from: 'now-15m', to: 'now', queries: [{ refId: 'A', datasource: { uid: source!.uid, type: 'prometheus' }, expr, instant: true, range: false }] } },
              );
              const shown = new Set<string>();
              for (const frame of res.results.A?.frames ?? []) {
                const fields = frame.schema?.fields ?? [];
                fields.forEach((f, i) => {
                  const values = (frame.data?.values?.[i] ?? []) as number[];
                  if (f.labels?.outcome && values.some((v) => typeof v === 'number' && v > 0)) shown.add(f.labels.outcome);
                });
              }
              return ['allow', 'deny'].filter((o) => shown.has(o));
            },
            { message: `${d.title} / ${p.title}`, timeout: 2 * 60_000, intervals: [5_000] },
          )
          .toEqual(['allow', 'deny']);
      }
    }
  });
});
