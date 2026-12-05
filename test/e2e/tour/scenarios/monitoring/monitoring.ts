// Helpers of the monitoring features (FR-MON-04, FR-MON-05): the shipped
// dashboards and rules of deploy/grafana (the files the chart carries,
// deploy/deploy_test.go), and reads of Prometheus' and Grafana's HTTP APIs
// as the operator's tools see them (profile prometheus_url, grafana_url).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { APIRequestContext } from '@playwright/test';
import { parse } from 'yaml';
import { repoRoot } from '../../framework/paths';

const grafanaDir = join(repoRoot, 'deploy/grafana');

export interface Dashboard {
  uid: string;
  title: string;
  panels?: Panel[];
}

export interface Panel {
  title?: string;
  targets?: { expr?: string; legendFormat?: string }[];
  panels?: Panel[];
}

export function shippedRuleGroups(): string[] {
  const doc = parse(readFileSync(join(grafanaDir, 'zeroray-alerts.yaml'), 'utf8')) as { groups: { name: string }[] };
  return doc.groups.map((g) => g.name);
}

/** The shipped dashboards, or the one with the file name (zeroray-overview.json, zeroray-security.json). */
export function shippedDashboards(...files: string[]): Dashboard[] {
  const names = files.length > 0 ? files : ['zeroray-overview.json', 'zeroray-security.json'];
  return names.map((f) => JSON.parse(readFileSync(join(grafanaDir, f), 'utf8')) as Dashboard);
}

/** Every panel of a dashboard, rows included. */
export function allPanels(panels: Panel[] = []): Panel[] {
  return panels.flatMap((p) => [p, ...allPanels(p.panels)]);
}

export async function getJson<T>(req: APIRequestContext, url: string, init?: { data?: unknown }): Promise<T> {
  const res = init ? await req.post(url, { data: init.data, failOnStatusCode: false }) : await req.get(url, { failOnStatusCode: false });
  const text = await res.text();
  if (res.status() !== 200) throw new Error(`${init ? 'POST' : 'GET'} ${url}: HTTP ${res.status()} ${text.slice(0, 300)}`);
  return JSON.parse(text) as T;
}

/** The value of each series of an instant Prometheus query by one label (missing series count as 0). */
export async function byLabel(req: APIRequestContext, prometheus: string, query: string, label: string): Promise<Record<string, number>> {
  const body = await getJson<{ data: { result: { metric: Record<string, string>; value: [number, string] }[] } }>(
    req,
    `${prometheus}/api/v1/query?query=${encodeURIComponent(query)}`,
  );
  const out: Record<string, number> = {};
  for (const r of body.data.result) out[r.metric[label] ?? ''] = Number(r.value[1]);
  return out;
}

/** Waits until a provisioned dashboard answers in Grafana and returns it as provisioned. */
export async function provisionedDashboard(req: APIRequestContext, grafana: string, uid: string): Promise<Dashboard> {
  const deadline = Date.now() + 2 * 60_000;
  for (;;) {
    const res = await req.get(`${grafana}/api/dashboards/uid/${uid}`, { failOnStatusCode: false });
    if (res.status() === 200) return ((await res.json()) as { dashboard: Dashboard }).dashboard;
    // The sidecar picks up the ConfigMap within its watch interval.
    if (Date.now() > deadline) throw new Error(`Grafana has no dashboard ${uid} (HTTP ${res.status()})`);
    await new Promise((r) => setTimeout(r, 5_000));
  }
}

/** UID of Grafana's default Prometheus data source, which the dashboards' datasource variable picks. */
export async function prometheusSource(req: APIRequestContext, grafana: string): Promise<string> {
  const settings = await getJson<{ datasources: Record<string, { uid: string; type: string; isDefault?: boolean }> }>(req, `${grafana}/api/frontend/settings`);
  const sources = Object.values(settings.datasources).filter((d) => d.type === 'prometheus');
  const source = sources.find((d) => d.isDefault) ?? sources[0];
  if (!source) throw new Error('Grafana has no Prometheus data source');
  return source.uid;
}

/** One series of a panel query as Grafana returns it: its labels and whether any value is above zero. */
export interface Series {
  labels: Record<string, string>;
  positive: boolean;
}

/**
 * Runs a panel's query through Grafana's data source API, as the panel
 * does, as an instant query over the last 10 minutes ($__rate_interval).
 */
export async function panelSeries(req: APIRequestContext, grafana: string, source: string, expr: string): Promise<Series[]> {
  const res = await getJson<{ results: Record<string, { frames?: { schema?: { fields?: { labels?: Record<string, string> }[] }; data?: { values?: unknown[][] } }[] }> }>(
    req,
    `${grafana}/api/ds/query`,
    {
      data: {
        from: 'now-15m',
        to: 'now',
        queries: [{ refId: 'A', datasource: { uid: source, type: 'prometheus' }, expr: expr.replaceAll('$__rate_interval', '10m'), instant: true, range: false }],
      },
    },
  );
  const out: Series[] = [];
  for (const frame of res.results.A?.frames ?? []) {
    const fields = frame.schema?.fields ?? [];
    fields.forEach((f, i) => {
      if (!f.labels && fields.length > 1 && i === 0) return; // the time field
      const values = (frame.data?.values?.[i] ?? []) as unknown[];
      out.push({ labels: f.labels ?? {}, positive: values.some((v) => typeof v === 'number' && v > 0) });
    });
  }
  return out;
}

/** Label values of `label` among a panel query's series with a value above zero, sorted. */
export async function shownValues(req: APIRequestContext, grafana: string, source: string, expr: string, label: string): Promise<string[]> {
  const series = await panelSeries(req, grafana, source, expr);
  return [...new Set(series.filter((s) => s.positive && s.labels[label]).map((s) => s.labels[label]!))].sort();
}
