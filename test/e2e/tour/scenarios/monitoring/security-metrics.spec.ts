// monitoring.security-metrics (FR-MON-05, ADR-0077): the security and access
// dashboard, as Grafana provisions it, shows failed sign-ins and denials by
// reason, access requests, temporary grants and sign-ins, and no panel
// breaks anything down by user, session or application. Runs in the nightly
// workflow (profile k3d-monitoring), after monitoring.prometheus-operator
// has shown that Prometheus scrapes every component.
//
// Every event the expectations need is caused here, and the counters are
// compared with their values before the feature, so other features' events
// do not matter.
import type { Page } from '@playwright/test';
import { expect, feature, type Profile } from '../../framework';
import type { PortalMe } from '../../framework/api';
import { approveByApi, endAccessAtCleanup, requestByApi, requestableApp, revokeInAdmin } from '../access-requests/requests';
import { application, assignPolicy, createLike, firstHttpApp } from '../http-publishing/apps';
import { doc } from '../policies/policy';
import { allPanels, byLabel, panelSeries, prometheusSource, provisionedDashboard, shippedDashboards, shownValues, type Dashboard } from './monitoring';

/** Counters of observability.md section 3.4, the label each breaks down by, and the values this feature causes. */
const counters: { metric: string; label: string; values: string[] }[] = [
  { metric: 'zeroray_controlplane_logins_total', label: 'outcome', values: ['failure', 'success'] },
  { metric: 'zeroray_controlplane_login_failures_total', label: 'reason', values: ['idp_error'] },
  { metric: 'zeroray_controlplane_policy_denials_total', label: 'reason', values: ['policy_denied', 'second_factor_required'] },
  { metric: 'zeroray_controlplane_access_requests_total', label: 'reason', values: ['approved', 'created'] },
  { metric: 'zeroray_controlplane_temporary_grants_total', label: 'reason', values: ['issued', 'revoked'] },
];

/** Labels that would identify a user, a session or an application (ADR-0077). */
const identifying = /^(user|user_id|username|subject|email|session|session_id|application|application_id|app|app_id|target|target_id|hostname)$/;

/**
 * A sign-in the identity provider ends with an error, as when the user
 * cancels it: the portal starts the sign-in, and instead of authenticating
 * the browser returns to the portal's redirect URI with error=access_denied
 * and the transaction's state, as the provider does (RFC 6749 4.1.2.1).
 * Nothing is typed at the identity provider.
 */
async function cancelledSignIn(page: Page, profile: Profile): Promise<void> {
  const home = new URL(profile.portal_url).hostname;
  await page.goto(profile.portal_url + '/', { waitUntil: 'domcontentloaded' });
  const list = page.getByTestId('provider');
  const found = await Promise.race([
    page.waitForURL((u) => u.hostname !== home, { timeout: 30_000, waitUntil: 'commit' }).then(() => 'redirect' as const),
    list.first().waitFor({ timeout: 30_000 }).then(() => 'list' as const),
  ]);
  if (found === 'list') {
    const named = profile.idp_name ? list.filter({ hasText: profile.idp_name }) : list;
    await Promise.all([page.waitForURL((u) => u.hostname !== home, { timeout: 30_000, waitUntil: 'commit' }), ((await named.count()) > 0 ? named : list).first().click()]);
  }
  const authorize = new URL(page.url());
  const redirect = authorize.searchParams.get('redirect_uri');
  const state = authorize.searchParams.get('state');
  if (!redirect || !state) throw new Error(`the sign-in did not reach an authorization request (${authorize.host}${authorize.pathname})`);
  const back = new URL(redirect);
  back.searchParams.set('error', 'access_denied');
  back.searchParams.set('state', state);
  await page.goto(back.toString(), { waitUntil: 'domcontentloaded' });
  expect(new URL(page.url()).hostname, 'back on the portal').toBe(home);
  await expect(page.getByTestId('error')).toBeVisible({ timeout: 30_000 });
}

feature('monitoring.security-metrics', async (ctx) => {
  const { admin, user, anonymous, apps, profile, name, step, cleanup } = ctx;
  const prometheus = profile.prometheus_url;
  const grafana = profile.grafana_url;
  const operator = await anonymous();
  const req = operator.request;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const approver = await admin('access-approver');

  const snapshot = async () => {
    const out: Record<string, Record<string, number>> = {};
    for (const c of counters) out[c.metric] = await byLabel(req, prometheus, `sum by (${c.label}) (${c.metric})`, c.label);
    return out;
  };
  const before = await snapshot();

  const visitor = await anonymous();
  const u = await step(1, async () => {
    await cancelledSignIn(visitor, profile);
    return user('user-denied', { fresh: true });
  });

  await step(2, async () => {
    const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
    // A policy whose only rule asks for a second factor the user's session
    // does not have, so the refusal names the missing factor (ADR-0065).
    const amr = (await u.api.me<PortalMe>()).session.amr ?? [];
    const method = !amr.includes('hwk') ? 'hwk' : !amr.includes('otp') ? 'otp' : undefined;
    if (!method) ctx.notRun(`the user-denied session holds both hwk and otp (${amr.join(', ')}); no second factor is missing`);
    const policy = await pa.api.create<{ id: string }>('/policies', { name: name('mfa-only'), kind: 'policy', document: doc({ rule: 'mfa', methods: [method] }) });
    cleanup('delete second-factor policy', () => pa.api.remove(`/policies/${policy.id}`));
    const id = await createLike(sys, template, name('mfa-only'));
    cleanup('delete second-factor application', () => sys.api.remove(`/applications/${id}`));
    await assignPolicy(pa, id, policy.id);
    // Applications and policies reach the data plane within seconds.
    await expect
      .poll(
        async () => {
          const res = await u.api.launch(id);
          const body = (await res.json().catch(() => ({}))) as { code?: string; reason?: string };
          return `${res.status()} ${body.reason ?? body.code ?? ''}`;
        },
        { timeout: 60_000, intervals: [1_000] },
      )
      .toBe('403 second_factor_required');
    // The application the policy denies (the existing one: user-denied is
    // outside its group).
    await u.page.goto(`https://${template.hostname}/`, { waitUntil: 'domcontentloaded' });
    await expect(u.page).toHaveURL(/\/\.zeroray\/denied/, { timeout: 30_000 });
  });

  await step(3, async () => {
    const app = await requestableApp(ctx, sys, pa);
    endAccessAtCleanup(ctx, u, pa, app.id);
    const requestId = await requestByApi(u, app, 3600);
    const approved = await approveByApi(approver, requestId);
    await revokeInAdmin(pa, approved.temporary_grant_id, 'Revoked by the feature tour (monitoring.security-metrics).');
  });

  let dashboard: Dashboard | undefined;
  await step(4, async () => {
    const shipped = shippedDashboards('zeroray-security.json')[0]!;
    dashboard = await provisionedDashboard(req, grafana, shipped.uid);
    await operator.goto(`${grafana}/d/${shipped.uid}`, { waitUntil: 'domcontentloaded' });
    await expect(operator.getByText(shipped.title).first()).toBeVisible({ timeout: 30_000 });
  });

  await step('expect', async () => {
    // Each counter grew by at least one for each value this feature caused.
    await expect
      .poll(
        async () => {
          const now = await snapshot();
          return counters.flatMap((c) => c.values.filter((v) => (now[c.metric]![v] ?? 0) - (before[c.metric]![v] ?? 0) < 1).map((v) => `${c.metric}{${c.label}="${v}"}`));
        },
        { message: 'counters that did not grow', timeout: 3 * 60_000, intervals: [5_000] },
      )
      .toEqual([]);

    // The provisioned dashboard's panels that break these counters down
    // show the values, queried through Grafana as the panels do.
    const source = await prometheusSource(req, grafana);
    const panels = allPanels(dashboard!.panels);
    for (const c of counters) {
      const exprs = panels.flatMap((p) => (p.targets ?? []).filter((t) => t.expr?.includes(c.metric) && t.expr.includes(`by (${c.label})`)).map((t) => ({ panel: p.title, expr: t.expr! })));
      expect(exprs.length, `a panel of the security dashboard shows ${c.metric} by ${c.label}`).toBeGreaterThan(0);
      for (const e of exprs) {
        await expect
          .poll(async () => (await shownValues(req, grafana, source, e.expr, c.label)).filter((v) => c.values.includes(v)), {
            message: `${e.panel}: ${c.metric} by ${c.label}`,
            timeout: 2 * 60_000,
            intervals: [5_000],
          })
          .toEqual([...c.values].sort());
      }
    }

    // No panel shows a user, a session or an application (ADR-0077):
    // neither its legend nor any series it returns carries such a label.
    const leaks: string[] = [];
    for (const p of panels) {
      for (const t of p.targets ?? []) {
        if (!t.expr) continue;
        for (const m of (t.legendFormat ?? '').matchAll(/\{\{\s*([a-zA-Z_]+)\s*\}\}/g)) if (identifying.test(m[1]!)) leaks.push(`${p.title}: legend {{${m[1]}}}`);
        for (const s of await panelSeries(req, grafana, source, t.expr)) {
          for (const k of Object.keys(s.labels)) if (identifying.test(k)) leaks.push(`${p.title}: label ${k}`);
        }
      }
    }
    expect(leaks, 'panels that identify a user, a session or an application').toEqual([]);
  });
});
