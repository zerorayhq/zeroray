// Global setup: the start-up probe. It reads the profile and the secrets,
// checks that the installation is what the profile says (reachable URLs,
// identity provider, version, the existing applications), derives the
// capabilities the run has, removes stale run-scoped data (level full) and
// passes the run description to the workers. A mismatch stops the run with
// one clear error instead of producing random feature failures.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { request, type FullConfig } from '@playwright/test';
import { AdminApi, ApiError, type Item } from './api';
import type { Browser, Capability } from './catalogue';
import { outputDir } from './paths';
import { loadProfile, type Profile } from './profile';
import { isStale, newRunId, type RunInfo } from './run';
import { loadSecrets, mask, type Secrets } from './secrets';
import { KeycloakAdmin } from './keycloak';
import { kitHook } from './kit';
import { session } from './sessions';
import { enabledProviderStaleMs, isSweepable } from './sweep';

/** Collections the sweeper looks at, the field that holds the run-scoped name and the role that may delete. */
const sweepable: { collection: string; field: string; role: 'system-admin' | 'policy-admin' }[] = [
  { collection: '/applications', field: 'name', role: 'system-admin' },
  { collection: '/policies', field: 'name', role: 'policy-admin' },
  { collection: '/webhook-endpoints', field: 'name', role: 'policy-admin' },
  { collection: '/ray-groups', field: 'name', role: 'system-admin' },
  { collection: '/enrollment-tokens', field: 'description', role: 'system-admin' },
  { collection: '/siem-destinations', field: 'name', role: 'system-admin' },
  { collection: '/admin-role-mappings', field: 'group_id', role: 'system-admin' },
  { collection: '/api-tokens', field: 'name', role: 'system-admin' },
  // After the applications and role mappings that may reference them; the
  // approver identity provider setting is cleared first (clearStaleApproverIdp).
  { collection: '/identity-providers', field: 'display_name', role: 'system-admin' },
];


export default async function globalSetup(config: FullConfig): Promise<void> {
  let secrets: Secrets | undefined;
  try {
    const profile = loadProfile();
    secrets = loadSecrets();
    const level = (process.env.UXT_LEVEL as 'smoke' | 'full' | undefined) ?? 'smoke';
    const browsers = config.projects.map((p) => p.name as Browser);
    const run: RunInfo = {
      id: process.env.UXT_RUN_ID || newRunId(),
      startedAt: new Date().toISOString(),
      profile: profile.name,
      level,
      browsers,
      suiteCommit: process.env.UXT_SUITE_COMMIT || process.env.CI_COMMIT_SHA || gitHead(),
      productVersion: 'unknown',
      capabilities: [],
    };

    await probeEndpoints(profile);
    run.capabilities = await capabilities(profile, secrets);
    const missing = profile.expect_capabilities.filter((c) => !run.capabilities.includes(c));
    if (missing.length > 0) {
      // A capability regression (a kit service, an account or a profile
      // entry gone) would otherwise turn the dependent features into
      // "not run" without failing anything.
      throw new Error(`the profile expects the capabilities ${missing.join(', ')}, which this installation does not offer (have: ${run.capabilities.join(', ') || 'none'})`);
    }

    if (secrets.accounts['system-admin']) {
      const admin = await adminApi(run, profile, secrets, browsers[0] ?? 'chrome', 'system-admin');
      try {
        run.productVersion = await productVersion(admin.api);
        if (profile.expect_version && !run.productVersion.includes(profile.expect_version)) {
          throw new Error(`the installation runs ${run.productVersion}, the profile expects ${profile.expect_version}`);
        }
        await checkExistingApps(admin.api, profile);
        if (level === 'full' && process.env.UXT_SWEEP !== 'off') {
          await sweep(run, profile, secrets, browsers[0] ?? 'chrome', admin.api);
        }
      } finally {
        await admin.dispose();
      }
    }

    process.env.UXT_RUN_INFO = JSON.stringify(run);
    mkdirSync(outputDir, { recursive: true });
    writeFileSync(join(outputDir, 'run.json'), JSON.stringify(run, null, 2) + '\n');
    console.log(`tour: run ${run.id} against ${profile.name} (${run.productVersion}), level ${level}, browsers ${browsers.join(', ')}`);
    console.log(`tour: capabilities ${run.capabilities.join(', ') || 'none'}`);
  } catch (err) {
    // One clear line instead of a stack; the message never holds a secret value.
    throw new Error(`tour start-up probe: ${mask(err instanceof Error ? err.message : String(err), secrets)}`);
  }
}

function gitHead(): string {
  try {
    return execFileSync('git', ['rev-parse', '--short=12', 'HEAD'], { encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

async function probeEndpoints(profile: Profile): Promise<void> {
  const ctx = await request.newContext({ ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
  try {
    const check = async (what: string, url: string, ok: (status: number) => boolean) => {
      let status = 0;
      try {
        status = (await ctx.get(url, { failOnStatusCode: false, maxRedirects: 0, timeout: 20_000 })).status();
      } catch (err) {
        throw new Error(`${what} ${url} is not reachable: ${String(err).split('\n')[0]}`);
      }
      if (!ok(status)) throw new Error(`${what} ${url} answered HTTP ${status}`);
    };
    await check('portal', profile.portal_url + '/', (s) => s > 0 && s < 500);
    await check('admin API', profile.admin_url + '/api/admin/v1/auth/login-options', (s) => s === 200);
    const discovery = profile.idp_issuer + '/.well-known/openid-configuration';
    await check('identity provider', discovery, (s) => s === 200);
    const issuer = ((await (await ctx.get(discovery)).json()) as { issuer?: string }).issuer?.replace(/\/+$/, '');
    if (issuer !== profile.idp_issuer) throw new Error(`identity provider issuer is ${issuer}, the profile says ${profile.idp_issuer}`);
    // Capability prometheus-operator: both must answer, so a monitoring
    // stack that is gone fails the probe instead of failing the feature.
    if (profile.prometheus_url !== 'none') await check('Prometheus', profile.prometheus_url + '/-/ready', (s) => s === 200);
    if (profile.grafana_url !== 'none') await check('Grafana', profile.grafana_url + '/api/health', (s) => s === 200);
  } finally {
    await ctx.dispose();
  }
}

/** Declared capabilities plus those that follow from the profile, the secrets and the installation. */
async function capabilities(profile: Profile, secrets: Secrets): Promise<Capability[]> {
  const out = new Set<Capability>(profile.capabilities);
  const remote = ['ssh', 'telnet', 'vnc', 'rdp'];
  if (profile.existing_apps.some((a) => a.protocol === 'http' || a.protocol === 'https')) out.add('existing-http-app');
  if (profile.existing_apps.some((a) => remote.includes(a.protocol))) out.add('existing-remote-app');
  if (profile.existing_apps.some((a) => a.recording === 'on' || a.recording === 'required')) out.add('recording');
  if (profile.existing_apps.some((a) => a.kit === 'echo')) out.add('echo-target');
  const accounts = Object.values(secrets.accounts);
  if (accounts.some((a) => a?.totp_seed) || secrets.accounts['user-totp']) out.add('totp-user');
  if (accounts.some((a) => a?.webauthn)) out.add('webauthn-user');
  if (profile.siem_sink !== 'none') out.add('siem-sink');
  if (profile.webhook_stub !== 'none') out.add('webhook-stub');
  if (profile.kit_cmd !== 'none') out.add('kit-hook');
  // kit-ray (the hook also runs ray containers) is declared by the profile;
  // without a hook it means nothing.
  if (profile.kit_cmd === 'none') out.delete('kit-ray');
  if (profile.acme_directory !== 'none' && profile.acme_domain !== 'none') out.add('acme');
  if (profile.prometheus_url !== 'none' && profile.grafana_url !== 'none') out.add('prometheus-operator');
  // kubernetes-operator is declared by the profile; the kit hook confirms
  // that the operator runs, so a missing one fails the start-up probe
  // instead of each feature after its waits (issue #327).
  if (out.has('kubernetes-operator')) {
    if (profile.kit_cmd === 'none') out.delete('kubernetes-operator');
    else {
      try {
        await kitHook(profile, ['k8s-operator-ready'], { timeoutMs: 60_000 });
      } catch (err) {
        console.log(`tour: capability kubernetes-operator not offered: ${err instanceof Error ? err.message : String(err)}`);
        out.delete('kubernetes-operator');
      }
    }
  }
  if (secrets.keycloak_admin) out.add('keycloak-admin');
  if (secrets.break_glass) out.add('break-glass');
  if (secrets.remote_target) out.add('target-account');
  const ctx = await request.newContext({ ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
  try {
    const res = await ctx.get(profile.portal_url + '/api/portal/v1/login-options', { failOnStatusCode: false });
    if (res.status() === 200 && ((await res.json()) as { providers: unknown[] }).providers.length > 1) out.add('multiple-idps');
  } finally {
    await ctx.dispose();
  }
  return [...out].sort();
}

async function adminApi(run: RunInfo, profile: Profile, secrets: Secrets, browser: Browser, role: 'system-admin' | 'policy-admin') {
  const s = await session({ runId: run.id, role, surface: 'admin', browser, profile, secrets });
  const ctx = await request.newContext({ storageState: s.state, ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
  const api = new AdminApi(ctx, `${profile.admin_url}/api/admin/v1`);
  const me = await api.me<{ roles: string[] }>();
  const want = role === 'system-admin' ? 'System Administrator' : 'Policy Administrator';
  if (!me.roles.includes(want)) throw new Error(`account ${role} signs in to the admin UI, but holds ${me.roles.join(', ') || 'no role'} instead of ${want}`);
  return { api, dispose: () => ctx.dispose() };
}

async function productVersion(api: AdminApi): Promise<string> {
  const d = await api.get<{ components?: { kind: string; version?: string }[] }>('/dashboard');
  const versions = [...new Set((d.components ?? []).filter((c) => c.kind === 'controlplane').map((c) => c.version ?? '?'))];
  return versions.join(', ') || 'unknown';
}

async function checkExistingApps(api: AdminApi, profile: Profile): Promise<void> {
  if (profile.existing_apps.length === 0) return;
  const apps = await api.list<Item & { protocol: string }>('/applications');
  for (const want of profile.existing_apps) {
    const found = apps.find((a) => a.name === want.name);
    if (!found) throw new Error(`existing application "${want.name}" of the profile does not exist on the installation`);
    if (found.protocol !== want.protocol) throw new Error(`existing application "${want.name}" is ${found.protocol}, the profile says ${want.protocol}`);
  }
}

/** Removes run-scoped objects older than 24 hours (crashed runs). */
async function sweep(run: RunInfo, profile: Profile, secrets: Secrets, browser: Browser, sysadmin: AdminApi): Promise<void> {
  let policyAdmin: Awaited<ReturnType<typeof adminApi>> | undefined;
  if (secrets.accounts['policy-admin']) policyAdmin = await adminApi(run, profile, secrets, browser, 'policy-admin');
  let removed = 0;
  try {
    await clearStaleApproverIdp(sysadmin);
    removed += await sweepRays(sysadmin);
    // Applications first: they hold policy assignments and ray groups.
    for (const s of sweepable) {
      const api = s.role === 'policy-admin' ? policyAdmin?.api : sysadmin;
      if (!api) continue;
      let items: Item[];
      try {
        items = await api.list(s.collection);
      } catch (err) {
        // A collection the installation does not offer yet (HTTP 501) has nothing to sweep.
        if (err instanceof ApiError && err.status === 501) {
          console.info(`tour: sweeper skips ${s.collection} (HTTP 501 on this installation)`);
          continue;
        }
        throw err;
      }
      for (const item of items) {
        // An enabled run-scoped identity provider goes after an hour, not a day (framework/sweep.ts).
        if (isSweepable(s.collection, item, item[s.field] as string | undefined)) {
          await api.remove(`${s.collection}/${item.id}`).catch((err) => console.warn(`tour: sweeper could not remove ${s.collection}/${item.id}: ${String(err)}`));
          removed++;
        }
      }
    }
  } finally {
    await policyAdmin?.dispose();
  }
  if (secrets.keycloak_admin) removed += await sweepKeycloak(profile);
  if (removed > 0) console.log(`tour: sweeper removed ${removed} stale run-scoped objects`);
}

/**
 * Revokes and deletes the rays of crashed runs (kit rays, connectivity
 * features), which a crash leaves offline in their run-scoped groups and
 * which keep those groups from being deleted. Rays that this installation
 * does not list (HTTP 501) are skipped.
 */
async function sweepRays(sysadmin: AdminApi): Promise<number> {
  let rays: (Item & { state?: string })[];
  try {
    rays = await sysadmin.list('/rays');
  } catch (err) {
    if (err instanceof ApiError && err.status === 501) return 0;
    throw err;
  }
  let removed = 0;
  for (const r of rays) {
    if (!isSweepable('/rays', r, r.name as string | undefined)) continue;
    try {
      if (r.state !== 'revoked') await sysadmin.raw('POST', `/rays/${r.id}:revoke`, { body: { reason: 'Feature tour sweeper: ray of a crashed run.' } });
      await sysadmin.remove(`/rays/${r.id}`);
      removed++;
    } catch (err) {
      console.warn(`tour: sweeper could not remove /rays/${r.id}: ${String(err)}`);
    }
  }
  return removed;
}

/**
 * Clears Settings.policy.access_approver_idp_id when it names a run-scoped
 * identity provider of a run that started more than an hour ago (FR-ADM-05,
 * ADR-0069 decision 5, amendment #147). A crashed access-requests.approver-idp
 * run can leave it naming its disabled provider, which blocks every approval
 * and keeps the provider from being deleted (409 in_use). The setting is
 * cleared to null, the default; an installation that had another value set
 * needs it restored by hand, which the log line says.
 */
async function clearStaleApproverIdp(sysadmin: AdminApi): Promise<void> {
  let settings: { policy?: { access_approver_idp_id?: string | null } };
  try {
    settings = await sysadmin.get('/settings');
  } catch (err) {
    if (err instanceof ApiError && err.status === 501) return;
    throw err;
  }
  const id = settings.policy?.access_approver_idp_id;
  if (!id) return;
  let idp: { display_name?: string };
  try {
    idp = await sysadmin.get(`/identity-providers/${id}`);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return;
    throw err;
  }
  if (!isStale(idp.display_name, Date.now(), enabledProviderStaleMs)) return;
  await sysadmin.patch('/settings', { policy: { access_approver_idp_id: null } });
  console.warn(`tour: sweeper cleared the approver identity provider setting, which named the stale run-scoped provider ${idp.display_name} (${id}); set it again if the installation had another value before`);
}

/**
 * Removes run-scoped Keycloak groups and users of crashed runs (older than
 * 24 hours; login.groups-refresh, login.first-sign-in-second-factor) with
 * the keycloak_admin credential. A failure is logged, never fatal.
 */
async function sweepKeycloak(profile: Profile): Promise<number> {
  try {
    const kc = await KeycloakAdmin.connect(profile);
    return await kc.sweep();
  } catch (err) {
    console.warn(`tour: sweeper could not clean up the identity provider's run-scoped groups and users: ${String(err)}`);
    return 0;
  }
}
