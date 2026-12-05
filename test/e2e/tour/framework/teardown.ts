// Global teardown: remove what a feature of this run could not (a feature
// that hit its timeout skips its own cleanup), then forget the run's
// sign-ins.
//
// - Enabled run-scoped identity providers of this run are offered on the
//   login pages and make the approver identity provider ambiguous: the
//   approver identity provider setting is reset to null if it names one of
//   them, then they are deleted.
// - Run-scoped groups and users of this run at the identity provider
//   (keycloak_admin) are deleted.
// - With a kit hook (kit_cmd), its run-end command removes this run's rays,
//   removes the data plane replicas the tour added and restores the replica
//   count, and starts the recording store if a feature left it stopped.
// - With a kit hook, whatever the level and UXT_SWEEP, the recording store
//   is started (recording-storage start, idempotent), so that a run that
//   stopped inside recordings.required-mode leaves it running.
//
// Each part runs on its own: a failure is logged, does not skip the other
// part and never changes the run's result. Concurrent runs
// against one installation are not supported (framework/sweep.ts).
import { request } from '@playwright/test';
import { AdminApi, ApiError } from './api';
import type { Browser } from './catalogue';
import { KeycloakAdmin } from './keycloak';
import { kitHook } from './kit';
import { loadProfile, type Profile } from './profile';
import type { RunInfo } from './run';
import { loadSecrets, type Secrets } from './secrets';
import { dropSessions, session } from './sessions';
import { ownEnabledProviders, type ProviderItem } from './sweep';

export default async function globalTeardown(): Promise<void> {
  const raw = process.env.UXT_RUN_INFO;
  if (!raw) return;
  const run = JSON.parse(raw) as RunInfo;
  try {
    if (run.level === 'full' && process.env.UXT_SWEEP !== 'off') await sweepRun(run);
  } catch (err) {
    console.warn(`tour: run-end cleanup failed: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    dropSessions(run.id);
  }
  try {
    const profile = loadProfile();
    if (profile.kit_cmd && profile.kit_cmd !== 'none') await kitHook(profile, ['recording-storage', 'start']);
  } catch (err) {
    console.warn(`tour: starting the recording store at the end of the run failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}

/** Runs each cleanup on its own, so that one failure does not skip the others. */
async function sweepRun(run: RunInfo): Promise<void> {
  const profile = loadProfile();
  const secrets = loadSecrets();
  const parts: [string, () => Promise<void>][] = [];
  if (secrets.accounts['system-admin']) parts.push(['enabled identity providers of this run', () => removeOwnProviders(run, profile, secrets)]);
  if (secrets.keycloak_admin) parts.push(['groups and users of this run at the identity provider', () => sweepOwnKeycloak(run, profile)]);
  if (profile.kit_cmd !== 'none') parts.push(['kit hook', async () => void (await kitHook(profile, ['run-end', run.id]))]);
  for (const [what, fn] of parts) {
    try {
      await fn();
    } catch (err) {
      console.warn(`tour: run-end cleanup of the ${what} failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
}

async function removeOwnProviders(run: RunInfo, profile: Profile, secrets: Secrets): Promise<void> {
  const opts = { runId: run.id, role: 'system-admin' as const, surface: 'admin' as const, browser: (run.browsers[0] ?? 'chrome') as Browser, profile, secrets };
  let ctx = await request.newContext({ storageState: (await session(opts)).state, ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
  let api = new AdminApi(ctx, `${profile.admin_url}/api/admin/v1`);
  if ((await api.raw('GET', '/me')).status() !== 200) {
    // The cached session ended during the run: sign in again.
    await ctx.dispose();
    ctx = await request.newContext({ storageState: (await session({ ...opts, renew: true })).state, ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
    api = new AdminApi(ctx, `${profile.admin_url}/api/admin/v1`);
  }
  try {
    const leftovers = ownEnabledProviders(await api.list<ProviderItem>('/identity-providers'), run.id);
    if (leftovers.length > 0) {
      type Settings = { policy?: { access_approver_idp_id?: string | null } };
      const settings = await api.get<Settings>('/settings').catch((err: unknown): Settings => {
        if (err instanceof ApiError && err.status === 501) return {};
        throw err;
      });
      const named = settings.policy?.access_approver_idp_id;
      if (named && leftovers.some((p) => p.id === named)) {
        await api.patch('/settings', { policy: { access_approver_idp_id: null } });
        console.warn(`tour: run-end cleanup reset the approver identity provider setting, which named this run's provider ${named}`);
      }
      for (const p of leftovers) {
        await api.remove(`/identity-providers/${p.id}`);
        console.warn(`tour: run-end cleanup removed this run's enabled identity provider ${p.display_name} (${p.id})`);
      }
    }
  } finally {
    await ctx.dispose();
  }
}

async function sweepOwnKeycloak(run: RunInfo, profile: Profile): Promise<void> {
  const kc = await KeycloakAdmin.connect(profile);
  const n = await kc.sweep(run.id);
  if (n > 0) console.warn(`tour: run-end cleanup removed ${n} of this run's groups and users at the identity provider`);
}
