// The tour framework: feature(id, body) turns a catalogue entry into
// Playwright tests (ADR-0061).
//
// From the entry it builds the test title ("<id> <requirement IDs> <title>",
// so tracereport works unchanged), skips with a reason the report shows
// (missing capability, missing account, level, browser, planned,
// quarantined), names each step with the catalogue's own words, takes a
// screenshot after each step, registers run-scoped objects for cleanup and
// fails when the spec ran a different set of steps than the catalogue lists.
import { test, expect, type Browser as PwBrowser, type BrowserContext, type Page, type TestInfo } from '@playwright/test';
import { AdminApi, ApiError, PortalApi } from './api';
import { adminRoles, dataCases, featureById, type Browser, type Feature, type Role } from './catalogue';
import { signIn, type StorageState, type Surface } from './idp';
import { loadProfile, type ExistingApp, type Profile } from './profile';
import { runInfo, scopedName, type RunInfo } from './run';
import { accountFor, addMask, loadSecrets, mask, type Account, type Secrets } from './secrets';
import { NoAccount, session as storedSession } from './sessions';
import { AdminUi, PortalUi } from './ui';

export { expect };
export type { Feature, Role, Profile, ExistingApp };

export interface AdminActor {
  role: Role;
  username: string;
  context: BrowserContext;
  page: Page;
  ui: AdminUi;
  api: AdminApi;
}

export interface UserActor {
  role: Role;
  username: string;
  context: BrowserContext;
  page: Page;
  ui: PortalUi;
  api: PortalApi;
  /** Second factor used at sign-in ('cached' when the session came from an earlier feature). */
  factor: string;
}

export interface TourContext {
  entry: Feature;
  profile: Profile;
  run: RunInfo;
  browser: Browser;
  /** Start of this test; audit queries look from here. */
  since: Date;
  /** Matrix value of this row (feature with matrix:), e.g. { key: 'protocol', value: 'ssh' }. */
  variant?: { key: string; value: string };
  /** Data case of this row (feature with data:). */
  case?: Record<string, unknown> & { id: string };
  /** A signed-in admin (System Administrator, Policy Administrator, Auditor) in the admin UI. */
  admin(role: Role, opts?: { fresh?: boolean }): Promise<AdminActor>;
  /** A signed-in end user in the portal. fresh: a new session that is not shared with later features. */
  user(role: Role, opts?: { fresh?: boolean }): Promise<UserActor>;
  /**
   * A new portal session of an account the feature created itself (never
   * one of the secrets file), signed in through the identity provider like
   * any other. badSetupCodeFirst: on the one-time code setup page, first
   * send a wrong code and require the identity provider to keep the page.
   */
  userAccount(account: Account, opts?: { badSetupCodeFirst?: boolean }): Promise<UserActor & { rejectedBadCode: boolean }>;
  /** A browser page without any session (a visitor). */
  anonymous(): Promise<Page>;
  /** Runs catalogue step n (1-based) or the expectations ('expect'), named with the catalogue's text. */
  step<T>(n: number | 'expect', fn: () => Promise<T>): Promise<T>;
  /** A run-scoped name uxt-<run id>-<suffix>. */
  name(suffix: string): string;
  /** Registers an undo action; all run at the end of the test, newest first, even when it fails. */
  cleanup(label: string, fn: () => Promise<void>): void;
  /** Existing applications of the profile with one of the protocols. */
  apps(...protocols: ExistingApp['protocol'][]): ExistingApp[];
  /** Ends the test as "not run" with a reason (a missing precondition found at run time). */
  notRun(reason: string): never;
  info: TestInfo;
}

type Body = (ctx: TourContext) => Promise<void>;

function projectBrowser(info: TestInfo): Browser {
  const name = info.project.name;
  if (name === 'chrome' || name === 'firefox' || name === 'edge' || name === 'webkit') return name;
  throw new Error(`unknown browser project ${name}`);
}

/** Why the feature cannot run here, or undefined. */
function skipReason(entry: Feature, run: RunInfo, browser: Browser, secrets: Secrets, variant?: { key: string; value: string }): string | undefined {
  if (entry.status === 'planned') return 'not-implemented: status planned';
  if (entry.status === 'quarantined' && process.env.UXT_INCLUDE_QUARANTINED !== '1') {
    return `quarantined: until ${entry.until} (issue #${entry.issue})`;
  }
  if (entry.browsers && !entry.browsers.includes(browser)) return `not-applicable: not run in ${browser}`;
  if (entry.level === 'full' && run.level !== 'full') return 'not-run: level full (the run is smoke)';
  const missing = entry.needs.filter((c) => !run.capabilities.includes(c));
  if (missing.length > 0) return `not-run: missing ${missing.join(', ')}`;
  // A role matrix row needs only its own role's account.
  const roles = variant?.key === 'role' ? [variant.value as Role] : entry.roles;
  const noAccount = roles.filter((r) => !accountFor(secrets, r, browser));
  if (noAccount.length > 0) return `not-run: no account for ${noAccount.join(', ')} in ${browser}`;
  return undefined;
}

function variants(entry: Feature): { suffix: string; variant?: TourContext['variant']; case?: TourContext['case'] }[] {
  if (entry.matrix) {
    const [key, values] = Object.entries(entry.matrix)[0]!;
    return values.map((value) => ({ suffix: `[${key}=${value}]`, variant: { key, value } }));
  }
  if (entry.data) {
    return dataCases<Record<string, unknown> & { id: string }>(entry.data).map((c) => ({ suffix: `[${c.id}]`, case: c }));
  }
  return [{ suffix: '' }];
}

/** Declares the Playwright test(s) of catalogue feature id. */
export function feature(id: string, body: Body): void {
  const entry = featureById(id);
  for (const v of variants(entry)) {
    const title = [`${entry.id}${v.suffix}`, ...entry.requirements, entry.title].join(' ');
    test(title, async ({ browser: pw }, info) => {
      info.annotations.push({ type: 'tour-feature', description: entry.id });
      if (v.variant) info.annotations.push({ type: 'tour-variant', description: `${v.variant.key}=${v.variant.value}` });
      if (v.case) info.annotations.push({ type: 'tour-variant', description: v.case.id });
      const run = runInfo();
      const secrets = loadSecrets();
      const browser = projectBrowser(info);
      const reason = skipReason(entry, run, browser, secrets, v.variant);
      if (reason) {
        info.annotations.push({ type: 'tour-outcome', description: reason });
        test.skip(true, reason);
        return;
      }
      await runFeature(entry, body, pw, info, run, secrets, browser, v);
    });
  }
}

class NotRun extends Error {}

async function runFeature(
  entry: Feature,
  body: Body,
  pw: PwBrowser,
  info: TestInfo,
  run: RunInfo,
  secrets: Secrets,
  browser: Browser,
  v: { variant?: TourContext['variant']; case?: TourContext['case'] },
): Promise<void> {
  const profile = loadProfile();
  const contexts: { role: string; page: Page }[] = [];
  const undo: { label: string; fn: () => Promise<void> }[] = [];
  const executed: (number | 'expect')[] = [];
  const idpHost = new URL(profile.idp_issuer).hostname;

  const newContext = async (state: StorageState) =>
    pw.newContext({ storageState: state, ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });

  const session = async (role: Role, surface: Surface, fresh: boolean, renew: boolean): Promise<{ account: Account; state: StorageState; factor: string }> => {
    try {
      return await storedSession({ runId: run.id, role, surface, browser, profile, secrets, fresh, renew });
    } catch (err) {
      if (err instanceof NoAccount) throw new NotRun(err.message);
      throw err;
    }
  };

  const ctx: TourContext = {
    entry,
    profile,
    run,
    browser,
    since: new Date(),
    variant: v.variant,
    case: v.case,
    info,
    async admin(role, opts = {}) {
      if (!adminRoles.includes(role)) throw new Error(`${role} is not an admin role`);
      for (let attempt = 0; ; attempt++) {
        const s = await session(role, 'admin', opts.fresh === true, attempt > 0);
        const context = await newContext(s.state);
        const page = await context.newPage();
        const api = new AdminApi(context.request, `${profile.admin_url}/api/admin/v1`);
        if ((await api.raw('GET', '/me')).status() !== 200 && attempt === 0) {
          await context.close();
          continue; // the cached session ended; sign in again
        }
        contexts.push({ role, page });
        return { role, username: s.account.username, context, page, ui: new AdminUi(page, profile.admin_url), api };
      }
    },
    async user(role, opts = {}) {
      for (let attempt = 0; ; attempt++) {
        const s = await session(role, 'portal', opts.fresh === true, attempt > 0);
        const context = await newContext(s.state);
        const page = await context.newPage();
        const api = new PortalApi(context.request, `${profile.portal_url}/api/portal/v1`);
        if ((await api.raw('GET', '/me')).status() !== 200 && attempt === 0) {
          await context.close();
          continue;
        }
        contexts.push({ role, page });
        return { role, username: s.account.username, context, page, ui: new PortalUi(page, profile.portal_url), api, factor: s.factor };
      }
    },
    async userAccount(account, opts = {}) {
      addMask(account.password);
      const s = await signIn({ browser, profile, account, surface: 'portal', badSetupCodeFirst: opts.badSetupCodeFirst === true });
      const context = await newContext(s.state);
      const page = await context.newPage();
      const api = new PortalApi(context.request, `${profile.portal_url}/api/portal/v1`);
      contexts.push({ role: account.username, page });
      return {
        role: 'user-allowed',
        username: account.username,
        context,
        page,
        ui: new PortalUi(page, profile.portal_url),
        api,
        factor: s.factor,
        rejectedBadCode: s.rejectedBadCode === true,
      };
    },
    async anonymous() {
      const context = await pw.newContext({ ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
      const page = await context.newPage();
      contexts.push({ role: 'visitor', page });
      return page;
    },
    async step(n, fn) {
      const text = n === 'expect' ? `Expect: ${entry.expect.join(' ')}` : `Step ${n}: ${entry.steps[n - 1] ?? '(not in the catalogue)'}`;
      if (n !== 'expect' && (n < 1 || n > entry.steps.length)) {
        throw new Error(`${entry.id}: the spec runs step ${n}, but the catalogue lists ${entry.steps.length} steps`);
      }
      executed.push(n);
      try {
        return await test.step(text, fn);
      } finally {
        await evidence(contexts, idpHost, info, n === 'expect' ? 'expect' : `step-${n}`);
      }
    },
    name: (suffix) => scopedName(run.id, suffix),
    cleanup(label, fn) {
      undo.push({ label, fn });
    },
    apps: (...protocols) => profile.existing_apps.filter((a) => protocols.includes(a.protocol)),
    notRun(reason) {
      throw new NotRun(reason);
    },
  };

  let failure: unknown;
  try {
    await body(ctx);
    const want = [...entry.steps.map((_, i) => i + 1), 'expect'];
    if (JSON.stringify(executed) !== JSON.stringify(want)) {
      throw new Error(`${entry.id}: the spec ran steps [${executed.join(', ')}], the catalogue lists [${want.join(', ')}] in this order`);
    }
  } catch (err) {
    failure = err;
  }
  const cleanupErrors: string[] = [];
  for (const u of undo.reverse()) {
    try {
      await u.fn();
    } catch (err) {
      cleanupErrors.push(`${u.label}: ${String(err)}`);
    }
  }
  for (const c of contexts) await c.page.context().close().catch(() => undefined);
  if (failure instanceof ApiError && failure.status === 501) {
    // The control plane answers 501 for an area whose handlers are not
    // wired. For an active feature that is a defect (or a missing
    // capability in the profile), never "not implemented".
    failure.message = `${failure.message} (HTTP 501: the installation does not offer this API area; if that is expected here, the feature needs a capability the profile does not declare)`;
  }
  if (failure instanceof NotRun) {
    if (cleanupErrors.length > 0) info.annotations.push({ type: 'tour-cleanup', description: mask(cleanupErrors.join('; '), secrets) });
    info.annotations.push({ type: 'tour-outcome', description: `not-run: ${failure.message}` });
    test.skip(true, `not-run: ${failure.message}`);
    return;
  }
  if (failure) {
    if (cleanupErrors.length > 0) info.annotations.push({ type: 'tour-cleanup', description: mask(cleanupErrors.join('; '), secrets) });
    if (failure instanceof Error) failure.message = mask(failure.message, secrets);
    throw failure;
  }
  if (cleanupErrors.length > 0) throw new Error(`cleanup failed (run-scoped data left behind; the sweeper removes it after 24 hours): ${mask(cleanupErrors.join('; '), secrets)}`);
}

/** A screenshot of every open page after a step; never of an identity provider page. */
async function evidence(contexts: { role: string; page: Page }[], idpHost: string, info: TestInfo, label: string): Promise<void> {
  for (const c of contexts) {
    if (c.page.isClosed()) continue;
    let host = '';
    try {
      host = new URL(c.page.url()).hostname;
    } catch {
      continue;
    }
    if (!host || host === idpHost) continue;
    try {
      const body = await c.page.screenshot({
        timeout: 10_000,
        mask: [c.page.locator('input[type="password"], [data-testid="issued-token"]')],
      });
      await info.attach(`${label}-${c.role}`, { body, contentType: 'image/png' });
    } catch {
      // A page in the middle of a navigation has nothing to show.
    }
  }
}
