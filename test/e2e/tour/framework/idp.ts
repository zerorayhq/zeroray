// Interactive sign-in through the identity provider, in a browser of its own
// that is neither traced nor recorded: the pages carry passwords, one-time
// codes and enrollment secrets. The result is a storage state (cookies) the
// traced test contexts start from, so no evidence ever shows an identity
// provider page.
//
// Pages are recognised by form field names and element IDs of Keycloak's
// login theme, as in the Go harness and test/e2e/browser/lib/login.ts:
// username and password, the security key prompt (authenticateWebAuthnButton)
// and registration (registerWebAuthn), the one-time code (otp) and its
// enrollment (totpSecret, totp).
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium, firefox, webkit, type Browser as PwBrowser, type BrowserContext, type Page } from '@playwright/test';
import { TotpFile, secretFromSetupForm } from '../../browser/lib/totp';
import type { Browser } from './catalogue';
import { unusedCode, wrongCode } from './otp';
import { keepPlainHttpIdpReachable } from './hsts';
import { stateDir } from './paths';
import type { Profile } from './profile';
import { hasVirtualAuthenticator, type Account } from './secrets';
import { VirtualKey, storedCredential } from './webauthn';

const here = dirname(fileURLToPath(import.meta.url));

export type StorageState = Awaited<ReturnType<BrowserContext['storageState']>>;

export interface SignInResult {
  state: StorageState;
  /** Second factor the identity provider asked for. */
  factor: 'webauthn' | 'otp' | 'none';
  /** Pages walked, for error messages (origins and kinds only, never values). */
  trail: string[];
  /** With badSetupCodeFirst: the identity provider refused the wrong code and kept the setup page. */
  rejectedBadCode?: boolean;
}

export type Surface = 'portal' | 'admin';

/** Launch options for an engine as a browser project of playwright.config.ts would get them. */
export function launcher(browser: Browser, profile: Profile): () => Promise<PwBrowser> {
  const args: string[] = [];
  if ((browser === 'chrome' || browser === 'edge') && profile.resolve.length > 0) {
    args.push(`--host-resolver-rules=${profile.resolve.map((r) => `MAP ${r.replace('=', ' ')}`).join(', ')}`);
  }
  switch (browser) {
    case 'chrome':
      return () => chromium.launch({ args });
    case 'edge':
      return () => chromium.launch({ channel: 'msedge', args });
    case 'firefox':
      return () => firefox.launch();
    case 'webkit':
      return () => webkit.launch();
  }
}

let totpFile: TotpFile | undefined;
function totp(): TotpFile {
  if (!totpFile) {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    totpFile = new TotpFile(join(stateDir, 'totp.env'));
  }
  return totpFile;
}

export interface SignInOptions {
  browser: Browser;
  profile: Profile;
  account: Account;
  surface: Surface;
  /** Stop after the password page and report which second factor the IdP asked for (no session). */
  passwordOnly?: boolean;
  /**
   * On the one-time code setup page, first send a wrong code; the sign-in
   * fails unless the identity provider shows the setup page again.
   */
  badSetupCodeFirst?: boolean;
  /**
   * Sign in to the admin UI with the break-glass account (section 5.2,
   * FR-ADM-02) on the admin login page's emergency form instead of the
   * identity provider: account holds its user name, password and TOTP seed.
   */
  breakGlass?: boolean;
}

/**
 * Signs account in to the portal or the admin UI and returns the session
 * cookies. The sign-in runs in a child process (signin-child.ts): inside a
 * Playwright test worker every API call is recorded as a step of the test's
 * trace with its arguments, so a password typed in the worker would end up in
 * the trace even from an untraced browser.
 */
export async function signIn(opts: SignInOptions): Promise<SignInResult> {
  const dir = mkdtempSync(join(tmpdir(), 'uxt-signin-'));
  const out = join(dir, 'result.json');
  try {
    const child = spawn(
      process.execPath,
      [...(process.allowedNodeEnvironmentFlags.has('--experimental-transform-types') ? ['--experimental-transform-types'] : []), '--no-warnings', '--import', pathToFileURL(join(here, 'ts-loader.mjs')).href, join(here, 'signin-child.ts'), out],
      { stdio: ['pipe', 'ignore', 'pipe'], env: process.env },
    );
    let stderr = '';
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
    child.stdin.end(JSON.stringify(opts));
    const code = await new Promise<number | null>((done) => child.on('close', done));
    const reply = existsSync(out) ? (JSON.parse(readFileSync(out, 'utf8')) as { result?: SignInResult; error?: string }) : {};
    if (reply.result) return reply.result;
    // Lines the framework wrote to stderr (prefixed "tour:") explain a failure the browser only shows as its consequence.
    const notes = stderr.split('\n').filter((l) => l.startsWith('tour: ')).slice(-3).join(' / ');
    if (reply.error) throw new Error(notes ? `${reply.error} (${notes})` : reply.error);
    throw new Error(`sign-in process ended with ${code}: ${stderr.trim().split('\n').slice(-15).join(' / ')}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The sign-in itself; called in the child process only. */
export async function signInHere(opts: SignInOptions): Promise<SignInResult> {
  const { browser, profile, account, surface } = opts;
  if (opts.breakGlass) return breakGlassSignIn(browser, profile, account);
  const b = await launcher(browser, profile)();
  try {
    const context = await b.newContext({ ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
    await keepPlainHttpIdpReachable(context, profile, browser);
    const page = await context.newPage();
    // Keycloak asks for a label of a newly registered key in a prompt.
    page.on('dialog', (d) => void d.accept('zeroray-tour'));
    const known = hasVirtualAuthenticator(browser) ? storedCredential(account.username, account.webauthn) : undefined;
    const key = hasVirtualAuthenticator(browser) ? await VirtualKey.attach(page, known) : undefined;
    // The secrets file wins over a seed an earlier run enrolled (a reinstall
    // gives the account a new one).
    if (account.totp_seed && totp().secret(account.username) !== account.totp_seed) totp().put(account.username, account.totp_seed);

    const base = surface === 'portal' ? profile.portal_url : profile.admin_url;
    const home = new URL(base).hostname;
    const trail: string[] = [];
    let factor: SignInResult['factor'] = 'none';
    let rejectedBadCode = false;
    await page.goto(base + '/');
    let last = '';
    for (let i = 0; i < 12; i++) {
      await page.waitForLoadState('domcontentloaded');
      const url = new URL(page.url());
      if (url.hostname === home) {
        if (await signedIn(page, surface, base)) break;
        const picked = await pickProvider(page, surface, profile);
        trail.push(`${surface}:${picked}`);
        if (picked === 'none') throw new Error(`the ${surface} shows neither a session nor a way to sign in (${url.pathname})`);
        continue;
      }
      const kind = await idpPageKind(page);
      trail.push(`idp:${kind}`);
      if (kind === last && kind !== 'webauthn') throw new Error(`the identity provider showed the ${kind} page twice: ${await idpError(page)}`);
      last = kind;
      const field = (name: string) => page.locator(`form input[name="${name}"]`);
      const submit = page.locator('form [type="submit"]').first();
      switch (kind) {
        case 'password':
          if ((await field('username').count()) > 0 && (await field('username').isEditable())) await field('username').fill(account.username);
          await field('password').fill(account.password);
          await Promise.all([page.waitForNavigation(), submit.click()]);
          if (opts.passwordOnly) {
            const next = new URL(page.url()).hostname === home ? 'portal' : await idpPageKind(page);
            return { state: { cookies: [], origins: [] }, factor: next === 'webauthn' || next === 'webauthn-register' ? 'webauthn' : next.startsWith('otp') ? 'otp' : 'none', trail: [...trail, `idp:${next}`] };
          }
          break;
        case 'username':
          await field('username').fill(account.username);
          await Promise.all([page.waitForNavigation(), submit.click()]);
          break;
        case 'webauthn':
        case 'webauthn-register': {
          if (!key) throw new Error(`the identity provider asks for a security key, but ${browser} has no virtual authenticator: give this role a TOTP account "<role>@${browser}"`);
          factor = 'webauthn';
          const button = page.locator(kind === 'webauthn' ? '#authenticateWebAuthnButton' : '#registerWebAuthn');
          await Promise.all([page.waitForNavigation({ timeout: 30_000 }), button.click()]);
          break;
        }
        case 'otp': {
          factor = 'otp';
          const secret = totp().secret(account.username);
          if (!secret) throw new Error('the identity provider asks for a one-time code, but the account has no totp_seed');
          await field('otp').fill(await unusedCode(account.username, secret));
          await Promise.all([page.waitForNavigation(), submit.click()]);
          break;
        }
        case 'otp-setup': {
          factor = 'otp';
          const raw = await field('totpSecret').getAttribute('value');
          if (!raw) throw new Error('one-time code enrollment page without a secret');
          const secret = secretFromSetupForm(raw);
          totp().put(account.username, secret);
          if (opts.badSetupCodeFirst && !rejectedBadCode) {
            await field('totp').fill(wrongCode(secret));
            if ((await field('userLabel').count()) > 0) await field('userLabel').fill('zeroray-tour');
            await Promise.all([page.waitForNavigation(), submit.click()]);
            const after = new URL(page.url()).hostname === home ? 'session' : await idpPageKind(page);
            trail.push(`idp:${after} after a wrong code`);
            if (after !== 'otp-setup') throw new Error(`after a wrong one-time code on the setup page the identity provider showed ${after} instead of the setup page again`);
            rejectedBadCode = true;
            last = '';
            break;
          }
          await field('totp').fill(await unusedCode(account.username, secret));
          if ((await field('userLabel').count()) > 0) await field('userLabel').fill('zeroray-tour');
          await Promise.all([page.waitForNavigation(), submit.click()]);
          break;
        }
        case 'select-factor': {
          // "Try another way" list: prefer the factor this browser can do.
          const want = key ? /security key|passkey|webauthn/i : /authenticator|one-time|otp/i;
          const option = page.locator('form a, form button, form [role="button"]').filter({ hasText: want }).first();
          await Promise.all([page.waitForNavigation(), option.click()]);
          break;
        }
        case 'required-action':
          throw new Error('the identity provider requires an action on this account (for example a new password); finish it once by hand');
        default:
          throw new Error(`unexpected identity provider page at ${url.origin}: ${await idpError(page)}`);
      }
    }
    if (!(await signedIn(page, surface, base))) throw new Error(`sign-in to the ${surface} did not finish; pages: ${trail.join(' > ')}`);
    if (key) await key.persistIfNew(account.username, known);
    // A sign-in that registered the key (Keycloak's webauthn-register
    // required action) counts as a security key sign-in: the realm's setup
    // subflow records amr "hwk" for it (issue #169), so the session is used
    // as it is, and a scenario that checks the amr also checks the fix.
    return { state: await context.storageState(), factor, trail, rejectedBadCode };
  } finally {
    await b.close();
  }
}

/**
 * The break-glass sign-in on the admin login page (web/admin Login.tsx):
 * the emergency form appears only while the setting break_glass.enabled is
 * on. The fields are found by their autocomplete names. The TOTP period is
 * taken from unusedCode, because the control plane refuses a period the
 * account used before (last_totp_step).
 */
async function breakGlassSignIn(browser: Browser, profile: Profile, account: Account): Promise<SignInResult> {
  if (!account.totp_seed) throw new Error('the break-glass account has no totp_seed');
  const b = await launcher(browser, profile)();
  try {
    const context = await b.newContext({ ignoreHTTPSErrors: profile.tls_insecure || Boolean(profile.ca_file) });
    await keepPlainHttpIdpReachable(context, profile, browser);
    const page = await context.newPage();
    await page.goto(profile.admin_url + '/');
    const form = page.getByTestId('break-glass-form');
    const summary = page.locator('details.break-glass > summary');
    try {
      await summary.waitFor({ timeout: 30_000 });
    } catch {
      throw new Error('the admin login page offers no emergency login (is the setting break_glass.enabled on and the account configured?)');
    }
    await summary.click();
    await form.locator('input[autocomplete="username"]').fill(account.username);
    await form.locator('input[autocomplete="current-password"]').fill(account.password);
    await form.locator('input[autocomplete="one-time-code"]').fill(await unusedCode(`break-glass:${account.username}`, account.totp_seed));
    await form.locator('[type="submit"]').click();
    for (let i = 0; i < 30; i++) {
      if (await signedIn(page, 'admin', profile.admin_url)) return { state: await context.storageState(), factor: 'otp', trail: ['admin:break-glass'] };
      await page.waitForTimeout(1_000);
    }
    const alert = page.locator('[data-testid="break-glass-form"] [role="alert"], [data-testid="break-glass-form"] .ok-alert').first();
    const shown = (await alert.count()) > 0 ? ((await alert.textContent()) ?? '').trim().slice(0, 200) : 'no error shown';
    throw new Error(`the break-glass sign-in did not create an admin session: ${shown}`);
  } finally {
    await b.close();
  }
}

async function signedIn(page: Page, surface: Surface, base: string): Promise<boolean> {
  const path = surface === 'portal' ? '/api/portal/v1/me' : '/api/admin/v1/me';
  const res = await page.request.get(base + path, { failOnStatusCode: false });
  return res.status() === 200;
}

/** Starts the sign-in on the portal or admin UI page; returns what it clicked. */
async function pickProvider(page: Page, surface: Surface, profile: Profile): Promise<string> {
  const testId = surface === 'portal' ? 'provider' : 'login-provider';
  const list = page.getByTestId(testId);
  // With a single provider the page forwards to it by itself (portal Login.tsx).
  const home = new URL(page.url()).hostname;
  const found = await Promise.race([
    list.first().waitFor({ timeout: 15_000 }).then(() => 'list' as const),
    page.waitForURL((u) => u.hostname !== home, { timeout: 15_000, waitUntil: 'commit' }).then(() => 'redirect' as const),
  ]).catch(() => 'none' as const);
  if (found === 'redirect') return 'auto-redirect';
  if (found === 'none') return 'none';
  const named = profile.idp_name ? list.filter({ hasText: profile.idp_name }) : list;
  const target = (await named.count()) > 0 ? named.first() : list.first();
  // With a single provider the portal renders its button once and then
  // forwards by itself (an effect after the first paint), so the button can
  // disappear under the click: the page leaving for the identity provider
  // counts as success whether the click or the page started it. Seen in
  // Firefox, where the click otherwise waited for a button that was gone.
  const left = page
    .waitForURL((u) => u.hostname !== home, { timeout: 45_000, waitUntil: 'commit' })
    .then(() => true, () => false);
  const click = target.click().then(() => undefined, (err: unknown) => err ?? new Error('click failed'));
  const first = await Promise.race([left.then((l) => (l ? 'left' : 'stayed')), click.then((err) => (err ? 'click-failed' : 'clicked'))]);
  if (first === 'left') return 'provider';
  const clickError = await click;
  if (await left) return clickError ? 'auto-redirect' : 'provider';
  if (clickError) throw clickError;
  // The click navigated within the product (for example to an error page);
  // the caller looks at the page again.
  return 'provider';
}

async function idpPageKind(page: Page): Promise<string> {
  const has = async (sel: string) => (await page.locator(sel).count()) > 0;
  if (await has('#authenticateWebAuthnButton')) return 'webauthn';
  if (await has('#registerWebAuthn')) return 'webauthn-register';
  if ((await has('form input[name="totpSecret"]')) && (await has('form input[name="totp"]'))) return 'otp-setup';
  if (await has('form input[name="otp"]')) return 'otp';
  if (await has('form input[name="password-new"]')) return 'required-action';
  if (await has('form input[name="password"]')) return 'password';
  if (await has('form input[name="username"]')) return 'username';
  if (await has('#kc-select-credential-form, [data-testid="try-another-way"], #try-another-way')) return 'select-factor';
  return 'unknown';
}

/** The identity provider's own error text, if it shows one (never a field value). */
async function idpError(page: Page): Promise<string> {
  const el = page.locator('#input-error, .kc-feedback-text, .alert-error, .pf-m-danger').first();
  if ((await el.count()) === 0) return 'no error shown';
  return ((await el.textContent()) ?? '').trim().slice(0, 200);
}
