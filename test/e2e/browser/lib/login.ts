// Completes a portal sign-in in a real browser. Without a session the
// helper starts the sign-in at the portal API (auth/start, with the
// identity provider the policy names when the fixture has it), as the Go
// harness does, instead of racing the login page's own forward to a single
// provider. Then it completes the identity provider pages:
// password, TOTP enrollment on the first login (the realm's CONFIGURE_TOTP
// required action) and the TOTP code. Fields are found by their form names
// (username, password, totp, totpSecret, otp), as in the Go harness. It
// returns once the portal API accepts the session.
//
// Not handled yet: realms whose second factor is a security key
// (webauthn-register / webauthn-authenticate pages); the k3d realm uses TOTP.
// The feature tour's sign-in (test/e2e/tour/framework/idp.ts) handles both.
import type { Page } from '@playwright/test';
import type { User } from './env';
import { secretFromSetupForm, type TotpFile } from './totp';

export async function completeIdpLogin(page: Page, user: User, totp: TotpFile, portalHost: string, idpId?: string): Promise<void> {
  let lastKind = '';
  let started = false;
  for (let step = 0; step < 10; step++) {
    await page.waitForLoadState('domcontentloaded');
    const here = new URL(page.url());
    if (here.hostname === portalHost) {
      // Being on the portal host is not yet a session: the portal's login
      // page shows before it forwards to the identity provider.
      const me = await page.request.get(`${here.origin}/api/portal/v1/me`);
      if (me.status() === 200) return;
      if (started) {
        const error = here.searchParams.get('code') ?? here.searchParams.get('login_error') ?? '';
        throw new Error(`back on the portal without a session after the identity provider: /me answered ${me.status()} at ${here.pathname}${error ? ` (${error})` : ''}`);
      }
      const q = new URLSearchParams({ return_to: `${here.origin}/` });
      if (idpId) q.set('idp', idpId);
      try {
        await page.goto(`${here.origin}/api/portal/v1/auth/start?${q.toString()}`, { waitUntil: 'domcontentloaded' });
      } catch (err) {
        // The login page's own forward to a single provider can start
        // between reading the URL and this navigation (seen in WebKit, and in
        // Firefox as NS_BINDING_ABORTED): it starts the same sign-in, so the
        // loop goes on from wherever the browser is now, and the checks above
        // still fail a sign-in that does not end in a session.
        const raced = err instanceof Error && (err.message.includes('interrupted by another navigation') || err.message.includes('NS_BINDING_ABORTED'));
        if (!raced) throw err;
      }
      started = true;
      lastKind = '';
      continue;
    }
    const field = (name: string) => page.locator(`form input[name="${name}"]`);
    const submit = page.locator('form [type="submit"]').first();
    if ((await field('username').count()) > 0 && (await field('password').count()) > 0) {
      if (lastKind === 'password') throw new Error('identity provider rejected the user name or password');
      await field('username').fill(user.username);
      await field('password').fill(user.password);
      lastKind = 'password';
    } else if ((await field('totpSecret').count()) > 0 && (await field('totp').count()) > 0) {
      const raw = await field('totpSecret').getAttribute('value');
      if (!raw) throw new Error('TOTP setup page without a secret');
      const secret = secretFromSetupForm(raw);
      totp.put(user.username, secret);
      await field('totp').fill(await totp.freshCode(user.username, secret));
      if ((await field('userLabel').count()) > 0) await field('userLabel').fill('zeroray-e2e');
      lastKind = 'totp-setup';
    } else if ((await field('otp').count()) > 0) {
      const secret = totp.secret(user.username);
      if (!secret) throw new Error(`user ${user.username} has TOTP enrolled but the TOTP file holds no secret`);
      if (lastKind === 'otp') {
        // A rejected code is usually one already used in this period.
        await page.waitForTimeout((30 - (Math.floor(Date.now() / 1000) % 30)) * 1000 + 200);
      }
      await field('otp').fill(await totp.freshCode(user.username, secret));
      lastKind = 'otp';
    } else {
      throw new Error(`unexpected identity provider page at ${new URL(page.url()).origin}`);
    }
    await Promise.all([page.waitForNavigation(), submit.click()]);
  }
  throw new Error('the sign-in did not return to the portal with a session');
}

