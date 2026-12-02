// Completes the identity provider pages in a real browser: password, TOTP
// enrollment on the first login (the realm's CONFIGURE_TOTP required action)
// and the TOTP code. Fields are found by their form names (username,
// password, totp, totpSecret, otp), as in the Go harness.
import { expect, type Page } from '@playwright/test';
import type { User } from './env';
import { secretFromSetupForm, type TotpFile } from './totp';

export async function completeIdpLogin(page: Page, user: User, totp: TotpFile, portalHost: string): Promise<void> {
  let lastKind = '';
  for (let step = 0; step < 8; step++) {
    await page.waitForLoadState('domcontentloaded');
    if (new URL(page.url()).hostname === portalHost) return;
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
  await expect(page).toHaveURL(new RegExp(`^https?://${portalHost.replace(/\./g, '\\.')}`));
}
