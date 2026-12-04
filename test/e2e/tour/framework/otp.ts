// One-time codes that the identity provider has not seen yet. Keycloak
// refuses a TOTP code that the account used before (the realm's default
// "code reusable: off"), and every sign-in of the tour runs in a process of
// its own (signin-child.ts), so the last period used per account is kept in
// the state directory: a second sign-in of the same account within one
// 30-second period waits for the next one instead of failing.
//
// The file is read and written without a lock: this relies on
// playwright.config.ts running the tour with workers: 1, so at most one
// sign-in child process uses it at a time. More workers would need a lock
// (two sign-ins of one account could pick the same period). Unit tests:
// unit/otp.test.ts.
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { totp } from '../../browser/lib/totp';
import { stateDir } from './paths';

const periodMs = 30_000;

function file(): string {
  return join(stateDir, 'totp-used.json');
}

function readUsed(): Record<string, number> {
  try {
    if (existsSync(file())) return JSON.parse(readFileSync(file(), 'utf8')) as Record<string, number>;
  } catch {
    // A damaged file only costs a wait; start afresh.
  }
  return {};
}

/** A code of a TOTP period the account has not used in this state directory; records the period. */
export async function unusedCode(username: string, secret: string, now: () => number = Date.now): Promise<string> {
  const used = readUsed();
  let period = Math.floor(now() / periodMs);
  if (used[username] !== undefined && period <= used[username]!) {
    const next = (used[username]! + 1) * periodMs;
    await new Promise((r) => setTimeout(r, Math.max(0, next - now()) + 200));
    period = Math.floor(now() / periodMs);
  }
  used[username] = period;
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  writeFileSync(file(), JSON.stringify(used), { mode: 0o600 });
  chmodSync(file(), 0o600);
  return totp(secret, period * periodMs);
}

/**
 * A six-digit code that is valid in no period near now (the period before,
 * the current one and the next: the realm's look-ahead window is one
 * period), for the sign-in option badSetupCodeFirst (framework/idp.ts).
 */
export function wrongCode(secret: string, now = Date.now()): string {
  const near = [-1, 0, 1].map((d) => totp(secret, now + d * periodMs));
  for (let n = 0; ; n++) {
    const c = String((n * 7919) % 1_000_000).padStart(6, '0');
    if (!near.includes(c)) return c;
  }
}
