// Settings of the browser suite: the fixture written by e2eprepare plus the
// ZERORAY_E2E_* variables the Go harness uses. No secret is printed.
import { existsSync, readFileSync } from 'node:fs';

export interface Fixture {
  portal_url: string;
  app_url: string;
  app_name: string;
  app_id: string;
  ray_name: string;
  expect: string;
  /** Identity provider the policy names; the sign-in goes through it. Older fixtures lack it. */
  idp_id?: string;
  /** Remote-access applications for flow B; empty when the installation has no sample remote targets. */
  remote_apps?: RemoteApp[];
}

export interface RemoteApp {
  protocol: 'ssh' | 'telnet' | 'vnc' | 'rdp';
  id: string;
  name: string;
}

export interface User {
  username: string;
  password: string;
}

export interface Settings {
  fixture: Fixture;
  allowed: User;
  denied: User;
  totpFile: string;
}

/** Returns undefined when the suite is not configured, so the tests skip. */
export function loadSettings(): Settings | undefined {
  const fixturePath = process.env.ZERORAY_E2E_BROWSER_FIXTURE ?? '../../../bin/e2e/browser-fixture.json';
  const totpFile = process.env.ZERORAY_E2E_TOTP_FILE;
  const allowedPassword = process.env.ZERORAY_E2E_ALLOWED_PASSWORD;
  const deniedPassword = process.env.ZERORAY_E2E_DENIED_PASSWORD;
  if (process.env.ZERORAY_E2E_TARGET !== 'live' || !existsSync(fixturePath) || !totpFile || !allowedPassword || !deniedPassword) {
    return undefined;
  }
  return {
    fixture: JSON.parse(readFileSync(fixturePath, 'utf8')) as Fixture,
    allowed: { username: process.env.ZERORAY_E2E_ALLOWED_USER || 'bob', password: allowedPassword },
    denied: { username: process.env.ZERORAY_E2E_DENIED_USER || 'carol', password: deniedPassword },
    totpFile,
  };
}
