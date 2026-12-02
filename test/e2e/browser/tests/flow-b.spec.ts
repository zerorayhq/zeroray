// Flow B (section 4.4) in a real browser, run in every project of
// playwright.config.ts: Chrome, Firefox, Edge and WebKit (FR-ACC-01). One
// login per browser, then every sample remote-access application published by
// e2eprepare (SSH, telnet, VNC, RDP) is launched from the portal. The check is
// on the contract: the portal opens the IF-7 channel
// (/remote/v1/connect?application=<id>, subprotocol zeroray-remote.v1) and
// the data plane relays display-protocol frames from the target; a Guacamole
// "sync" instruction from the server means guacd in the ray reached the
// target and is drawing (FR-ACC-03). Credentials are stored on the
// application, so the client must not be asked for them: a Guacamole
// "required" instruction (a credential prompt) fails the check.
// For ssh and telnet the target may still show its own password prompt inside
// the terminal; a sync frame then proves that the session draws (FR-ACC-03),
// and only the absence of a Guacamole prompt speaks for FR-ACC-06.
import { expect, test, type Page, type WebSocket } from '@playwright/test';
import { loadSettings, type RemoteApp } from '../lib/env';
import { completeIdpLogin } from '../lib/login';
import { TotpFile } from '../lib/totp';

const settings = loadSettings();
const remoteApps = settings?.fixture.remote_apps ?? [];

test.describe('flow B', () => {
  test.skip(!settings, 'set ZERORAY_E2E_TARGET=live and run e2eprepare first (test/e2e/README.md)');
  test.skip(remoteApps.length === 0, 'the installation has no sample remote targets (ZERORAY_E2E_REMOTE_TARGETS)');
  // Four protocols, each up to 60 s to the first frame.
  test.setTimeout(6 * 60_000);

  test('FR-ACC-01 FR-ACC-03 FR-ACC-06 remote sessions to SSH, telnet, VNC and RDP targets open in the browser', async ({ page }) => {
    const s = settings!;
    const totp = new TotpFile(s.totpFile);
    const portalHost = new URL(s.fixture.portal_url).hostname;

    await page.goto(s.fixture.portal_url + '/');
    await completeIdpLogin(page, s.allowed, totp, portalHost, s.fixture.idp_id);

    const failures: string[] = [];
    for (const app of remoteApps) {
      await test.step(`${app.protocol}: ${app.name}`, async () => {
        const err = await openRemote(page, s.fixture.portal_url, app);
        if (err) failures.push(`${app.protocol}: ${err}`);
      });
    }
    expect(failures, 'remote sessions that did not draw').toEqual([]);
  });

  test('FR-ACC-01 FR-POL-01 a user outside the group cannot launch a remote application', async ({ page }) => {
    const s = settings!;
    const totp = new TotpFile(s.totpFile);
    const portalHost = new URL(s.fixture.portal_url).hostname;

    await page.goto(s.fixture.portal_url + '/');
    await completeIdpLogin(page, s.denied, totp, portalHost, s.fixture.idp_id);
    const me = await page.request.get(s.fixture.portal_url + '/api/portal/v1/me');
    expect(me.status()).toBe(200);
    const { csrf_token } = (await me.json()) as { csrf_token: string };
    expect(csrf_token, 'CSRF token from /me').toBeTruthy();
    const app = remoteApps[0];
    const res = await page.request.post(`${s.fixture.portal_url}/api/portal/v1/applications/${app.id}:launch`, {
      headers: { 'X-Zeroray-CSRF': csrf_token },
      data: {},
    });
    // A denied decision, not a CSRF or authentication failure (IF-6
    // LaunchDenied problem details).
    expect(res.status()).toBe(403);
    const problem = (await res.json()) as { code?: string; reason?: string };
    expect(problem.code).toBe('access_denied');
    expect(problem.reason).toBe('policy_denied');
  });
});

/**
 * Launches app from the portal and waits until the IF-7 channel delivers a
 * Guacamole sync instruction. Returns an error text, or undefined on success.
 * The configuration reaches the data plane and the ray asynchronously,
 * so a launch that fails early is retried until 60 s have passed.
 */
async function openRemote(page: Page, portalURL: string, app: RemoteApp): Promise<string | undefined> {
  const deadline = Date.now() + 60_000;
  let last = 'no attempt';
  while (Date.now() < deadline) {
    const wsPromise = page.waitForEvent('websocket', {
      predicate: (ws) => ws.url().includes('/remote/v1/connect') && ws.url().includes(app.id),
      timeout: 20_000,
    });
    await page.goto(`${portalURL}/launch/${encodeURIComponent(app.id)}`, { timeout: 30_000 });
    let ws: WebSocket;
    try {
      ws = await wsPromise;
    } catch {
      last = `the portal opened no IF-7 channel (page ${new URL(page.url()).pathname})`;
      await page.waitForTimeout(2_000);
      continue;
    }
    const portalHost = new URL(portalURL).hostname;
    if (new URL(ws.url()).hostname !== portalHost) {
      return `IF-7 channel on ${new URL(ws.url()).hostname}, want the portal host ${portalHost}`;
    }
    last = await waitForSync(ws, Math.min(30_000, deadline - Date.now()));
    if (last === '') {
      await page.goto(portalURL + '/', { timeout: 30_000 }); // end the session before the next protocol
      return undefined;
    }
    if (last.startsWith('credential prompt')) return last;
    await page.waitForTimeout(2_000);
  }
  return last;
}

/**
 * Resolves '' once a server frame holds a sync instruction, else an error
 * text. The error text says how far the channel got (the last
 * zeroray-status, target errors and the opcodes the server sent), so a
 * failure in CI shows where the session stopped (issue #107). It holds no
 * instruction arguments other than status names and codes.
 */
function waitForSync(ws: WebSocket, timeout: number): Promise<string> {
  return new Promise((resolve) => {
    let status = 'none';
    const errors: string[] = [];
    const opcodes = new Set<string>();
    const seen = () =>
      ` (last zeroray-status ${status}; target errors [${errors.join(', ')}]; server opcodes [${[...opcodes].join(' ')}])`;
    const timer = setTimeout(() => resolve(`no sync instruction within ${timeout} ms${seen()}`), timeout);
    ws.on('framereceived', ({ payload }) => {
      const text = typeof payload === 'string' ? payload : payload.toString('utf8');
      for (const m of text.matchAll(/(?:^|;)\d+\.([a-z-]*)[,;]/g)) opcodes.add(m[1] || '(internal)');
      for (const m of text.matchAll(/14\.zeroray-status,\d+\.([a-z-]+);/g)) status = m[1];
      // error,<name>,<code>: the ray replaces guacd's text by the status name.
      for (const m of text.matchAll(/5\.error,\d+\.([A-Za-z ]{0,40}),\d+\.(\d{1,5});/g)) errors.push(`${m[2]} ${m[1]}`);
      if (text.includes('8.required,')) {
        clearTimeout(timer);
        resolve('credential prompt (Guacamole required instruction) although credentials are stored');
        return;
      }
      if (text.includes('4.sync,')) {
        clearTimeout(timer);
        resolve('');
      }
    });
    ws.on('close', () => {
      clearTimeout(timer);
      resolve(`the IF-7 channel closed before the first sync instruction${seen()}`);
    });
  });
}
