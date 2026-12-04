// Opens a remote application from the portal and waits for the first
// Guacamole sync instruction on the IF-7 channel, as flow B does
// (test/e2e/browser/tests/flow-b.spec.ts). A Guacamole "required" instruction
// is a credential prompt.
import { expect, type Page, type WebSocket } from '@playwright/test';

export interface Launched {
  error: string;
  /** Whether the portal showed a recording notice that was accepted. */
  noticeShown: boolean;
}

export async function openRemote(page: Page, portalURL: string, appId: string, timeoutMs = 60_000): Promise<Launched> {
  const deadline = Date.now() + timeoutMs;
  let last = 'no attempt';
  let noticeShown = false;
  const attempts: string[] = [];
  while (Date.now() < deadline) {
    // Listen to the channel from the moment it opens: guacd's first sync can
    // come within milliseconds, while the recording notice is still being
    // looked for, and a static screen (RDP with an idle xterm) sends no
    // other sync after it.
    const budget = Math.max(5_000, Math.min(30_000, deadline - Date.now()));
    const syncPromise = page
      .waitForEvent('websocket', {
        predicate: (ws) => ws.url().includes('/remote/v1/connect') && ws.url().includes(appId),
        timeout: 30_000,
      })
      .then(
        (ws) => waitForSync(ws, budget),
        () => `the portal opened no IF-7 channel (page ${new URL(page.url()).pathname})`,
      );
    await page.goto(`${portalURL}/launch/${encodeURIComponent(appId)}`, { waitUntil: 'commit', timeout: 30_000 });
    noticeShown = (await acceptNotices(page)) || noticeShown;
    last = await syncPromise;
    if (last === '' || last.startsWith('credential prompt')) return { error: last, noticeShown };
    attempts.push(last);
    await page.waitForTimeout(2_000);
  }
  const earlier = attempts.slice(0, -1);
  return { error: earlier.length > 0 ? `${last}; earlier attempts: ${earlier.join(' | ')}` : last, noticeShown };
}

/** Accepts the recording notice on the launch page or in the session view; true if one was shown. */
async function acceptNotices(page: Page): Promise<boolean> {
  const accept = page.locator('[data-testid="recording-accept"], [data-testid="remote-notice-accept"]').first();
  try {
    await accept.waitFor({ state: 'visible', timeout: 8_000 });
  } catch {
    return false;
  }
  await accept.click();
  return true;
}

/**
 * Resolves '' once a server frame holds a sync instruction, else an error
 * text that says how far the channel got (the last zeroray-status, target
 * errors and the opcodes the server sent), as flow B does (issue #107). It
 * holds no instruction arguments other than status names and codes.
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
      for (const m of text.matchAll(/14\.zeroray-status,\d+\.([a-z-]+);/g)) status = m[1]!;
      // error,<name>,<code>: the ray replaces guacd's text by the status name.
      for (const m of text.matchAll(/5\.error,\d+\.([A-Za-z ]{0,40}),\d+\.(\d{1,5});/g)) errors.push(`${m[2]} ${m[1]}`);
      if (text.includes('8.required,')) {
        clearTimeout(timer);
        resolve('credential prompt (Guacamole required instruction) although credentials are stored');
      } else if (text.includes('4.sync,')) {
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

export async function closeSession(page: Page): Promise<void> {
  const close = page.getByTestId('remote-close');
  if ((await close.count()) > 0) await close.click();
  await expect(page.locator('[data-testid="remote-ended"], [data-testid="app-list"], [data-testid="launcher-empty"]').first()).toBeVisible({ timeout: 30_000 });
}

/**
 * Launches an application whose credentials are asked at launch (mode
 * prompt) and answers the portal's credential dialog with account, until
 * the dialog stays closed. The values reach the page through an exposed
 * function, never a recorded fill; the calling spec turns the trace off.
 * syncsAfterEntry() counts the Guacamole sync instructions after the first
 * entry, so a caller can wait for the session to draw.
 */
export async function launchPrompted(
  page: Page,
  portalURL: string,
  appId: string,
  account: { username: string; password: string },
): Promise<{ prompts: number; syncsAfterEntry: () => number }> {
  await page.exposeFunction('__uxtTargetSecret', (field: string) => (field === 'password' ? account.password : account.username));
  const dialog = page.getByTestId('remote-credentials');
  let syncs = 0;
  let entered = false;
  // What the channel brought, without instruction arguments other than
  // status names and prompt parameter names, for the failure message.
  let seen = { status: 'none', required: [] as string[], opcodes: new Set<string>(), closed: false };
  // Listen from the moment a channel opens: guacd's first instructions come
  // within milliseconds.
  page.on('websocket', (socket) => {
    if (!socket.url().includes('/remote/v1/connect') || !socket.url().includes(appId)) return;
    const mine = { status: 'none', required: [] as string[], opcodes: new Set<string>(), closed: false };
    seen = mine;
    socket.on('framereceived', ({ payload }) => {
      const text = typeof payload === 'string' ? payload : payload.toString('utf8');
      for (const m of text.matchAll(/(?:^|;)\d+\.([a-z-]*)[,;]/g)) mine.opcodes.add(m[1] || '(internal)');
      for (const m of text.matchAll(/14\.zeroray-status,\d+\.([a-z-]+);/g)) mine.status = m[1]!;
      for (const m of text.matchAll(/8\.required((?:,\d+\.[a-z-]{1,30})*);/g)) mine.required.push(m[1]!.replace(/,\d+\./g, ' ').trim());
      if (entered && text.includes('4.sync,')) syncs++;
    });
    socket.on('close', () => (mine.closed = true));
  });
  // Until the data plane knows a new application, the launch can fail.
  try {
    await expect(async () => {
      await page.goto(`${portalURL}/launch/${encodeURIComponent(appId)}`, { waitUntil: 'commit', timeout: 30_000 });
      await acceptNotices(page);
      await expect(dialog).toBeVisible({ timeout: 30_000 });
    }).toPass({ timeout: 150_000, intervals: [2_000] });
  } catch (err) {
    throw new Error(
      `no credential dialog; last channel: zeroray-status ${seen.status}, required [${seen.required.join(' | ')}], ` +
        `server opcodes [${[...seen.opcodes].join(' ')}], closed ${seen.closed}`,
      { cause: err },
    );
  }
  // A target may ask for the user name and the password one after the other.
  let prompts = 0;
  while (prompts < 3 && (await dialog.isVisible())) {
    prompts++;
    for (const field of ['username', 'password']) {
      const input = page.getByTestId(`remote-credential-${field}`);
      if ((await input.count()) === 0) continue;
      await input.evaluate(async (el, f) => {
        const value = await (window as unknown as { __uxtTargetSecret(f: string): Promise<string> }).__uxtTargetSecret(f);
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!;
        setter.call(el, value);
        el.dispatchEvent(new Event('input', { bubbles: true }));
      }, field);
    }
    entered = true;
    await page.getByTestId('remote-credentials-submit').click();
    await page.waitForTimeout(2_000);
  }
  return { prompts, syncsAfterEntry: () => syncs };
}
