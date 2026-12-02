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
  while (Date.now() < deadline) {
    const wsPromise = page.waitForEvent('websocket', {
      predicate: (ws) => ws.url().includes('/remote/v1/connect') && ws.url().includes(appId),
      timeout: 30_000,
    });
    await page.goto(`${portalURL}/launch/${encodeURIComponent(appId)}`, { waitUntil: 'commit', timeout: 30_000 });
    noticeShown = (await acceptNotices(page)) || noticeShown;
    let ws: WebSocket;
    try {
      ws = await wsPromise;
    } catch {
      last = `the portal opened no IF-7 channel (page ${new URL(page.url()).pathname})`;
      continue;
    }
    last = await waitForSync(ws, Math.max(5_000, Math.min(30_000, deadline - Date.now())));
    if (last === '' || last.startsWith('credential prompt')) return { error: last, noticeShown };
    await page.waitForTimeout(2_000);
  }
  return { error: last, noticeShown };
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

function waitForSync(ws: WebSocket, timeout: number): Promise<string> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(`no sync instruction within ${timeout} ms`), timeout);
    ws.on('framereceived', ({ payload }) => {
      const text = typeof payload === 'string' ? payload : payload.toString('utf8');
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
      resolve('the IF-7 channel closed before the first sync instruction');
    });
  });
}

export async function closeSession(page: Page): Promise<void> {
  const close = page.getByTestId('remote-close');
  if ((await close.count()) > 0) await close.click();
  await expect(page.locator('[data-testid="remote-ended"], [data-testid="app-list"], [data-testid="launcher-empty"]').first()).toBeVisible({ timeout: 30_000 });
}
