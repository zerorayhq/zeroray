// remote-sessions.revocation-ends-session (FR-IDN-07, FR-POL-07, FR-ACC-03;
// threat model F3, issue #354): an open remote session ends in the browser
// within 10 seconds of the Admin API call that terminates the user's
// session (row terminate, terminateSession: "streams close within 10
// seconds") or assigns the application a policy that allows nobody (row
// policy-change, assignApplicationPolicy, FR-POL-07). The channel closes
// with 4403 (IF-7 section 5). The time runs from just before the Admin API
// request to the moment the page reports the close; the part of it that
// IF-7 limits to 2 seconds (from the data plane's receipt of the
// revocation) has no clock a browser can see and stays covered by
// internal/dataplane/remote TestRevocationEndsSessionWithin2s_FR_ACC_03.
import { test } from '@playwright/test';
import { expect, feature } from '../../framework';
import type { PortalMe } from '../../framework/api';
import { doc, testIdp } from '../policies/policy';
import { RawChannel } from './channel';
import { openRemote } from './remote';
import { createSshApp } from './runapp';

test.use({ trace: 'off' });

const LIMIT_MS = 10_000;
const FORBIDDEN_CLOSE = 4403;

feature('remote-sessions.revocation-ends-session', async (ctx) => {
  const { admin, user, profile, name, variant, step, cleanup } = ctx;
  const cause = variant?.value === 'terminate' ? 'terminate' : 'policy-change';
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const app = await step(1, () => createSshApp(ctx, sys, pa, `cut-${cause}`, { clipboard: false, file_transfer: false }));

  const u = await user('user-allowed', { fresh: true });
  const page = u.page;
  const channel = await RawChannel.attach(page, app.id);
  await step(2, async () => {
    const launched = await openRemote(page, profile.portal_url, app.id, 150_000);
    expect(launched.error, 'the SSH session draws').toBe('');
    await channel.expectDrawing();
  });

  // Everything the Admin API call needs is read before the clock starts.
  let call: () => Promise<void>;
  if (cause === 'terminate') {
    const me = await u.api.me<PortalMe>();
    call = async () => {
      await sys.api.json('POST', `/sessions/${encodeURIComponent(me.session.id)}:terminate`, { body: { reason: 'feature tour: terminate an open remote session' } });
    };
  } else {
    const nobody = await pa.api.create<{ id: string }>('/policies', {
      name: name('cut-nobody'),
      kind: 'policy',
      document: doc({ rule: 'user', idp: await testIdp(pa.api, profile), in: [name('nobody')] }),
    });
    // Cleanups run last first: the application still references this
    // policy, so it goes first (removing it twice is harmless).
    cleanup('delete deny policy', async () => {
      await sys.api.remove(`/applications/${app.id}`);
      await pa.api.remove(`/policies/${nobody.id}`);
    });
    const current = await pa.api.raw('GET', `/applications/${app.id}`);
    const etag = current.headers().etag ?? '';
    call = async () => {
      await pa.api.json('PUT', `/applications/${app.id}/policy`, { body: { policy_id: nobody.id }, headers: { 'If-Match': etag, 'Content-Type': 'application/json' } });
    };
  }
  expect(channel.closed(), 'the channel is open before the Admin API call').toBeUndefined();

  const calledAt = await step(3, async () => {
    const t0 = Date.now();
    await call();
    return t0;
  });

  await step('expect', async () => {
    await expect
      .poll(() => channel.closed() !== undefined, { timeout: LIMIT_MS + 2_000, intervals: [100], message: 'the remote session ends in the browser' })
      .toBe(true);
    // The page reports the close code shortly after Playwright sees the close.
    await expect.poll(() => channel.closed()?.code ?? 0, { timeout: 5_000, intervals: [100] }).not.toBe(0);
    const closed = channel.closed()!;
    const elapsed = closed.at - calledAt;
    console.log(`tour: remote session (${cause}) ended in the browser ${elapsed} ms after the Admin API call, close code ${closed.code}`);
    expect(closed.code, 'the channel closes as revoked (4403)').toBe(FORBIDDEN_CLOSE);
    expect(elapsed, `the session ends within ${LIMIT_MS} ms of the Admin API call`).toBeLessThanOrEqual(LIMIT_MS);
    if (cause === 'policy-change') {
      await expect(page.getByTestId('remote-ended')).toHaveAttribute('data-reason', 'revoked');
    }
  });
});
