// Unit tests of the policy refusal check of the time-limited access features
// (scenarios/access-requests/refusal.ts; FR-POL-08, NFR-QA-02, issue #158):
// only the data plane's policy decision on the application host counts as
// refused, never a 403 or a denied page elsewhere. Run with `npm run unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isPolicyRefusal } from '../scenarios/access-requests/refusal';

const app = 'uxt-ar.zeroray.localhost';
const hop = (status: number, url: string, body?: string) => ({ status, url: new URL(url), body });

test('FR-POL-08 NFR-QA-02: the denied page on the application host counts only with a policy-denial reason', () => {
  assert.equal(isPolicyRefusal(hop(403, `https://${app}/.zeroray/denied?reason=policy_denied`), app, '/'), true);
  assert.equal(isPolicyRefusal(hop(200, `https://${app}/.zeroray/denied?reason=no_policy`), app, '/'), true);
  assert.equal(isPolicyRefusal(hop(403, `https://${app}/.zeroray/denied?reason=error`), app, '/'), false);
  assert.equal(isPolicyRefusal(hop(403, `https://${app}/.zeroray/denied?reason=second_factor_required`), app, '/'), false);
  assert.equal(isPolicyRefusal(hop(403, `https://${app}/.zeroray/denied`), app, '/'), false);
});

test('FR-POL-08 NFR-QA-02: a 403 counts only on the original path of the application host and when it names a policy denial', () => {
  assert.equal(isPolicyRefusal(hop(403, `https://${app}/`, '{"code":"policy_denied"}'), app, '/'), true);
  assert.equal(isPolicyRefusal(hop(403, `https://${app}/`, '{"code":"csrf_invalid"}'), app, '/'), false);
  assert.equal(isPolicyRefusal(hop(403, `https://${app}/.zeroray/callback?ticket=x`, 'policy_denied'), app, '/'), false);
  assert.equal(isPolicyRefusal(hop(403, 'https://portal.zeroray.localhost/auth/start', 'policy_denied'), app, '/'), false);
  assert.equal(isPolicyRefusal(hop(403, `https://portal.zeroray.localhost/.zeroray/denied?reason=policy_denied`), app, '/'), false);
});
