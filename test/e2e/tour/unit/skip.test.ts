// Unit tests of skipReason (framework/skip.ts; NFR-QA-02, issue #158): a
// feature skips for a missing account of its roles, but not for a missing
// account of an optional role, which only the path that needs it reports as
// not run. Run with `npm run unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Feature } from '../framework/catalogue';
import { skipReason } from '../framework/skip';

const entry = (over: Partial<Feature> = {}): Feature => ({
  id: 'login.provider-choice',
  area: 'login',
  title: 'Several identity providers are offered at login',
  requirements: ['FR-IDN-02'],
  owner: { ws: 8, agent: 'portal-ui-engineer' },
  status: 'active',
  level: 'smoke',
  roles: ['system-admin'],
  needs: [],
  covers: {},
  steps: ['A visitor opens the portal.'],
  expect: ['The portal lists every provider.'],
  ...over,
});
const run = { level: 'smoke' as const, capabilities: ['existing-http-app'] };
const readOnly = { accounts: { 'user-allowed': { username: 'u', password: 'p' } } };

test('NFR-QA-02: a missing account of a role skips the feature as not run', () => {
  assert.equal(skipReason(entry(), run, 'chrome', readOnly), 'not-run: no account for system-admin in chrome');
});

test('NFR-QA-02: a missing account of an optional role does not skip the feature', () => {
  assert.equal(skipReason(entry({ optional_roles: ['system-admin'] }), run, 'chrome', readOnly), undefined);
  assert.equal(
    skipReason(entry({ roles: ['system-admin', 'auditor'], optional_roles: ['system-admin'] }), run, 'chrome', readOnly),
    'not-run: no account for auditor in chrome',
  );
});

test('NFR-QA-02: capabilities and level still decide before accounts', () => {
  assert.equal(skipReason(entry({ needs: ['kit-ray'], optional_roles: ['system-admin'] }), run, 'chrome', readOnly), 'not-run: missing kit-ray');
  assert.equal(skipReason(entry({ level: 'full', optional_roles: ['system-admin'] }), run, 'chrome', readOnly), 'not-run: level full (the run is smoke)');
});
