// Unit tests of profile files with extends (framework/profile.ts,
// profiles/k3d-browsers.yaml; FR-ACC-01, issue #268). Run with `npm run unit`.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadProfile, readProfileFile } from '../framework/profile';
import { gateProblems } from '../framework/reporter';

test('FR-ACC-01: k3d-browsers is the k3d profile without long-running, for Firefox, WebKit and Edge', () => {
  const base = loadProfile({ UXT_PROFILE: 'k3d' });
  const p = loadProfile({ UXT_PROFILE: 'k3d-browsers' });
  assert.equal(p.name, 'k3d-browsers');
  assert.deepEqual(p.browsers, ['firefox', 'webkit', 'edge']);
  // Inherited from k3d.
  for (const f of ['kind', 'portal_url', 'admin_url', 'idp_issuer', 'idp_name', 'kit_cmd', 'acme_directory', 'siem_sink'] as const) {
    assert.equal(p[f], base[f], f);
  }
  assert.deepEqual(p.existing_apps, base.existing_apps);
  assert.deepEqual(p.runs_elsewhere, base.runs_elsewhere);
  assert.equal(p.expect_run, true);
  assert.equal(p.mutable, true);
  // Its own: every capability of k3d except long-running.
  assert.deepEqual([...p.capabilities, 'long-running'].sort(), [...base.capabilities].sort());
  assert.deepEqual([...p.expect_capabilities, 'long-running'].sort(), [...base.expect_capabilities].sort());
  assert.deepEqual(Object.keys(p.allow_not_run), ['access-requests.expiry']);
  assert.equal(readProfileFile('k3d-browsers').extends, undefined);
});

test('FR-ACC-01: the not-run guard excuses only the expiry in k3d-browsers', () => {
  const env = { UXT_PROFILE: 'k3d-browsers' };
  const row = (id: string, outcome: 'pass' | 'not run', note = '') => ({ feature: { id, status: 'active' as const }, variant: '', browser: 'firefox', outcome, note });
  assert.deepEqual(gateProblems([row('access-requests.expiry', 'not run', 'missing long-running')], false, env).problems, []);
  const g = gateProblems([row('login.portal-one-time-code', 'not run', 'no account for user-totp in firefox')], false, env);
  assert.equal(g.problems.length, 1);
});

test('a profile extends one level only and the base must exist', () => {
  const dir = mkdtempSync(join(tmpdir(), 'uxt-profile-'));
  const missing = join(dir, 'missing.yaml');
  writeFileSync(missing, 'name: missing\nextends: no-such-profile\n');
  assert.throws(() => readProfileFile(missing), /extends no-such-profile/);
  const bad = join(dir, 'bad.yaml');
  writeFileSync(bad, 'name: bad\nextends: ../k3d\n');
  assert.throws(() => readProfileFile(bad), /must name a profile under profiles/);
  const own = join(dir, 'own.yaml');
  writeFileSync(own, 'name: own\nextends: k3d\nportal_url: https://portal.example.test\n');
  const merged = readProfileFile(own);
  assert.equal(merged.portal_url, 'https://portal.example.test');
  assert.equal(merged.name, 'own');
  assert.equal(merged.kit_cmd, 'kit/k3d-hook.sh');
});
