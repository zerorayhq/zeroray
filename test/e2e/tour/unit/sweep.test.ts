// Unit tests of the sweeper rules (framework/sweep.ts, framework/run.ts),
// the wrong one-time code of badSetupCodeFirst (framework/otp.ts) and the
// realm of a Keycloak issuer (framework/keycloak.ts) (NFR-QA-02, issue
// #158). Run with `npm run unit`.
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { totp } from '../../browser/lib/totp';

process.env.UXT_STATE_DIR = mkdtempSync(join(tmpdir(), 'uxt-sweep-'));
const { isStale, scopedName } = await import('../framework/run');
const { enabledProviderStaleMs, isSweepable, keycloakSweepable, ownEnabledProviders, staleAfterMs, sweepAge } = await import('../framework/sweep');
const { wrongCode } = await import('../framework/otp');
const { realmOf } = await import('../framework/keycloak');

const started = Date.UTC(2026, 11, 4, 20, 36);
const runId = '202612042036-db34';
const name = scopedName(runId, 'second-idp');
const hours = (h: number) => started + h * 3600 * 1000;

test('NFR-QA-02: isStale compares the run start in the name with maxAge, and ignores names that are not run-scoped', () => {
  assert.equal(isStale(name, hours(23)), false);
  assert.equal(isStale(name, hours(25)), true);
  assert.equal(isStale(name, hours(0.5), 3600 * 1000), false);
  assert.equal(isStale(name, hours(1.5), 3600 * 1000), true);
  assert.equal(isStale('Keycloak (k3d)', hours(100)), false);
  assert.equal(isStale(undefined, hours(100)), false);
});

test('NFR-QA-02: an enabled run-scoped identity provider is swept after an hour, everything else after a day', () => {
  assert.equal(sweepAge('/identity-providers', { enabled: true }), enabledProviderStaleMs);
  assert.equal(sweepAge('/identity-providers', { enabled: false }), staleAfterMs);
  assert.equal(sweepAge('/applications', { enabled: true }), staleAfterMs);
  assert.equal(isSweepable('/identity-providers', { enabled: true }, name, hours(1.5)), true);
  assert.equal(isSweepable('/identity-providers', { enabled: false }, name, hours(1.5)), false);
  assert.equal(isSweepable('/identity-providers', { enabled: false }, name, hours(25)), true);
  assert.equal(isSweepable('/policies', {}, name, hours(1.5)), false);
});

test('NFR-QA-02 FR-ADM-08: the setup sweeper leaves objects another tool manages to that tool', () => {
  assert.equal(isSweepable('/applications', { managed_by: { tool: 'opentofu' } }, name, hours(25)), false);
  assert.equal(isSweepable('/applications', { managed_by: { tool: 'kubernetes-operator', id: 'zeroray-x/team-a/Application/a' } }, name, hours(25)), false);
  assert.equal(isSweepable('/applications', { managed_by: null }, name, hours(25)), true);
  assert.equal(isSweepable('/applications', { managed_by: { tool: '' } }, name, hours(25)), true);
  assert.equal(isSweepable('/applications', {}, name, hours(25)), true);
});

test("NFR-QA-02: the teardown removes only this run's enabled identity providers", () => {
  const items = [
    { id: 'a', display_name: name, enabled: true },
    { id: 'b', display_name: scopedName(runId, 'approver-idp'), enabled: false },
    { id: 'c', display_name: scopedName('202612041000-beef', 'second-idp'), enabled: true },
    { id: 'd', display_name: 'Keycloak (k3d)', enabled: true },
  ];
  assert.deepEqual(ownEnabledProviders(items, runId).map((p) => p.id), ['a']);
});

test("NFR-QA-02: Keycloak groups and users are swept when they are this run's or older than a day", () => {
  assert.equal(keycloakSweepable(scopedName(runId, 'group'), runId, hours(0.1)), true);
  assert.equal(keycloakSweepable(scopedName(runId, 'group'), undefined, hours(0.1)), false);
  assert.equal(keycloakSweepable(scopedName(runId, 'first'), undefined, hours(25)), true);
  assert.equal(keycloakSweepable('tour-allowed', runId, hours(100)), false);
  assert.equal(keycloakSweepable(undefined, runId), false);
});

test('NFR-QA-02: the wrong setup code is six digits and valid in none of the neighbouring periods', () => {
  const secret = 'JBSWY3DPEHPK3PXP';
  for (const now of [1_800_000_000_000, 1_800_000_015_000, 1_800_000_029_999]) {
    const c = wrongCode(secret, now);
    assert.match(c, /^\d{6}$/);
    for (const d of [-1, 0, 1]) assert.notEqual(c, totp(secret, now + d * 30_000));
  }
});

test('NFR-QA-02: realmOf splits a Keycloak issuer into the URL prefix and the realm', () => {
  assert.deepEqual(realmOf('http://keycloak.zeroray.localhost:8080/realms/zeroray-dev'), { prefix: 'http://keycloak.zeroray.localhost:8080', realm: 'zeroray-dev' });
  assert.deepEqual(realmOf('https://idp.example.test/auth/realms/my%20realm/'), { prefix: 'https://idp.example.test/auth', realm: 'my realm' });
  assert.throws(() => realmOf('https://login.example.test/tenant/v2.0'), /not a Keycloak realm URL/);
});
