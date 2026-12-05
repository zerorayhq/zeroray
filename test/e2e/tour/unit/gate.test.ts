// Unit tests of the gates of framework/reporter.ts (NFR-QA-02, issue #158):
// the strict release gate and the not-run guard. Run with `npm run unit`.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadProfile } from '../framework/profile';
import { gateProblems } from '../framework/reporter';

const dir = mkdtempSync(join(tmpdir(), 'uxt-gate-'));
const profile = join(dir, 'gate.yaml');
writeFileSync(
  profile,
  [
    'name: gate',
    'kind: k3d',
    'portal_url: https://portal.example.test',
    'admin_url: https://admin.example.test',
    'idp_issuer: https://idp.example.test/realms/x',
    'expect_run: true',
    'allow_not_run:',
    '  a.excused: no account for this here',
    '',
  ].join('\n'),
);

type Row = Parameters<typeof gateProblems>[0][number];
const row = (id: string, outcome: Row['outcome'], note = '', status: 'active' | 'planned' = 'active'): Row => ({
  feature: { id, status },
  variant: '',
  browser: 'chrome',
  outcome,
  note,
});

const rows: Row[] = [
  row('a.passes', 'pass'),
  row('a.lost', 'not run', 'missing echo-target'),
  row('a.excused', 'not run', 'missing webauthn-user'),
  row('a.smoke', 'not run', 'level full (the run is smoke)'),
  row('a.later', 'not implemented', 'status planned', 'planned'),
];

test('the not-run guard fails an active feature that did not run, unless it is excused', () => {
  const g = gateProblems(rows, false, { UXT_PROFILE: profile });
  assert.equal(g.problems.length, 1, g.problems.join('\n'));
  assert.match(g.problems[0]!, /^a\.lost \(chrome\): not run \(missing echo-target\)/);
});

test('the not-run guard does not apply to filtered runs or profiles without expect_run', () => {
  assert.deepEqual(gateProblems(rows, true, { UXT_PROFILE: profile }).problems, []);
  assert.deepEqual(gateProblems(rows, false, {}).problems, []);
});

test('an excused feature that passed is reported as a hint', () => {
  const g = gateProblems([row('a.excused', 'pass')], false, { UXT_PROFILE: profile });
  assert.deepEqual(g.problems, []);
  assert.match(g.hints.join('\n'), /a\.excused .* passed although allow_not_run/);
});

test('the strict release gate fails every row that did not pass, excused or not', () => {
  const g = gateProblems(rows, false, { UXT_PROFILE: profile, UXT_REQUIRE_ALL_PASS: '1' });
  assert.deepEqual(
    g.problems.map((p) => p.split(' ')[0]),
    ['a.lost', 'a.excused', 'a.smoke', 'a.later'],
  );
  assert.deepEqual(gateProblems([row('a.passes', 'pass')], false, { UXT_REQUIRE_ALL_PASS: '1' }).problems, []);
});

test('the strict release gate fails a run narrowed with --only or --area, even when everything selected passed', () => {
  const g = gateProblems([row('a.passes', 'pass')], true, { UXT_PROFILE: profile, UXT_REQUIRE_ALL_PASS: '1' });
  assert.equal(g.problems.length, 1, g.problems.join('\n'));
  assert.match(g.problems[0]!, /needs the whole catalogue/);
});

// Features that only a scoped profile's installation can run (ADR-0061
// amendment of 2026-12-05): the whole-catalogue profile hands them over with
// runs_elsewhere, the scoped profile gates them.
const handing = join(dir, 'handing.yaml');
writeFileSync(
  handing,
  [
    'name: handing',
    'kind: k3d',
    'portal_url: https://portal.example.test',
    'admin_url: https://admin.example.test',
    'idp_issuer: https://idp.example.test/realms/x',
    'expect_run: true',
    'runs_elsewhere:',
    '  a.nightly: scoped',
    '',
  ].join('\n'),
);
const scoped = join(dir, 'scoped.yaml');
writeFileSync(
  scoped,
  [
    'name: scoped',
    'kind: k3d',
    'portal_url: https://portal.example.test',
    'admin_url: https://admin.example.test',
    'idp_issuer: https://idp.example.test/realms/x',
    'expect_run: true',
    'scope: [a.nightly]',
    '',
  ].join('\n'),
);

test('a feature handed to another profile fails neither the not-run guard nor the strict gate of this one', () => {
  const handed = [row('a.passes', 'pass'), row('a.nightly', 'not run', 'missing prometheus-operator')];
  for (const env of [{ UXT_PROFILE: handing }, { UXT_PROFILE: handing, UXT_REQUIRE_ALL_PASS: '1' }]) {
    const g = gateProblems(handed, false, env);
    assert.deepEqual(g.problems, [], JSON.stringify(env));
    assert.match(g.hints.join('\n'), /a\.nightly .* hands it to profile scoped/);
  }
  // Other features still count.
  const g = gateProblems([...handed, row('a.lost', 'not run', 'missing echo-target')], false, { UXT_PROFILE: handing, UXT_REQUIRE_ALL_PASS: '1' });
  assert.deepEqual(g.problems.map((p) => p.split(' ')[0]), ['a.lost']);
});

test('a scoped run is not a narrowed run: its feature must pass under the strict gate and must run under the not-run guard', () => {
  assert.deepEqual(gateProblems([row('a.nightly', 'pass')], false, { UXT_PROFILE: scoped, UXT_REQUIRE_ALL_PASS: '1' }).problems, []);
  const strict = gateProblems([row('a.nightly', 'fail')], false, { UXT_PROFILE: scoped, UXT_REQUIRE_ALL_PASS: '1' });
  assert.equal(strict.problems.length, 1, strict.problems.join('\n'));
  const guard = gateProblems([row('a.nightly', 'not run', 'missing prometheus-operator')], false, { UXT_PROFILE: scoped });
  assert.match(guard.problems.join('\n'), /^a\.nightly \(chrome\): not run/);
});

// Review of #209, B3: UXT_SCOPE must not shrink what the strict gate
// counts. The scope comes from the profile file only.
test('UXT_SCOPE does not override the scope, so it cannot narrow a strict run unnoticed', () => {
  assert.deepEqual(loadProfile({ UXT_PROFILE: profile, UXT_SCOPE: 'a.passes' }).scope, []);
  assert.deepEqual(loadProfile({ UXT_PROFILE: scoped, UXT_SCOPE: 'a.passes' }).scope, ['a.nightly']);
  // The whole-catalogue profile still fails a strict run on every row that
  // did not pass, whatever UXT_SCOPE says.
  const g = gateProblems([row('a.passes', 'pass'), row('a.lost', 'not run', 'missing echo-target')], false, {
    UXT_PROFILE: profile,
    UXT_SCOPE: 'a.passes',
    UXT_REQUIRE_ALL_PASS: '1',
  });
  assert.deepEqual(g.problems.map((p) => p.split(' ')[0]), ['a.lost']);
});

// Review of #209, B2 at run time: a scoped profile that hands its own
// feature on still fails it.
test('runs_elsewhere is ignored in a scoped profile', () => {
  const self = join(dir, 'self.yaml');
  writeFileSync(
    self,
    [
      'name: self',
      'kind: k3d',
      'portal_url: https://portal.example.test',
      'admin_url: https://admin.example.test',
      'idp_issuer: https://idp.example.test/realms/x',
      'expect_run: true',
      'scope: [a.nightly]',
      'runs_elsewhere:',
      '  a.nightly: self',
      '',
    ].join('\n'),
  );
  const g = gateProblems([row('a.nightly', 'fail')], false, { UXT_PROFILE: self, UXT_REQUIRE_ALL_PASS: '1' });
  assert.equal(g.problems.length, 1, g.problems.join('\n'));
  assert.match(g.problems[0]!, /^a\.nightly \(chrome\): fail/);
});
