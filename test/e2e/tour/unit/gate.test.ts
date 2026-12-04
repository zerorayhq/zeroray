// Unit tests of the gates of framework/reporter.ts (NFR-QA-02, issue #158):
// the strict release gate and the not-run guard. Run with `npm run unit`.
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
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
