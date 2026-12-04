// Unit tests of framework/otp.ts (NFR-QA-02, issue #158, follow-up of #179): a TOTP
// period that an account used is never used again, within one state
// directory. Run with `npm run unit`.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { totp } from '../../browser/lib/totp';

const dir = mkdtempSync(join(tmpdir(), 'uxt-otp-'));
process.env.UXT_STATE_DIR = dir;
// paths.ts reads UXT_STATE_DIR when it is first imported.
const { unusedCode } = await import('../framework/otp');

const secret = 'JBSWY3DPEHPK3PXP';
const period = 30_000;
const t0 = 1_800_000_000_000 - (1_800_000_000_000 % period);

/** A clock that returns the given instants in turn and then stays on the last. */
function clock(...instants: number[]): () => number {
  let i = 0;
  return () => instants[Math.min(i++, instants.length - 1)]!;
}

test('NFR-QA-02: the first code of an account is the code of the current period and is recorded (mode 600)', async () => {
  const code = await unusedCode('alice', secret, clock(t0 + 1_000));
  assert.equal(code, totp(secret, t0));
  const used = JSON.parse(readFileSync(join(dir, 'totp-used.json'), 'utf8')) as Record<string, number>;
  assert.equal(used.alice, t0 / period);
  assert.equal(statSync(join(dir, 'totp-used.json')).mode & 0o777, 0o600);
});

test('NFR-QA-02: a second sign-in in the same period waits for the next period', async () => {
  // The wait is computed from the clock: 200 ms before the period ends, so
  // the test waits about 400 ms of real time.
  const started = Date.now();
  const code = await unusedCode('alice', secret, clock(t0 + period - 200, t0 + period - 200, t0 + period + 50));
  assert.equal(code, totp(secret, t0 + period));
  assert.notEqual(code, totp(secret, t0));
  assert.ok(Date.now() - started >= 300, 'it waited for the next period');
});

test('NFR-QA-02: another account in the same period does not wait', async () => {
  const started = Date.now();
  const code = await unusedCode('bob', secret, clock(t0 + 2_000));
  assert.equal(code, totp(secret, t0));
  assert.ok(Date.now() - started < 300);
});

test('NFR-QA-02: a damaged state file costs a wait at most, never an error', async () => {
  writeFileSync(join(dir, 'totp-used.json'), '{not json');
  const code = await unusedCode('carol', secret, clock(t0 + 3_000));
  assert.equal(code, totp(secret, t0));
});
