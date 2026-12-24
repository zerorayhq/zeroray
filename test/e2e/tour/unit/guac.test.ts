// Unit tests of the IF-7 codec that the modified-client features use
// (scenarios/remote-sessions/guac.ts; FR-ACC-05, FR-ACC-06, threat model F3,
// issue #354). Run with `npm run unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ackStatus, clipboardTexts, encode, FORBIDDEN, outputValue, parse, typing } from '../scenarios/remote-sessions/guac';

test('FR-ACC-05: encode counts code points and parse reads several instructions', () => {
  assert.equal(encode('file', 41, 'text/plain', 'a.txt'), '4.file,2.41,10.text/plain,5.a.txt;');
  assert.equal(encode('x', '😀'), '1.x,1.😀;');
  assert.deepEqual(parse('3.ack,2.40,9.Forbidden,3.771;4.sync,3.123;1.x,1.😀;'), [
    { opcode: 'ack', args: ['40', 'Forbidden', '771'] },
    { opcode: 'sync', args: ['123'] },
    { opcode: 'x', args: ['😀'] },
  ]);
  assert.deepEqual(parse('0.,4.ping,1.5;'), [{ opcode: '', args: ['ping', '5'] }]);
  for (const bad of ['3.ack', '3.ack,', 'x.ack;', '5.ack;', '3.ack.']) assert.throws(() => parse(bad), bad);
});

test('FR-ACC-05: ackStatus finds the refusal of a stream', () => {
  const got = parse('3.ack,2.41,2.OK,1.0;3.ack,2.40,9.Forbidden,3.771;');
  assert.equal(ackStatus(got, '40'), FORBIDDEN);
  assert.equal(ackStatus(got, '41'), '0');
  assert.equal(ackStatus(got, '42'), undefined);
});

test('FR-ACC-05: clipboardTexts decodes server clipboard streams only', () => {
  const b64 = (s: string) => Buffer.from(s).toString('base64');
  const got = parse(
    encode('clipboard', 3, 'text/plain') + encode('blob', 3, b64('hello ')) + encode('blob', 7, b64('image')) + encode('blob', 3, b64('world')) + encode('end', 3) +
      encode('clipboard', 4, 'text/plain') + encode('blob', 4, b64('open')),
  );
  assert.deepEqual(clipboardTexts(got), ['hello world', 'open']);
});

test('FR-ACC-06: typing sends press and release keysyms; outputValue skips the echoed command', () => {
  assert.equal(typing('a\n'), '3.key,2.97,1.1;3.key,2.97,1.0;3.key,5.65293,1.1;3.key,5.65293,1.0;');
  assert.throws(() => typing('\t'));
  const screen = 'demo@x:~$ clear; echo uxt-host-$(hostname)\nuxt-host-3f2a9c1d   \ndemo@x:~$';
  assert.equal(outputValue(screen, 'uxt-host-'), '3f2a9c1d');
  assert.equal(outputValue('demo@x:~$ echo uxt-host-$(hostname)', 'uxt-host-'), undefined);
});
