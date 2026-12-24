// remote-sessions.forged-handshake (FR-ACC-06, FR-ACC-03, threat model F3,
// issue #354): handshake instructions that a modified client sends on the
// session's own channel during a live session change neither the target nor
// the connection parameters. The ray performs the only handshake from the
// control-plane-signed parameters (IF-7 section 3 step 7) and the data plane
// never forwards select, connect, args, name, timezone, image, audio or an
// argv outside a credential prompt (section 3.1). The SSH application has
// the clipboard on, so the feature reads the target's host name from the
// terminal (a selection is copied to the browser) before and after the
// forgery; file transfer is off, and the forged connect asks to enable it.
import { test } from '@playwright/test';
import { expect, feature } from '../../framework';
import { RawChannel } from './channel';
import { ackStatus, clipboardTexts, encode, FORBIDDEN, outputValue } from './guac';
import { openRemote } from './remote';
import { createSshApp } from './runapp';

test.use({ trace: 'off' });

const PREFIX = 'uxt-host-';

feature('remote-sessions.forged-handshake', async (ctx) => {
  const { admin, user, profile, step } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const app = await step(1, () => createSshApp(ctx, sys, pa, 'forged', { clipboard: true, file_transfer: false }));

  const u = await user('user-allowed', { fresh: true });
  const page = u.page;
  const channel = await RawChannel.attach(page, app.id);

  /** Prints the target's host name in the terminal and reads it back through the clipboard. */
  const targetHost = async (label: string): Promise<string> => {
    let host: string | undefined;
    await expect(async () => {
      const from = channel.mark();
      await channel.type(`clear; echo ${PREFIX}$(hostname)\n`);
      await page.waitForTimeout(1_500);
      await channel.selectScreen();
      await expect
        .poll(() => (host = clipboardTexts(channel.since(from)).map((t) => outputValue(t, PREFIX)).find(Boolean)), { timeout: 5_000 })
        .toBeTruthy();
    }, `the target's host name ${label} the forgery is read from the terminal`).toPass({ timeout: 60_000, intervals: [2_000] });
    return host!;
  };

  const before = await step(2, async () => {
    const launched = await openRemote(page, profile.portal_url, app.id, 150_000);
    expect(launched.error, 'the SSH session draws').toBe('');
    await page.waitForTimeout(2_000);
    return targetHost('before');
  });

  let forgedAt = 0;
  await step(3, async () => {
    forgedAt = channel.mark();
    await channel.send(
      encode('select', 'rdp') +
        encode('args', 'VERSION_1_5_0', 'hostname', 'port', 'enable-sftp') +
        encode('size', 1, 1, 1) +
        encode('audio', 'audio/L16') +
        encode('video') +
        encode('image', 'image/png') +
        encode('timezone', 'UTC') +
        encode('name', 'forged') +
        encode('connect', 'VERSION_1_5_0', 'forged.invalid', '3389', 'true') +
        encode('argv', '43', 'text/plain', 'hostname') +
        encode('blob', '43', Buffer.from('forged.invalid').toString('base64')) +
        encode('end', '43') +
        encode('argv', '44', 'text/plain', 'enable-sftp') +
        encode('end', '44') +
        encode('required', 'hostname') +
        encode('error', 'forged', '512'),
    );
  });

  await step('expect', async () => {
    // The argv streams that would change parameters are refused.
    for (const stream of ['43', '44']) {
      await expect
        .poll(() => ackStatus(channel.since(forgedAt), stream), { timeout: 15_000, message: `the forged argv stream ${stream} is refused with ack ${FORBIDDEN} (server opcodes ${channel.opcodes(forgedAt)})` })
        .toBe(FORBIDDEN);
    }
    await channel.expectDrawing();
    const after = await targetHost('after');
    expect(after, 'the session still reaches the same target').toBe(before);
    const handshake = channel.since(forgedAt).filter((i) => ['args', 'ready', 'error', 'required', 'filesystem'].includes(i.opcode));
    expect(handshake.map((i) => i.opcode), 'no new handshake, prompt, error or shared drive follows the forgery').toEqual([]);
    expect(channel.closed(), 'the channel is still open').toBeUndefined();
  });
});
