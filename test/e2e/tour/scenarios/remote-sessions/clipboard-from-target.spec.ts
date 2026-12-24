// remote-sessions.clipboard-from-target (FR-ACC-05, threat model F3, issue
// #354): text copied on the target reaches the browser only when the
// application's clipboard switch is on. guacd's terminal copies a mouse
// selection to the clipboard, so an SSH session can copy on the target
// without a clipboard tool on it. The feature types a marker on the target
// and selects the screen on the session's own channel (channel.ts), in both
// rows the same way. With the switch on the marker arrives in a clipboard
// stream and in the portal's clipboard panel (the positive control of the
// procedure); with it off no clipboard stream reaches the browser at all.
// On this path guacd's disable-copy, set by the ray, stops the text first;
// the data plane's server filter behind it stays covered at component level
// (internal/dataplane/remote TestServerFilterDropsDisabledTransfers_FR_ACC_05).
import { test } from '@playwright/test';
import { expect, feature } from '../../framework';
import { RawChannel } from './channel';
import { clipboardTexts } from './guac';
import { openRemote } from './remote';
import { createSshApp } from './runapp';

test.use({ trace: 'off' });

feature('remote-sessions.clipboard-from-target', async (ctx) => {
  const { admin, user, profile, name, variant, step } = ctx;
  const on = variant?.value === 'on';
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const app = await step(1, () => createSshApp(ctx, sys, pa, `copy-${variant?.value ?? 'x'}`, { clipboard: on, file_transfer: false }));

  const u = await user('user-allowed', { fresh: true });
  const page = u.page;
  const channel = await RawChannel.attach(page, app.id);
  const marker = `uxt-copy-${name('m').replace(/[^a-z0-9]/g, '')}`;
  await step(2, async () => {
    const launched = await openRemote(page, profile.portal_url, app.id, 150_000);
    expect(launched.error, 'the SSH session draws').toBe('');
    // The shell may still be starting: the terminal keeps the typed line.
    await page.waitForTimeout(2_000);
    await channel.type(`echo ${marker}\n`);
    await page.waitForTimeout(1_500);
  });

  const from = channel.mark();
  await step(3, async () => {
    if (on) {
      await expect(async () => {
        await channel.selectScreen();
        await expect.poll(() => clipboardTexts(channel.since(from)).some((t) => t.includes(marker)), { timeout: 5_000 }).toBe(true);
      }, `the marker copied on the target arrives in a clipboard stream (server opcodes ${channel.opcodes(from)})`).toPass({ timeout: 45_000, intervals: [2_000] });
    } else {
      // The same selections as in the on row, then time for a stream to come.
      for (let n = 0; n < 3; n++) {
        await channel.selectScreen();
        await page.waitForTimeout(2_000);
      }
      await page.waitForTimeout(5_000);
    }
  });

  await step('expect', async () => {
    const streams = channel.since(from).filter((i) => i.opcode === 'clipboard');
    if (on) {
      await page.getByTestId('remote-clipboard-toggle').click();
      await expect(page.getByTestId('remote-clipboard-text'), 'the portal shows the copied text').toHaveValue(new RegExp(marker));
    } else {
      expect(streams, 'no clipboard stream reaches the browser').toEqual([]);
      expect(clipboardTexts(channel.since(0)).filter((t) => t.includes(marker)), 'the marker never reaches the browser').toEqual([]);
      await expect(page.getByTestId('remote-clipboard-toggle')).toHaveCount(0);
    }
    await channel.expectDrawing();
    expect(channel.closed(), 'the channel is still open').toBeUndefined();
  });
});
