// remote-sessions.clipboard-and-files (FR-ACC-05): the application's
// clipboard and file transfer switches decide what the portal offers and
// what reaches the target. A run-scoped RDP application on the kit's RDP
// target, with the switches as in the row and the target account stored
// (the secrets file's remote_target, capability target-account). The RDP
// target shows its own graphical login instead of asking through Guacamole
// when no account is given, so the account is stored, and the feature runs
// without a trace so that the request body that carries it cannot land in
// the evidence. With the switches on, an uploaded file arrives on the
// session's redirected drive, which the ray keeps on its state volume (kit
// hook kit-drive-files); with them off neither control is offered.
//
// Then the feature acts as a modified client on the session's own channel
// (threat model F3, issue #354): it sends clipboard, file and put
// instructions with data, as a tampered browser would send them although
// the portal offers no control. With the switches off the data plane must
// refuse each stream opener with ack 771 (IF-7 section 3.1), the file must
// not reach the session drive and the display must keep updating. The `on`
// row sends the same instructions as the positive control: the file sent
// this way arrives on the drive, so a broken sender cannot pass as
// enforcement. The ray's second line (guacd's disable-* parameters) cannot
// be reached on this path while the data plane filter works; it stays
// covered against a real guacd at component level
// (internal/ray/remote TestHandshakeEnablesAllowedTransfers_FR_ACC_05).
import { test } from '@playwright/test';
import { expect, feature } from '../../framework';
import { kitHook } from '../../framework/kit';
import { loadSecrets } from '../../framework/secrets';
import { application, assignPolicy } from '../http-publishing/apps';
import { RawChannel } from './channel';
import { ackStatus, encode, FORBIDDEN } from './guac';
import { openRemote } from './remote';

test.use({ trace: 'off' });

type RemoteApp = { remote?: { rdp?: Record<string, unknown> } };

feature('remote-sessions.clipboard-and-files', async ({ admin, user, apps, profile, name, variant, step, cleanup }) => {
  const on = variant?.value === 'on';
  const account = loadSecrets().remote_target;
  if (!account) throw new Error('the secrets file has no remote_target');
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const existing = apps('rdp')[0];
  if (!existing) throw new Error('the profile names no existing RDP application');
  const template = await application(sys.api, existing.name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const rdp = (await sys.api.get<RemoteApp>(`/applications/${template.id}`)).remote?.rdp;
  const fileName = `${name(`upload-${variant?.value ?? 'x'}`)}.txt`;
  const rawName = `${name(`raw-${variant?.value ?? 'x'}`)}.txt`;
  const putName = `${name(`put-${variant?.value ?? 'x'}`)}.txt`;
  // Stream indices the portal's client does not use (it takes the lowest
  // free ones), below guacd's limit of 64 streams per user.
  const [clipStream, fileStream, putStream] = ['40', '41', '42'];

  const id = await step(1, async () => {
    const created = await sys.api.create<{ id: string }>('/applications', {
      name: name(`files-${variant?.value ?? 'x'}`),
      slug: name(`files-${variant?.value ?? 'x'}`),
      protocol: 'rdp',
      ray_group_id: template.ray_group_id,
      enabled: true,
      target: { host: template.target.host, port: template.target.port },
      remote: { clipboard: on, file_transfer: on, credentials: { mode: 'stored', username: account.username, password: account.password }, recording: { mode: 'off' }, ...(rdp ? { rdp } : {}) },
    });
    cleanup('delete application', () => sys.api.remove(`/applications/${created.id}`));
    await assignPolicy(pa, created.id, template.policy_id!);
    return created.id;
  });

  const u = await user('user-allowed', { fresh: true });
  const page = u.page;
  const channel = await RawChannel.attach(page, id);
  let sentAt = 0;
  await step(2, async () => {
    const launched = await openRemote(page, profile.portal_url, id, 150_000);
    expect(launched.error, 'the RDP session draws').toBe('');
    if (on) {
      await page.getByTestId('remote-clipboard-toggle').click();
      await page.getByTestId('remote-clipboard-text').fill(`feature tour ${name('clipboard')}`);
      await page.getByTestId('remote-clipboard-send').click();
      await page.getByTestId('remote-upload').setInputFiles({ name: fileName, mimeType: 'text/plain', buffer: Buffer.from(`feature tour ${fileName}\n`) });
    }
    // The modified client: the same instructions in both rows.
    sentAt = channel.mark();
    const b64 = (s: string) => Buffer.from(s).toString('base64');
    await channel.send(
      encode('clipboard', clipStream, 'text/plain') +
        encode('blob', clipStream, b64(`feature tour raw clipboard ${name('raw')}`)) +
        encode('end', clipStream),
    );
    await channel.send(
      encode('file', fileStream, 'text/plain', rawName) + encode('blob', fileStream, b64(`feature tour ${rawName}\n`)) + encode('end', fileStream),
    );
    await channel.send(
      encode('put', '0', putStream, 'text/plain', `/${putName}`) +
        encode('blob', putStream, b64(`feature tour ${putName}\n`)) +
        encode('end', putStream) +
        encode('get', '0', '/'),
    );
  });

  await step('expect', async () => {
    const drive = async () => (await kitHook(profile, ['kit-drive-files'])).split('\n');
    const status = (stream: string) => ackStatus(channel.since(sentAt), stream);
    if (on) {
      await expect(page.getByTestId('remote-upload-failed')).toHaveCount(0);
      await expect
        .poll(async () => (await drive()).includes(fileName), {
          timeout: 60_000,
          intervals: [2_000],
          message: `the uploaded file ${fileName} is on the session drive`,
        })
        .toBe(true);
      // Positive control of the modified client: guacd accepts the file
      // stream it sent and the file arrives on the drive.
      await expect
        .poll(() => status(fileStream), { timeout: 30_000, message: `guacd acknowledges the raw file stream (server opcodes ${channel.opcodes(sentAt)})` })
        .toBe('0');
      await expect
        .poll(async () => (await drive()).includes(rawName), {
          timeout: 60_000,
          intervals: [2_000],
          message: `the file ${rawName} sent on the raw channel is on the session drive`,
        })
        .toBe(true);
      expect(status(clipStream), 'the raw clipboard stream is not refused').not.toBe(FORBIDDEN);
    } else {
      await expect(page.getByTestId('remote-clipboard-toggle')).toHaveCount(0);
      await expect(page.getByTestId('remote-upload')).toHaveCount(0);
      // The data plane refuses every stream opener of the modified client.
      for (const [what, stream] of [['clipboard', clipStream], ['file', fileStream], ['put', putStream]] as const) {
        await expect
          .poll(() => status(stream), { timeout: 15_000, message: `the ${what} stream ${stream} is refused with ack ${FORBIDDEN} (server opcodes ${channel.opcodes(sentAt)})` })
          .toBe(FORBIDDEN);
      }
      // Nothing reaches the target: no file on any session drive of the kit
      // ray, and no server stream answers the refused ones.
      await page.waitForTimeout(5_000);
      const files = await drive();
      expect(files.includes(rawName), `${rawName} is not on a session drive`).toBe(false);
      expect(files.includes(putName), `${putName} is not on a session drive`).toBe(false);
      expect(channel.since(sentAt).filter((i) => i.opcode === 'ack' && i.args[2] !== FORBIDDEN && [clipStream, fileStream, putStream].includes(i.args[0] ?? '')), 'no acknowledgement from the target for a refused stream').toEqual([]);
    }
    // The display keeps updating after the instructions (the RDP target's
    // xterm sits at the top left; without a window manager the pointer
    // gives it the keyboard focus).
    await channel.expectDrawing();
    expect(channel.closed(), 'the channel is still open').toBeUndefined();
    await expect(page.getByTestId('remote-ended'), 'the session is still open').toHaveCount(0);
  });
});
