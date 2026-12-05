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
// hook kit-drive-files); with them off neither control is offered. That
// the data plane drops clipboard and file instructions a client sends
// anyway is covered by its filter tests (internal/dataplane/remote,
// TestBrowserFilterDropsDisabledTransfers_FR_ACC_05,
// TestClipboardDisabledEndToEnd_FR_ACC_05).
import { test } from '@playwright/test';
import { expect, feature } from '../../framework';
import { kitHook } from '../../framework/kit';
import { loadSecrets } from '../../framework/secrets';
import { application, assignPolicy } from '../http-publishing/apps';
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
  await step(2, async () => {
    const launched = await openRemote(page, profile.portal_url, id, 150_000);
    expect(launched.error, 'the RDP session draws').toBe('');
    if (on) {
      await page.getByTestId('remote-clipboard-toggle').click();
      await page.getByTestId('remote-clipboard-text').fill(`feature tour ${name('clipboard')}`);
      await page.getByTestId('remote-clipboard-send').click();
      await page.getByTestId('remote-upload').setInputFiles({ name: fileName, mimeType: 'text/plain', buffer: Buffer.from(`feature tour ${fileName}\n`) });
    }
  });

  await step('expect', async () => {
    if (on) {
      await expect(page.getByTestId('remote-upload-failed')).toHaveCount(0);
      await expect
        .poll(async () => (await kitHook(profile, ['kit-drive-files'])).split('\n').includes(fileName), {
          timeout: 60_000,
          intervals: [2_000],
          message: `the uploaded file ${fileName} is on the session drive`,
        })
        .toBe(true);
    } else {
      await expect(page.getByTestId('remote-clipboard-toggle')).toHaveCount(0);
      await expect(page.getByTestId('remote-upload')).toHaveCount(0);
    }
    await expect(page.getByTestId('remote-ended'), 'the session is still open').toHaveCount(0);
  });
});
