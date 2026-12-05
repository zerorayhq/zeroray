// remote-sessions.prompted-credentials (FR-ACC-06): an application with
// credentials mode prompt asks the user for the target account in the
// portal's credential dialog (Guacamole "required"); the session draws once
// the account is entered, and the application stores nothing.
//
// The feature uses the kit's VNC target: guacd (1.6.0) asks for a missing
// VNC password with "required", while for SSH it asks in the terminal
// ("Login as:") and never sends "required", so an SSH target shows no
// dialog. The VNC target's password is the remote_target password; the
// dialog asks only for the fields guacd names.
//
// The target account is the secrets file's remote_target (capability
// target-account). This feature runs without a Playwright trace, and the
// password reaches the page through an exposed function rather than a
// recorded fill (launchPrompted), so it cannot land in the evidence.
import { test } from '@playwright/test';
import { expect, feature } from '../../framework';
import { loadSecrets } from '../../framework/secrets';
import { application, assignPolicy } from '../http-publishing/apps';
import { launchPrompted } from './remote';

test.use({ trace: 'off' });

type App = { id: string; remote?: { credentials?: { mode?: string; username?: string | null } } };

feature('remote-sessions.prompted-credentials', async ({ admin, user, apps, profile, name, step, cleanup }) => {
  const account = loadSecrets().remote_target;
  if (!account) throw new Error('the secrets file has no remote_target');
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const existing = apps('vnc').find((a) => (a.recording ?? 'off') === 'off');
  if (!existing) throw new Error('the profile names no existing VNC application without recording');
  const template = await application(sys.api, existing.name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);

  const id = await step(1, async () => {
    const created = await sys.api.create<{ id: string }>('/applications', {
      name: name('prompted'),
      slug: name('prompted'),
      protocol: 'vnc',
      ray_group_id: template.ray_group_id,
      enabled: true,
      target: { host: template.target.host, port: template.target.port },
      remote: { credentials: { mode: 'prompt' }, recording: { mode: 'off' } },
    });
    cleanup('delete application', () => sys.api.remove(`/applications/${created.id}`));
    await assignPolicy(pa, created.id, template.policy_id!);
    return created.id;
  });

  const u = await user('user-allowed', { fresh: true });
  const launched = await step(2, () => launchPrompted(u.page, profile.portal_url, id, account));

  await step('expect', async () => {
    expect(launched.prompts, 'credential dialogs answered').toBeGreaterThan(0);
    await expect.poll(launched.syncsAfterEntry, { timeout: 60_000, message: 'the session draws after the entry' }).toBeGreaterThan(0);
    await expect(u.page.getByTestId('remote-ended')).toHaveCount(0);
    const stored = await sys.api.get<App>(`/applications/${id}`);
    expect(stored.remote?.credentials?.mode, 'credentials mode after the session').toBe('prompt');
    expect(stored.remote?.credentials?.username ?? null, 'stored target user name').toBeNull();
    expect(JSON.stringify(stored).includes(account.password), 'the application holds the entered password').toBe(false);
  });
});
