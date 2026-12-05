// recordings.required-mode (FR-REC-01): in mode required, the data plane
// waits for the control plane to acknowledge the first recording chunk
// before it opens the stream to the target, and ends the session with close
// code 4412 (reason recording_failed) when that does not happen. The tour
// makes the recording store unavailable through the kit hook (the bundled
// MinIO scaled to zero, kit/k3d-hook.sh) and starts it again afterwards.
//
// The run-scoped application asks for credentials (mode prompt), so the
// tour needs no target password: a session that reaches the target's
// credential prompt has started, because the stream opens only after the
// recording has started (internal/dataplane/remote/channel.go, steps 5 to 7).
import { expect, feature } from '../../framework';
import { kitHook } from '../../framework/kit';
import { application, assignPolicy } from '../http-publishing/apps';
import { openRemote } from '../remote-sessions/remote';

feature('recordings.required-mode', async ({ admin, user, apps, profile, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const existing = apps('ssh').find((a) => (a.recording ?? 'off') === 'off');
  if (!existing) throw new Error('the profile names no existing SSH application without recording');
  const template = await application(sys.api, existing.name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);

  const id = await step(1, async () => {
    const created = await sys.api.create<{ id: string }>('/applications', {
      name: name('rec-required'),
      slug: name('rec-required'),
      protocol: 'ssh',
      ray_group_id: template.ray_group_id,
      enabled: true,
      target: { host: template.target.host, port: template.target.port },
      remote: { credentials: { mode: 'prompt' }, recording: { mode: 'required' } },
    });
    cleanup('delete application', () => sys.api.remove(`/applications/${created.id}`));
    await assignPolicy(pa, created.id, template.policy_id!);
    // Registered after the application, so it runs first.
    cleanup('start recording storage', async () => {
      await kitHook(profile, ['recording-storage', 'start']);
    });
    await kitHook(profile, ['recording-storage', 'stop']);
    return created.id;
  });

  const u = await user('user-allowed');
  const ended = u.page.getByTestId('remote-ended');
  let lastReason = 'none';
  await step(2, async () => {
    // Until the data plane knows the new application, the session can end
    // for another reason; only recording_failed counts.
    await expect(async () => {
      await u.page.goto(`${profile.portal_url}/launch/${encodeURIComponent(id)}`, { waitUntil: 'commit', timeout: 30_000 });
      const accept = u.page.locator('[data-testid="recording-accept"], [data-testid="remote-notice-accept"]').first();
      await accept.click({ timeout: 20_000 }).catch(() => undefined);
      await expect(ended).toBeVisible({ timeout: 40_000 });
      lastReason = (await ended.getAttribute('data-reason')) ?? 'none';
      expect(lastReason, 'reason the session ended with').toBe('recording_failed');
    }).toPass({ timeout: 150_000, intervals: [2_000] });
  });

  await step('expect', async () => {
    await expect(u.page.getByTestId('remote-ended-reason')).not.toBeEmpty();
    await kitHook(profile, ['recording-storage', 'start']);
    const launched = await openRemote(u.page, profile.portal_url, id, 120_000);
    expect(
      launched.error === '' || launched.error.startsWith('credential prompt'),
      `with recording storage back the session reaches the target (${launched.error || 'drawn'})`,
    ).toBe(true);
  });
});
