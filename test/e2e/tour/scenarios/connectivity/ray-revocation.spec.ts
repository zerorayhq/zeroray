// connectivity.ray-revocation (FR-CON-05): an application served only by a
// run-scoped kit ray stops answering within 10 seconds of the ray's
// revocation; the revocation is audited and the revoked ray can be deleted.
import { expect, feature } from '../../framework';
import { application, assignPolicy, firstHttpApp } from '../http-publishing/apps';
import { cleanupRays, createGroup, issueToken, startContainer, waitOnline, webApp, type Ray } from './kitray';

feature('connectivity.ray-revocation', async ({ admin, user, apps, profile, name, since, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const group = await createGroup(sys.api, name('revoke'), cleanup);
  const app = await webApp(sys.api, group, name('revoke-app'), cleanup);
  cleanupRays(sys.api, group, cleanup);
  const issued = await issueToken(sys.api, group, name('revoke-token'));
  await startContainer(profile, name('ray'), issued.token, cleanup);
  const [ray] = await waitOnline(sys.api, group, 1, 120_000);
  await assignPolicy(pa, app.id, template.policy_id);

  const u = await user('user-allowed');
  const url = `https://${app.hostname}/`;
  let last = '';
  // The kit ray's target is traefik/whoami: its answer names the container.
  const served = async () => {
    const res = await u.page.request.get(url, { maxRedirects: 0, failOnStatusCode: false, timeout: 5_000 }).catch((e: Error) => e);
    if (res instanceof Error) {
      last = res.message.split('\n')[0]!;
      return false;
    }
    const body = res.status() === 200 ? await res.text() : '';
    last = `HTTP ${res.status()}`;
    return res.status() === 200 && body.includes('Hostname:');
  };
  await step(1, async () => {
    await expect(async () => {
      await u.page.goto(url, { waitUntil: 'domcontentloaded' });
      expect(await served(), `the application answers through the run-scoped ray (${last})`).toBe(true);
    }).toPass({ timeout: 120_000 });
  });
  const revokedAt = await step(2, async () => {
    const at = Date.now();
    const res = await sys.api.raw('POST', `/rays/${ray!.id}:revoke`, { body: { reason: 'Feature tour: revocation within 10 seconds.' } });
    expect(res.status(), 'revokeRay').toBe(200);
    return at;
  });
  let endedAfter = -1;
  try {
    await expect.poll(async () => !(await served()), { timeout: 10_000, intervals: [250] }).toBe(true);
    endedAfter = Date.now() - revokedAt;
  } catch {
    // reported below
  }
  const state = (await sys.api.get<Ray>(`/rays/${ray!.id}`)).state;
  await sys.api.remove(`/rays/${ray!.id}`);
  await step('expect', async () => {
    expect(endedAfter, `requests through the revoked ray failed within 10 seconds (last answer ${last})`).toBeGreaterThanOrEqual(0);
    console.log(`tour: the application stopped answering ${endedAfter} ms after the revocation`);
    expect(state).toBe('revoked');
    // Still refused a few seconds later: the ray cannot reconnect.
    await new Promise((r) => setTimeout(r, 5_000));
    expect(await served(), `still no answer through the revoked ray (${last})`).toBe(false);
    await expect
      .poll(
        async () =>
          (await sys.api.auditSince(since, { class: 'admin', action: 'invoke' })).some(
            (e) => e.target?.id === ray!.id && e.details?.operation === 'revoke',
          ),
        { timeout: 30_000, message: 'audited revocation (admin invoke, operation revoke)' },
      )
      .toBe(true);
    expect((await sys.api.raw('GET', `/rays/${ray!.id}`)).status(), 'the revoked ray was deleted').toBe(404);
  });
});
