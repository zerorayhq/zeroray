// connectivity.ray-enrollment (FR-CON-01, FR-CON-02): a ray enrolls with a
// one-time token (IF-4), comes online with a short-lived client certificate
// whose renewal is scheduled (renew_after before not_after; the feature
// checks the schedule, it does not wait for a rotation), and the token is
// spent: a second container with
// the same token never joins the group.
import { expect, feature } from '../../framework';
import { cleanupRays, createGroup, issueToken, raysOf, startContainer, waitOnline, type EnrollmentToken, type Ray } from './kitray';

feature('connectivity.ray-enrollment', async ({ admin, profile, name, step, cleanup }) => {
  const a = await admin('system-admin');
  const group = await createGroup(a.api, name('enroll'), cleanup);
  cleanupRays(a.api, group, cleanup);
  const issued = await step(1, () => issueToken(a.api, group, name('enroll-token')));
  const { ray, seconds } = await step(2, async () => {
    const started = Date.now();
    await startContainer(profile, name('ray'), issued.token, cleanup);
    const [online] = await waitOnline(a.api, group, 1, 120_000);
    return { ray: online!, seconds: (Date.now() - started) / 1000 };
  });
  const renamed = name('ray-renamed');
  await step(3, async () => {
    await a.api.patch(`/rays/${ray.id}`, { name: renamed });
    await a.ui.goto(`/rays/${ray.id}`);
    await expect(a.page.getByTestId('detail-rays')).toContainText(renamed);
  });
  // The same token again, in a second container.
  await startContainer(profile, name('ray-again'), issued.token, cleanup);
  await step('expect', async () => {
    expect(seconds, 'seconds from the container start until the ray is online with a tunnel').toBeLessThanOrEqual(60);
    const got = await a.api.get<Ray>(`/rays/${ray.id}`);
    expect(got.name).toBe(renamed);
    expect(got.ray_group_id).toBe(group);
    expect(got.certificate?.serial, 'client certificate').toBeTruthy();
    const notAfter = Date.parse(got.certificate!.not_after);
    const renewAfter = Date.parse(got.certificate!.renew_after ?? '');
    expect(renewAfter, 'the certificate has a renewal time before its expiry (renewal scheduled)').toBeLessThan(notAfter);
    const token = await a.api.get<EnrollmentToken>(`/enrollment-tokens/${issued.id}`);
    expect(token.state).toBe('used');
    expect(token.use_count).toBe(1);
    // Give the second container time to try; it must not add a ray.
    await new Promise((r) => setTimeout(r, 30_000));
    expect((await raysOf(a.api, group)).map((r) => r.id), 'rays of the group after a second enrollment with the same token').toEqual([ray.id]);
    expect((await a.api.get<EnrollmentToken>(`/enrollment-tokens/${issued.id}`)).use_count).toBe(1);
  });
});
