import { expect, feature } from '../../framework';
import { application, assignPolicy, createLike, firstHttpApp } from '../http-publishing/apps';
import { doc, testIdp } from './policy';

feature('policies.change-cuts-session', async ({ admin, user, apps, profile, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const existing = firstHttpApp(apps('http', 'https'));
  const template = await application(sys.api, existing.name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const id = await step(1, async () => {
    const created = await createLike(sys, template, name('cut'));
    await assignPolicy(pa, created, template.policy_id!);
    return created;
  });
  cleanup('delete application', () => sys.api.remove(`/applications/${id}`));
  const host = (await sys.api.get<{ hostname: string }>(`/applications/${id}`)).hostname;
  const u = await user('user-allowed');
  const url = `https://${host}/`;
  // Access means the target's own answer, not any page on the application
  // host: a denied or revoked request also ends on that host
  // (/.zeroray/denied), and an app host without its cookie redirects to the
  // portal.
  let last = '';
  const probe = async () => {
    const res = await u.page.request.get(url, { maxRedirects: 0, failOnStatusCode: false });
    const location = res.headers().location ?? '';
    const body = res.status() === 200 ? await res.text() : '';
    last = `HTTP ${res.status()}${location ? ` to ${location}` : ''}`;
    return {
      allowed: res.status() === 200 && (!existing.expect || body.includes(existing.expect)),
      refused: res.status() === 403 || location.includes('/.zeroray/denied'),
    };
  };
  await step(2, async () => {
    await expect(async () => {
      await u.page.goto(url, { waitUntil: 'domcontentloaded' });
      expect(new URL(u.page.url()).hostname).toBe(host);
      expect((await probe()).allowed, `the target answers the allowed user (${last})`).toBe(true);
    }).toPass({ timeout: 90_000 });
  });
  const nobody = await pa.api.create<{ id: string }>('/policies', {
    name: name('nobody'),
    kind: 'policy',
    document: doc({ rule: 'user', idp: await testIdp(pa.api, profile), in: [name('nobody')] }),
  });
  // Cleanups run last first: the application still references this policy,
  // so it goes first (removing it twice is harmless).
  cleanup('delete deny policy', async () => {
    await sys.api.remove(`/applications/${id}`);
    await pa.api.remove(`/policies/${nobody.id}`);
  });
  const assignedAt = await step(3, async () => {
    await assignPolicy(pa, id, nobody.id);
    return Date.now();
  });
  await step('expect', async () => {
    try {
      await expect.poll(async () => (await probe()).refused, { timeout: 10_000, intervals: [250] }).toBe(true);
    } catch (err) {
      throw new Error(`not refused within 10 seconds of the assignment; last answer ${last}`, { cause: err });
    }
    console.log(`tour: access ended ${Date.now() - assignedAt} ms after the assignment`);
  });
});
