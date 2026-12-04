import { expect, feature } from '../../framework';
import { KeycloakAdmin } from '../../framework/keycloak';
import { application, assignPolicy, createLike, firstHttpApp } from '../http-publishing/apps';
import { doc, testIdp } from '../policies/policy';

// FR-IDN-03: group membership comes from the identity provider at every
// sign-in. An application allowed only for a run-scoped group appears for a
// user after a sign-in that carries the group and is gone after a sign-in
// without it.
feature('login.groups-refresh', async (ctx) => {
  const { admin, user, step, name, cleanup, profile } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const kc = await KeycloakAdmin.connect(profile);
  const group = name('group');
  const groupId = await kc.createGroup(group);
  cleanup('delete the Keycloak group', () => kc.deleteGroup(groupId));

  const idp = await testIdp(sys.api, profile);
  const policy = await pa.api.create<{ id: string }>('/policies', {
    name: name('group-policy'),
    kind: 'policy',
    document: doc({ rule: 'group', idp, in: [group] }),
  });
  cleanup('delete the group policy', () => pa.api.remove(`/policies/${policy.id}`));
  const template = await application(sys.api, firstHttpApp(ctx.apps('http', 'https')).name);
  const appName = name('grp');
  const appId = await createLike(sys, template, appName);
  cleanup('delete the group application', () => sys.api.remove(`/applications/${appId}`));
  await assignPolicy(pa, appId, policy.id);

  const before = await user('user-allowed', { fresh: true });
  const userId = await kc.userId(before.username);
  cleanup('remove the user from the Keycloak group', () => kc.removeFromGroup(userId, groupId));
  const listed = async (u: typeof before) => (await u.api.applications()).some((a) => a.id === appId);
  // Positive control: without the group the application is not offered.
  expect(await listed(before), 'listed before the user is in the group').toBe(false);

  await step(1, async () => {
    await kc.addToGroup(userId, groupId);
    expect(await kc.groupsOf(userId)).toContain(group);
  });
  const withGroup = await step(2, async () => {
    const u = await user('user-allowed', { fresh: true });
    await u.ui.launcher();
    return u;
  });
  await step('expect', async () => {
    await expect.poll(() => listed(withGroup), { timeout: 30_000, message: 'listed after a sign-in with the group' }).toBe(true);
    await withGroup.ui.launcher();
    await expect(withGroup.ui.tile(appName)).toBeVisible();
    await kc.removeFromGroup(userId, groupId);
    const without = await user('user-allowed', { fresh: true });
    await expect.poll(() => listed(without), { timeout: 30_000, message: 'listed after a sign-in without the group' }).toBe(false);
    await without.ui.launcher();
    await expect(without.ui.tile(appName)).toHaveCount(0);
  });
});
