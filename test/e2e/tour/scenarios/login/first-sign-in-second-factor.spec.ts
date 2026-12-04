import { randomBytes } from 'node:crypto';
import { expect, feature } from '../../framework';
import { addMask } from '../../framework/secrets';
import type { PortalMe } from '../../framework/api';
import { KeycloakAdmin } from '../../framework/keycloak';
import { application, assignPolicy, createLike, firstHttpApp } from '../http-publishing/apps';
import { doc, testIdp } from '../policies/policy';

// FR-IDN-04, issue #169: the sign-in that sets up the second factor counts
// as a second factor. A run-scoped account that has never set one up signs
// in for the first time (a wrong code on the setup page first), and opens an
// application whose policy requires hwk or otp without signing in again.
feature('login.first-sign-in-second-factor', async (ctx) => {
  const { admin, userAccount, step, name, cleanup, profile } = ctx;
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const kc = await KeycloakAdmin.connect(profile);
  // The allowed user's group, so that the application's group rule matches.
  const allowedGroup = 'engineering';
  const account = { username: name('first'), password: randomBytes(18).toString('base64url') };
  addMask(account.password);
  const id = await kc.createUser(account.username, account.password, [allowedGroup]);
  cleanup('delete the Keycloak user', () => kc.deleteUser(id));

  const idp = await testIdp(sys.api, profile);
  const policy = await pa.api.create<{ id: string }>('/policies', {
    name: name('mfa-policy'),
    kind: 'policy',
    document: doc({ all: [{ rule: 'group', idp, in: [allowedGroup] }, { rule: 'mfa', methods: ['hwk', 'otp'] }] }),
  });
  cleanup('delete the second-factor policy', () => pa.api.remove(`/policies/${policy.id}`));
  const template = await application(sys.api, firstHttpApp(ctx.apps('http', 'https')).name);
  const appName = name('mfa');
  const appId = await createLike(sys, template, appName);
  cleanup('delete the second-factor application', () => sys.api.remove(`/applications/${appId}`));
  await assignPolicy(pa, appId, policy.id);
  const hostname = (await sys.api.get<{ hostname: string }>(`/applications/${appId}`)).hostname;

  const u = await step(1, () => userAccount(account, { badSetupCodeFirst: true }));
  const me = await u.api.me<PortalMe>();
  await step(2, async () => {
    await expect(async () => {
      await u.ui.launcher();
      await u.ui.tile(appName).first().click();
      await u.page.waitForURL((url) => url.hostname === hostname, { timeout: 20_000 });
      expect(u.page.url()).not.toContain('/.zeroray/');
    }).toPass({ timeout: 90_000 });
  });
  await step('expect', async () => {
    expect(['webauthn', 'otp'], 'second factor set up at the first sign-in').toContain(u.factor);
    const amr = me.session.amr ?? [];
    expect(amr, 'amr of the first session').toContain(u.factor === 'webauthn' ? 'hwk' : 'otp');
    const res = await u.page.request.get(`https://${hostname}/`, { maxRedirects: 0, failOnStatusCode: false });
    expect(res.status(), 'the application answers without a second-factor denial').toBeLessThan(300);
    expect(res.headers().location ?? '').not.toContain('/.zeroray/');
    expect(u.rejectedBadCode, 'a wrong code on the setup page kept the user at the identity provider').toBe(true);
  });
});
