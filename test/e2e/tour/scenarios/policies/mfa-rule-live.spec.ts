import { expect, feature } from '../../framework';
import type { PortalMe } from '../../framework/api';
import { application, assignPolicy, createLike, firstHttpApp } from '../http-publishing/apps';
import { doc } from './policy';

// An mfa rule is evaluated against the second factor of the live session
// (the amr claim, FR-IDN-04): a policy that asks for a hardware key refuses
// a session signed in with a one-time code, one that asks for a one-time
// code admits it. When the mfa rule is the only failing rule, the refusal
// names the missing second factor (ADR-0065).
feature('policies.mfa-rule-live', async ({ admin, user, apps, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const base = (await pa.api.get<{ document: { root: unknown } }>(`/policies/${template.policy_id}`)).document.root;
  const u = await user('user-totp');
  const me = await u.api.me<PortalMe>();

  const protect = async (suffix: string, methods: string[]) => {
    const policy = await pa.api.create<{ id: string }>('/policies', {
      name: name(`mfa-${suffix}`),
      kind: 'policy',
      document: doc({ all: [base, { rule: 'mfa', methods }] }),
    });
    cleanup(`delete policy ${suffix}`, () => pa.api.remove(`/policies/${policy.id}`));
    const id = await createLike(sys, template, name(`mfa-${suffix}`));
    cleanup(`delete application ${suffix}`, () => sys.api.remove(`/applications/${id}`));
    await assignPolicy(pa, id, policy.id);
    return id;
  };
  const { hwk, otp } = await step(1, async () => ({ hwk: await protect('hwk', ['hwk']), otp: await protect('otp', ['otp']) }));

  const launch = async (id: string) => {
    const res = await u.api.launch(id);
    const body = (await res.json().catch(() => ({}))) as { code?: string; reason?: string };
    return { status: res.status(), reason: body.reason ?? body.code ?? '' };
  };
  let refusedHwk = { status: 0, reason: '' };
  let admittedOtp = { status: 0, reason: '' };
  await step(2, async () => {
    // Applications and policies reach the data plane within seconds; until
    // then the launch answers 404 or no_policy.
    await expect
      .poll(async () => {
        refusedHwk = await launch(hwk);
        return `${refusedHwk.status} ${refusedHwk.reason}`;
      }, { timeout: 60_000, intervals: [1_000] })
      .toBe('403 second_factor_required');
    await expect.poll(async () => (admittedOtp = await launch(otp)).status, { timeout: 60_000, intervals: [1_000] }).toBe(200);
    const host = (await sys.api.get<{ hostname: string }>(`/applications/${otp}`)).hostname;
    await expect(async () => {
      await u.page.goto(`https://${host}/`, { waitUntil: 'domcontentloaded' });
      expect(new URL(u.page.url()).hostname).toBe(host);
      expect(u.page.url()).not.toContain('/.zeroray/');
    }).toPass({ timeout: 60_000 });
  });
  await step('expect', async () => {
    expect(me.session.amr ?? [], 'the session was signed in with a one-time code').toContain('otp');
    expect(me.session.amr ?? []).not.toContain('hwk');
    expect(refusedHwk.reason, 'refusal of the hardware-key policy').toBe('second_factor_required');
    expect(admittedOtp.status, 'the one-time-code policy admits the session').toBe(200);
  });
});
