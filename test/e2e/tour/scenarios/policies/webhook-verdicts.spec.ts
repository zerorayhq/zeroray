import { expect, feature } from '../../framework';
import { KitServices, pushVerdict, validCallSignature, webhookSecret, type HookCall } from '../../framework/kit';
import { application, assignPolicy, createLike, firstHttpApp } from '../http-publishing/apps';
import { doc } from './policy';

// IF-9 (api/openapi/webhook.yaml, section 7.4): a webhook rule asks the
// kit's stub; a 202 answer leaves the decision pending until a verdict is
// pushed, a verdict answers only the application and request context of its
// call (issue #273), and a pushed deny for the user revokes access within
// 10 seconds.
feature('policies.webhook-verdicts', async ({ admin, user, apps, profile, name, step, cleanup }) => {
  const kit = await KitServices.open(profile.webhook_stub);
  cleanup('close the kit client', () => kit.dispose());
  const info = await kit.info();
  const key = name('hook');
  const secret = webhookSecret();
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const template = await application(sys.api, firstHttpApp(apps('http', 'https')).name);

  const { appId, otherAppId, endpointId } = await step(1, async () => {
    await kit.setHook(key, 'deny', { ttl: 1, reason: 'tour: deny first' });
    cleanup('forget the stub hook', () => kit.deleteHook(key));
    const endpoint = await pa.api.create<{ id: string }>('/webhook-endpoints', {
      name: key,
      url: info.webhook_base_url + encodeURIComponent(key),
      hmac_secret: secret,
      ca_bundle_pem: await kit.ca(),
      timeout_ms: 5000,
      default_ttl_seconds: 300,
    });
    cleanup('delete webhook endpoint', () => pa.api.remove(`/webhook-endpoints/${endpoint.id}`));
    const policy = await pa.api.create<{ id: string }>('/policies', {
      name: name('webhook'),
      kind: 'policy',
      document: doc({ rule: 'webhook', endpoint: endpoint.id, on_pending: 'pending', on_error: 'deny' }),
    });
    cleanup('delete webhook policy', () => pa.api.remove(`/policies/${policy.id}`));
    const created = await createLike(sys, template, name('hooked'));
    cleanup('delete application', () => sys.api.remove(`/applications/${created}`));
    await assignPolicy(pa, created, policy.id);
    // A second application with the same webhook rule.
    const other = await createLike(sys, template, name('hooked2'));
    cleanup('delete second application', () => sys.api.remove(`/applications/${other}`));
    await assignPolicy(pa, other, policy.id);
    return { appId: created, otherAppId: other, endpointId: endpoint.id };
  });
  const host = (await sys.api.get<{ hostname: string }>(`/applications/${appId}`)).hostname;
  const url = `https://${host}/`;
  const otherHost = (await sys.api.get<{ hostname: string }>(`/applications/${otherAppId}`)).hostname;
  const otherUrl = `https://${otherHost}/`;
  const u = await user('user-allowed');
  // Checked with the browser itself, so every decision sees the same user
  // agent and client hints and therefore the same webhook request inputs
  // (the verdict cache is per inputs, issue #273).
  const refused = async () => {
    const res = await u.page.goto(url, { waitUntil: 'domcontentloaded' });
    return res?.status() === 403 || u.page.url().includes('/.zeroray/denied');
  };

  let deniedFirst = false;
  let sawPending = false;
  let pendingCall: HookCall | undefined;
  await step(2, async () => {
    // The stub answers deny: the user is refused.
    await expect(async () => {
      await u.page.goto(url, { waitUntil: 'domcontentloaded' });
      expect(u.page.url()).toContain('/.zeroray/denied');
      expect(new URL(u.page.url()).searchParams.get('reason')).toBe('policy_denied');
    }).toPass({ timeout: 90_000 });
    deniedFirst = true;
    // The stub answers 202: the user waits on the pending page.
    await kit.setHook(key, 'pending');
    await expect(async () => {
      await u.page.goto(url, { waitUntil: 'domcontentloaded' });
      expect(new URL(u.page.url()).searchParams.get('reason'), 'the waiting page').toBe('pending');
      pendingCall = (await kit.calls(key)).filter((c) => c.answered === 202).at(-1);
      expect(pendingCall?.body.decision_id, 'a call the stub answered with 202').toBeTruthy();
    }).toPass({ timeout: 60_000 });
    sawPending = true;
    // The external system answers that decision with allow; the user gets in.
    // In the k3d profile each new connection can arrive with the address of
    // another node (externalTrafficPolicy Cluster), which is a new request
    // context with its own decision (issue #273), so every decision the stub
    // left pending is answered the same way until the user is in.
    const pushed = new Set<string>();
    const pushPending = async () => {
      for (const c of (await kit.calls(key)).filter((c) => c.answered === 202)) {
        const id = c.body.decision_id;
        if (!id || pushed.has(id)) continue;
        pushed.add(id);
        const res = await pushVerdict(profile, endpointId, secret, { decision_id: id, verdict: 'allow', ttl: 600, reason: 'tour: allow' });
        // A decision whose pending window already ended refuses the verdict.
        if (id === pendingCall!.body.decision_id) expect(res.status, `pushed allow: ${res.text}`).toBe(200);
      }
    };
    await pushPending();
    await expect(async () => {
      if (u.page.url().includes('/.zeroray/')) {
        await pushPending();
        await u.page.goto(url, { waitUntil: 'domcontentloaded' });
      }
      expect(new URL(u.page.url()).hostname).toBe(host);
      expect(u.page.url()).not.toContain('/.zeroray/');
    }).toPass({ timeout: 60_000 });
    // From here on the stub allows, so a later change of client address on
    // the first application does not leave the user waiting.
    await kit.setHook(key, 'allow', { ttl: 600, reason: 'tour: allow' });
  });
  let otherDenied = false;
  await step(3, async () => {
    // The stub now answers deny. The allow pushed for the first application
    // is not reused for the second one: its decision calls the stub again
    // and the user is refused there.
    await kit.setHook(key, 'deny', { ttl: 600, reason: 'tour: deny for the second application' });
    await expect(async () => {
      await u.page.goto(otherUrl, { waitUntil: 'domcontentloaded' });
      expect(u.page.url()).toContain('/.zeroray/denied');
      expect(new URL(u.page.url()).searchParams.get('reason')).toBe('policy_denied');
    }).toPass({ timeout: 60_000 });
    const otherCalls = (await kit.calls(key)).filter((c) => c.body.application?.id === otherAppId);
    expect(otherCalls.length, 'calls for the second application').toBeGreaterThanOrEqual(1);
    otherDenied = true;
    // The first application is still allowed (the stub allows again, since a
    // new client address there is a new context that asks it).
    await kit.setHook(key, 'allow', { ttl: 600, reason: 'tour: allow' });
    await expect.poll(refused, { timeout: 30_000 }).toBe(false);
  });
  const who = pendingCall!.body.user;
  let pushedAt = 0;
  await step(4, async () => {
    expect(who?.idp_id && who?.subject, 'the call names the user').toBeTruthy();
    const res = await pushVerdict(profile, endpointId, secret, { user: { idp_id: who!.idp_id!, subject: who!.subject! }, verdict: 'deny', ttl: 600, reason: 'tour: deny pushed' });
    pushedAt = Date.now();
    expect(res.status, `pushed deny: ${res.text}`).toBe(200);
  });
  await step('expect', async () => {
    expect(deniedFirst, 'refused while the stub answered deny').toBe(true);
    expect(sawPending, 'waiting page while the stub answered 202').toBe(true);
    expect(otherDenied, 'the second application asked the stub again').toBe(true);
    await expect.poll(refused, { timeout: 10_000, intervals: [250] }).toBe(true);
    console.log(`tour: access ended ${Date.now() - pushedAt} ms after the pushed deny`);
    const calls = await kit.calls(key);
    expect(calls.length, 'calls of the webhook rule').toBeGreaterThanOrEqual(3);
    for (const c of calls) {
      expect(validCallSignature(c, secret), `signature of call ${c.headers['Zeroray-Webhook-Id']}`).toBe(true);
      expect(c.body.endpoint_id).toBe(endpointId);
    }
  });
});
