import { expect, feature } from '../../framework';
import { echoApp, KitServices, pushVerdict, webhookSecret, type Reflection } from '../../framework/kit';
import { doc } from '../policies/policy';
import { application, assignPolicy, createLike } from './apps';

// IF-6 appHostDenied (ADR-0094 item 4): a pending webhook decision (section
// 7.4, FR-POL-05) sends the browser to the waiting page with return_to set
// to the requested path and query, and the waiting page, by itself, opens
// exactly that page again once the external system allows. return_to never
// leaves the application host (FR-IDN-05).
feature('http-publishing.pending-returns-to-path', async ({ admin, user, apps, profile, name, step, cleanup }) => {
  const kit = await KitServices.open(profile.webhook_stub);
  cleanup('close the kit client', () => kit.dispose());
  const info = await kit.info();
  const key = name('hook');
  const secret = webhookSecret();
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const template = await application(sys.api, echoApp(apps('http', 'https')).name);

  const { appId, endpointId } = await step(1, async () => {
    await kit.setHook(key, 'pending');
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
      name: name('pending-return'),
      kind: 'policy',
      document: doc({ rule: 'webhook', endpoint: endpoint.id, on_pending: 'pending', on_error: 'deny' }),
    });
    cleanup('delete webhook policy', () => pa.api.remove(`/policies/${policy.id}`));
    const created = await createLike(sys, template, name('pending-return'));
    cleanup('delete application', () => sys.api.remove(`/applications/${created}`));
    await assignPolicy(pa, created, policy.id);
    return { appId: created, endpointId: endpoint.id };
  });
  // Assigning the policy revokes the application's grants with a scope
  // revocation whose revoked_at is the commit time rounded up to the next
  // second plus a 2-second replica clock allowance (api/spec/access-grant.md
  // section 3). A grant issued until then has an iat that is not after it,
  // so the data plane refuses it and answers the denied page with reason
  // error, which does not retry. A grant issued from this time on (the
  // commit happened before assignPolicy returned) has a later iat, so no
  // decision may allow before it.
  const revocationSettled = Date.now() + 4_000;
  const host = (await sys.api.get<{ hostname: string }>(`/applications/${appId}`)).hostname;
  const deepPath = '/uxt-return/reports/2026';
  const deepQuery = 'view=month&n=1';
  const deep = `https://${host}${deepPath}?${deepQuery}`;
  const u = await user('user-allowed');

  let waiting: URL | undefined;
  await step(2, async () => {
    // The application and its policy reach the data plane within seconds;
    // until then the address answers not found or no_policy.
    await expect(async () => {
      await u.page.goto(deep, { waitUntil: 'domcontentloaded' });
      const at = new URL(u.page.url());
      expect(at.hostname, 'the waiting page is on the application host').toBe(host);
      expect(at.pathname).toBe('/.zeroray/denied');
      expect(at.searchParams.get('reason'), 'the waiting page').toBe('pending');
      waiting = at;
    }).toPass({ timeout: 90_000 });
    await expect(u.page.getByTestId('pending'), 'the waiting page shows').toBeVisible();
  });

  let landed: URL | undefined;
  let seen: Reflection | undefined;
  await step(3, async () => {
    // Allow every decision the stub left pending (in the k3d profile a new
    // connection can arrive with another node's address, which is a new
    // request context with its own decision, issue #273). The test never
    // navigates here: the waiting page retries by itself.
    // Wait for the end of the revocation window (one second of margin).
    // The pending window of the first call (10 seconds, ADR-0036) started
    // after the policy assignment, so it is still open after this wait.
    const settle = revocationSettled - Date.now();
    if (settle > 0) await u.page.waitForTimeout(settle + 1_000);
    // Later decisions get their allow from the stub directly.
    await kit.setHook(key, 'allow', { ttl: 600, reason: 'tour: allow' });
    const pushed = new Set<string>();
    let firstPush: { status: number; text: string } | undefined;
    const landing = expect
      .poll(
        async () => {
          for (const c of (await kit.calls(key)).filter((c) => c.answered === 202)) {
            const id = c.body.decision_id;
            if (!id || pushed.has(id)) continue;
            const first = pushed.size === 0;
            pushed.add(id);
            const res = await pushVerdict(profile, endpointId, secret, { decision_id: id, verdict: 'allow', ttl: 600, reason: 'tour: allow' });
            // A later decision whose window already ended may refuse it.
            if (first) firstPush = res;
          }
          if (firstPush && firstPush.status !== 200) return `allow refused: ${firstPush.status}`;
          const at = new URL(u.page.url());
          return `${at.hostname}${at.pathname}${at.search}`;
        },
        { timeout: 60_000, intervals: [500] },
      )
      .toBe(`${host}${deepPath}?${deepQuery}`);
    try {
      await landing;
    } finally {
      // The decision of the waiting page must still have been pending when
      // the allow was pushed; a missed 10-second pending window (ADR-0036)
      // fails with this message instead of a mere timeout.
      if (firstPush) expect(firstPush.status, `pushed allow: ${firstPush.text}`).toBe(200);
    }
    landed = new URL(u.page.url());
    const text = await u.page.getByTestId('echo').textContent({ timeout: 10_000 });
    seen = JSON.parse(text ?? '{}') as Reflection;
  });

  await step('expect', async () => {
    expect(waiting?.searchParams.get('return_to'), 'return_to of the waiting page').toBe(`${deepPath}?${deepQuery}`);
    expect(landed?.hostname, 'the waiting page stayed on the application host').toBe(host);
    expect(seen?.path, 'path at the target').toBe(deepPath);
    expect(seen?.query, 'query at the target').toBe(deepQuery);
  });
});
