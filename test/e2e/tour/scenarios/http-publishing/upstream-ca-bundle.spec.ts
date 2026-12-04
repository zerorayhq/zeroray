import { expect, feature } from '../../framework';
import { echoApp } from '../../framework/kit';
import { application, assignPolicy, createLike } from './apps';

// The kit's echo target serves HTTPS on 8443 with a certificate of its own
// CA for its target name; its plain HTTP side hands out that CA and an
// unrelated one (/kit/ca.pem, /kit/other-ca.pem).
const httpsPort = 8443;

feature('http-publishing.upstream-ca-bundle', async ({ admin, user, apps, name, step, cleanup }) => {
  const sys = await admin('system-admin');
  const pa = await admin('policy-admin');
  const echo = echoApp(apps('http', 'https'));
  const template = await application(sys.api, echo.name);
  if (!template.policy_id) throw new Error(`existing application ${template.name} has no policy`);
  const u = await user('user-allowed');
  // The CAs come through the existing echo application, as the user sees it.
  await expect(async () => {
    await u.page.goto(`https://${template.hostname}/`, { waitUntil: 'domcontentloaded' });
    await expect(u.page.getByTestId('echo')).toBeVisible({ timeout: 5_000 });
  }).toPass({ timeout: 90_000 });
  const pem = async (path: string) => {
    const res = await u.page.request.get(`https://${template.hostname}${path}`, { maxRedirects: 0 });
    expect(res.status(), `GET ${path} of the echo target`).toBe(200);
    const text = await res.text();
    expect(text).toContain('BEGIN CERTIFICATE');
    return text;
  };
  const kitCA = await pem('/kit/ca.pem');
  const otherCA = await pem('/kit/other-ca.pem');

  const id = await step(1, async () => {
    const created = await createLike(sys, template, name('ca'), { protocol: 'https', port: httpsPort, tlsVerify: true, caBundle: kitCA });
    cleanup('delete application', () => sys.api.remove(`/applications/${created}`));
    await assignPolicy(pa, created, template.policy_id!);
    return created;
  });
  const stored = await sys.api.get<{ hostname: string; protocol: string; http?: { tls_verify?: boolean; ca_bundle_pem?: string } }>(`/applications/${id}`);
  const url = `https://${stored.hostname}/kit/echo.json`;
  let servedOverTLS = false;
  let wrongStatus = 0;
  await step(2, async () => {
    await expect(async () => {
      await u.page.goto(`https://${stored.hostname}/`, { waitUntil: 'domcontentloaded' });
      expect(new URL(u.page.url()).hostname).toBe(stored.hostname);
      await expect(u.page.getByTestId('echo')).toBeVisible({ timeout: 5_000 });
    }).toPass({ timeout: 90_000 });
    const res = await u.page.request.get(url, { maxRedirects: 0 });
    expect(res.status()).toBe(200);
    servedOverTLS = ((await res.json()) as { tls: boolean }).tls;
    // Replace the bundle with a CA that did not issue the target's certificate.
    await sys.ui.goto(`/applications/${id}`);
    await sys.ui.fill('http.ca_bundle_pem', otherCA);
    await sys.ui.save();
    await expect
      .poll(
        async () => {
          wrongStatus = (await u.page.request.get(url, { maxRedirects: 0, failOnStatusCode: false })).status();
          return wrongStatus;
        },
        { timeout: 60_000, intervals: [1_000] },
      )
      .toBeGreaterThanOrEqual(500);
    await u.page.goto(`https://${stored.hostname}/`, { waitUntil: 'domcontentloaded' });
  });
  await step('expect', async () => {
    expect(stored.protocol).toBe('https');
    expect(stored.http?.tls_verify, 'upstream verification stays on').toBe(true);
    expect(servedOverTLS, 'the target saw a TLS connection').toBe(true);
    expect(wrongStatus, 'status with the unrelated CA').toBeGreaterThanOrEqual(500);
    await expect(u.page.getByTestId('echo'), 'no target content with the wrong bundle').toHaveCount(0);
    await expect(u.page.locator('body')).not.toContainText('BEGIN CERTIFICATE');
    expect((await sys.api.get<{ http?: { ca_bundle_pem?: string } }>(`/applications/${id}`)).http?.ca_bundle_pem?.trim()).toBe(otherCA.trim());
  });
});
