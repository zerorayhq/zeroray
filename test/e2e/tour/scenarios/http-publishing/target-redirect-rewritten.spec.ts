// The echo target's /kit/redirect/self/<path> answers with a 302 to
// http://<the Host it received>/<path>?<query>, its own internal address;
// /kit/redirect/self-port/<path> answers with a 302 to the same host on the
// port the kit was reached on, the application's target port;
// /kit/redirect/elsewhere answers with a 302 to another host
// (test/e2e/cmd/tourkit). The data plane rewrites the first two to the public
// origin and leaves the last alone (ADR-0087 and its amendment for #368,
// FR-ACC-02).
import { expect, feature } from '../../framework';
import { echoApp, type Reflection } from '../../framework/kit';

/** The echo target's redirect to another host (tourkit ElsewhereURL). */
const elsewhere = 'https://elsewhere.tour-kit.invalid/kit/landing?from=echo';

feature('http-publishing.target-redirect-rewritten', async ({ user, apps, name, step }) => {
  const app = echoApp(apps('http', 'https'));
  const u = await user('user-allowed');
  const listed = (await u.api.applications()).find((a) => a.name === app.name);
  if (!listed?.url) throw new Error(`${app.name} is not in the allowed user's launcher`);
  const origin = new URL(listed.url).origin;
  const query = `run=${encodeURIComponent(name('redir'))}&n=1`;
  const self = `${origin}/kit/redirect/self/kit/landed?${query}`;
  let location = '';
  let landed: Reflection | undefined;
  let landedUrl = '';
  await step(1, async () => {
    // The first visit makes the browser's session for the application host.
    await expect(async () => {
      await u.page.goto(listed.url!, { waitUntil: 'domcontentloaded' });
      expect(new URL(u.page.url()).origin).toBe(origin);
      await expect(u.page.getByTestId('echo')).toBeVisible({ timeout: 5_000 });
    }).toPass({ timeout: 90_000 });
    const res = await u.page.request.get(self, { maxRedirects: 0 });
    expect(res.status(), 'the target redirects').toBe(302);
    location = res.headers()['location'] ?? '';
    const page = await u.page.goto(self, { waitUntil: 'domcontentloaded' });
    expect(page?.status(), 'the redirect target loads').toBe(200);
    landedUrl = u.page.url();
    // Every path the echo target does not serve otherwise is its HTML page
    // with the reflection in data-testid="echo".
    landed = JSON.parse(await u.page.getByTestId('echo').innerText()) as Reflection;
  });
  let other = '';
  await step(2, async () => {
    const res = await u.page.request.get(`${origin}/kit/redirect/elsewhere`, { maxRedirects: 0 });
    expect(res.status(), 'the target redirects').toBe(302);
    other = res.headers()['location'] ?? '';
  });
  let ownPort = '';
  await step(3, async () => {
    const res = await u.page.request.get(`${origin}/kit/redirect/self-port/kit/landed?${query}`, { maxRedirects: 0 });
    expect(res.status(), 'the target redirects').toBe(302);
    ownPort = res.headers()['location'] ?? '';
  });
  await step('expect', async () => {
    expect(location, 'Location of the redirect to the target itself').toBe(`${origin}/kit/landed?${query}`);
    expect(landedUrl, 'the browser lands on the public host').toBe(`${origin}/kit/landed?${query}`);
    expect(landed!.path, 'path at the target after the redirect').toBe('/kit/landed');
    expect(landed!.query, 'query at the target after the redirect').toBe(query);
    expect(other, 'Location of the redirect to another host').toBe(elsewhere);
    expect(ownPort, "Location of the redirect to the target's own port").toBe(`${origin}/kit/landed?${query}`);
  });
});
