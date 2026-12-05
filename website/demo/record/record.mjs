// Records the two website demo videos against a live k3d installation
// (website/demo/README.md). Run from test/e2e/tour, where @playwright/test
// and the feature tour's sign-in helper live; the workflow copies this file
// there. Sign-ins happen in the tour's untraced child process, so no
// identity provider page, password or one-time code is ever recorded.
//
// Every scene is a separate clip; assemble.sh joins them with title cards.
import { spawn, execSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync, existsSync, readdirSync, renameSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium, webkit } from '@playwright/test';

const here = dirname(fileURLToPath(import.meta.url));
const env = (k, d) => process.env[k] ?? d;
const OUT = env('DEMO_OUT', '/tmp/demo');
const API_BASE = env('ZERORAY_E2E_ADMIN_URL').replace(/\/+$/, ''); // .../api/admin/v1
const ADMIN = new URL(API_BASE).origin;
const PORTAL = env('ZERORAY_E2E_PORTAL_URL');
const IDP = env('ZERORAY_E2E_IDP_ID');
const fixture = JSON.parse(readFileSync(env('ZERORAY_E2E_BROWSER_FIXTURE'), 'utf8'));
const SIZE = { width: 1280, height: 720 };
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
mkdirSync(join(OUT, 'debug'), { recursive: true });

// ---------- Admin API (setup that the videos do not show) ----------
async function api(method, path, body, token = env('ZERORAY_E2E_ADMIN_TOKEN'), extra = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...extra },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text.slice(0, 300)}`);
  return { body: text ? JSON.parse(text) : {}, etag: res.headers.get('etag') };
}
const policyApi = (m, p, b, extra) => api(m, p, b, env('ZERORAY_E2E_POLICY_ADMIN_TOKEN'), extra);
async function assignPolicy(appId, policyId) {
  const cur = await api('GET', `/applications/${appId}`);
  return policyApi('PUT', `/applications/${appId}/policy`, { policy_id: policyId }, { 'If-Match': cur.etag ?? '*' });
}
async function patch(path, body, viaPolicy = false) {
  const call = viaPolicy ? policyApi : api;
  const cur = await call('GET', path);
  return call('PATCH', path, body, { 'If-Match': cur.etag ?? '*', 'Content-Type': 'application/merge-patch+json' });
}

// ---------- Sign-in through the tour's untraced child ----------
function signIn(browser, surface, username, password) {
  const tourDir = here;
  const outFile = join(OUT, 'debug', `signin-${surface}-${username}-${browser}.json`);
  const profile = {
    name: 'k3d', kind: 'k3d', portal_url: PORTAL, admin_url: ADMIN, tls_insecure: true, resolve: [],
    idp_issuer: env('UXT_IDP_ISSUER', ''), capabilities: [], existing_apps: [], browsers: [browser], mutable: true,
  };
  return new Promise((done, fail) => {
    const child = spawn(process.execPath,
      ['--no-warnings', '--import', pathToFileURL(join(tourDir, 'framework/ts-loader.mjs')).href, join(tourDir, 'framework/signin-child.ts'), outFile],
      { stdio: ['pipe', 'inherit', 'inherit'], env: process.env });
    child.stdin.end(JSON.stringify({ browser, profile, account: { username, password }, surface }));
    child.on('close', () => {
      const r = existsSync(outFile) ? JSON.parse(readFileSync(outFile, 'utf8')) : {};
      writeFileSync(outFile, '{}'); // drop the cookies from disk once read
      if (r.result) done(r.result.state);
      else fail(new Error(`sign-in ${username}@${surface}: ${r.error ?? 'no result'}`));
    });
  });
}

// ---------- Recording helpers ----------
async function caption(page, title, sub = '') {
  // Inline styles through the CSSOM: the products' Content-Security-Policy blocks injected <style> elements.
  await page.evaluate(([t, s]) => {
    let el = document.getElementById('zr-cap');
    if (!el) {
      el = document.createElement('div');
      el.id = 'zr-cap';
      Object.assign(el.style, {
        position: 'fixed', left: '50%', bottom: '28px', transform: 'translateX(-50%)', zIndex: '2147483647',
        maxWidth: '86%', padding: '12px 22px', borderRadius: '12px', background: 'rgba(1,4,42,.93)', color: '#fff',
        font: '600 21px/1.35 ui-sans-serif,system-ui,sans-serif', boxShadow: '0 8px 30px rgba(0,0,0,.35)',
        border: '1px solid rgba(106,124,254,.6)', textAlign: 'center', pointerEvents: 'none',
      });
      document.documentElement.appendChild(el);
    }
    el.textContent = '';
    el.append(t);
    if (s) {
      const sm = document.createElement('small');
      Object.assign(sm.style, { display: 'block', fontWeight: '500', fontSize: '15px', color: '#c9cff5', marginTop: '3px' });
      sm.textContent = s;
      el.append(sm);
    }
    el.style.display = t ? '' : 'none';
  }, [title, sub]).catch(() => {});
}
const pause = (page, ms) => page.waitForTimeout(ms);

class Recorder {
  constructor(video) { this.video = video; this.n = 0; this.failures = []; mkdirSync(join(OUT, video), { recursive: true }); }
  async scene(name, browserType, state, fn, opts = {}) {
    this.n += 1;
    const id = `${String(this.n).padStart(2, '0')}-${name}`;
    const dir = join(OUT, this.video, `tmp-${id}`);
    const b = await browserType.launch();
    // Headless Chromium says "HeadlessChrome" in its User-Agent and in its Client Hints brands,
    // and browser rules treat that as an unknown browser. Client Hints win over the User-Agent,
    // so both are overridden through the DevTools protocol (an extra header would be merged
    // with the real one).
    const ctx = await b.newContext({ viewport: SIZE, recordVideo: { dir, size: SIZE }, ignoreHTTPSErrors: true, storageState: state, ...opts });
    if (browserType.name() === 'chromium') {
      const probe = await b.newPage();
      const userAgent = (await probe.evaluate(() => navigator.userAgent)).replace('HeadlessChrome/', 'Chrome/');
      await probe.close();
      const full = (userAgent.match(/Chrome\/([\d.]+)/) || [])[1] || '140.0.0.0';
      const major = full.split('.')[0];
      const brands = [{ brand: 'Google Chrome', version: major }, { brand: 'Chromium', version: major }, { brand: 'Not_A Brand', version: '24' }];
      const override = {
        userAgent,
        userAgentMetadata: { brands, fullVersionList: brands.map((x) => ({ ...x, version: x.brand === 'Not_A Brand' ? '24.0.0.0' : full })), fullVersion: full, platform: 'Linux', platformVersion: '', architecture: 'x86', model: '', mobile: false },
      };
      const apply = async (pg) => { const cdp = await ctx.newCDPSession(pg); await cdp.send('Emulation.setUserAgentOverride', override); };
      ctx.on('page', (pg) => { apply(pg).catch(() => {}); });
      const orig = ctx.newPage.bind(ctx);
      ctx.newPage = async () => { const pg = await orig(); await apply(pg); return pg; };
    }
    const page = await ctx.newPage();
    log(`${this.video}/${id}`);
    try {
      await fn(page, ctx);
    } catch (err) {
      this.failures.push(`${id}: ${err.message.split('\n')[0]}`);
      log(`  FAILED ${err.message.split('\n')[0]}`);
      await page.screenshot({ path: join(OUT, 'debug', `${this.video}-${id}.png`) }).catch(() => {});
      const aria = await page.locator('body').ariaSnapshot().catch(() => '');
      writeFileSync(join(OUT, 'debug', `${this.video}-${id}.aria.txt`), `${page.url()}\n${aria}`);
    }
    await ctx.close();
    await b.close();
    const files = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.webm')) : [];
    if (files[0]) renameSync(join(dir, files[0]), join(OUT, this.video, `${id}.webm`));
  }
  async card(name, title, sub, seconds = 3.5) {
    await this.scene(name, chromium, undefined, async (page) => {
      await page.setContent(cardHtml(title, sub));
      await pause(page, seconds * 1000);
    });
  }
}

function cardHtml(title, sub) {
  const esc = (s) => s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  return `<!doctype html><meta charset="utf-8"><style>
  html,body{margin:0;height:100%;background:radial-gradient(800px 420px at 85% -10%,rgba(196,0,245,.35),transparent 60%),radial-gradient(700px 420px at -10% 40%,rgba(0,240,255,.2),transparent 60%),#01042a;color:#fff;font-family:ui-sans-serif,system-ui,sans-serif}
  .w{height:100%;display:flex;flex-direction:column;justify-content:center;padding:0 110px}
  .r{height:3px;width:240px;background:linear-gradient(90deg,#00f0ff,#6a7cfe,#c400f5);margin-bottom:34px;border-radius:2px}
  h1{font-size:58px;line-height:1.08;margin:0 0 18px;letter-spacing:-.02em;max-width:17ch}
  p{font-size:26px;color:#c9cff5;margin:0;max-width:36em;line-height:1.4}
  .b{position:absolute;left:110px;bottom:56px;font-size:20px;color:#8f9cff;font-weight:700;letter-spacing:.04em}</style>
  <div class="w"><div class="r"></div><h1>${esc(title)}</h1><p>${esc(sub)}</p></div><div class="b">ZeroRay · zeroray.io</div>`;
}

function terminalHtml(lines) { // lines are HTML
  return `<!doctype html><meta charset="utf-8"><style>
  body{margin:0;background:#0b0f33;font:16px/1.55 ui-monospace,Menlo,Consolas,monospace;color:#e8ecff}
  .bar{height:34px;background:#11164a;display:flex;align-items:center;gap:8px;padding:0 14px}.bar i{width:12px;height:12px;border-radius:50%;background:#2c3378;display:block}
  pre{margin:0;padding:22px 26px;white-space:pre-wrap;height:calc(100vh - 34px);overflow:hidden}
  .p{color:#00f0ff}.ok{color:#4fd6a0}.dim{color:#7f88c7}</style>
  <div class="bar"><i></i><i></i><i></i></div><pre id="t"></pre>
  <script>const L=${JSON.stringify(lines)};let i=0;const t=document.getElementById('t');
  function step(){if(i>=L.length)return;t.innerHTML+=L[i]+'\\n';i++;const pre=t;while(pre.scrollHeight>pre.clientHeight&&pre.firstChild){pre.innerHTML=pre.innerHTML.split('\\n').slice(1).join('\\n')}setTimeout(step,i<3?700:260)}step();</script>`;
}

// The data plane answers a denied request with its own page, on the application's address.
async function denied(page) {
  return page.getByText('Access denied', { exact: true }).isVisible().catch(() => false);
}

// ---------- Setup through the API ----------
async function setup() {
  const apps = (await api('GET', '/applications')).body.items;
  const tmpl = apps.find((a) => a.id === fixture.app_id);
  const basePolicy = (await policyApi('GET', `/policies/${tmpl.policy_id}`)).body;
  const groupRule = JSON.parse(JSON.stringify(basePolicy.document.root));
  const staff = await policyApi('POST', '/policies', {
    name: 'Engineering staff', kind: 'policy',
    description: 'Members of the engineering group, signed in with a second factor.',
    document: { schema: 'zeroray.policy/v1', timezone: 'Europe/Prague', root: groupRule },
  });
  // Policy Administrator in the admin UI for the realm group "contractors" is not needed;
  // System Administrator for zeroray-admins (alice) is.
  const maps = (await api('GET', '/admin-role-mappings')).body.items ?? [];
  if (!maps.some((m) => m.group_id === 'zeroray-admins')) {
    await api('POST', '/admin-role-mappings', { idp_id: IDP, group_id: 'zeroray-admins', group_display_name: 'zeroray-admins', role: 'System Administrator' });
  }
  const idp = await api('GET', `/identity-providers/${IDP}`);
  return { tmpl, staffPolicy: staff.body, groupRule, idp: idp.body };
}

// ---------- Video 1: install, publish, operate ----------
async function boring(ctx) {
  const r = new Recorder('walkthrough');
  const { tmpl, staffPolicy } = ctx;
  await r.card('title', 'Install, publish, operate', 'ZeroRay from an empty cluster to a recorded remote session, in a few minutes.', 4);

  const installLines = readFileSync(env('INSTALL_LOG'), 'utf8').split('\n')
    .filter((l) => /k3d-install: /.test(l) && !/diagnostic|E2E|token|password|secret/i.test(l))
    .map((l) => l.replace(/^\S+ k3d-install: /, '').trim()).filter(Boolean).slice(0, 40);
  await r.scene('install', chromium, undefined, async (page) => {
    await page.setContent(terminalHtml([
      '$ helm install zeroray oci://ghcr.io/zerorayhq/zeroray/charts/zeroray -f values.yaml',
      ...installLines.map((l) => `<span class="dim">›</span> ${l.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]))}`),
      '<span class="ok">✓ control plane, data plane and ray are ready</span>',
    ]));
    await caption(page, 'Install with Helm', 'Here on a local k3d cluster; on one Ubuntu server it is a single command.');
    await pause(page, Math.min(4000 + installLines.length * 300, 16000));
  });

  const adminState = await signIn('chrome', 'admin', 'alice', env('ALICE_PASSWORD'));
  const userState = await signIn('chrome', 'portal', env('ZERORAY_E2E_ALLOWED_USER', 'bob'), env('ZERORAY_E2E_ALLOWED_PASSWORD'));

  let appId = '';
  await r.scene('dashboard', chromium, adminState, async (page) => {
    await page.goto(`${ADMIN}/`);
    await page.getByTestId('principal').waitFor({ timeout: 30000 });
    await caption(page, 'The admin UI', 'Signed in through the identity provider, with a second factor.');
    await pause(page, 3500);
    await page.goto(`${ADMIN}/rays`).catch(() => {});
    await caption(page, 'Rays run next to your applications', 'They dial out to the data plane: no inbound firewall rules.');
    await pause(page, 3500);
  });

  await r.scene('publish-app', chromium, adminState, async (page) => {
    await page.goto(`${ADMIN}/applications`);
    await page.getByTestId('create').waitFor({ timeout: 30000 });
    await caption(page, 'Publish an internal web application');
    await pause(page, 1500);
    await page.getByTestId('create').click();
    const fill = async (path, value) => {
      const el = page.locator(`[data-testid="field-${path}"]`);
      await el.waitFor({ timeout: 15000 });
      const tag = await el.evaluate((n) => n.tagName.toLowerCase());
      if (tag === 'select') await el.selectOption(value);
      else await el.pressSequentially(value, { delay: 45 });
    };
    await fill('name', 'Team wiki');
    await fill('slug', 'wiki');
    await fill('protocol', tmpl.protocol);
    await fill('target.host', tmpl.target.host);
    await page.locator('[data-testid="field-target.port"]').fill(String(tmpl.target.port));
    await fill('ray_group_id', tmpl.ray_group_id);
    await caption(page, 'Name, internal address, and the ray group that can reach it');
    await pause(page, 2000);
    await page.getByTestId('save').click();
    await page.getByTestId('detail-applications').waitFor({ timeout: 30000 });
    appId = /\/applications\/([0-9a-f-]{36})/.exec(page.url())?.[1] ?? '';
    await caption(page, 'Published at wiki.<your domain>', 'Nobody can open it yet: no policy, no access.');
    await pause(page, 3000);
  });
  if (appId) await assignPolicy(appId, staffPolicy.id).catch((e) => log('assign', e.message));

  await r.scene('policy', chromium, adminState, async (page) => {
    await page.goto(`${ADMIN}/policies/${staffPolicy.id}`);
    await pause(page, 1500);
    await caption(page, 'A policy decides who gets in', 'Here: the engineering group. Policies are written by a separate Policy Administrator role.');
    await pause(page, 4500);
  });

  await r.scene('portal', chromium, userState, async (page) => {
    await page.goto(`${PORTAL}/`);
    await page.locator('[data-testid="app-list"]').waitFor({ timeout: 30000 });
    await caption(page, 'Users see only what they may open', 'Any modern browser. Nothing to install.');
    await pause(page, 3500);
    const tile = page.getByTestId('app').filter({ hasText: 'Team wiki' }).first();
    for (let i = 0; i < 12 && !(await tile.isVisible()); i++) { await pause(page, 5000); await page.reload(); }
    await tile.click();
    await page.waitForLoadState('domcontentloaded');
    await pause(page, 1000);
    await caption(page, 'The internal app, through the ray', 'This sample app echoes the request, including the identity headers ZeroRay adds.');
    await pause(page, 4500);
  });

  const ssh = (fixture.remote_apps ?? []).find((a) => a.protocol === 'ssh');
  if (ssh) {
    await r.scene('ssh', chromium, userState, async (page) => {
      await page.goto(`${PORTAL}/`);
      await page.locator('[data-testid="app-list"]').waitFor({ timeout: 30000 });
      await page.getByTestId('app').filter({ hasText: ssh.name }).first().click();
      await pause(page, 6000);
      await caption(page, 'SSH, RDP and VNC run in the browser too', 'Sessions can be recorded for later replay.');
      await page.keyboard.type('uname -a && uptime\n', { delay: 60 }).catch(() => {});
      await pause(page, 5000);
    });
  }

  await r.scene('operate', chromium, adminState, async (page) => {
    await page.goto(`${ADMIN}/sessions`).catch(() => {});
    await pause(page, 1500);
    await caption(page, 'Live sessions, with one-click termination');
    await pause(page, 3500);
    await page.goto(`${ADMIN}/audit-events`).catch(() => {});
    await pause(page, 1500);
    await caption(page, 'Every access and admin change in a hash-chained audit log', 'Export it to your SIEM as CEF or syslog.');
    await pause(page, 4500);
    await page.goto(`${ADMIN}/recordings`).catch(() => {});
    await pause(page, 1500);
    await caption(page, 'Recorded remote sessions, ready to replay');
    await pause(page, 4000);
  });
  await r.card('end', 'Try it on one server', 'Open source under AGPL-3.0 · github.com/zerorayhq/zeroray', 4);
  return r.failures;
}

// ---------- Video 2: let the weather decide ----------
function setWeather(w) {
  const cmd = env('WEATHER_SET_CMD');
  if (cmd) execSync(cmd, { input: JSON.stringify(w), stdio: ['pipe', 'inherit', 'inherit'] });
  else writeFileSync(env('WEATHER_FILE'), JSON.stringify(w));
}
async function weather(ctx) {
  const r = new Recorder('weather');
  const { tmpl, groupRule } = ctx;
  await r.card('title', 'Who gets in? Let the weather decide.', 'Combine any conditions, and ask any outside system through an API.', 4);

  const secret = env('WEATHER_SECRET');
  const caPem = readFileSync(env('WEATHER_CA'), 'utf8');
  const hook = await policyApi('POST', '/webhook-endpoints', {
    name: 'Weather in Seville', url: `${env('WEATHER_URL')}?city=seville&rule=sunny`, hmac_secret: secret,
    ca_bundle_pem: caPem, timeout_ms: 5000, default_ttl_seconds: 60,
  });
  const policy = await policyApi('POST', '/policies', {
    name: 'Engineers, Chrome or Firefox, office hours, sunshine', kind: 'policy',
    description: 'A playful example of combined conditions.',
    document: {
      schema: 'zeroray.policy/v1', timezone: 'Europe/Prague',
      root: { all: [
        { ...groupRule, label: 'Engineering group' },
        { rule: 'browser', in: ['chrome', 'firefox'], label: 'Chrome or Firefox' },
        { rule: 'time_period', days: ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'], from: '00:00', to: '23:59', label: 'Opening hours' },
        { rule: 'webhook', endpoint: hook.body.id, on_pending: 'deny', on_error: 'deny', label: 'The sun shines in Seville' },
      ] },
    },
  });
  const app = await api('POST', '/applications', {
    name: 'Beach bar', slug: 'beach-bar', protocol: tmpl.protocol,
    target: { host: tmpl.target.host, port: tmpl.target.port }, ray_group_id: tmpl.ray_group_id,
  });
  await assignPolicy(app.body.id, policy.body.id);
  const appUrl = `https://beach-bar.${new URL(fixture.app_url).hostname.split('.').slice(1).join('.')}/`;
  setWeather({ weather_code: 0, temperature_2m: 24 });

  const adminState = await signIn('chrome', 'admin', 'alice', env('ALICE_PASSWORD'));
  await r.scene('policy', chromium, adminState, async (page) => {
    await page.goto(`${ADMIN}/policies/${policy.body.id}`);
    await pause(page, 1500);
    await caption(page, 'One policy, four conditions', 'Group, browser, time window, and a webhook to an outside system.');
    await pause(page, 5000);
    await page.goto(`${ADMIN}/webhook-endpoints/${hook.body.id}`).catch(() => {});
    await pause(page, 1200);
    await caption(page, 'The outside system here is a tiny weather service', 'It could just as well be your EDR, HR system or ticket tool.');
    await pause(page, 4500);
  });

  const bobState = await signIn('chrome', 'portal', env('ZERORAY_E2E_ALLOWED_USER', 'bob'), env('ZERORAY_E2E_ALLOWED_PASSWORD'));
  await r.scene('sunny', chromium, bobState, async (page) => {
    await page.goto(`${PORTAL}/`);
    await page.locator('[data-testid="app-list"]').waitFor({ timeout: 30000 });
    await caption(page, 'Seville: clear sky, 24 °C', 'Bob, engineer, in Chrome. (Weather feed simulated for this recording.)');
    await pause(page, 2500);
    for (let i = 0; i < 20; i++) {
      await page.goto(appUrl).catch(() => {});
      if (!(await denied(page))) break;
      await pause(page, 3000);
    }
    await caption(page, 'Sunshine: access granted ☀️');
    await pause(page, 4000);
  });

  // WebKit sign-in is occasionally flaky in CI: retry once, then reuse Bob's Chromium cookies.
  const webkitSignIn = () => signIn('webkit', 'portal', env('ZERORAY_E2E_ALLOWED_USER', 'bob'), env('ZERORAY_E2E_ALLOWED_PASSWORD'));
  const webkitState = await webkitSignIn().catch((e) => { log(`webkit sign-in: ${e.message}`); return webkitSignIn(); })
    .catch((e) => { log(`webkit sign-in again: ${e.message}; using the Chromium session`); return bobState; });
  if (webkitState) {
    await r.scene('safari', webkit, webkitState, async (page) => {
      await page.goto(appUrl).catch(() => {});
      await pause(page, 1500);
      await caption(page, 'Same user, same sunshine, but Safari', 'The policy says Chrome or Firefox, so the door stays shut.');
      await pause(page, 4500);
    });
  }

  await r.scene('rain', chromium, bobState, async (page) => {
    await page.goto(appUrl).catch(() => {});
    await pause(page, 1000);
    await caption(page, 'Bob is working happily…');
    await pause(page, 2500);
    setWeather({ weather_code: 63, temperature_2m: 14 });
    await caption(page, 'Clouds over Seville 🌧', 'The weather service pushes a deny verdict to ZeroRay.');
    await pause(page, 4000);
    for (let i = 0; i < 8; i++) {
      await page.reload().catch(() => {});
      if (await denied(page)) break;
      await pause(page, 2500);
    }
    await caption(page, 'Rain: the session ends within seconds', 'No waiting for a token to expire.');
    await pause(page, 4500);
  });
  await r.card('end', 'Connect your own sources of truth', 'Policies call any HTTPS service and accept pushed verdicts. zeroray.io', 4);
  return r.failures;
}

const ctx = await setup();
const which = env('DEMO_VIDEOS', 'walkthrough,weather').split(',');
const failures = [];
if (which.includes('walkthrough')) failures.push(...(await boring(ctx)));
if (which.includes('weather')) failures.push(...(await weather(ctx)));
writeFileSync(join(OUT, 'failures.txt'), failures.join('\n'));
log(failures.length ? `done with ${failures.length} failed scenes:\n${failures.join('\n')}` : 'done, all scenes recorded');
