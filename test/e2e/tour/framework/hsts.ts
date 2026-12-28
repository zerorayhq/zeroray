// HSTS of the product versus an identity provider on plain HTTP below it.
//
// The admin UI and the portal send Strict-Transport-Security with
// includeSubDomains on every response (section 8.3), which is right for an
// installation. The k3d environment, however, serves the admin UI on the
// host name localhost (the Admin API port-forward, https://localhost:18444)
// and the bundled Keycloak on plain HTTP at keycloak.zeroray.localhost:8080,
// a subdomain of localhost. A browser that notes the admin UI's header
// therefore upgrades every later request to Keycloak to
// https://keycloak.zeroray.localhost:8080 (HSTS ignores the port), and the
// TLS handshake with the plain HTTP listener fails ("An unexpected TLS
// packet was received"): no admin sign-in can finish.
//
// Chrome, Edge and Firefox do not note the header here, because they ignore
// Strict-Transport-Security received over a connection with certificate
// errors (RFC 6797 section 8.1; the k3d certificates are self-signed and
// the tour runs with tls_insecure). WebKit notes it even when the errors are
// ignored (ignoreHTTPSErrors), so only WebKit is affected. In WebKit, and
// only for the product origins whose HSTS would cover a plain-HTTP identity
// provider, the tour removes the header from the responses before the
// browser sees them; nothing else of the responses changes, and the runs in
// Chrome, Edge and Firefox see the responses untouched. The header itself
// is checked by the control plane's Go tests (cmd/controlplane/ui_test.go).
// The lasting fix belongs to the k3d environment (Keycloak over HTTPS, or
// the admin UI on a host name that is not a parent of Keycloak's).
import type { BrowserContext } from '@playwright/test';
import type { Browser } from './catalogue';
import type { Profile } from './profile';

/** Host equal to domain or a subdomain of it (HSTS includeSubDomains matching, RFC 6797 section 8.2). */
function covers(domain: string, host: string): boolean {
  return host === domain || host.endsWith('.' + domain);
}

/**
 * Origins of the product (admin UI, portal) whose HSTS with
 * includeSubDomains would upgrade the profile's plain-HTTP identity provider
 * to HTTPS. Empty when the identity provider uses HTTPS or lives elsewhere.
 */
export function hstsConflictOrigins(profile: Pick<Profile, 'admin_url' | 'portal_url' | 'idp_issuer'>): string[] {
  const idp = new URL(profile.idp_issuer);
  if (idp.protocol !== 'http:') return [];
  const out: string[] = [];
  for (const raw of [profile.admin_url, profile.portal_url]) {
    const u = new URL(raw);
    if (u.protocol === 'https:' && covers(u.hostname, idp.hostname) && !out.includes(u.origin)) out.push(u.origin);
  }
  return out;
}

/**
 * An HTML page standing in for a redirect to location (relative locations
 * resolve against the page's URL, as they do in a Location header).
 */
export function redirectPage(location: string): string {
  const attr = location.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return `<!doctype html><meta http-equiv="refresh" content="0;url=${attr}"><title>Redirect</title>`;
}

/** Engines that note HSTS from a connection whose certificate errors the context ignores. */
export function notesHstsDespiteCertificateErrors(browser: Browser): boolean {
  return browser === 'webkit';
}

/**
 * In WebKit, removes Strict-Transport-Security from the responses of the
 * origins hstsConflictOrigins names (see the comment at the top). Redirects
 * are not followed here (maxRedirects 0): WebKit cannot be handed a
 * redirect status, so a redirect becomes a page that refreshes to its
 * location at once (redirectPage), with the response's cookies, and the
 * sign-in still walks every hop itself.
 *
 * Playwright routes the first request of a navigation, not the requests
 * that follow its redirects: the product's response at the end of a
 * redirect chain through the identity provider (the sign-in callback) still
 * carries the header. That is enough: it comes after the last identity
 * provider page of a sign-in, every sign-in runs in a browser of its own
 * (idp.ts), and the one feature that navigates from the admin UI to the
 * identity provider in a test context (login.admin-refused, single sign-on
 * without a provider page) ends on the admin UI too.
 */
export async function keepPlainHttpIdpReachable(context: BrowserContext, profile: Profile, browser: Browser): Promise<void> {
  if (!notesHstsDespiteCertificateErrors(browser)) return;
  for (const origin of hstsConflictOrigins(profile)) {
    await context.route(
      (url) => url.origin === origin,
      async (route) => {
        // A route handler's error is an unhandled rejection that ends the
        // sign-in process without a word: report it and hand the request
        // to the browser unchanged instead.
        try {
          const response = await route.fetch({ maxRedirects: 0 });
          const headers = { ...response.headers() };
          delete headers['strict-transport-security'];
          const location = headers['location'];
          if (response.status() >= 300 && response.status() < 400 && location) {
            // WebKit refuses to fulfill with a redirect status ("Cannot
            // fulfill with redirect status"): the redirect becomes a page
            // that moves on at once, with the same cookies.
            delete headers['location'];
            delete headers['content-length'];
            headers['content-type'] = 'text/html; charset=utf-8';
            await route.fulfill({ status: 200, headers, body: redirectPage(location) });
            return;
          }
          await route.fulfill({ response, headers });
        } catch (err) {
          console.error(`tour: HSTS route for ${origin}: ${err instanceof Error ? err.message.split('\n')[0] : String(err)}`);
          await route.continue().catch(() => undefined);
        }
      },
    );
  }
}
