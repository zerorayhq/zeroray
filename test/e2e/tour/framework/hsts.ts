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

/** Engines that note HSTS from a connection whose certificate errors the context ignores. */
export function notesHstsDespiteCertificateErrors(browser: Browser): boolean {
  return browser === 'webkit';
}

/**
 * In WebKit, removes Strict-Transport-Security from the responses of the
 * origins hstsConflictOrigins names (see the comment at the top). Redirects
 * are handed to the browser as they are (maxRedirects 0), so the sign-in
 * still walks every hop itself, with its cookies.
 *
 * Playwright routes the first request of a navigation, not the requests
 * that follow its redirects: the product's response at the end of a
 * redirect chain through the identity provider (the sign-in callback) still
 * carries the header. That is enough: it comes after the last identity
 * provider page of a sign-in, every sign-in runs in a browser of its own
 * (idp.ts), and no feature navigates from the admin UI to the identity
 * provider in a test context, which starts signed in.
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
          await route.fulfill({ response, headers });
        } catch (err) {
          console.error(`tour: HSTS route for ${origin}: ${err instanceof Error ? err.message.split('\n')[0] : String(err)}`);
          await route.continue().catch(() => undefined);
        }
      },
    );
  }
}
