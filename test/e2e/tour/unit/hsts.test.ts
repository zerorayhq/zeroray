// Unit tests of framework/hsts.ts: where the product's HSTS would upgrade a
// plain-HTTP identity provider (FR-ACC-01, issue #268: the tour in WebKit on
// k3d). Run with `npm run unit`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { hstsConflictOrigins, notesHstsDespiteCertificateErrors, redirectPage } from '../framework/hsts';
import { loadProfile } from '../framework/profile';

test('FR-ACC-01: in k3d the admin UI on localhost covers the plain-HTTP Keycloak below it', () => {
  for (const name of ['k3d', 'k3d-browsers']) {
    // portal.zeroray.localhost covers only its own subdomains.
    assert.deepEqual(hstsConflictOrigins(loadProfile({ UXT_PROFILE: name })), ['https://localhost:18444'], name);
  }
});

test('FR-ACC-01: no conflict with an HTTPS identity provider or one outside the product hosts', () => {
  const base = { admin_url: 'https://localhost:18444', portal_url: 'https://portal.example.test' };
  assert.deepEqual(hstsConflictOrigins({ ...base, idp_issuer: 'https://keycloak.localhost/realms/r' }), []);
  assert.deepEqual(hstsConflictOrigins({ ...base, idp_issuer: 'http://idp.example.org:8080/realms/r' }), []);
  // A parent of the identity provider's host, and the same host, both count; a sibling does not.
  assert.deepEqual(hstsConflictOrigins({ ...base, idp_issuer: 'http://sso.portal.example.test/realms/r' }), ['https://portal.example.test']);
  assert.deepEqual(hstsConflictOrigins({ ...base, idp_issuer: 'http://localhost:8080/realms/r' }), ['https://localhost:18444']);
  assert.deepEqual(hstsConflictOrigins({ ...base, idp_issuer: 'http://example.test/realms/r' }), []);
  assert.deepEqual(hstsConflictOrigins({ ...base, idp_issuer: 'http://notlocalhost/realms/r' }), []);
});

test('FR-ACC-01: only WebKit gets the HSTS header removed', () => {
  assert.equal(notesHstsDespiteCertificateErrors('webkit'), true);
  for (const b of ['chrome', 'edge', 'firefox'] as const) assert.equal(notesHstsDespiteCertificateErrors(b), false);
});

test('FR-ACC-01: a redirect WebKit cannot be handed becomes a page that refreshes to its location', () => {
  const page = redirectPage('/auth?a=1&b="x"<y>');
  assert.match(page, /<meta http-equiv="refresh" content="0;url=\/auth\?a=1&amp;b=&quot;x&quot;&lt;y&gt;">/);
});
