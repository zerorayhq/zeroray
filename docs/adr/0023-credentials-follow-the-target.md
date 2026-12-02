# ADR-0023: Stored credentials are cleared when the target changes

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS1
- **Issue:** #30

## Context

Remote applications can store target credentials (FR-ACC-06). They are write-only in the Admin API and are
injected by the ray into the session with the target. Section 5.9 lets a System Administrator change an
application's target, but the specification does not say what happens to the stored credentials. If they were
kept, a System Administrator could point an application at a host they control and receive the credentials
there, even though the API never shows them.

## Decision

1. When an update changes the target host or port of an application that stores credentials, the stored
   password, private key and passphrase are dropped. The username, which is not secret, stays.
2. Secrets supplied in the same request are stored for the new target. A target change together with new
   credentials is one atomic update.
3. The audit event of such an update carries `details.credentials_cleared = "target_changed"` when no secret
   remains afterwards.
4. Other changes (name, slug, options, ray group, enabled) keep the stored credentials.

## Consequences

- Retargeting an application with stored credentials needs the credentials to be entered again. The admin UI
  (WS7) should say so on the target field when `password_set` or `private_key_set` is true.
- Moving an application to another ray group keeps the credentials, because the target stays the same.
  The owner can override this decision later; the change is local to the Admin API update handler.
