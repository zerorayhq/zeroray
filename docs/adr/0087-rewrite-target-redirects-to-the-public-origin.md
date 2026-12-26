# ADR-0087: Rewrite target redirects to the public origin

- **Status:** accepted
- **Date:** 2026-12-23
- **Workstream:** WS4
- **Issue:** #48

## Context

Section 5.4 publishes HTTP and HTTPS applications as a reverse proxy, each under its own hostname
`<slug>.<base-domain>` (FR-ACC-02). By default (`preserve_host: false` in the Admin API) the data plane sends the
target host name as `Host`, so a target that builds absolute URLs from `Host` answers with redirects such as
`Location: http://wiki.internal/login`. The browser cannot reach that name, and the user is stuck. A target that
ignores `X-Forwarded-Proto` also redirects to `http://` on the public host. Issue #48 (in v1.0 scope) asks the data
plane to rewrite such redirects. The specification does not say whether or how; it requires only that applications
stay isolated by hostname (section 8.3) and that open redirects are prevented.

The data plane does not know the target's address: `edgev1.Application` deliberately omits target host and port
(section 8.4, server-side request forgery). What it knows is the `Host` value it sends upstream
(`HttpOptions.upstream_host_header`, which the control plane fills with the target host unless `preserve_host` is
set) and the application hostname. FR-ACC-02 is the closest requirement; there is no requirement ID of its own.

## Decision

1. **Always on, no setting.** The reverse proxy rewrites URLs in the response headers `Location`,
   `Content-Location` and the URL part of `Refresh` (`<delay>; url=<url>`, `<delay>, <url>`, optionally quoted).
   It needs no Admin API or Edge API change. Response bodies (HTML, JSON, JavaScript) are never rewritten, and
   neither are other headers such as `Link`.
2. **What is rewritten.** An absolute `http` or `https` URL, or a protocol-relative URL (`//host/...`), whose
   authority names one of two hosts:
   - the `Host` value sent to the target (the target host name, or the application hostname with
     `preserve_host`);
   - the application hostname.

   Hosts are compared case-insensitively, without a trailing dot and, for IPv6 literals, without brackets. Ports:
   when the `Host` value names no port, the URL must name no port or the default port of its scheme (80 for
   `http`, 443 for `https`, either for a protocol-relative URL); when it names a port, the URL must name that port,
   or no port if that port is the scheme's default.
3. **Into what.** The scheme and authority are replaced by the public origin, `https://<application hostname>`
   with the port of the browser's `Host` when it is not 443. Path, query and fragment are kept byte for byte.
   `http` becomes `https`.
4. **What is left alone.** Relative URLs, URLs for any other host (other applications, the identity provider,
   external sites), URLs whose host matches but whose port does not, other schemes, and URLs with user
   information, a backslash, a percent sign or whitespace in the authority, or a non-numeric port. The rewrite
   only ever produces this application's own public origin, never another application's, so it cannot open a
   redirect to elsewhere or cross the hostname isolation of section 8.3.
5. **Through the ray.** The ray relays bytes and does not parse HTTP; the rewrite happens only in the data plane's
   reverse proxy (`internal/dataplane/httpproxy`), next to the `Set-Cookie` rewriting.

## Consequences

- Targets that derive their URLs from `Host` work without configuration; targets behind `preserve_host` that
  ignore `X-Forwarded-Proto` no longer downgrade the browser to `http`.
- A target that redirects to its own non-default port (for example a base URL configured as
  `http://wiki.internal:8080/`) is not rewritten, because the data plane does not know the target port and the
  `Host` it sends has none. The administrator either configures the target's external URL as
  `https://<slug>.<base-domain>/`, or, if this case is common, an additive contract change can carry the target
  port (or the target origin) in `HttpOptions`; revisit then. Redirects to internal names other than the one in
  `Host` are not rewritten either.
- Absolute internal URLs in bodies stay as they are; the target must emit relative URLs or its public URL there.
- The feature tour checks the rewrite live in `http-publishing.target-redirect-rewritten`, with endpoints of the tour
  kit's echo target that redirect to the `Host` they receive and to another host.

## Amendment of 2026-12-26: the target port (issue #368)

Targets configured with a base URL on their own port (for example `http://wiki.internal:8080/`) were the common
case left out above. The Edge API gains an additive field, `HttpOptions.target_port` (field 6, `contract-change`
issue #368), filled by the control plane with the application's target port. The data plane never dials it (only
rays dial targets, section 8.4); it only adds one more authority to decision 2: the host of the `Host` value sent
to the target together with the target port, when that `Host` value names no port. Ports are compared as in
decision 2, so a URL on any other port of the same host stays unchanged. With `target_port` 0 (an older control
plane) the behaviour is as before. The target host itself was already visible to the data plane through
`upstream_host_header`, so the field adds only the port number. This narrows ADR-0003 decision 8, which said the
data plane view of applications omits target host and port; it now omits credentials and anything the data plane
could dial. The feature tour covers this case in
`http-publishing.target-redirect-rewritten` (`/kit/redirect/self-port/<path>`).

