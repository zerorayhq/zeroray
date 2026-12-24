# ADR-0088: Request framing with one HTTP parser

- **Status:** accepted (owner chose option A on #355, 2026-12-24)
- **Date:** 2026-12-24
- **Workstream:** WS4 (data plane edge), with WS13 (security review)
- **Issue:** #355 (control GW-04, part of #245)

## Context

Section 8.3 required "one HTTP parser (Go standard library), rejection of ambiguous
`Content-Length`/`Transfer-Encoding`". An external agent review found that the data plane accepts an
HTTP/1.1 request that carries both `Content-Length` and `Transfer-Encoding: chunked`. Go `net/http`
(checked in the Go 1.27.5 source, `net/http/transfer.go`, `fixLength`) handles request framing as follows:

| Request | Go `net/http` |
| --- | --- |
| Two different `Content-Length` values, or a malformed one | `400`, connection closed |
| Two `Transfer-Encoding` fields, a list, or any value other than `chunked` | `501`, connection closed |
| Space before the colon in a header field name | `400`, connection closed |
| `Transfer-Encoding: chunked` with a malformed `Content-Length` | `400`, connection closed |
| `Transfer-Encoding: chunked` with a valid `Content-Length` | accepted, chunked wins, `Content-Length` removed |

In the last case the parser deletes `Content-Length` from the header before the handler runs, and
`Request.ContentLength` is `-1` as for any chunked request, so the handler cannot tell it apart from a plain
chunked request. The server keeps the connection open afterwards, although RFC 9112 section 6.1 says a
server that accepts such a message MUST close the connection after responding.

On HTTP/1.0 requests the parser ignores `Transfer-Encoding`, and it answers some unsupported codings
(`gzip, chunked`) with `501` where RFC 9112 suggests `400`; both still reach the target with one framing.

The target is not exposed: the reverse proxy writes a new request with one framing. The risk is a proxy in
front of the data plane (ADR-0059) that frames the same bytes by `Content-Length` and reuses its backend
connection. Rejecting the case in the data plane needs a header check on the raw connection before
`net/http`, which is a second HTTP parser on the hot path and contradicts the first half of the same
requirement.

## Decision

1. Keep the single Go standard library parser. No pre-parser is added to the public listener.
2. Section 8.3 states the real guarantee: conflicting or malformed `Content-Length`, any
   `Transfer-Encoding` other than a single `chunked` and malformed header field names are rejected before any
   byte reaches a target; with both fields present chunked framing wins and the connection stays open; every
   request reaches the target with one framing newly written by the proxy.
3. A proxy in front of the data plane must reject or normalize requests that carry both fields. This is
   documented in `docs/operations/client-address.md`. Proxies built on Go `net/http`, including the
   single-node Traefik front (ADR-0058), already normalize them.
4. `TestRequestFramingConformance` in `internal/dataplane/edge` sends raw requests through the public
   listener and counts target requests: none for rejected framings, exactly one for chunked with
   `Content-Length`, carrying the decoded chunked body. A Go release that changes this behaviour fails the
   test.

## Consequences

- The specification no longer promises rejection of the `Content-Length` plus chunked case; the data plane
  deviates from the RFC 9112 section 6.1 requirement (MUST) to close the connection, and this is stated openly.
- Deployments with a non-Go front proxy carry a configuration requirement that the data plane cannot check.
- If Go `net/http` later rejects the case, the test shows it and section 8.3 can be
  tightened again without code in the data plane.
