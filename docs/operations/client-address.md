# Client address behind a reverse proxy

Sources: specification sections 5.4 and 8.3, FR-POL-02,
[ADR-0059](../adr/0059-client-address-from-trusted-forwarding-proxies.md),
[ADR-0058](../adr/0058-single-node-installation.md), [`internal/dataplane/edge/README.md`](../../internal/dataplane/edge/README.md),
[`deploy/helm/zeroray/README.md`](../../deploy/helm/zeroray/README.md).

The data plane needs the real client address of every browser request. It uses it for the per-IP rate
limits on login and launch (section 8.3), for `ip_range` and `country` policy conditions (FR-POL-02), for
the client context of the grant (a changed address forces re-authorization), for the audit log, and for the
`X-Forwarded-For` header it sends to targets.

By default the client address is the source address of the TCP connection. Two settings change that:

| Setting | Use it when | Guide |
| --- | --- | --- |
| `server.proxy_protocol.trusted_cidrs` (chart `dataplane.proxyProtocol.trustedCIDRs`) | A TCP load balancer passes TLS through and adds a PROXY protocol header | [install.md](install.md), prerequisites |
| `server.forwarded.trusted_cidrs` (chart `dataplane.forwarded.trustedCIDRs`) | A reverse proxy terminates TLS, opens its own TLS connection to the data plane and reports the client in `X-Forwarded-For` | This page |

## When to set `server.forwarded.trusted_cidrs`

Set it only when a reverse proxy in front of the data plane terminates the browsers' TLS and connects to the
data plane's public port (443) with a new TLS connection. Such a proxy cannot send a PROXY protocol header,
so without this setting the data plane sees only the proxy's address: every client shares one rate-limit
bucket, and address and country conditions match the proxy instead of the client. The single-node
installation ([`deploy/single-node/README.md`](../../deploy/single-node/README.md)) is this case: its Traefik
front terminates TLS with Let's Encrypt certificates, and the installer sets the value for you.

Leave it empty (the default) when the data plane terminates TLS itself, for example behind K3s ServiceLB or a
TCP load balancer. Empty means the data plane ignores `X-Forwarded-For` from every peer.

The value is a list of CIDR prefixes or single addresses of the proxies. A proxy that runs as a pod
connects from its pod address, which changes when the pod is rescheduled and can later be given to another
pod. So list a prefix that covers wherever the proxy's pods can run (in this example the pod CIDR of the node
that runs the proxy) and always pair it with a NetworkPolicy that lets only the proxy's pods reach the
public port:

```yaml
dataplane:
  forwarded:
    trustedCIDRs:
      - 10.42.0.0/24
  networkPolicy:
    publicIngressFrom:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: my-proxy-namespace
```

The chart renders the list as `server.forwarded.trusted_cidrs` in the data plane configuration. Without the
chart, set the key in the configuration file or the environment variable
`ZERORAY_SERVER_FORWARDED_TRUSTED_CIDRS` (comma separated). The chart refuses the value unless the public
listener is enabled (`dataplane.tls` or `dataplane.edge.enabled`).

### What the data plane does with it

- Only portal and application requests read the header. The tunnel host (ray connections and the
  enrollment and renewal requests on `tunnel.<base-domain>`), the edge listener and the peer listener never
  do.
- For a request whose peer address is in the list, the client address is the rightmost `X-Forwarded-For`
  hop that is not itself in the list. It replaces the peer address for that request, so rate limits, the
  policy request context, the grant and the `X-Forwarded-For` sent to the target all use it.
- A trusted peer must send a usable address. The data plane reads the hops from the right and stops at the
  first one that is not in the list; hops further left are never parsed. A request from a trusted peer is
  refused with `400`, and never reaches the control plane, when it has no `X-Forwarded-For`, when every hop
  is trusted, or when a hop up to and including that first untrusted one is not an IP address or carries an
  IPv6 zone. For example, `X-Forwarded-For: garbage, 203.0.113.5` from a trusted proxy is served with the
  client address `203.0.113.5`.
- From any peer outside the list the header is ignored, and client-supplied forwarding headers are removed
  before the request goes to the target.
- With PROXY protocol also enabled, the address from the PROXY header is the peer that is checked against
  `server.forwarded.trusted_cidrs`.

### Requirements for the proxy

- It must overwrite or append to `X-Forwarded-For` and must not pass a client's own header on as trusted.
  For Traefik, keep `forwardedHeaders.trustedIPs` empty on its entry points, as the single-node front does.
- It must set the TLS server name (SNI) of its connection to the data plane to the host it routes the
  request to, and open one backend connection per routed host. See the next section.
- It must reject, or normalize to one framing, every request that carries both `Content-Length` and
  `Transfer-Encoding` (specification section 8.3, [ADR-0088](../adr/0088-request-framing-with-one-http-parser.md)).
  The data plane accepts such a request with chunked framing winning and keeps the connection open, so a
  proxy that framed the same bytes by `Content-Length` and reused its backend connection could pass a
  hidden second request. Proxies built on Go `net/http`, such as the single-node Traefik front, already
  drop `Content-Length` and write a new framing. Other proxies must be configured to refuse such requests.
  The data plane itself rejects conflicting or malformed `Content-Length` values and every
  `Transfer-Encoding` other than a single `chunked`.

## Why a catch-all CIDR is refused

Every peer in the list can choose the client address of its requests. A prefix that covers every address
would let any client send its own `X-Forwarded-For` and pick its address, bypassing per-IP rate limits and
address and country conditions. Therefore:

- The chart refuses, when it renders, the literal entries `0.0.0.0/0` and `::/0` and entries that do not
  look like an address or prefix at all. It does not validate further.
- The data plane validates every entry at startup and refuses to start when one covers every address (any
  `/0` prefix, or an IPv4-mapped IPv6 prefix of `/96` or shorter) or is neither a prefix nor an address.

## Keep the prefix narrower than the pod CIDR, or add a NetworkPolicy

Anything that connects to the data plane's public port from an address in the list is trusted. If the list
contains the cluster's pod CIDR, any pod in the cluster could connect directly and choose its client
address. Use one of these, preferably both:

- List only the proxy's own addresses, a prefix narrower than the pod CIDR. A pod address alone is not
  stable (see above), so for a proxy running as a pod the NetworkPolicy is required as well.
- Restrict `dataplane.networkPolicy.publicIngressFrom` so that only the proxy's pods reach the public port.
  The NetworkPolicy is effective only when the cluster enforces NetworkPolicies.

The single-node installation lists the node's pod CIDR (without the bridge address, `10.42.0.1` on
`cni0`) and allows only the `zeroray-front` namespace on the public port
(`dataplane.networkPolicy.publicIngressFrom` in `values-single-node.yaml`). Its installer refuses a K3s whose
NetworkPolicy controller is off (`disable-network-policy`) or that runs another CNI
(`flannel-backend: none`), because the pod CIDR would then be unsafe to trust (ADR-0058, decision 6).

Never list a NAT or forwarding hop, a load balancer that passes TLS through, or a range shared with clients
or other workloads.

## The TLS server name must equal Host (421)

A front that routes by host often also passes some hosts through untouched. The single-node front does this
for `tunnel.<base-domain>`, so rays keep mutual TLS with the data plane. Such a connection also arrives from
the front's address, but carries the client's own TLS and the client's own `X-Forwarded-For`.

To tell the two apart, the data plane accepts a request from a trusted peer only when the TLS server name of
the connection equals the request's `Host`, ignoring the port, letter case and a trailing dot. Otherwise it
answers `421 Misdirected Request` and does not serve the request. A request to the portal or an application host through the passthrough route
has a TLS server name of `tunnel.<base-domain>` and so gets 421.

Requests from a trusted proxy that reuses one backend connection for several hosts (HTTP/2 connection
coalescing) are also refused with 421. Configure the proxy to open one backend connection per routed host
and to send that host as SNI; the single-node front does.

## Limits

- **Enrollment on the passthrough route.** Ray enrollment and renewal on `tunnel.<base-domain>` do not read
  `X-Forwarded-For`. Behind a front that passes the tunnel host through, they see the front's address, so
  all of them share one rate-limit bucket. A possible follow-up is PROXY protocol v2 from the front on the
  passthrough route (ADR-0059, consequences).
- **Source NAT and hairpin traffic.** The proxy can only report the address it sees. Clients that reach it
  through a source-NATing router, through a forwarder on the node (for example an SSH reverse tunnel to
  `localhost:443`), or pods that hairpin through the node's public address appear with the router's or the
  node's address. In the single-node installation that is the bridge address `10.42.0.1`: because it is
  not trusted, the front reports it as the client, so such requests are served with the node's address and
  node processes cannot choose an address. Rate limits, address conditions and the audit log then see that
  one address for all such clients. For real client addresses, forward ports 80 and 443 to the server
  without source NAT.
