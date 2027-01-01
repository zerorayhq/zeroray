// Command dataplane is the ZeroRay data plane, deployed in the DMZ
// (specification section 5.4). It serves the 443 listener for the portal,
// HTTP applications and ray tunnels, accepts the edge link from the
// control plane on 8443 and exposes /healthz, /readyz and /metrics on the
// observability listener. WS4 owns the edge and HTTP proxy, WS5 the tunnel
// server, WS6 the remote gateway.
//
// The data plane builds with CGO_ENABLED=0 and never holds a master key.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/dataplane/tunnelserver"
	"github.com/zerorayhq/zeroray/internal/platform/app"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
	"github.com/zerorayhq/zeroray/web/portal"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

const component = "dataplane"

// Listener names in the address map passed to onReady.
const (
	listenerPublic = "public"
	listenerEdge   = "edge"
	listenerPeer   = "peer"
)

// Set with -ldflags "-X main.version=... -X main.revision=...".
var (
	version  = "dev"
	revision = "unknown"
)

// The WS5 tunnel server implements the interface the edge consumes.
var _ edge.TunnelServer = (*tunnelserver.Server)(nil)

// Config is the data plane configuration.
type Config struct {
	config.Common `yaml:",inline"`
	// Server is the public 443 listener for users and rays.
	Server PublicServer `yaml:"server"`
	// Edge is the 8443 listener for the edge link from the control plane.
	Edge EdgeListener `yaml:"edge"`
}

// PublicServer is the 443 listener. Its certificates come from the
// configuration snapshot; tls names an optional fallback certificate (for
// example from a Kubernetes secret) and self_signed generates certificates
// for development (FR-CRT-01).
type PublicServer struct {
	ListenAddr      string        `yaml:"listen_addr"`
	TLS             config.TLS    `yaml:"tls"`
	SelfSigned      bool          `yaml:"self_signed"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
	// ShutdownDelay keeps the replica serving for this long after SIGTERM,
	// already reporting not ready, before it starts to shut down: the time
	// Kubernetes needs to take it out of the Service endpoints, so no new
	// connection reaches a closed listener during a rolling update
	// (NFR-OPS-01). 0 (the default) starts the shutdown at once.
	ShutdownDelay time.Duration `yaml:"shutdown_delay"`
	// ProxyProtocol enables PROXY protocol v1/v2 from trusted load
	// balancers (#55).
	ProxyProtocol ProxyProtocol `yaml:"proxy_protocol"`
	// Forwarded trusts X-Forwarded-For from reverse proxies that
	// terminate TLS in front of the data plane (#173).
	Forwarded Forwarded `yaml:"forwarded"`
}

// ProxyProtocol lists the proxies that add a PROXY protocol header to
// every connection, carrying the client address. Other peers never have a
// header parsed. List only such proxies: never a NAT or forwarding hop
// (K3s ServiceLB adds no header) and never a range shared with clients or
// workloads, or those can choose their own client IP. Prefixes that cover
// every address are refused. Empty disables PROXY protocol.
type ProxyProtocol struct {
	TrustedCIDRs []string `yaml:"trusted_cidrs"`
}

// Forwarded lists the reverse proxies whose X-Forwarded-For header carries
// the client address of portal and application requests (#173, ADR-0058).
// A request from such a proxy without a usable header is refused with 400;
// the header is ignored from every other peer. List only proxies that
// overwrite or append to the header (Traefik with empty
// forwardedHeaders.trustedIPs), never a range shared with clients or
// workloads, or those can choose their own client IP. Prefixes that cover
// every address are refused. Empty ignores the header.
type Forwarded struct {
	TrustedCIDRs []string `yaml:"trusted_cidrs"`
}

// EdgeListener is the 8443 listener and the replica identity (section 5.4,
// ADR-0003). tls names the identity files; the join writes them when they
// do not exist yet.
type EdgeListener struct {
	ListenAddr string     `yaml:"listen_addr"`
	Replica    string     `yaml:"replica"`
	TLS        config.TLS `yaml:"tls"`
	// JoinToken is the one-time join token (a secret; pass it through the
	// environment, ZERORAY_EDGE_JOIN_TOKEN).
	JoinToken string `yaml:"join_token"`
	// JoinCAFingerprint is the hex SHA-256 of the internal CA certificate
	// that pins the control plane during the join.
	JoinCAFingerprint string `yaml:"join_ca_fingerprint"`
	// PeerListenAddr is the peer relay listener (port 8444, ADR-0039);
	// setting it enables the peer relay. It requires listen_addr.
	PeerListenAddr string `yaml:"peer_listen_addr"`
}

// Validate implements config.Validator.
func (c *Config) Validate() error {
	if err := c.Common.Validate(); err != nil {
		return err
	}
	s := c.Server
	if err := config.ValidateListenAddr("server.listen_addr", s.ListenAddr, false); err != nil {
		return err
	}
	if err := s.TLS.Validate(); err != nil {
		return fmt.Errorf("server.%w", err)
	}
	if _, err := edge.ParseTrustedProxies(s.ProxyProtocol.TrustedCIDRs); err != nil {
		return fmt.Errorf("server.proxy_protocol.trusted_cidrs: %w", err)
	}
	if _, err := edge.ParseForwardedProxies(s.Forwarded.TrustedCIDRs); err != nil {
		return fmt.Errorf("server.forwarded.trusted_cidrs: %w", err)
	}
	if s.ShutdownTimeout < 0 {
		return errors.New("server.shutdown_timeout must not be negative")
	}
	if s.ShutdownDelay < 0 {
		return errors.New("server.shutdown_delay must not be negative")
	}
	// All traffic is TLS 1.3 (NFR-SEC-01): the public listener needs a
	// certificate source.
	if s.ListenAddr != "" && !s.TLS.Configured() && !s.SelfSigned && c.Edge.ListenAddr == "" {
		return errors.New("server: listen_addr is set but no certificate source is: set tls.cert_file and tls.key_file, self_signed, or edge.listen_addr for certificates from the control plane")
	}
	e := c.Edge
	if err := config.ValidateListenAddr("edge.listen_addr", e.ListenAddr, false); err != nil {
		return err
	}
	if e.PeerListenAddr != "" && e.ListenAddr == "" {
		return errors.New("edge.peer_listen_addr requires edge.listen_addr (the replica identity)")
	}
	if e.ListenAddr != "" {
		if e.Replica == "" {
			return errors.New("edge.replica is required with edge.listen_addr")
		}
		if e.TLS.CertFile == "" || e.TLS.KeyFile == "" || e.TLS.ClientCAFile == "" {
			return errors.New("edge.tls.cert_file, key_file and client_ca_file are required with edge.listen_addr")
		}
		if err := config.ValidateListenAddr("edge.peer_listen_addr", e.PeerListenAddr, false); err != nil {
			return err
		}
		if e.JoinToken != "" {
			if b, err := hex.DecodeString(e.JoinCAFingerprint); err != nil || len(b) != 32 {
				return errors.New("edge.join_ca_fingerprint must be the hex SHA-256 of the internal CA certificate")
			}
		}
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.LookupEnv, os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// delayStop returns a context that ends delay after ctx ends; when ctx
// ends it calls draining at once (readiness turns false) and logs it. With
// delay 0 it returns ctx. Values of ctx are kept. The returned function
// releases the context's resources.
func delayStop(ctx context.Context, delay time.Duration, draining func(), log *slog.Logger) (context.Context, context.CancelFunc) {
	if delay <= 0 {
		return ctx, func() {}
	}
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	go func() {
		select {
		case <-ctx.Done():
		case <-out.Done():
			return
		}
		draining()
		log.Info("stop requested; serving on while the replica leaves the load balancer", "delay", delay.String())
		t := time.NewTimer(delay)
		defer t.Stop()
		select {
		case <-t.C:
		case <-out.Done():
		}
		cancel()
	}()
	return out, cancel
}

// shutdownGrace bounds how long the components may take to stop after
// SIGTERM before the control plane links are closed to unblock them: the
// remote channel drain (10 s) plus the audit reporter's final flush
// (3 s), with the public listener's shutdown (10 s) running in parallel.
// It counts from the start of the shutdown (the signal, or the end of
// server.shutdown_delay after it), in parallel with the observability server's
// shutdown (server.shutdown_timeout, 20 s by default), so both end about
// 20 s after the shutdown starts. server.shutdown_delay comes before it,
// so delay + 20 s stays below the pod's terminationGracePeriodSeconds
// (chart: 5 s delay, 35 s grace): the forced close runs before SIGKILL
// with a 10 s margin.
//
// Keep shutdownGrace and server.shutdown_timeout below the data plane pod's
// terminationGracePeriodSeconds in the chart (WS12), with margin.
const shutdownGrace = 20 * time.Second

// runWithShutdown runs runApp (the observability server, a.Run) and starts
// stop (edge.Shutdown of the components) as soon as ctx ends, at SIGTERM or
// on a listener failure, in parallel with runApp's own shutdown: the
// shutdown grace counts from the signal, not from runApp's return, so the
// whole shutdown stays below the pod's termination grace. The links close
// last, after the drain that sends the remote channels' session_end events
// and recording closes over them (FR-AUD-01). It returns runApp's error
// after both have finished.
func runWithShutdown(ctx context.Context, cancel context.CancelFunc, runApp func() error, stop func()) error {
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		stop()
	}()
	err := runApp()
	cancel() // runApp may also return on its own, for example on a listen error
	<-stopped
	return err
}

func run(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer, onReady func(map[string]net.Addr)) error {
	args, healthcheck := app.SplitHealthcheck(args)
	path, err := app.ConfigPath(component, args, lookupEnv)
	if err != nil {
		return err
	}
	cfg := &Config{Common: config.DefaultCommon()}
	if err := config.Load(path, config.EnvPrefix, lookupEnv, cfg); err != nil {
		return err
	}
	if healthcheck {
		return app.Probe(ctx, cfg.Observability)
	}
	a, err := app.New(component, cfg.Common, telemetry.BuildInfo{Version: version, Revision: revision}, stdout)
	if err != nil {
		return err
	}
	ctx, stopDelay := delayStop(ctx, cfg.Server.ShutdownDelay, a.Health.SetDraining, a.Logger)
	defer stopDelay()

	links := edge.NewLinks(a.Logger)
	replica := cfg.Edge.Replica
	if replica == "" {
		replica, _ = os.Hostname()
	}
	// The WS5 tunnel server reports tunnels and relays ray events over
	// the edge link pool (IF-2) and serves rays on the tunnel host.
	// The tunnel reports carry the revision the edge runs (ADR-0076); the
	// edge is built below, before anything runs.
	var e *edge.Edge
	tunnels := tunnelserver.New(tunnelserver.Options{ReplicaID: replica, Version: version, EdgeAPI: links, Logger: a.Logger,
		ConfigRevision: func() uint64 { return e.Store().Revision() }})
	opts := edge.Options{
		Logger:     a.Logger,
		Conn:       links,
		Links:      links,
		Tunnels:    tunnels,
		SelfSigned: cfg.Server.SelfSigned,
		Metrics:    a.Metrics,
		Replica:    replica,
	}
	// Validate has checked the prefixes.
	opts.TrustedProxies, _ = edge.ParseTrustedProxies(cfg.Server.ProxyProtocol.TrustedCIDRs)
	opts.ForwardedProxies, _ = edge.ParseForwardedProxies(cfg.Server.Forwarded.TrustedCIDRs)
	if cfg.Server.TLS.Configured() {
		kp, err := mtls.NewFileKeyPair(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
		if err != nil {
			return err
		}
		opts.StaticCertificate = kp.Current
	}
	var id *edge.Identity
	if cfg.Edge.ListenAddr != "" {
		if id, err = edge.NewIdentity(replica, cfg.Edge.TLS.CertFile, cfg.Edge.TLS.KeyFile, cfg.Edge.TLS.ClientCAFile); err != nil {
			return err
		}
		if cfg.Edge.PeerListenAddr != "" {
			opts.PeerIdentity = id
		}
	}
	// The portal build of WS8 (ADR-0011, ADR-0022). A binary built without
	// it answers 503 on the portal host, as ADR-0011 specifies.
	opts.Portal = portal.Handler()
	e = edge.New(opts)

	var linkListener *edge.LinkListener
	var peerListener *edge.PeerListener
	if id != nil {
		fp, _ := hex.DecodeString(strings.ToLower(cfg.Edge.JoinCAFingerprint))
		if !id.Joined() && cfg.Edge.JoinToken == "" {
			return errors.New("edge: the replica has no certificate and no join token")
		}
		linkListener = &edge.LinkListener{
			Identity: id,
			Links:    links,
			Join:     edge.JoinConfig{Token: cfg.Edge.JoinToken, CAFingerprint: fp},
			Version:  version,
			Logger:   a.Logger,
		}
		// The edge link certificate follows a root switch of the component
		// CA without waiting for its regular renewal (FR-CRT-05).
		ll := linkListener
		e.Store().OnChange(func(c *edge.Config) { ll.TrustBundleChanged(c.Snapshot.GetTrustBundle()) })
		if cfg.Edge.PeerListenAddr != "" {
			// The control plane advertises <link address>:8444 as the
			// peer address (ADR-0017, ADR-0039 decision 1); another port
			// is never dialed by other replicas.
			if _, port, err := net.SplitHostPort(cfg.Edge.PeerListenAddr); err == nil && port != "8444" {
				a.Logger.Warn("edge.peer_listen_addr is not port 8444; other replicas dial port 8444 and cannot relay through this one", "peer_listen_addr", cfg.Edge.PeerListenAddr)
			}
			// Relayed streams are served from the local tunnel server only
			// (ADR-0039 decision 4).
			peerListener = &edge.PeerListener{Edge: e, Identity: id, Local: tunnels, Logger: a.Logger}
		}
	}
	// Readiness check names of observability.md section 2.2.
	a.Health.Register("config", e.Ready)
	a.Health.Register("tls", e.TLSReady)

	var lc net.ListenConfig
	addrs := map[string]net.Addr{}
	var publicLn, edgeLn, peerLn net.Listener
	if cfg.Server.ListenAddr != "" {
		if publicLn, err = lc.Listen(ctx, "tcp", cfg.Server.ListenAddr); err != nil {
			return fmt.Errorf("listen public on %s: %w", cfg.Server.ListenAddr, err)
		}
		addrs[listenerPublic] = publicLn.Addr()
	}
	if linkListener != nil {
		if edgeLn, err = lc.Listen(ctx, "tcp", cfg.Edge.ListenAddr); err != nil {
			if publicLn != nil {
				_ = publicLn.Close()
			}
			return fmt.Errorf("listen edge on %s: %w", cfg.Edge.ListenAddr, err)
		}
		addrs[listenerEdge] = edgeLn.Addr()
	}
	if peerListener != nil {
		if peerLn, err = lc.Listen(ctx, "tcp", cfg.Edge.PeerListenAddr); err != nil {
			for _, l := range []net.Listener{publicLn, edgeLn} {
				if l != nil {
					_ = l.Close()
				}
			}
			return fmt.Errorf("listen peer on %s: %w", cfg.Edge.PeerListenAddr, err)
		}
		addrs[listenerPeer] = peerLn.Addr()
	}

	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errc := make(chan error, 4)
	start := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	start(func() { e.Run(rctx) })
	if dm := e.Metrics(); dm != nil {
		start(func() { updateGauges(rctx, dm, links, tunnels, id) })
	}
	start(func() {
		if err := tunnels.Run(rctx); err != nil {
			errc <- fmt.Errorf("tunnel server: %w", err)
		}
	})
	if publicLn != nil {
		start(func() {
			if err := e.ServePublic(rctx, publicLn); err != nil {
				errc <- fmt.Errorf("public listener: %w", err)
			}
		})
	}
	if linkListener != nil {
		start(func() {
			if err := linkListener.Serve(rctx, edgeLn); err != nil {
				errc <- fmt.Errorf("edge listener: %w", err)
			}
		})
		start(func() { linkListener.RenewLoop(rctx, edgev1.NewEnrollmentServiceClient(links)) })
	}
	if peerListener != nil {
		start(func() {
			if err := peerListener.Serve(rctx, peerLn); err != nil {
				errc <- fmt.Errorf("peer listener: %w", err)
			}
		})
	}
	// A failing listener stops the process like a failing app listener.
	actx, acancel := context.WithCancel(rctx)
	defer acancel()
	start(func() {
		select {
		case err := <-errc:
			a.Logger.Error("listener failed; shutting down", "error", err)
			errc <- err
			acancel()
		case <-rctx.Done():
		}
	})
	runErr := runWithShutdown(actx, acancel, func() error {
		return a.Run(actx, nil, cfg.Server.ShutdownTimeout, func(m map[string]net.Addr) {
			for k, v := range addrs {
				m[k] = v
			}
			if onReady != nil {
				onReady(m)
			}
		})
	}, func() { edge.Shutdown(cancel, wg.Wait, links, shutdownGrace) })
	if runErr == nil {
		select {
		case runErr = <-errc:
		default:
		}
	}
	return runErr
}

// gaugeInterval is how often the gauges the edge cannot keep itself are
// refreshed; well inside the 15-second scrape interval.
const gaugeInterval = 5 * time.Second

// updateGauges keeps the data plane gauges of observability.md section 3.4
// that live outside the edge current: edge_connected (links), tunnels by
// ray group (tunnel server) and the replica certificate expiry.
func updateGauges(ctx context.Context, dm *metrics.DataPlane, links *edge.Links, tunnels *tunnelserver.Server, id *edge.Identity) {
	t := time.NewTicker(gaugeInterval)
	defer t.Stop()
	known := map[string]struct{}{} // ray groups with a tunnels series
	for {
		refreshGauges(dm, links, tunnels, id, &known)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func refreshGauges(dm *metrics.DataPlane, links *edge.Links, tunnels *tunnelserver.Server, id *edge.Identity, known *map[string]struct{}) {
	connected := 0.0
	if links.Count() > 0 {
		connected = 1
	}
	dm.EdgeConnected.Set(connected)
	groups := map[string]int{}
	for _, ts := range tunnels.Tunnels() {
		groups[ts.GetRayGroupId()]++
	}
	// Set the current groups first and delete only the vanished ones, so a
	// scrape never sees the gauge without its series.
	for g, n := range groups {
		dm.Tunnels.WithLabelValues(g).Set(float64(n))
	}
	for g := range *known {
		if _, ok := groups[g]; !ok {
			dm.Tunnels.DeleteLabelValues(g)
			delete(*known, g)
		}
	}
	for g := range groups {
		(*known)[g] = struct{}{}
	}
	if id != nil {
		if c := id.Certificate(); c != nil && c.Leaf != nil {
			dm.CertificateExpiry.Set(float64(c.Leaf.NotAfter.Unix()))
		}
	}
}
