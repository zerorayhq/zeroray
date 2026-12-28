// Package app wires the platform pieces every binary shares: JSON logging,
// the metrics registry, health endpoints on a separate observability listener
// (specification section 5.11), the component's own TLS listeners, and
// graceful shutdown when the context is cancelled (SIGTERM in main).
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/health"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// ObservabilityListener is the name of the /healthz, /readyz, /metrics
// listener in the address map passed to OnReady.
const ObservabilityListener = "observability"

// DefaultShutdownTimeout bounds graceful shutdown when none is configured.
const DefaultShutdownTimeout = 20 * time.Second

// App holds the shared runtime of one binary.
type App struct {
	Component string
	Logger    *slog.Logger
	Metrics   *telemetry.Registry
	Health    *health.Checker

	common config.Common
}

// New builds the logger, metrics registry and health checker.
func New(component string, common config.Common, info telemetry.BuildInfo, logOut io.Writer) (*App, error) {
	logger, err := logging.New(logOut, logging.Options{
		Component:  component,
		Level:      common.Log.Level,
		RedactKeys: common.Log.RedactKeys,
	})
	if err != nil {
		return nil, err
	}
	a := &App{
		Component: component,
		Logger:    logger,
		Metrics:   telemetry.NewRegistry(component, info),
		Health:    health.New(0),
		common:    common,
	}
	a.Metrics.MustRegister(newReadyCollector(a.Metrics, a.Health))
	return a, nil
}

// Listener is one of the component's own servers.
type Listener struct {
	Name    string
	Addr    string
	TLS     *tls.Config
	Handler http.Handler
}

// ObservabilityHandler serves /healthz, /readyz and /metrics.
func (a *App) ObservabilityHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+health.PathLive, a.Health.LiveHandler())
	mux.Handle("GET "+health.PathReady, a.Health.ReadyHandler())
	// Gathering errors are logged at warning level (the handler registers
	// no error counter of its own, see telemetry.Registry.Handler).
	mux.Handle("GET /metrics", a.Metrics.HandlerWithErrorLog(slog.NewLogLogger(a.Logger.Handler(), slog.LevelWarn)))
	return mux
}

// Run serves the observability listener and listeners until ctx is
// cancelled, then marks the process not ready and shuts all servers down
// within shutdownTimeout. onReady, if not nil, receives the bound addresses
// once every listener accepts connections. Run returns nil after a clean
// shutdown.
func (a *App) Run(ctx context.Context, listeners []Listener, shutdownTimeout time.Duration, onReady func(map[string]net.Addr)) error {
	if shutdownTimeout <= 0 {
		shutdownTimeout = DefaultShutdownTimeout
	}
	obs := Listener{
		Name:    ObservabilityListener,
		Addr:    a.common.Observability.ListenAddr,
		Handler: a.ObservabilityHandler(),
	}
	if t := a.common.Observability.TLS; t.Configured() {
		// Server-authenticated TLS 1.3 with a key from a file, never from the
		// PKCS#11 token, so probes and scrapes cost no token operation
		// (ADR-0008).
		cfg, err := ServerTLS(config.TLS{CertFile: t.CertFile, KeyFile: t.KeyFile}, nil)
		if err != nil {
			return fmt.Errorf("app: observability listener: %w", err)
		}
		obs.TLS = cfg
	}
	all := append([]Listener{obs}, listeners...)

	type bound struct {
		srv *http.Server
		ln  net.Listener
		l   Listener
	}
	var servers []bound
	closeAll := func() {
		for _, b := range servers {
			_ = b.ln.Close()
		}
	}
	addrs := map[string]net.Addr{}
	for _, l := range all {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", l.Addr)
		if err != nil {
			closeAll()
			return fmt.Errorf("app: listen %s on %s: %w", l.Name, l.Addr, err)
		}
		if l.TLS != nil {
			ln = tls.NewListener(ln, l.TLS)
		}
		h := l.Handler
		if l.Name != ObservabilityListener {
			// The listeners served here take requests from browsers, API
			// clients and webhook systems, none of which is a configured
			// trusted proxy: every request gets a request ID of its own and
			// an incoming X-Request-ID is never adopted (observability.md
			// section 4.1, #398).
			h = logging.TrustedMiddleware(nil, h)
		}
		srv := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          slog.NewLogLogger(a.Logger.Handler(), slog.LevelWarn),
			BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
		}
		servers = append(servers, bound{srv: srv, ln: ln, l: l})
		addrs[l.Name] = ln.Addr()
	}

	errc := make(chan error, len(servers))
	var wg sync.WaitGroup
	for _, b := range servers {
		wg.Add(1)
		a.Logger.Info("listening", "listener", b.l.Name, "addr", b.ln.Addr().String(), "tls", b.l.TLS != nil)
		go func() {
			defer wg.Done()
			if err := b.srv.Serve(b.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("app: serve %s: %w", b.l.Name, err)
			}
		}()
	}
	if onReady != nil {
		onReady(addrs)
	}
	a.Logger.Info("started")

	var runErr error
	select {
	case <-ctx.Done():
		a.Logger.Info("shutting down", "timeout", shutdownTimeout.String())
	case runErr = <-errc:
		a.Logger.Error("server failed; shutting down", "error", runErr)
	}
	a.Health.SetDraining()
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	// Stop component listeners first, the observability listener last, so
	// probes keep answering while connections drain.
	for i := len(servers) - 1; i >= 0; i-- {
		if err := servers[i].srv.Shutdown(sctx); err != nil {
			_ = servers[i].srv.Close()
			if runErr == nil {
				runErr = fmt.Errorf("app: shutdown %s: %w", servers[i].l.Name, err)
			}
		}
	}
	wg.Wait()
	a.Logger.Info("stopped")
	return runErr
}

// ServerTLS builds the TLS 1.3 configuration of a listener from its files.
// With a client CA file the listener requires mutual TLS and authorizes peers
// with authorize; without one it serves server-authenticated TLS only.
func ServerTLS(c config.TLS, authorize mtls.Authorizer) (*tls.Config, error) {
	kp, err := mtls.NewFileKeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	if c.ClientCAFile == "" {
		return mtls.ServerConfig(kp.GetCertificate), nil
	}
	pool, err := mtls.LoadCertPool(c.ClientCAFile)
	if err != nil {
		return nil, err
	}
	return mtls.MutualServerConfig(kp.GetCertificate, pool, authorize)
}

// NotImplemented answers every request with a 501 problem; skeleton binaries
// serve it until their workstream adds real handlers.
func NotImplemented(component string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		problem.Write(w, r, problem.New(problem.KindNotImplemented, "%s has no handler for this path yet", component))
	})
}

// ConfigPath returns the configuration file named by the -config flag or by
// ZERORAY_CONFIG; empty means environment variables and defaults only.
func ConfigPath(component string, args []string, lookupEnv func(string) (string, bool)) (string, error) {
	fs := flag.NewFlagSet(component, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "", "path to the YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return "", fmt.Errorf("%s: %w", component, err)
	}
	if fs.NArg() > 0 {
		return "", fmt.Errorf("%s: unexpected arguments %v", component, fs.Args())
	}
	if *path == "" {
		*path, _ = lookupEnv(config.EnvPrefix + "_CONFIG")
	}
	return *path, nil
}

// readyCollector exports zeroray_<component>_ready{check}: 1 when the
// readiness check passes, else 0 (api/spec/observability.md section 3.4).
// Checks run at scrape time with the checker's per-check timeout.
type readyCollector struct {
	desc *prometheus.Desc
	h    *health.Checker
}

func newReadyCollector(r *telemetry.Registry, h *health.Checker) *readyCollector {
	return &readyCollector{
		desc: prometheus.NewDesc(r.Name("ready", ""), "1 when the readiness check passes, else 0.", []string{"check"}, nil),
		h:    h,
	}
}

func (c *readyCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c *readyCollector) Collect(ch chan<- prometheus.Metric) {
	for name, err := range c.h.Check(context.Background()) {
		v := 0.0
		if err == nil {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, v, name)
	}
}
