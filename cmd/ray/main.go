// Command ray is the ZeroRay ray, deployed in the internal
// network next to the targets (specification sections 4.5 and 5.5). It
// enrolls with a one-time token through the data plane, opens its tunnels
// outbound on TCP 443 only, verifies the access grant and the allow-list of
// every stream before it dials a target, and renews its certificate at two
// thirds of its lifetime. It has no listener apart from the observability
// endpoints on loopback (FR-CON-01, NFR-SEC-02).
//
// Required input: ZERORAY_ENROLLMENT_DATAPLANE_URL and, for the first
// start, ZERORAY_ENROLLMENT_TOKEN. ZERORAY_ENROLLMENT_CA_FINGERPRINTS, the
// CA fingerprints of the token, pins the component CA at enrollment
// (ADR-0094). State lives in ZERORAY_STATE_DIR, a mounted volume (names
// agreed with WS12 on #38).
//
// The ray builds with CGO_ENABLED=0.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/platform/app"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
	"github.com/zerorayhq/zeroray/internal/ray/agent"
	"github.com/zerorayhq/zeroray/internal/ray/remote"
	"github.com/zerorayhq/zeroray/internal/ray/tunnelclient"
)

const component = "ray"

// Set with -ldflags "-X main.version=... -X main.revision=...".
var (
	version  = "dev"
	revision = "unknown"
)

// DefaultStateDir is the state volume in the container image.
const DefaultStateDir = "/var/lib/zeroray/ray"

// Config is the ray configuration.
type Config struct {
	config.Common `yaml:",inline"`
	Enrollment    Enrollment `yaml:"enrollment"`
	// StateDir holds key, certificate, CA bundle and configuration.
	StateDir string   `yaml:"state_dir"`
	Ray      Settings `yaml:"ray"`
}

// Enrollment names the data plane and the one-time token
// (ZERORAY_ENROLLMENT_DATAPLANE_URL, ZERORAY_ENROLLMENT_TOKEN).
type Enrollment struct {
	// DataplaneURL is the tunnel host, for example
	// https://tunnel.access.example.com. Enrollment and renewal go there;
	// tunnels go to the endpoints returned at enrollment.
	DataplaneURL string `yaml:"dataplane_url"`
	// Token is the one-time token; only needed until enrolled.
	Token string `yaml:"token" zeroray:"env-only"`
	// CAFingerprints are the token's CA fingerprints (IF-1
	// EnrollmentToken.ca_fingerprints): one or two lower-case hex SHA-256
	// values of component CA roots, separated by commas or spaces
	// (ZERORAY_ENROLLMENT_CA_FINGERPRINTS). When set, the ray trusts only
	// these roots of the enrollment response and refuses it when none
	// matches (ADR-0094 decision 1). Public, not secret; only read at
	// enrollment.
	CAFingerprints string `yaml:"ca_fingerprints"`
}

// Settings are the ray-specific settings. The first four fields are
// filled from Config.Enrollment and Config.StateDir.
type Settings struct {
	DataplaneURL    string `yaml:"-"`
	EnrollmentToken string `yaml:"-"`
	StateDir        string `yaml:"-"`
	// CAFingerprints is the parsed Enrollment.CAFingerprints.
	CAFingerprints []string `yaml:"-"`
	// ServerCAFile adds CA certificates for the tunnel host's certificate,
	// for development and test installations without a public certificate.
	ServerCAFile string `yaml:"server_ca_file"`
	// Tunnels is the number of tunnels kept open (section 5.5).
	Tunnels int `yaml:"tunnels"`
	// DrainTimeout is used on SIGTERM when the configuration sets none.
	DrainTimeout time.Duration `yaml:"drain_timeout"`
	// Hostname reported at enrollment and in Hello; default os.Hostname.
	Hostname string `yaml:"hostname"`
	// GuacdAddr is guacd on the ray's loopback, used for RDP, VNC,
	// SSH and telnet sessions (section 5.6, ADR-0029, ADR-0035).
	GuacdAddr string `yaml:"guacd_addr"`
	// RemoteDisabled turns remote sessions off for a ray without
	// guacd: stream.remote is not announced and remote streams are
	// rejected as unsupported.
	RemoteDisabled bool `yaml:"remote_disabled"`
}

// Validate implements config.Validator.
func (c *Config) Validate() error {
	if err := c.Common.Validate(); err != nil {
		return err
	}
	s := c.Ray
	if c.StateDir == "" {
		return errors.New("state_dir is required (ZERORAY_STATE_DIR)")
	}
	if c.Enrollment.DataplaneURL == "" {
		return errors.New("enrollment.dataplane_url is required (ZERORAY_ENROLLMENT_DATAPLANE_URL)")
	}
	u, err := url.Parse(c.Enrollment.DataplaneURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return errors.New("enrollment.dataplane_url must be https://<tunnel host>[:port]")
	}
	if _, err := raytrust.ParseFingerprints(c.Enrollment.CAFingerprints); err != nil {
		return fmt.Errorf("enrollment.ca_fingerprints (ZERORAY_ENROLLMENT_CA_FINGERPRINTS): %w", err)
	}
	if s.Tunnels < 1 || s.Tunnels > 8 {
		return errors.New("ray.tunnels must be between 1 and 8")
	}
	if !s.RemoteDisabled {
		host, port, err := net.SplitHostPort(s.GuacdAddr)
		if err != nil || port == "" {
			return errors.New("ray.guacd_addr must be host:port")
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			// guacd receives target credentials in clear text; it must not
			// be reachable beyond the ray host (NFR-SEC-02).
			return errors.New("ray.guacd_addr must be a literal loopback IP address and port")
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

func defaults() *Config {
	return &Config{
		Common:   config.DefaultCommon(),
		StateDir: DefaultStateDir,
		Ray:      Settings{Tunnels: 2, DrainTimeout: 30 * time.Second, GuacdAddr: remote.DefaultGuacdAddr},
	}
}

func run(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer, onReady func(map[string]net.Addr)) error {
	args, healthcheck := app.SplitHealthcheck(args)
	path, err := app.ConfigPath(component, args, lookupEnv)
	if err != nil {
		return err
	}
	cfg := defaults()
	if healthcheck {
		// The probe needs only the observability settings.
		cfg.Enrollment.DataplaneURL = "https://unused.invalid"
	}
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
	s := cfg.Ray
	s.DataplaneURL, s.EnrollmentToken, s.StateDir = cfg.Enrollment.DataplaneURL, cfg.Enrollment.Token, cfg.StateDir
	if s.CAFingerprints, err = raytrust.ParseFingerprints(cfg.Enrollment.CAFingerprints); err != nil {
		return err // checked by Validate already
	}
	c, err := newRay(s, a.Logger)
	if err != nil {
		return err
	}
	c.metrics = metrics.NewRay(a.Metrics)
	// Check names per api/spec/observability.md section 2.2.
	a.Health.Register("tunnel", func(context.Context) error { return c.tunnelReady() })
	a.Health.Register("config", func(context.Context) error { return c.configReady() })

	appCtx, cancelApp := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelApp()
	appErr := make(chan error, 1)
	go func() { appErr <- a.Run(appCtx, nil, 0, onReady) }()

	err = c.run(ctx)
	if err != nil {
		a.Logger.Error("ray stopped", "error", err)
	}
	a.Health.SetDraining()
	cancelApp()
	if aerr := <-appErr; err == nil {
		err = aerr
	}
	return err
}

type ray struct {
	s       Settings
	log     *slog.Logger
	metrics *metrics.Ray // nil in unit tests of single functions
	state   *agent.State
	roots   *x509.CertPool

	mu     sync.Mutex
	store  *agent.ConfigStore
	client *tunnelclient.Client
}

func newRay(s Settings, log *slog.Logger) (*ray, error) {
	if s.Hostname == "" {
		s.Hostname, _ = os.Hostname()
	}
	if s.Hostname == "" {
		s.Hostname = "ray"
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if s.ServerCAFile != "" {
		raw, err := os.ReadFile(s.ServerCAFile)
		if err != nil {
			return nil, fmt.Errorf("ray.server_ca_file: %w", err)
		}
		if !roots.AppendCertsFromPEM(raw) {
			return nil, errors.New("ray.server_ca_file holds no certificate")
		}
	}
	st, err := agent.OpenState(s.StateDir)
	if err != nil {
		return nil, err
	}
	st.SwitchDelay = rootSwitchDelay
	return &ray{s: s, log: log, state: st, roots: roots}, nil
}

// configReady is the readiness check config: a signed configuration from
// the control plane is loaded (observability.md section 2.2).
func (c *ray) configReady() error {
	if c.state.Identity() == nil {
		return errors.New("not enrolled")
	}
	c.mu.Lock()
	store := c.store
	c.mu.Unlock()
	if store == nil || store.Current() == nil {
		return errors.New("no ray configuration yet")
	}
	return nil
}

// tunnelReady is the readiness check tunnel: at least one tunnel to a data
// plane is established (observability.md section 2.2).
func (c *ray) tunnelReady() error {
	if c.state.Identity() == nil {
		return errors.New("not enrolled")
	}
	c.mu.Lock()
	client := c.client
	c.mu.Unlock()
	if client == nil || len(client.Tunnels()) == 0 {
		return errors.New("no tunnel to a data plane")
	}
	return nil
}

func (c *ray) enroller() *agent.Enroller {
	return &agent.Enroller{BaseURL: c.s.DataplaneURL, RootCAs: c.roots, Version: version, Hostname: c.s.Hostname, CAFingerprints: c.s.CAFingerprints}
}

// enroll loads the state or enrolls with the token, retrying transient
// failures with backoff.
func (c *ray) enroll(ctx context.Context) error {
	if c.state.IsRevoked() {
		if c.s.EnrollmentToken == "" {
			return errors.New("this ray was revoked; enroll it again with a new token (ZERORAY_ENROLLMENT_TOKEN)")
		}
		c.log.Warn("ray was revoked; enrolling again with the given token")
		if err := c.state.Reset(); err != nil {
			return err
		}
	}
	err := c.state.Load()
	if err == nil {
		for _, n := range c.state.Notes() {
			c.log.Warn("state directory: " + n)
		}
		return nil
	}
	if !errors.Is(err, agent.ErrNotEnrolled) {
		return err
	}
	if c.s.EnrollmentToken == "" {
		return errors.New("not enrolled and no enrollment token (ZERORAY_ENROLLMENT_TOKEN)")
	}
	backoff := time.Second
	for {
		err := c.enroller().Enroll(ctx, c.s.EnrollmentToken, c.state, time.Now())
		if err == nil {
			id := c.state.Identity()
			c.log.Info("ray enrolled", "ray_id", id.RayID, "ray_group_id", id.RayGroupID,
				"ca_pinned", len(c.s.CAFingerprints) > 0, "trust_anchors", c.state.Anchors().Fingerprints())
			return nil
		}
		var ee *agent.EnrollError
		if errors.Is(err, agent.ErrUntrustedCertificate) || (errors.As(err, &ee) && ee.Permanent()) {
			return fmt.Errorf("enrollment refused: %w", err)
		}
		c.log.Warn("enrollment failed, retrying", "error", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func (c *ray) run(ctx context.Context) error {
	if err := c.enroll(ctx); err != nil {
		return err
	}
	id := c.state.Identity()
	store, err := agent.NewConfigStore(id.RayGroupID, c.state.CAPool, c.state.ConfigPath())
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.store = store
	c.mu.Unlock()
	ag := agent.New(agent.Options{
		State: c.state, Config: store, Revocations: agent.NewRevocationList(),
		Version: version, Hostname: c.s.Hostname, Logger: c.log,
		Remote: c.remotePreparer(), Metrics: c.metrics,
	})
	client, err := tunnelclient.New(tunnelclient.Config{
		Endpoints: func() []string { return c.state.Identity().TunnelEndpoints },
		TLSConfig: func(string) (*tls.Config, error) {
			return &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    c.roots,
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return c.state.Certificate(), nil
				},
			}, nil
		},
		Handler: ag,
		Tunnels: c.s.Tunnels,
		Logger:  c.log,
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.client = client
	c.mu.Unlock()
	ag.SetEventSink(func(recs []*commonv1.AuditRecord) {
		if err := client.SendEvents(recs); err != nil {
			c.log.Warn("audit event not delivered", "error", err)
		}
	})

	bg, cancelBG := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelBG()
	go ag.RunProbes(bg)
	go c.renewLoop(bg)
	go c.reportMetrics(bg, client)

	runCtx, cancelRun := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelRun()
	runErr := make(chan error, 1)
	go func() { runErr <- client.Run(runCtx) }()

	select {
	case err := <-runErr:
		return c.runResult(err)
	case <-ctx.Done():
	}
	// SIGTERM: drain (section 5.5).
	timeout := c.s.DrainTimeout
	if d := store.Current().GetDrainTimeout(); d != nil && d.AsDuration() > 0 {
		timeout = d.AsDuration()
	}
	c.log.Info("draining", "timeout", timeout.String())
	ag.StartDrain()
	deadline := time.Now().Add(timeout)
	client.Drain(deadline)
	go func() {
		// Leave as soon as no stream is open.
		for time.Now().Before(deadline) {
			if ag.OpenStreams() == 0 {
				cancelRun()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	return c.runResult(<-runErr)
}

// runResult records a revocation, whether it came as Revoke or as a REVOKED
// close, so that a restarted ray does not reconnect (FR-CON-05).
func (c *ray) runResult(err error) error {
	if !errors.Is(err, tunnelclient.ErrRayRevoked) {
		return err
	}
	if merr := c.state.MarkRevoked(); merr != nil {
		c.log.Error("cannot record ray revocation", "error", merr)
	}
	return errors.New("ray revoked by the control plane (FR-CON-05); it will not reconnect with this certificate")
}

// renewLoop renews the certificate from renew_after on (two thirds of the
// lifetime, FR-CON-02), retrying with backoff. After a root switch that
// leaves the certificate on another root it renews early, at the due time
// of the recorded switch (FR-CRT-05, ADR-0095). Before a renewal it waits,
// for a bounded time, until a tunnel has delivered the data plane's trust
// state, so that a ray that was offline applies a root switch before it
// asks for a certificate from the new root. A renewed certificate from a
// root the ray does not hold yet is kept until a signed root rotation adds
// that root; the loop then adopts it instead of renewing again.
func (c *ray) renewLoop(ctx context.Context) {
	backoff := 30 * time.Second
	pendingRetry := pendingRetryMin
	var lastEarly time.Time
	blocked := false // the control plane refused a renewal for good
	for ctx.Err() == nil {
		now := time.Now()
		if sw, ok := c.state.RootSwitchPending(); ok && sw.Has(c.state.CertificateRoot()) {
			c.state.ClearRootSwitch(sw.Gen)
		}
		if c.state.HasPendingRenewal() {
			adopted, err := c.state.AdoptPendingRenewal(now)
			switch {
			case errors.Is(err, agent.ErrPendingDropped):
				c.log.Warn("pending renewed certificate dropped", "error", err)
			case err != nil:
				c.log.Warn("cannot adopt the pending renewed certificate yet; keeping it", "error", err)
			}
			if adopted {
				c.log.Info("pending renewed certificate adopted after a root rotation added its root",
					"not_after", c.state.Identity().NotAfter, "certificate_root", c.state.CertificateRoot())
				c.renewed()
				backoff, pendingRetry, blocked = 30*time.Second, pendingRetryMin, false
				continue
			}
		}
		in := planInput{now: now, blocked: blocked, pendingRetry: pendingRetry, lastEarly: lastEarly}
		if id := c.state.Identity(); id != nil {
			in.renewAfter, in.notAfter = id.RenewAfter, id.NotAfter
		}
		in.pendingNotAfter, in.pending = c.state.PendingRenewalNotAfter()
		if sw, ok := c.state.RootSwitchPending(); ok {
			in.switchDue = &sw.DueAt
		}
		plan := planRenewal(in)
		if plan.stop {
			c.log.Error("certificate renewal refused; the ray keeps its certificate until it expires")
			return
		}
		early, retrying := plan.early, plan.retrying
		if plan.forever {
			c.sleepOrTrust(ctx, -1)
			continue
		}
		if plan.wait > 0 && !c.sleepOrTrust(ctx, plan.wait) {
			continue
		}
		if plan.expiry {
			// Back to the top, which drops the expired pending renewal.
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if early {
			sw, _ := c.state.RootSwitchPending()
			c.log.Info("root switch leaves the certificate on another root; renewing early",
				"roots", sw.Roots, "seen_at", sw.SeenAt, "certificate_root", c.state.CertificateRoot())
			lastEarly = time.Now()
		}
		c.waitTrustSynced(ctx, trustSyncWait)
		sw, switched := c.state.RootSwitchPending()
		err := c.enroller().Renew(ctx, c.state, time.Now())
		if err == nil {
			c.log.Info("certificate renewed", "not_after", c.state.Identity().NotAfter)
			if switched {
				if got := c.state.CertificateRoot(); !sw.Has(got) {
					// Cleared all the same, so that this does not loop; a
					// switch recorded during the renewal stays pending.
					c.log.Warn("renewed certificate is not from the switched-to root", "roots", sw.Roots, "certificate_root", got)
				}
				c.state.ClearRootSwitch(sw.Gen)
			}
			c.renewed()
			backoff, pendingRetry, blocked = 30*time.Second, pendingRetryMin, false
			continue
		}
		var ee *agent.EnrollError
		switch {
		case errors.Is(err, agent.ErrPendingNotPersisted):
			c.log.Error("renewed certificate is from a root the ray does not hold yet and could not be written to the state directory; "+
				"it is kept in memory only and is lost if the ray restarts before a signed root rotation adds its root", "error", err)
			if retrying {
				pendingRetry = min(pendingRetry*2, pendingRetryMax)
			}
		case errors.Is(err, agent.ErrRenewalPending):
			c.log.Warn("renewed certificate is from a root the ray does not hold yet; keeping it until a signed root rotation adds that root", "error", err)
			if retrying {
				pendingRetry = min(pendingRetry*2, pendingRetryMax)
			}
		case errors.Is(err, agent.ErrUntrustedCertificate) || (errors.As(err, &ee) && ee.Permanent()):
			c.log.Error("certificate renewal refused", "error", err)
			blocked = true
		default:
			c.log.Warn("certificate renewal failed, retrying", "error", err)
			c.sleepOrTrust(ctx, backoff)
			backoff = min(backoff*2, 15*time.Minute)
		}
	}
}

// renewed moves the tunnels to the renewed certificate make-before-break:
// the control plane accepts a superseded certificate only briefly for
// signed reports (ADR-0050 decision 5).
func (c *ray) renewed() {
	c.mu.Lock()
	client := c.client
	c.mu.Unlock()
	if client != nil {
		client.Rotate()
	}
}

// sleepOrTrust waits d (forever when d < 0) and reports true; it returns
// false early when the context ends or the trust state changes.
func (c *ray) sleepOrTrust(ctx context.Context, d time.Duration) bool {
	var timeout <-chan time.Time
	if d >= 0 {
		timer := time.NewTimer(d)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-ctx.Done():
		return false
	case <-c.state.TrustChanged():
		return false
	case <-timeout:
		return true
	}
}

// waitTrustSynced waits, at most max, until a tunnel has received the data
// plane's initial revocation list. The data plane sends the trust update
// before it, and the tunnel applies frames in order, so by then the ray
// holds every root rotation the data plane had (ADR-0094 decision 3.6).
func (c *ray) waitTrustSynced(ctx context.Context, max time.Duration) {
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		client := c.client
		c.mu.Unlock()
		if client != nil {
			for _, t := range client.Tunnels() {
				if t.RevokeReady() {
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	c.log.Warn("renewing without a tunnel that delivered the data plane's trust state", "waited", max.String())
}

// planInput is what planRenewal decides from.
type planInput struct {
	now                  time.Time
	renewAfter, notAfter time.Time  // of the current certificate
	switchDue            *time.Time // due time of a pending root switch
	lastEarly            time.Time  // last early renewal of this process
	pending              bool       // a renewed certificate waits for its root
	pendingNotAfter      time.Time
	blocked              bool // the control plane refused a renewal for good
	pendingRetry         time.Duration
}

// renewalPlan says how long renewLoop waits and what it does then.
type renewalPlan struct {
	wait     time.Duration
	forever  bool // wait for a trust change only
	stop     bool // nothing left to do
	early    bool // the renewal is the early one of a root switch
	retrying bool // the renewal retries while a renewal is pending
	expiry   bool // the wait ends when the pending renewal expires
}

// planRenewal decides the next renewal. The regular time is renew_after,
// or the due time of a pending root switch when that is sooner, at least
// minEarlyRenewalInterval after the last early renewal. A pending renewal
// adds retries (pendingRetry) but never moves the renewal past the regular
// time; once renew_after has passed, retries come at least every quarter
// of the time left to the certificate's expiry. Blocked with a pending
// renewal, the loop waits for a trust change or the pending certificate's
// expiry.
func planRenewal(in planInput) renewalPlan {
	regular := renewalPlan{wait: in.renewAfter.Sub(in.now)}
	if in.switchDue != nil {
		due := *in.switchDue
		if !in.lastEarly.IsZero() {
			due = later(due, in.lastEarly.Add(minEarlyRenewalInterval))
		}
		if d := due.Sub(in.now); d < regular.wait {
			regular = renewalPlan{wait: d, early: true}
		}
	}
	switch {
	case in.pending && in.blocked:
		// Only a signed root rotation can help now, until the pending
		// certificate expires.
		if in.pendingNotAfter.IsZero() {
			return renewalPlan{forever: true}
		}
		return renewalPlan{wait: in.pendingNotAfter.Sub(in.now), expiry: true}
	case in.blocked:
		return renewalPlan{stop: true}
	case in.pending:
		bound := regular.wait
		if bound <= 0 {
			bound = max(in.notAfter.Sub(in.now)/4, pendingRetryFloor)
		}
		if in.pendingRetry < bound {
			return renewalPlan{wait: in.pendingRetry, retrying: true}
		}
		if regular.wait <= 0 {
			return renewalPlan{wait: bound, retrying: true}
		}
		return regular
	default:
		return regular
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

const (
	// trustSyncWait bounds how long a renewal waits for a tunnel that
	// delivered the trust state.
	trustSyncWait = time.Minute
	// pendingRetryMin and pendingRetryMax pace new renewal attempts while
	// a renewed certificate waits for its root.
	pendingRetryMin = 15 * time.Minute
	pendingRetryMax = 6 * time.Hour
	// pendingRetryFloor is the least wait between those attempts near
	// the certificate's expiry.
	pendingRetryFloor = 30 * time.Second
	// minEarlyRenewalInterval is the least time between two early
	// renewals of one process, against a stream of forged switches from
	// a compromised root (ADR-0094 decision 3.10, ADR-0095).
	minEarlyRenewalInterval = 15 * time.Minute
)

// rootSwitchJitter bounds the delay of the early renewal after a root
// switch (FR-CRT-05, ADR-0095): every ray of an installation gets the
// switch within seconds of each other, and the delay, drawn evenly from
// [0, rootSwitchJitter) when the switch is recorded, spreads their
// renewals as ADR-0090 spreads grant renewals. Tests shorten it.
var rootSwitchJitter = 5 * time.Minute

func rootSwitchDelay() time.Duration {
	if rootSwitchJitter <= 0 {
		return 0
	}
	return rand.N(rootSwitchJitter) // #nosec G404 -- jitter needs no cryptographic randomness.
}

// remotePreparer wires WS6's protocol gateway into the agent for
// STREAM_TYPE_REMOTE streams (IF-7 section 3, ADR-0029). The target comes
// from the signed ray configuration only (FR-CON-04).
// The WS6 session takes the SSH host key the agent learned (ADR-0050).
var _ agent.HostKeySession = (*remote.Session)(nil)

func (c *ray) remotePreparer() agent.RemotePreparer {
	if c.s.RemoteDisabled {
		return nil
	}
	gw := remote.New(remote.Options{
		GuacdAddr:     c.s.GuacdAddr,
		DriveRoot:     driveRoot(c.s.StateDir),
		RayID:         func() string { return c.state.Identity().RayID },
		CredentialKey: c.state.CredentialKey,
		Verify: func(m *commonv1.SignedMessage, payloadType string) ([]byte, error) {
			return agent.VerifySigned(m, payloadType, c.state.CAPool())
		},
		Logger: c.log,
	})
	// No remote session survives a restart: drives left by an earlier run
	// are removed before the first stream (FR-ACC-05, ADR-0064).
	if err := gw.SweepDrives(); err != nil {
		c.log.Warn("remote: leftover RDP drives not removed", "error", err)
	}
	return func(params *commonv1.SignedMessage, claims *agent.GrantClaims, app *tunnelv1.RayApplication) (agent.RemoteSession, tunnelv1.StreamRejectCode, string) {
		sess, code, msg := gw.Prepare(params, remoteBinding(claims),
			remote.Target{Protocol: app.GetProtocol(), Host: app.GetTargetHost(), Port: app.GetTargetPort()})
		if sess == nil {
			return nil, code, msg
		}
		return sess, code, msg
	}
}

// driveRoot is the directory of the per-grant RDP drives: drive/ in the
// state directory, so uploads stay on the state volume whatever state_dir
// is (FR-ACC-05). An empty state_dir leaves the gateway default.
func driveRoot(stateDir string) string {
	if stateDir == "" {
		return ""
	}
	return filepath.Join(stateDir, "drive")
}

// remoteBinding is what the agent verified in the grant, for the gateway.
// Grace is the grant's dgr only when VerifyGrant admitted the stream in its
// degraded grace period, so the remote parameters bound to the same grant
// get the same extension and no more (ADR-0042, NFR-HA-02).
func remoteBinding(claims *agent.GrantClaims) remote.Binding {
	b := remote.Binding{
		JTI: claims.JTI, AppID: claims.AppID, ExpiresAt: claims.ExpiresAt,
		Clipboard: claims.Clipboard, FileTransfer: claims.FileTransfer,
	}
	if claims.InGrace {
		b.Grace = claims.DegradedGrace
	}
	return b
}

// reportMetrics keeps the tunnel count and the certificate expiry gauges
// current (api/spec/observability.md section 3.4).
func (c *ray) reportMetrics(ctx context.Context, client *tunnelclient.Client) {
	if c.metrics == nil {
		return
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		c.metrics.Tunnels.Set(float64(len(client.Tunnels())))
		if cert := c.state.Certificate(); cert != nil && cert.Leaf != nil {
			c.metrics.CertificateExpiry.Set(float64(cert.Leaf.NotAfter.Unix()))
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
