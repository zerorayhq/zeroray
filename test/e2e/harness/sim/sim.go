// Package sim is the simulated installation of the end-to-end suite
// (ADR-0012). The data plane and the ray are the real components:
// the WS4 edge (internal/dataplane/edge) with the WS5 tunnel server
// (internal/dataplane/tunnelserver) in process, and the WS5 ray
// binary (cmd/ray) as a child process that enrolls through the edge
// and opens its tunnels to it. Only the control plane and the identity
// provider are simulated: a small in-memory model of flows A and C serves
// the Admin API (IF-1) through its contract fake and the Edge API (IF-2)
// through its contract fake, so every request the real data plane sends and
// every answer the model gives is checked against the contracts. The model
// signs ray configurations and access grants with a throwaway
// internal CA, as the control plane does.
//
// The traceability report does not count these runs as gate evidence,
// because the control plane, policy engine, identity integration and audit
// store are simulated (ADR-0012). They do show that the merged data plane,
// tunnel server and ray carry flows A and C together.
package sim

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/fakes"
	"github.com/zerorayhq/zeroray/internal/dataplane/edge"
	"github.com/zerorayhq/zeroray/internal/dataplane/tunnelserver"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/ray/agent/agenttest"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

// Host names of the simulated installation. The portal and application
// hosts resolve to the edge's listener and the identity provider host to
// its server through the harness transport, never through DNS. The tunnel
// host is localhost, because the ray is a separate process that
// resolves names itself.
const (
	PortalHost = "portal.sim.test"
	IdPHost    = "idp.sim.test"
	AppDomain  = "apps.sim.test"
	TunnelHost = "localhost"
)

const serverCertID = "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a7a"

// System is a simulated installation. It implements harness.System.
type System struct {
	t       testing.TB
	admin   *fakes.REST
	edgeAPI *fakes.Edge
	cpConn  *outageConn      // the data plane's view of edgeAPI
	idp     *httptest.Server // identity provider, plain HTTP
	target  *httptest.Server // sample web application

	pki        *agenttest.PKI // internal CA, configuration and grant signer
	serverCert tls.Certificate
	caFile     string // public CA of the edge's server certificate
	edge       *edge.Edge
	tunnels    *tunnelserver.Server
	edgeAddr   string
	logs       *syncBuffer

	rt       http.RoundTripper
	adminAPI *adminapi.ClientWithResponses
	token    string
	idpID    uuid.UUID
	totp     *harness.TOTPStore
	allowed  harness.User
	denied   harness.User

	mu         sync.Mutex
	users      map[string]*user
	groupIDs   map[string]uuid.UUID // identity provider group IDs by name
	groups     map[uuid.UUID]*adminapi.RayGroup
	tokens     map[string]*enrollToken // by token value
	tokensByID map[uuid.UUID]*enrollToken
	rays       map[uuid.UUID]*adminapi.Ray
	apps       map[uuid.UUID]*adminapi.Application
	policies   map[uuid.UUID]*adminapi.Policy
	sessions   map[string]*session // by session token
	sessByID   map[uuid.UUID]*session
	logins     map[string]*pendingLogin // by state
	codes      map[string]*pendingLogin // by authorization code
	idpSSO     map[string]*user         // identity provider sessions by cookie
	audit      []adminapi.AuditEvent
	lastHash   string
	revision   uint64
	configCh   chan struct{} // closed and replaced on every configuration change
	revs       []*edgev1.Revocation
	revCh      chan struct{} // closed and replaced on every revocation
}

type user struct {
	name, password, subject string
	groups                  []string
	totpSecret              string
	id                      uuid.UUID
}

type enrollToken struct {
	adminapi.EnrollmentToken
	value string
}

type session struct {
	id      uuid.UUID
	token   string
	user    *user
	created time.Time
	ended   bool
	apps    map[uuid.UUID]bool // applications granted in this session
}

type pendingLogin struct {
	state, binding, returnURL string
	user                      *user
}

// New starts a simulated installation that stops when the test ends.
func New(t testing.TB) *System {
	t.Helper()
	s := &System{
		t:          t,
		admin:      fakes.StartAdminAPI(t),
		edgeAPI:    fakes.StartEdgeAPI(t),
		pki:        agenttest.NewPKI(t),
		logs:       &syncBuffer{},
		token:      "e2e-sim-" + randHex(16),
		idpID:      mustV7(),
		users:      map[string]*user{},
		groupIDs:   map[string]uuid.UUID{},
		groups:     map[uuid.UUID]*adminapi.RayGroup{},
		tokens:     map[string]*enrollToken{},
		tokensByID: map[uuid.UUID]*enrollToken{},
		rays:       map[uuid.UUID]*adminapi.Ray{},
		apps:       map[uuid.UUID]*adminapi.Application{},
		policies:   map[uuid.UUID]*adminapi.Policy{},
		sessions:   map[string]*session{},
		sessByID:   map[uuid.UUID]*session{},
		logins:     map[string]*pendingLogin{},
		codes:      map[string]*pendingLogin{},
		idpSSO:     map[string]*user{},
		lastHash:   "0000000000000000000000000000000000000000000000000000000000000000",
		revision:   1,
		configCh:   make(chan struct{}),
		revCh:      make(chan struct{}),
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("simulated installation log (tail):\n%s", s.logs.Tail(16<<10))
		}
	})
	s.allowed = s.addUser("bob", "engineering")
	s.denied = s.addUser("carol", "contractors")
	s.target = httptest.NewServer(http.HandlerFunc(echo))
	t.Cleanup(s.target.Close)
	s.idp = httptest.NewServer(http.HandlerFunc(s.serveIdP))
	t.Cleanup(s.idp.Close)

	public := mtlstest.NewCA(t, "ZeroRay simulated public CA")
	s.caFile = public.WriteCA(t, t.TempDir())
	s.serverCert = public.Issue(t, mtlstest.Options{DNSNames: []string{PortalHost, "*." + AppDomain, TunnelHost}, Server: true})

	s.programAdmin()
	s.programEdgeAPI()
	s.startDataPlane()

	resolve := map[string]string{
		PortalHost:       s.edgeAddr,
		"*." + AppDomain: s.edgeAddr,
		IdPHost:          hostPort(s.idp.URL),
	}
	rt, err := harness.Transport(s.caFile, resolve)
	if err != nil {
		t.Fatal(err)
	}
	s.rt = rt
	if s.adminAPI, err = harness.AdminClient(s.admin.URL+"/api/admin/v1", s.token, s.admin.Client.Transport); err != nil {
		t.Fatal(err)
	}
	if s.totp, err = harness.OpenTOTPStore(""); err != nil {
		t.Fatal(err)
	}
	return s
}

// startDataPlane runs the real edge with the real tunnel server, wired as
// cmd/dataplane wires them.
func (s *System) startDataPlane() {
	log := slog.New(slog.NewTextHandler(s.logWriter(), &slog.HandlerOptions{Level: slog.LevelDebug}))
	s.cpConn = newOutageConn(s.edgeAPI.Conn())
	s.tunnels = tunnelserver.New(tunnelserver.Options{
		ReplicaID: "sim-dataplane-0", EdgeAPI: s.cpConn, Logger: log.With("component", "tunnelserver"),
		ReportInterval: time.Second,
	})
	s.edge = edge.New(edge.Options{
		Logger:  log.With("component", "edge"),
		Conn:    s.cpConn,
		Tunnels: s.tunnels,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		s.t.Fatal(err)
	}
	s.edgeAddr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _ = s.tunnels.Run(ctx) }()
	go func() { defer wg.Done(); s.edge.Run(ctx) }()
	go func() { defer wg.Done(); _ = s.edge.ServePublic(ctx, ln) }()
	s.t.Cleanup(func() { cancel(); wg.Wait() })
	deadline := time.Now().Add(10 * time.Second)
	for s.edge.Store().Load() == nil {
		if time.Now().After(deadline) {
			s.t.Fatal("edge received no configuration")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *System) addUser(name string, groups ...string) harness.User {
	for _, g := range groups {
		if _, ok := s.groupIDs[g]; !ok {
			s.groupIDs[g] = mustV7()
		}
	}
	u := &user{name: name, password: randHex(12), subject: uuid.NewString(), groups: groups, id: mustV7()}
	s.users[name] = u
	return harness.User{Username: name, Password: u.password}
}

// configChanged publishes a new configuration revision. Callers hold s.mu.
func (s *System) configChanged() {
	s.revision++
	close(s.configCh)
	s.configCh = make(chan struct{})
}

// Mode implements harness.System.
func (s *System) Mode() harness.Mode { return harness.ModeSim }

// Admin implements harness.System.
func (s *System) Admin() *adminapi.ClientWithResponses { return s.adminAPI }

// PolicyAdmin implements harness.System. The simulated control plane does
// not check roles, so it is the same client as Admin.
func (s *System) PolicyAdmin() *adminapi.ClientWithResponses { return s.adminAPI }

// Transport implements harness.System.
func (s *System) Transport() http.RoundTripper { return s.rt }

// PortalURL implements harness.System.
func (s *System) PortalURL() string { return "https://" + PortalHost }

// EnrollURL implements harness.System.
func (s *System) EnrollURL() string { return "https://" + s.tunnelEndpoint() }

func (s *System) tunnelEndpoint() string {
	_, port, _ := net.SplitHostPort(s.edgeAddr)
	return net.JoinHostPort(TunnelHost, port)
}

// AppURL implements harness.System.
func (s *System) AppURL(slug string) string { return "https://" + slug + "." + AppDomain + "/" }

// Users implements harness.System.
func (s *System) Users() (harness.User, harness.User) { return s.allowed, s.denied }

// AllowedGroup implements harness.System.
func (s *System) AllowedGroup() string { return "engineering" }

// IdPID implements harness.System.
func (s *System) IdPID(context.Context) (uuid.UUID, error) { return s.idpID, nil }

// TOTP implements harness.System.
func (s *System) TOTP() *harness.TOTPStore { return s.totp }

// Timeout implements harness.System.
func (s *System) Timeout() time.Duration { return 20 * time.Second }

// Target implements harness.System.
func (s *System) Target() (string, int, string) {
	host, port, _ := net.SplitHostPort(hostPort(s.target.URL))
	p, _ := strconv.Atoi(port)
	return host, p, "X-Zeroray-User"
}

// AdminCalls exposes the recorded Admin API calls, for harness self-tests.
func (s *System) AdminCalls() []fakes.RESTCall { return s.admin.Calls() }

// EdgeCalls exposes the recorded Edge API calls of the data plane.
func (s *System) EdgeCalls() []fakes.EdgeCall { return s.edgeAPI.Calls() }

// serverCertificate returns the edge's server certificate as the
// configuration snapshot carries it.
func (s *System) serverCertificate() *edgev1.ServerCertificate {
	key, err := x509.MarshalPKCS8PrivateKey(s.serverCert.PrivateKey)
	if err != nil {
		panic(err)
	}
	return &edgev1.ServerCertificate{
		CertificateId: serverCertID, DnsNames: s.serverCert.Leaf.DNSNames,
		CertificateChain: s.serverCert.Certificate, PrivateKey: key,
		NotAfter: timestamp(s.serverCert.Leaf.NotAfter),
	}
}

func hostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	return u.Host
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func mustV7() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		panic(err)
	}
	return id
}

func ptr[T any](v T) *T { return &v }

// syncBuffer collects the components' logs for failing tests.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// Tail returns the last n bytes.
func (b *syncBuffer) Tail(n int) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.buf.Bytes()
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return string(out)
}

var (
	_ io.Writer      = (*syncBuffer)(nil)
	_ harness.Faults = (*System)(nil)
)

// logWriter is where component logs go: a buffer shown when a test fails,
// mirrored to stderr when ZERORAY_E2E_SIM_LOG=1.
func (s *System) logWriter() io.Writer {
	if os.Getenv("ZERORAY_E2E_SIM_LOG") == "1" {
		return io.MultiWriter(s.logs, os.Stderr)
	}
	return s.logs
}

// AddUser adds a user of the simulated identity provider in the given
// groups, for scenarios that need more than the two default users (the load
// test of NFR-PERF-01).
func (s *System) AddUser(name string, groups ...string) harness.User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addUser(name, groups...)
}
