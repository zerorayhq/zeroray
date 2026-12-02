package siem

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

const appPassword = "test-only-app"

type cluster struct {
	dsn string
	n   atomic.Int32
}

func startCluster(t *testing.T) *cluster {
	t.Helper()
	dsn := pgtest.Start(t)
	pool := newPool(t, dsn)
	if _, err := pool.Exec(t.Context(), "CREATE ROLE zeroray_app LOGIN PASSWORD '"+appPassword+"' NOSUPERUSER NOCREATEDB NOCREATEROLE"); err != nil {
		t.Fatal(err)
	}
	return &cluster{dsn: dsn}
}

func newPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// env is one migrated database with an audit store and a SIEM service.
type env struct {
	app   *pgxpool.Pool
	owner *pgxpool.Pool
	store *audit.Store
	svc   *Service
	reg   *prometheus.Registry
}

func (c *cluster) newEnv(t *testing.T, tune func(*Deps)) *env {
	t.Helper()
	ctx := t.Context()
	name := fmt.Sprintf("siem_%d", c.n.Add(1))
	root := newPool(t, c.dsn)
	if _, err := root.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(c.dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	owner := newPool(t, u.String())
	if _, err := owner.Exec(ctx, "GRANT USAGE ON SCHEMA public TO zeroray_app"); err != nil {
		t.Fatal(err)
	}
	migs, err := migrate.Load(os.DirFS("../../../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: owner}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("zeroray_app", appPassword)
	app := newPool(t, u.String())
	store, err := audit.New(app, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	d := Deps{Pool: app, Audit: store, Version: "1.0.0", Hostname: "cp-test", Metrics: reg,
		PollInterval: 20 * time.Millisecond, MaxBackoff: 200 * time.Millisecond}
	if tune != nil {
		tune(&d)
	}
	svc, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return &env{app: app, owner: owner, store: store, svc: svc, reg: reg}
}

func (e *env) backlogOf(id string) float64 {
	var m dto.Metric
	if err := e.svc.backlog.WithLabelValues(id).Write(&m); err != nil {
		return -1
	}
	return m.GetGauge().GetValue()
}

// run starts the exporters until the test ends.
func (e *env) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = e.svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// appendAccess appends n allow events and returns their IDs in order.
func (e *env) appendAccess(t *testing.T, n int) []string {
	t.Helper()
	ids := make([]string, 0, n)
	recs := make([]*commonv1.AuditRecord, 0, n)
	for range n {
		ev := audit.Event{
			ID: audit.NewEventID(), Time: time.Now(), Class: audit.ClassAccess, Action: "allow", Outcome: audit.OutcomeSuccess,
			Actor:     audit.Actor{Type: "user", ID: "0193a6f0-0000-7000-8000-00000000e001", Name: "alice@example.test"},
			Target:    &audit.Target{Type: "application", ID: "0193a6f0-0000-7000-8000-00000000a001", Name: "crm.example.test"},
			SessionID: "0193a6f0-0000-7000-8000-00000000d001",
			Component: audit.ComponentDataPlane,
			Details:   map[string]any{"decision_id": audit.NewEventID(), "grant_jti": audit.NewEventID()},
		}
		r, err := ev.Record()
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, ev.ID)
		recs = append(recs, r)
	}
	for len(recs) > 0 {
		k := min(len(recs), 200)
		if err := e.store.Append(t.Context(), recs[:k]); err != nil {
			t.Fatal(err)
		}
		recs = recs[k:]
	}
	return ids
}

// receiver is a syslog over TLS server (RFC 5425 octet counting) that can
// go down and come back on the same port.
type receiver struct {
	t    *testing.T
	cert tls.Certificate
	pem  string
	addr string

	// maxTLS caps the TLS version the receiver accepts (0: no cap).
	maxTLS uint16

	mu    sync.Mutex
	ln    net.Listener
	conns map[net.Conn]bool
	msgs  []string
	wg    sync.WaitGroup
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	return newReceiverMax(t, 0)
}

// newReceiverMax starts a receiver that negotiates at most TLS version max.
func newReceiverMax(t *testing.T, maxTLS uint16) *receiver {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "siem.test"},
		DNSNames: []string{"siem.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	r := &receiver{t: t, conns: map[net.Conn]bool{}, maxTLS: maxTLS,
		cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		pem:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	r.start()
	t.Cleanup(r.stop)
	return r
}

func (r *receiver) start() {
	addr := r.addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var ln net.Listener
	var err error
	for range 50 { // the port may linger briefly after stop
		ln, err = tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{r.cert}, MinVersion: tls.VersionTLS12, MaxVersion: r.maxTLS})
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	r.mu.Lock()
	r.ln, r.addr = ln, ln.Addr().String()
	r.mu.Unlock()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns[c] = true
			r.mu.Unlock()
			r.wg.Add(1)
			go r.serve(c)
		}
	}()
}

func (r *receiver) serve(c net.Conn) {
	defer r.wg.Done()
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	for {
		lenStr, err := br.ReadString(' ')
		if err != nil {
			return
		}
		n, err := strconv.Atoi(strings.TrimSuffix(lenStr, " "))
		if err != nil || n <= 0 {
			r.t.Errorf("bad frame length %q", lenStr)
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		r.mu.Lock()
		r.msgs = append(r.msgs, string(buf))
		r.mu.Unlock()
	}
}

// stop closes the listener and every connection, as a receiver that goes
// down does.
func (r *receiver) stop() {
	r.mu.Lock()
	if r.ln != nil {
		_ = r.ln.Close()
		r.ln = nil
	}
	for c := range r.conns {
		_ = c.Close()
		delete(r.conns, c)
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *receiver) port() int {
	_, p, _ := net.SplitHostPort(r.addr)
	n, _ := strconv.Atoi(p)
	return n
}

func (r *receiver) messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.msgs...)
}

var kvID = regexp.MustCompile(`(?:^| )id="([0-9a-f-]{36})"`)
var cefID = regexp.MustCompile(`externalId=([0-9a-f-]{36})`)

// ids extracts event IDs of access events in receive order, keeping the
// first occurrence (delivery is at least once).
func ids(msgs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range msgs {
		if !strings.Contains(m, " access.") {
			continue
		}
		g := kvID.FindStringSubmatch(m)
		if g == nil {
			g = cefID.FindStringSubmatch(m)
		}
		if g == nil || seen[g[1]] {
			continue
		}
		seen[g[1]] = true
		out = append(out, g[1])
	}
	return out
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (e *env) create(t *testing.T, body adminapi.SiemDestinationCreate) adminapi.SiemDestination {
	t.Helper()
	resp, err := e.svc.CreateSiemDestination(t.Context(), adminapi.CreateSiemDestinationRequestObject{Body: &body})
	if err != nil {
		t.Fatal(err)
	}
	ok, isOK := resp.(adminapi.CreateSiemDestination201JSONResponse)
	if !isOK {
		t.Fatalf("create: %#v", resp)
	}
	return ok.Body
}

func tlsDest(name string, r *receiver, format adminapi.SiemDestinationCreateFormat) adminapi.SiemDestinationCreate {
	port := r.port()
	b := adminapi.SiemDestinationCreate{Name: name, Host: "127.0.0.1", Port: &port, Format: format}
	b.Tls = &struct {
		CaBundlePem *string `json:"ca_bundle_pem,omitempty"`
		ServerName  *string `json:"server_name,omitempty"`
	}{CaBundlePem: &r.pem, ServerName: ptr("siem.test")}
	return b
}

func uuidOf(t *testing.T, s string) openapi_types.UUID {
	t.Helper()
	var u openapi_types.UUID
	if err := u.UnmarshalText([]byte(s)); err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *env) events(t *testing.T, class, action string) []map[string]any {
	t.Helper()
	rows, err := e.app.Query(t.Context(), `SELECT event FROM audit_events WHERE class = $1 AND action = $2 ORDER BY seq`, class, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		ev, err := audit.DecodeEvent([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func TestSIEMExport(t *testing.T) {
	c := startCluster(t)

	// FR-AUD-04: events reach the destination in chain order over TLS in
	// the configured format, from the chain head at creation on.
	t.Run("DeliversInOrder_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		before := e.appendAccess(t, 5)
		r := newReceiver(t)
		dest := e.create(t, tlsDest("kv", r, "kv"))
		e.run(t)
		want := e.appendAccess(t, 50)
		waitFor(t, 10*time.Second, "50 events", func() bool { return len(ids(r.messages())) >= 50 })
		got := ids(r.messages())
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("order or content differs:\n got %v\nwant %v", got, want)
		}
		for _, id := range before {
			for _, m := range r.messages() {
				if strings.Contains(m, id) {
					t.Fatalf("event %s from before the destination existed was exported", id)
				}
			}
		}
		for _, m := range r.messages() {
			if !syslogHeader.MatchString(m) {
				t.Fatalf("not RFC 5424: %s", m)
			}
		}
		// The admin create event itself is in the chain and exported.
		if !strings.Contains(strings.Join(r.messages(), "\n"), " admin.create ") {
			t.Error("admin.create of the destination not exported")
		}
		waitFor(t, 5*time.Second, "backlog 0", func() bool {
			return e.backlogOf(dest.Id.String()) == 0
		})
		g, err := e.svc.GetSiemDestination(t.Context(), adminapi.GetSiemDestinationRequestObject{Id: *dest.Id})
		if err != nil {
			t.Fatal(err)
		}
		body := g.(adminapi.GetSiemDestination200JSONResponse).Body
		if body.Delivery == nil || body.Delivery.LastSentAt == nil || body.Delivery.LastEventId == nil {
			t.Fatalf("delivery state not reported: %+v", body.Delivery)
		}
	})

	// FR-AUD-04 acceptance: the destination is down for a while; nothing is
	// lost, order is kept, the failure and the recovery are audited.
	t.Run("OutageNoLossOrderKept_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		dest := e.create(t, tlsDest("cef", r, "cef"))
		e.run(t)
		want := e.appendAccess(t, 100)
		waitFor(t, 10*time.Second, "first 100", func() bool { return len(ids(r.messages())) >= 100 })

		r.stop()
		want = append(want, e.appendAccess(t, 300)...)
		waitFor(t, 10*time.Second, "failing event", func() bool {
			for _, ev := range e.events(t, "system", "siem_delivery") {
				if ev["outcome"] == "failure" {
					return true
				}
			}
			return false
		})
		want = append(want, e.appendAccess(t, 300)...)
		g, _ := e.svc.GetSiemDestination(t.Context(), adminapi.GetSiemDestinationRequestObject{Id: *dest.Id})
		body := g.(adminapi.GetSiemDestination200JSONResponse).Body
		if body.Delivery == nil || body.Delivery.LastError == nil || *body.Delivery.LagEvents < 600 {
			t.Fatalf("outage not visible: %+v", body.Delivery)
		}
		waitFor(t, 5*time.Second, "backlog metric during outage", func() bool {
			return e.backlogOf(dest.Id.String()) >= 600
		})

		r.start()
		waitFor(t, 20*time.Second, "all 700", func() bool { return len(ids(r.messages())) >= 700 })
		got := ids(r.messages())
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("events lost or reordered: got %d, want %d", len(got), len(want))
		}
		waitFor(t, 10*time.Second, "recovery event", func() bool {
			evs := e.events(t, "system", "siem_delivery")
			return len(evs) >= 2 && evs[len(evs)-1]["outcome"] == "success"
		})
	})

	// FR-AUD-04: class filter; filtered events still move the cursor.
	t.Run("ClassFilter_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		b := tlsDest("admin-only", r, "kv")
		b.Classes = &[]adminapi.SiemDestinationCreateClasses{"admin"}
		dest := e.create(t, b)
		e.run(t)
		e.appendAccess(t, 20)
		// Change the destination: an admin.update event that passes the filter.
		upd, err := e.svc.UpdateSiemDestination(t.Context(), adminapi.UpdateSiemDestinationRequestObject{
			Id: *dest.Id, Params: adminapi.UpdateSiemDestinationParams{IfMatch: *dest.Etag},
			Body: &adminapi.SiemDestinationUpdate{Name: ptr("admin-only-2")},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := upd.(adminapi.UpdateSiemDestination200JSONResponse); !ok {
			t.Fatalf("update: %#v", upd)
		}
		waitFor(t, 10*time.Second, "admin.update", func() bool {
			return strings.Contains(strings.Join(r.messages(), "\n"), " admin.update ")
		})
		for _, m := range r.messages() {
			if strings.Contains(m, " access.") {
				t.Fatalf("filtered class exported: %s", m)
			}
		}
		waitFor(t, 5*time.Second, "backlog 0", func() bool {
			return e.backlogOf(dest.Id.String()) == 0
		})
	})

	// FR-AUD-04: UDP transport (RFC 5426), one datagram per event.
	t.Run("UDP_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc.Close() }()
		port := pc.LocalAddr().(*net.UDPAddr).Port
		tr := adminapi.SiemDestinationCreateTransport("udp")
		e.create(t, adminapi.SiemDestinationCreate{Name: "udp", Host: "127.0.0.1", Port: &port, Transport: &tr, Format: "kv"})
		e.run(t)
		want := e.appendAccess(t, 10)
		var msgs []string
		buf := make([]byte, 70000)
		_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
		for len(ids(msgs)) < 10 {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("after %d: %v", len(msgs), err)
			}
			msgs = append(msgs, string(buf[:n]))
		}
		if got := ids(msgs); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("got %v want %v", got, want)
		}
	})

	// FR-AUD-04 acceptance: sustained 1,000 events/s is exported without a
	// growing backlog. The full 10-minute run is the WS13 load test; here a
	// short burst checks the exporter keeps up with that rate.
	t.Run("Throughput_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		e.create(t, tlsDest("load", r, "cef"))
		e.run(t)
		const n = 5000
		start := time.Now()
		want := e.appendAccess(t, n)
		waitFor(t, 30*time.Second, "all events", func() bool { return len(ids(r.messages())) >= n })
		elapsed := time.Since(start)
		if got := ids(r.messages()); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatal("events lost or reordered")
		}
		rate := float64(n) / elapsed.Seconds()
		t.Logf("appended and exported %d events in %v (%.0f events/s)", n, elapsed, rate)
		if rate < 1000 && !raceEnabled {
			t.Errorf("rate %.0f events/s below 1,000", rate)
		}
	})

	// FR-AUD-04, FR-AUD-02: destinations API with ETags, validation,
	// conflicts, and audited changes.
	t.Run("DestinationsAPI_FR_AUD_02", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		ctx := t.Context()
		d := e.create(t, tlsDest("one", r, "kv"))
		if d.Etag == nil || *d.Etag != `"r1"` || d.Transport != "tcp_tls" || !d.Enabled {
			t.Fatalf("created: %+v", d)
		}

		// Duplicate name.
		b := tlsDest("one", r, "cef")
		resp, err := e.svc.CreateSiemDestination(ctx, adminapi.CreateSiemDestinationRequestObject{Body: &b})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := resp.(adminapi.CreateSiemDestination409ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("duplicate name: %#v", resp)
		}
		// Validation.
		bad := adminapi.SiemDestinationCreate{Name: "bad", Host: "not a host", Format: "xml"}
		tr := adminapi.SiemDestinationCreateTransport("udp")
		bad.Transport = &tr
		bad.Tls = b.Tls
		resp, err = e.svc.CreateSiemDestination(ctx, adminapi.CreateSiemDestinationRequestObject{Body: &bad})
		if err != nil {
			t.Fatal(err)
		}
		p, ok := resp.(adminapi.CreateSiemDestination422ApplicationProblemPlusJSONResponse)
		if !ok {
			t.Fatalf("invalid: %#v", resp)
		}
		if p.Errors == nil {
			t.Fatalf("no field errors: %+v", p)
		}

		// List.
		e.create(t, tlsDest("two", r, "cef"))
		lim := 1
		l, err := e.svc.ListSiemDestinations(ctx, adminapi.ListSiemDestinationsRequestObject{Params: adminapi.ListSiemDestinationsParams{Limit: &lim}})
		if err != nil {
			t.Fatal(err)
		}
		page := l.(adminapi.ListSiemDestinations200JSONResponse)
		if len(page.Items) != 1 || page.NextCursor == nil {
			t.Fatalf("page 1: %+v", page)
		}
		l, _ = e.svc.ListSiemDestinations(ctx, adminapi.ListSiemDestinationsRequestObject{Params: adminapi.ListSiemDestinationsParams{Limit: &lim, Cursor: page.NextCursor}})
		page2 := l.(adminapi.ListSiemDestinations200JSONResponse)
		if len(page2.Items) != 1 || page2.Items[0].Name != "two" || page2.NextCursor != nil {
			t.Fatalf("page 2: %+v", page2)
		}

		// Update with a stale ETag, then the current one.
		u, _ := e.svc.UpdateSiemDestination(ctx, adminapi.UpdateSiemDestinationRequestObject{
			Id: *d.Id, Params: adminapi.UpdateSiemDestinationParams{IfMatch: `"r9"`},
			Body: &adminapi.SiemDestinationUpdate{Enabled: ptr(false)},
		})
		if _, ok := u.(adminapi.UpdateSiemDestination412ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("stale etag: %#v", u)
		}
		u, _ = e.svc.UpdateSiemDestination(ctx, adminapi.UpdateSiemDestinationRequestObject{
			Id: *d.Id, Params: adminapi.UpdateSiemDestinationParams{IfMatch: *d.Etag},
			Body: &adminapi.SiemDestinationUpdate{Enabled: ptr(false)},
		})
		up, ok := u.(adminapi.UpdateSiemDestination200JSONResponse)
		if !ok || up.Body.Enabled || *up.Body.Etag != `"r2"` {
			t.Fatalf("update: %#v", u)
		}

		// Unknown ID.
		g, _ := e.svc.GetSiemDestination(ctx, adminapi.GetSiemDestinationRequestObject{Id: uuidOf(t, audit.NewEventID())})
		if _, ok := g.(adminapi.GetSiemDestination404ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("unknown: %#v", g)
		}

		// Delete.
		del, _ := e.svc.DeleteSiemDestination(ctx, adminapi.DeleteSiemDestinationRequestObject{Id: *d.Id, Params: adminapi.DeleteSiemDestinationParams{IfMatch: `"r1"`}})
		if _, ok := del.(adminapi.DeleteSiemDestination412ApplicationProblemPlusJSONResponse); !ok {
			t.Fatalf("delete stale: %#v", del)
		}
		del, _ = e.svc.DeleteSiemDestination(ctx, adminapi.DeleteSiemDestinationRequestObject{Id: *d.Id, Params: adminapi.DeleteSiemDestinationParams{IfMatch: `"r2"`}})
		if _, ok := del.(adminapi.DeleteSiemDestination204Response); !ok {
			t.Fatalf("delete: %#v", del)
		}

		// Every change is audited; secrets-free before/after.
		for _, action := range []string{"create", "update", "delete"} {
			evs := e.events(t, "admin", action)
			found := false
			for _, ev := range evs {
				tg, _ := ev["target"].(map[string]any)
				if tg["type"] == "siem_destination" && tg["id"] == d.Id.String() {
					found = true
				}
			}
			if !found {
				t.Errorf("no admin.%s event for the destination", action)
			}
		}
	})

	// FR-AUD-02: destination changes audit in their own transaction, so
	// more concurrent changes than pool connections finish.
	t.Run("ConcurrentChangesSmallPool_FR_AUD_02", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		cfg := e.app.Config().Copy()
		cfg.MaxConns = 2
		small, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer small.Close()
		store, err := audit.New(small, audit.Options{})
		if err != nil {
			t.Fatal(err)
		}
		svc, err := New(Deps{Pool: small, Audit: store, Version: "1.0.0", Hostname: "cp-small"})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				b := tlsDest(fmt.Sprintf("d%d", i), r, "kv")
				resp, err := svc.CreateSiemDestination(ctx, adminapi.CreateSiemDestinationRequestObject{Body: &b})
				if err == nil {
					if _, ok := resp.(adminapi.CreateSiemDestination201JSONResponse); !ok {
						err = fmt.Errorf("create: %#v", resp)
					}
				}
				errs[i] = err
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("create %d: %v", i, err)
			}
		}
		if n := len(e.events(t, "admin", "create")); n != 8 {
			t.Fatalf("%d admin.create events, want 8", n)
		}
	})

	// A replica that does not hold the destination lock does not export.
	t.Run("OneExporterPerDestination_FR_AUD_04", func(t *testing.T) {
		e := c.newEnv(t, nil)
		r := newReceiver(t)
		e.create(t, tlsDest("ha", r, "kv"))
		second, err := New(Deps{Pool: e.app, Audit: e.store, Version: "1.0.0", Hostname: "cp-2",
			PollInterval: 20 * time.Millisecond, MaxBackoff: 200 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		e.run(t)
		(&env{svc: second}).run(t)
		want := e.appendAccess(t, 200)
		waitFor(t, 10*time.Second, "200 events", func() bool { return len(ids(r.messages())) >= 200 })
		time.Sleep(200 * time.Millisecond)
		msgs := r.messages()
		var access int
		hosts := map[string]bool{}
		for _, m := range msgs {
			if strings.Contains(m, " access.") {
				access++
				hosts[strings.Fields(m)[2]] = true
			}
		}
		if access != len(want) || len(hosts) != 1 {
			t.Fatalf("%d access messages from %v; want %d from one replica", access, hosts, len(want))
		}
	})
}

func TestDestinationDisabledNotExported_FR_AUD_04(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	c := startCluster(t)
	e := c.newEnv(t, nil)
	r := newReceiver(t)
	b := tlsDest("off", r, "kv")
	b.Enabled = ptr(false)
	e.create(t, b)
	e.run(t)
	e.appendAccess(t, 10)
	time.Sleep(500 * time.Millisecond)
	if n := len(r.messages()); n != 0 {
		t.Fatalf("disabled destination received %d messages", n)
	}
}
