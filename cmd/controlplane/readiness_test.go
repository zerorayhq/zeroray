package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/app/apptest"
	"github.com/zerorayhq/zeroray/internal/platform/metrics"
	"github.com/zerorayhq/zeroray/internal/platform/migrate"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
	"github.com/zerorayhq/zeroray/internal/platform/pgtest"
)

// TestReadinessChecksWithoutToken proves the readiness check names of the
// control plane without a PKCS#11 token (api/spec/observability.md section
// 2.2, FR-MON-02, NFR-OPS-01): database and jobs are exposed and pass;
// pkcs11 is the only check of the section that is missing.
func TestReadinessChecksWithoutToken(t *testing.T) {
	if !pgtest.DockerAvailable() {
		t.Skip("needs Docker")
	}
	p := apptest.Start(t, run, map[string]string{
		"ZERORAY_DATABASE_URL":            pgtest.Start(t),
		"ZERORAY_DATABASE_MIGRATIONS_DIR": "../../db/migrations",
	})
	waitReady(t, p, `"jobs":"ok"`, `"database":"ok"`)
	checks, err := metrics.LoadChecks()
	if err != nil {
		t.Fatal(err)
	}
	_, body := p.Get(t, "observability", "/metrics")
	mfs, err := metrics.ParseExposition(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	errs := metrics.CheckReadiness(checks, metrics.ComponentControlPlane, mfs)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), `"pkcs11"`) {
		t.Fatalf("without a token only pkcs11 may be missing: %v", errs)
	}
}

// TestDatabaseCheckMigrations proves that the readiness check "database"
// fails until every migration the binary knows is applied, and then
// passes, also with a newer migration applied by a newer replica
// (api/spec/observability.md section 2.2, NFR-OPS-01, NFR-HA-02).
func TestDatabaseCheckMigrations(t *testing.T) {
	if !pgtest.DockerAvailable() {
		t.Skip("needs Docker")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migs, err := migrate.Load(os.DirFS("../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	check := databaseCheck(pool, migs)
	if err := check(ctx); err == nil || !strings.Contains(err.Error(), "schema migrations") {
		t.Fatalf("before migrations: %v", err)
	}
	if _, err := (&migrate.Runner{Pool: pool}).Up(ctx, migs[:len(migs)-1]); err != nil {
		t.Fatal(err)
	}
	if err := check(ctx); err == nil || !strings.Contains(err.Error(), "1 of") {
		t.Fatalf("one migration missing: %v", err)
	}
	if _, err := (&migrate.Runner{Pool: pool}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version, workstream, name, checksum, duration_ms) VALUES (9999, 'ws1', 'future.sql', 'x', 0)`); err != nil {
		t.Fatal(err)
	}
	if err := check(ctx); err != nil {
		t.Fatalf("all applied: %v", err)
	}
	// A binary without known migrations only pings.
	if err := databaseCheck(pool, nil)(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestCertExpiryGauge proves that the certificate expiry gauge follows the
// certificate the edge link presents, at start and after a renewal without
// a new handshake (api/spec/observability.md section 3.4, FR-MON-02).
func TestCertExpiryGauge(t *testing.T) {
	old := certExpiryInterval
	certExpiryInterval = 20 * time.Millisecond
	t.Cleanup(func() { certExpiryInterval = old })
	ca := mtlstest.NewCA(t, "internal CA")
	first, second := ca.Issue(t, mtlstest.Options{Client: true}), ca.Issue(t, mtlstest.Options{Client: true})
	leaf := *first.Leaf
	leaf.NotAfter = time.Unix(2000000000, 0)
	first.Leaf = &leaf
	want, err := x509.ParseCertificate(second.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	second.Leaf = nil // the gauge parses the DER
	var cur atomic.Pointer[tls.Certificate]
	cur.Store(&first)
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "test_certificate_expiry_timestamp_seconds"})
	get := observeCertExpiry(g, func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cur.Load(), nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); trackCertExpiry(ctx, get) }()
	defer func() { cancel(); <-done }()
	eventually(t, "the first expiry", func() bool { return testutil.ToFloat64(g) == 2000000000 })
	cur.Store(&second)
	eventually(t, "the renewed expiry", func() bool { return testutil.ToFloat64(g) == float64(want.NotAfter.Unix()) })
}

// TestAuditDenials proves the dashboard's recent denials source
// (observability.Options.Denials, FR-ADM-04): the newest access.deny events
// about an application, newest first, with the user and the audit event,
// skipping allows.
func TestAuditDenials(t *testing.T) {
	if !pgtest.DockerAvailable() {
		t.Skip("needs Docker")
	}
	ctx := context.Background()
	dsn := pgtest.Start(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	migs, err := migrate.Load(os.DirFS("../../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&migrate.Runner{Pool: pool}).Up(ctx, migs); err != nil {
		t.Fatal(err)
	}
	st, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	app, user, idp := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	base := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
	event := func(i int, action, outcome string, target map[string]any, reason string) *commonv1.AuditRecord {
		id := uuid.Must(uuid.NewV7())
		ev := map[string]any{
			"id": id.String(), "time": base.Add(time.Duration(i) * time.Second).Format("2006-01-02T15:04:05.000Z"),
			"class": "access", "action": action, "outcome": outcome, "component": "controlplane",
			"actor": map[string]any{"type": "user", "id": user.String(), "name": "user@example.com", "idp": idp.String()},
		}
		if target != nil {
			ev["target"] = target
		}
		details := map[string]any{"decision_id": uuid.Must(uuid.NewV7()).String()}
		if reason != "" {
			details["reason"] = reason
		} else {
			details["grant_jti"] = uuid.Must(uuid.NewV7()).String()
			ev["session_id"] = uuid.Must(uuid.NewV7()).String()
		}
		ev["details"] = details
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		return &commonv1.AuditRecord{EventId: id.String(), EventJson: b}
	}
	appTarget := map[string]any{"type": "application", "id": app.String()}
	recs := []*commonv1.AuditRecord{
		event(0, "deny", "failure", appTarget, "no_policy"),
		event(1, "allow", "success", appTarget, ""),
		event(2, "deny", "failure", appTarget, "policy_denied"),
		event(3, "allow", "success", appTarget, ""),
	}
	if err := st.Append(ctx, recs); err != nil {
		var rej *audit.RejectedError
		if errors.As(err, &rej) {
			for _, r := range rej.Rejected {
				t.Errorf("%s: %v", r.EventID, r.Err)
			}
		}
		t.Fatal(err)
	}
	got, err := auditDenials{store: st}.RecentDenials(ctx, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Reason != "policy_denied" || got[1].Reason != "no_policy" {
		t.Fatalf("denials: %+v", got)
	}
	d := got[0]
	if d.ApplicationId != app || d.AuditEventId == nil || d.AuditEventId.String() != recs[2].EventId || d.User == nil || d.User.Id != user || d.User.IdpId != idp {
		t.Fatalf("denial: %+v", d)
	}
	if got, err := (auditDenials{store: st}).RecentDenials(ctx, 1); err != nil || len(got) != 1 {
		t.Fatalf("limit 1: %v %v", got, err)
	}
}

// readyTimeout bounds waitReady. Components such as the job runner start
// right after the listeners, so the first /readyz can still be 503 on a
// loaded CI runner.
const readyTimeout = 30 * time.Second

// waitReady polls /readyz until it answers 200 with every want in the
// body, failing the test with the last answer after readyTimeout.
func waitReady(t *testing.T, p *apptest.Process, want ...string) {
	t.Helper()
	deadline := time.Now().Add(readyTimeout)
	for {
		code, body := p.Get(t, "observability", "/readyz")
		ok := code == 200
		for _, w := range want {
			ok = ok && strings.Contains(body, w)
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz = %d %s", code, body)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
