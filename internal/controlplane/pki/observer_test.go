package pki

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// observedEvent is one call the fake observer received.
type observedEvent struct {
	kind   string
	ray    EnrolledRay
	id     uuid.UUID
	reason string
	at     time.Time
	// subjectInTx is whether the ca_subjects row was visible through tx,
	// which shows the call ran inside the PKI transaction.
	subjectInTx bool
}

type fakeObserver struct {
	mu     sync.Mutex
	events []observedEvent
	fail   error
}

func (o *fakeObserver) record(ctx context.Context, tx pgx.Tx, ev observedEvent, id uuid.UUID) error {
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM ca_subjects WHERE id = $1`, id).Scan(&n); err != nil {
		return err
	}
	ev.subjectInTx = n == 1
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, ev)
	return o.fail
}

func (o *fakeObserver) RayEnrolled(ctx context.Context, tx pgx.Tx, c EnrolledRay) error {
	return o.record(ctx, tx, observedEvent{kind: "enrolled", ray: c}, c.ID)
}

func (o *fakeObserver) RayRenewed(ctx context.Context, tx pgx.Tx, c EnrolledRay) error {
	return o.record(ctx, tx, observedEvent{kind: "renewed", ray: c}, c.ID)
}

func (o *fakeObserver) RayRevoked(ctx context.Context, tx pgx.Tx, id uuid.UUID, reason string, at time.Time) error {
	return o.record(ctx, tx, observedEvent{kind: "revoked", id: id, reason: reason, at: at}, id)
}

func (o *fakeObserver) last(t *testing.T, kind string) observedEvent {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.events) == 0 || o.events[len(o.events)-1].kind != kind {
		t.Fatalf("observer events %+v, want last %q", o.events, kind)
	}
	return o.events[len(o.events)-1]
}

func withObserver(o RayObserver) func(*Config, *Deps) {
	return func(_ *Config, d *Deps) { d.RayObserver = o }
}

// TestRayObserverEvents covers issue #93 for FR-CON-02 (enrollment
// and the auto-rotated certificate) and FR-CON-05 (revocation): the
// observer sees each event with the fields of the new state, inside the
// PKI transaction.
func TestRayObserverEvents(t *testing.T) {
	obs := &fakeObserver{}
	e := newEnv(t, withObserver(obs))
	srv := e.s.EnrollmentServer()
	group := newGroup(t)
	_, secret := mustToken(t, e, TokenKindRay, group, time.Hour)
	k1 := newRayKeys(t)
	enrolledAt := e.clock.Now()
	resp, err := srv.Enroll(e.ctx, enrollRequest(t, secret, k1))
	if err != nil {
		t.Fatal(err)
	}
	cert1 := parsePEMCert(t, resp.GetCertificatePem())
	ev := obs.last(t, "enrolled")
	want := EnrolledRay{
		ID: uuid.MustParse(resp.GetRayId()), RayGroupID: *group,
		Hostname: "conn-1.internal.example.com", Version: "1.0.0",
		CertificateSerial: serialHex(cert1.SerialNumber), NotAfter: cert1.NotAfter, RenewAfter: resp.GetRenewAfter().AsTime(),
		CredentialKeyID: keyIDOf(k1.credKey), EnrolledAt: enrolledAt,
	}
	assertObserved(t, ev, want)

	e.clock.Add(21 * 24 * time.Hour)
	k2 := newRayKeys(t)
	renewed, err := srv.RenewCertificate(e.ctx, renewRequest(t, cert1, k1, k2))
	if err != nil {
		t.Fatal(err)
	}
	cert2 := parsePEMCert(t, renewed.GetCertificatePem())
	want.Version = "1.0.1"
	want.CertificateSerial = serialHex(cert2.SerialNumber)
	want.NotAfter = cert2.NotAfter
	want.RenewAfter = renewed.GetRenewAfter().AsTime()
	want.CredentialKeyID = keyIDOf(k2.credKey)
	assertObserved(t, obs.last(t, "renewed"), want)

	revokedAt := e.clock.Now()
	if err := e.s.RevokeRay(e.ctx, resp.GetRayId(), "decommissioned"); err != nil {
		t.Fatal(err)
	}
	rev := obs.last(t, "revoked")
	if rev.id != want.ID || rev.reason != "decommissioned" || !rev.at.Equal(revokedAt) || !rev.subjectInTx {
		t.Fatalf("revoked event %+v, want id %s reason decommissioned at %s", rev, want.ID, revokedAt)
	}

	// A repeated revocation reports the first time and reason.
	e.clock.Add(time.Hour)
	if err := e.s.RevokeRay(e.ctx, resp.GetRayId(), "again"); err != nil {
		t.Fatal(err)
	}
	rev = obs.last(t, "revoked")
	if rev.reason != "decommissioned" || !rev.at.Equal(revokedAt) {
		t.Fatalf("repeated revocation event %+v, want the first reason and time", rev)
	}

	// Data plane revocation does not reach the ray observer.
	n := len(obs.events)
	if err := e.s.RevokeDataPlane(e.ctx, "no-such-replica", "x"); err == nil {
		t.Fatal("revoking an unknown replica succeeded")
	}
	if len(obs.events) != n {
		t.Fatalf("observer called for a data plane revocation: %+v", obs.events[n:])
	}
}

func assertObserved(t *testing.T, ev observedEvent, want EnrolledRay) {
	t.Helper()
	got := ev.ray
	if !ev.subjectInTx {
		t.Fatal("observer did not see the ca_subjects row through tx")
	}
	if got.ID != want.ID || got.RayGroupID != want.RayGroupID || got.Hostname != want.Hostname || got.Version != want.Version ||
		got.CertificateSerial != want.CertificateSerial || got.CredentialKeyID != want.CredentialKeyID ||
		!got.NotAfter.Equal(want.NotAfter) || !got.RenewAfter.Equal(want.RenewAfter) || !got.EnrolledAt.Equal(want.EnrolledAt) {
		t.Fatalf("observed %+v\nwant     %+v", got, want)
	}
}

// TestRayObserverErrorRollsBack covers issue #93 for FR-CON-02 and
// FR-CON-05: an observer error rolls the enrollment, renewal or revocation
// back, and the one-time token stays unused.
func TestRayObserverErrorRollsBack(t *testing.T) {
	obs := &fakeObserver{fail: errors.New("rays table unavailable")}
	e := newEnv(t, withObserver(obs))
	srv := e.s.EnrollmentServer()
	tok, secret := mustToken(t, e, TokenKindRay, newGroup(t), time.Hour)
	k := newRayKeys(t)
	if _, err := srv.Enroll(e.ctx, enrollRequest(t, secret, k)); status.Code(err) == codes.OK {
		t.Fatal("enrollment succeeded although the observer failed")
	}
	enrolled := obs.last(t, "enrolled")
	var subjects, issued int
	if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM ca_subjects WHERE id = $1`, enrolled.ray.ID).Scan(&subjects); err != nil {
		t.Fatal(err)
	}
	if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM ca_issued_certificates WHERE subject_id = $1`, enrolled.ray.ID).Scan(&issued); err != nil {
		t.Fatal(err)
	}
	if subjects != 0 || issued != 0 {
		t.Fatalf("rolled back enrollment left %d subjects and %d certificates", subjects, issued)
	}
	var usedAt *time.Time
	if err := e.db.QueryRow(e.ctx, `SELECT used_at FROM enrollment_tokens WHERE id = $1`, tok.ID).Scan(&usedAt); err != nil {
		t.Fatal(err)
	}
	if usedAt != nil {
		t.Fatalf("token marked used at %s after a rolled back enrollment", usedAt)
	}
	if len(e.audit.find("ray_enroll", "success")) != 0 {
		t.Fatal("rolled back enrollment was audited as a success")
	}

	// With a working observer the same token still enrolls.
	obs.fail = nil
	resp, err := srv.Enroll(e.ctx, enrollRequest(t, secret, k))
	if err != nil {
		t.Fatalf("token unusable after a rolled back enrollment: %v", err)
	}
	cert1 := parsePEMCert(t, resp.GetCertificatePem())

	// A failed renewal keeps the old certificate the newest one.
	obs.fail = errors.New("boom")
	e.clock.Add(21 * 24 * time.Hour)
	if _, err := srv.RenewCertificate(e.ctx, renewRequest(t, cert1, k, newRayKeys(t))); err == nil {
		t.Fatal("renewal succeeded although the observer failed")
	}
	obs.fail = nil
	if _, err := srv.RenewCertificate(e.ctx, renewRequest(t, cert1, k, newRayKeys(t))); err != nil {
		t.Fatalf("old certificate superseded by a rolled back renewal: %v", err)
	}

	// A failed revocation leaves the ray unrevoked.
	obs.fail = errors.New("boom")
	if err := e.s.RevokeRay(e.ctx, resp.GetRayId(), "x"); err == nil {
		t.Fatal("revocation succeeded although the observer failed")
	}
	var revoked bool
	if err := e.db.QueryRow(e.ctx, `SELECT revoked_at IS NOT NULL FROM ca_subjects WHERE id = $1`, uuid.MustParse(resp.GetRayId())).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked {
		t.Fatal("ray revoked although the observer failed")
	}
}
