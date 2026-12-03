package hostkeys_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/hostkey"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/hostkeys"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
	"github.com/zerorayhq/zeroray/internal/platform/mtls/mtlstest"
)

// sshKey returns a fresh ed25519 host key in known_hosts form.
func sshKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blob []byte
	for _, s := range [][]byte{[]byte("ssh-ed25519"), pub} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(s))) //nolint:gosec // short test values
		blob = append(blob, s...)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

type certs map[string]contracts.IssuedCertificate

func (c certs) LookupIssuedCertificate(_ context.Context, serial string) (contracts.IssuedCertificate, error) {
	ic, ok := c[serial]
	if !ok {
		return contracts.IssuedCertificate{}, contracts.ErrCertificateNotFound
	}
	return ic, nil
}

type grants struct {
	mu sync.Mutex
	m  map[string]contracts.IssuedGrant
}

func (g *grants) LookupGrant(_ context.Context, jti string) (contracts.IssuedGrant, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ig, ok := g.m[jti]
	if !ok {
		return contracts.IssuedGrant{}, contracts.ErrGrantNotFound
	}
	return ig, nil
}

// env is a database with one ray group, a ray with an issued
// certificate and an SSH application of the group.
type env struct {
	t       *testing.T
	st      *store.Store
	h       *hostkeys.Handler
	certs   certs
	grants  *grants
	group   string
	ray     string
	app     store.Application
	key     *ecdsa.PrivateKey
	serial  string
	audited atomic.Int32
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	pool := coretest.StartDB(t)
	st := store.New(pool)
	e := &env{t: t, st: st, certs: certs{}, grants: &grants{m: map[string]contracts.IssuedGrant{}}}
	g, err := store.InsertRayGroup(ctx, pool, store.RayGroup{ID: store.NewID(), Name: "group"})
	if err != nil {
		t.Fatal(err)
	}
	e.group = g.ID
	c, err := store.InsertRay(ctx, pool, store.Ray{ID: store.NewID(), RayGroupID: g.ID, Name: "conn-1", AdminState: store.RayActive})
	if err != nil {
		t.Fatal(err)
	}
	e.ray = c.ID
	e.app, err = store.InsertApplication(ctx, pool, store.Application{ID: store.NewID(), Name: "bastion", Slug: "bastion",
		Protocol: "ssh", TargetHost: "10.0.0.5", TargetPort: 22, RayGroupID: g.ID, Enabled: true,
		RemoteOptions: []byte(`{"clipboard":false}`)})
	if err != nil {
		t.Fatal(err)
	}
	e.serial, e.key = e.issue(c.ID, nil, nil)
	e.h = &hostkeys.Handler{Store: st, Grants: e.grants, Certificates: e.certs, Audited: func() { e.audited.Add(1) }}
	return e
}

// issue records a ray certificate of rayID and returns its
// serial and key.
func (e *env) issue(rayID string, revoked, superseded *time.Time) (string, *ecdsa.PrivateKey) {
	ca := mtlstest.NewCA(e.t, "internal CA")
	tc := ca.Issue(e.t, mtlstest.Options{URIs: []*url.URL{mtls.ID{Role: mtls.RoleRay, Name: rayID}.URL()}, Client: true})
	leaf, err := x509.ParseCertificate(tc.Certificate[0])
	if err != nil {
		e.t.Fatal(err)
	}
	serial := hostkey.SerialHex(leaf.SerialNumber)
	e.certs[serial] = contracts.IssuedCertificate{Serial: serial, Role: "ray", SubjectID: rayID,
		Certificate: leaf, RevokedAt: revoked, SupersededAt: superseded}
	return serial, tc.PrivateKey.(*ecdsa.PrivateKey)
}

// grant records a grant for the application issued at iat.
func (e *env) grant(iat time.Time) string {
	jti := store.NewID()
	e.grants.mu.Lock()
	e.grants.m[jti] = contracts.IssuedGrant{JTI: jti, ApplicationID: e.app.ID, RayGroupID: e.group,
		IssuedAt: iat, ExpiresAt: iat.Add(10 * time.Minute)}
	e.grants.mu.Unlock()
	return jti
}

// report returns a report signed with key for serial, without a
// configuration revision.
func (e *env) report(jti, hostKey, serial string, key *ecdsa.PrivateKey, observed time.Time) *edgev1.SshHostKeyReport {
	return e.reportRev(jti, hostKey, serial, key, observed, 0)
}

// reportRev returns a report from configuration revision rev signed with
// key for serial (the v2 signing input when rev is not 0).
func (e *env) reportRev(jti, hostKey, serial string, key *ecdsa.PrivateKey, observed time.Time, rev uint64) *edgev1.SshHostKeyReport {
	r := hostkey.Report{ApplicationID: e.app.ID, GrantJTI: jti, HostKey: hostKey, CertificateSerial: serial, ObservedAt: observed, ConfigRevision: rev}
	sum := sha256.Sum256(hostkey.SigningInput(r))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		e.t.Fatal(err)
	}
	return &edgev1.SshHostKeyReport{ApplicationId: r.ApplicationID, GrantJti: jti, HostKey: hostKey,
		ObservedAt: timestamppb.New(observed), CertificateSerial: serial, Signature: sig, ConfigRevision: rev}
}

// resetPin records a pin reset of the application the way the Admin API
// does (ADR-0050 decisions 5 and 12): the reset time, a revision and that
// revision as the pin reset revision, in one transaction. A pinned key
// stays, as when an administrator replaces it. It returns the revision.
func (e *env) resetPin() uint64 {
	e.t.Helper()
	ctx := context.Background()
	var rev uint64
	err := e.st.Tx(ctx, func(tx pgx.Tx) error {
		a, err := store.GetApplication(ctx, tx, e.app.ID, true)
		if err != nil {
			return err
		}
		a.ResetSSHHostKey = true
		if _, err := store.UpdateApplication(ctx, tx, a); err != nil {
			return err
		}
		if rev, err = store.BumpRevision(ctx, tx, "application updated"); err != nil {
			return err
		}
		return store.SetSSHHostKeyResetRevision(ctx, tx, e.app.ID, rev)
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return rev
}

// pinned returns the stored ssh_host_key of the application.
func (e *env) pinned() (hostkeys.PinnedKey, bool) {
	e.t.Helper()
	a, err := store.GetApplication(context.Background(), e.st.Pool, e.app.ID, false)
	if err != nil {
		e.t.Fatal(err)
	}
	var ro struct {
		SSHHostKey json.RawMessage `json:"ssh_host_key"`
	}
	if err := json.Unmarshal(a.RemoteOptions, &ro); err != nil {
		e.t.Fatal(err)
	}
	p, _, ok, err := hostkeys.ParsePinnedKey(ro.SSHHostKey)
	if err != nil {
		e.t.Fatal(err)
	}
	return p, ok
}

// events returns the host key audit events in the outbox.
func (e *env) events() []map[string]any {
	e.t.Helper()
	rows, err := e.st.Pool.Query(context.Background(), `SELECT event_json FROM audit_outbox ORDER BY seq`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			e.t.Fatal(err)
		}
		var ev map[string]any
		if err := json.Unmarshal(raw, &ev); err != nil {
			e.t.Fatal(err)
		}
		if a, _ := ev["action"].(string); a == "host_key_pin" || a == "host_key_mismatch" {
			out = append(out, ev)
		}
	}
	return out
}

func (e *env) revision() int64 {
	var rev int64
	if err := e.st.Pool.QueryRow(context.Background(), `SELECT coalesce(max(revision), 0) FROM config_revisions`).Scan(&rev); err != nil {
		e.t.Fatal(err)
	}
	return rev
}

// TestReportPinsFirstKey covers FR-ACC-06 and ADR-0050 decisions 5 and 6
// (section 5.6): the first valid report pins its key with a revision and
// system.host_key_pin; the same key later changes nothing; another key
// changes nothing and writes system.host_key_mismatch with detected_by
// report, at most once per application per 10 minutes.
func TestReportPinsFirstKey(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	now := time.Now()
	jti := e.grant(now)
	first := sshKey(t)
	rev := e.revision()
	if res := e.h.Report(ctx, e.ray, e.report(jti, first, e.serial, e.key, now)); res != hostkeys.Pinned {
		t.Fatalf("first report: %v", res)
	}
	p, ok := e.pinned()
	k, _ := hostkey.Parse(first)
	if !ok || p.PublicKey != first || p.Source != hostkeys.SourceFirstUse || p.Algorithm != "ssh-ed25519" || p.FingerprintSHA256 != k.Fingerprint() {
		t.Fatalf("pinned %+v %v", p, ok)
	}
	if e.revision() <= rev {
		t.Fatal("pinning published no revision")
	}
	evs := e.events()
	if len(evs) != 1 || evs[0]["class"] != "system" || evs[0]["outcome"] != "success" || e.audited.Load() != 1 {
		t.Fatalf("pin events %v (wakes %d)", evs, e.audited.Load())
	}
	actor, _ := evs[0]["actor"].(map[string]any)
	target, _ := evs[0]["target"].(map[string]any)
	details, _ := evs[0]["details"].(map[string]any)
	if actor["type"] != "ray" || actor["id"] != e.ray || target["type"] != "application" || target["id"] != e.app.ID ||
		details["fingerprint_sha256"] != k.Fingerprint() || details["algorithm"] != "ssh-ed25519" {
		t.Fatalf("pin event %v", evs[0])
	}

	if res := e.h.Report(ctx, e.ray, e.report(jti, first, e.serial, e.key, now)); res != hostkeys.Unchanged {
		t.Fatalf("same key: %v", res)
	}
	other := sshKey(t)
	if res := e.h.Report(ctx, e.ray, e.report(jti, other, e.serial, e.key, now)); res != hostkeys.Mismatch {
		t.Fatalf("other key: %v", res)
	}
	if res := e.h.Report(ctx, e.ray, e.report(jti, sshKey(t), e.serial, e.key, now)); res != hostkeys.MismatchSuppressed {
		t.Fatalf("second mismatch within 10 minutes: %v", res)
	}
	if p2, _ := e.pinned(); p2.PublicKey != first {
		t.Fatalf("a mismatch replaced the pin: %+v", p2)
	}
	evs = e.events()
	if len(evs) != 2 || evs[1]["action"] != "host_key_mismatch" || evs[1]["outcome"] != "failure" {
		t.Fatalf("events %v", evs)
	}
	details, _ = evs[1]["details"].(map[string]any)
	ok2, _ := hostkey.Parse(other)
	if details["detected_by"] != "report" || details["pinned_fingerprint_sha256"] != k.Fingerprint() || details["fingerprint_sha256"] != ok2.Fingerprint() {
		t.Fatalf("mismatch event %v", evs[1])
	}
}

// TestReportFirstValidWins covers ADR-0050 decision 5: concurrent first
// reports with different keys pin exactly one key (conditional write).
func TestReportFirstValidWins(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	now := time.Now()
	jti := e.grant(now)
	var wg sync.WaitGroup
	results := make(chan hostkeys.Result, 8)
	for range 8 {
		r := e.report(jti, sshKey(t), e.serial, e.key, now)
		wg.Add(1)
		go func() { defer wg.Done(); results <- e.h.Report(ctx, e.ray, r) }()
	}
	wg.Wait()
	close(results)
	pinned := 0
	for r := range results {
		if r == hostkeys.Pinned {
			pinned++
		}
	}
	if pinned != 1 {
		t.Fatalf("%d reports pinned", pinned)
	}
}

// TestReportDropped covers the checks of ADR-0050 decision 5: a report
// that fails one is dropped, pins nothing and writes no audit event.
func TestReportDropped(t *testing.T) {
	ctx := context.Background()
	past := time.Now().Add(-time.Hour)
	cases := map[string]func(e *env) (string, *edgev1.SshHostKeyReport){
		"no certificate lookup": func(e *env) (string, *edgev1.SshHostKeyReport) {
			e.h.Certificates = nil
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now())
		},
		"not relayed from a ray": func(e *env) (string, *edgev1.SshHostKeyReport) {
			return "", e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now())
		},
		"malformed key": func(e *env) (string, *edgev1.SshHostKeyReport) {
			return e.ray, e.report(e.grant(time.Now()), "ssh-ed25519 AAAA", e.serial, e.key, time.Now())
		},
		"bad signature": func(e *env) (string, *edgev1.SshHostKeyReport) {
			r := e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now())
			r.HostKey = sshKey(t)
			return e.ray, r
		},
		"unknown serial": func(e *env) (string, *edgev1.SshHostKeyReport) {
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), "ff00", e.key, time.Now())
		},
		"certificate of another ray": func(e *env) (string, *edgev1.SshHostKeyReport) {
			serial, key := e.issue(store.NewID(), nil, nil)
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), serial, key, time.Now())
		},
		"revoked certificate": func(e *env) (string, *edgev1.SshHostKeyReport) {
			serial, key := e.issue(e.ray, &past, nil)
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), serial, key, time.Now())
		},
		"superseded certificate": func(e *env) (string, *edgev1.SshHostKeyReport) {
			at := time.Now().Add(-2 * time.Minute)
			serial, key := e.issue(e.ray, nil, &at)
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), serial, key, time.Now())
		},
		"data plane certificate named like the ray": func(e *env) (string, *edgev1.SshHostKeyReport) {
			serial, key := e.issue(e.ray, nil, nil)
			c := e.certs[serial]
			c.Role = "dataplane"
			e.certs[serial] = c
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), serial, key, time.Now())
		},
		"certificate not valid at observed_at": func(e *env) (string, *edgev1.SshHostKeyReport) {
			serial, key := e.issue(e.ray, nil, nil)
			leaf := *e.certs[serial].Certificate
			leaf.NotAfter = time.Now().Add(-time.Second)
			c := e.certs[serial]
			c.Certificate = &leaf
			e.certs[serial] = c
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), serial, key, time.Now())
		},
		"certificate lookup error": func(e *env) (string, *edgev1.SshHostKeyReport) {
			e.h.Certificates = failingCerts{}
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now())
		},
		"revoked ray": func(e *env) (string, *edgev1.SshHostKeyReport) {
			if _, err := e.st.Pool.Exec(ctx, `UPDATE rays SET admin_state = 'revoked', revoked_at = now() WHERE id = $1`, e.ray); err != nil {
				t.Fatal(err)
			}
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now())
		},
		"ray of another group": func(e *env) (string, *edgev1.SshHostKeyReport) {
			g, err := store.InsertRayGroup(ctx, e.st.Pool, store.RayGroup{ID: store.NewID(), Name: "other"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.st.Pool.Exec(ctx, `UPDATE rays SET ray_group_id = $2 WHERE id = $1`, e.ray, g.ID); err != nil {
				t.Fatal(err)
			}
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now())
		},
		"not an SSH application": func(e *env) (string, *edgev1.SshHostKeyReport) {
			if _, err := e.st.Pool.Exec(ctx, `UPDATE applications SET protocol = 'telnet' WHERE id = $1`, e.app.ID); err != nil {
				t.Fatal(err)
			}
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now())
		},
		"unknown grant": func(e *env) (string, *edgev1.SshHostKeyReport) {
			return e.ray, e.report(store.NewID(), sshKey(t), e.serial, e.key, time.Now())
		},
		"grant for another application": func(e *env) (string, *edgev1.SshHostKeyReport) {
			jti := e.grant(time.Now())
			g := e.grants.m[jti]
			g.ApplicationID = store.NewID()
			e.grants.m[jti] = g
			return e.ray, e.report(jti, sshKey(t), e.serial, e.key, time.Now())
		},
		"expired grant": func(e *env) (string, *edgev1.SshHostKeyReport) {
			iat := time.Now().Add(-11 * time.Minute)
			return e.ray, e.report(e.grant(iat), sshKey(t), e.serial, e.key, iat)
		},
		"observed before the grant": func(e *env) (string, *edgev1.SshHostKeyReport) {
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now().Add(-time.Minute))
		},
		"observed after arrival": func(e *env) (string, *edgev1.SshHostKeyReport) {
			return e.ray, e.report(e.grant(time.Now()), sshKey(t), e.serial, e.key, time.Now().Add(time.Minute))
		},
		"grant issued before the last pin reset": func(e *env) (string, *edgev1.SshHostKeyReport) {
			jti := e.grant(time.Now().Add(-time.Second))
			a := e.app
			a.ResetSSHHostKey = true
			if _, err := store.UpdateApplication(ctx, e.st.Pool, a); err != nil {
				t.Fatal(err)
			}
			return e.ray, e.report(jti, sshKey(t), e.serial, e.key, time.Now())
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ray, r := setup(e)
			if res := e.h.Report(ctx, ray, r); res != hostkeys.Dropped {
				t.Fatalf("result %v", res)
			}
			if _, ok := e.pinned(); ok {
				t.Fatal("a dropped report pinned")
			}
			if evs := e.events(); len(evs) != 0 || e.audited.Load() != 0 {
				t.Fatalf("a dropped report was audited: %v", evs)
			}
		})
	}
}

// failingGrants fails every lookup.
type failingGrants struct{}

func (failingGrants) LookupGrant(context.Context, string) (contracts.IssuedGrant, error) {
	return contracts.IssuedGrant{}, errors.New("database down")
}

// TestReportGrantLookupFailure covers ADR-0050 decision 5: when the grant
// cannot be read, the report is dropped (fail closed).
func TestReportGrantLookupFailure(t *testing.T) {
	e := newEnv(t)
	e.h.Grants = failingGrants{}
	if res := e.h.Report(context.Background(), e.ray, e.report(store.NewID(), sshKey(t), e.serial, e.key, time.Now())); res != hostkeys.Dropped {
		t.Fatalf("result %v", res)
	}
}

// failingCerts fails every lookup with an error other than not found.
type failingCerts struct{}

func (failingCerts) LookupIssuedCertificate(context.Context, string) (contracts.IssuedCertificate, error) {
	return contracts.IssuedCertificate{}, errors.New("database down")
}

// TestReportSupersededWithinGrace covers ADR-0050 decision 5: a report
// signed with a certificate a renewal superseded less than 60 seconds
// before observed_at is still accepted.
func TestReportSupersededWithinGrace(t *testing.T) {
	e := newEnv(t)
	at := time.Now().Add(-30 * time.Second)
	serial, key := e.issue(e.ray, nil, &at)
	if res := e.h.Report(context.Background(), e.ray, e.report(e.grant(time.Now()), sshKey(t), serial, key, time.Now())); res != hostkeys.Pinned {
		t.Fatalf("result %v", res)
	}
}

// TestReportStaleGrantWithPinnedKey covers ADR-0050 decisions 5 and 6: with
// a key pinned, a report from a stream whose grant predates the last pin
// reset is dropped, not audited as a mismatch, and does not take the
// mismatch audit slot, so a real mismatch right after it is audited.
func TestReportStaleGrantWithPinnedKey(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	stale := e.grant(time.Now())
	if res := e.h.Report(ctx, e.ray, e.report(stale, sshKey(t), e.serial, e.key, time.Now())); res != hostkeys.Pinned {
		t.Fatalf("first report: %v", res)
	}
	// A reset that keeps a key, as when an administrator replaces it.
	a, err := store.GetApplication(ctx, e.st.Pool, e.app.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	a.ResetSSHHostKey = true
	if _, err := store.UpdateApplication(ctx, e.st.Pool, a); err != nil {
		t.Fatal(err)
	}
	if res := e.h.Report(ctx, e.ray, e.report(stale, sshKey(t), e.serial, e.key, time.Now())); res != hostkeys.Dropped {
		t.Fatalf("report with a grant from before the reset: %v", res)
	}
	if evs := e.events(); len(evs) != 1 {
		t.Fatalf("the stale report was audited: %v", evs)
	}
	if res := e.h.Report(ctx, e.ray, e.report(e.grant(time.Now().Add(time.Second)), sshKey(t), e.serial, e.key, time.Now())); res != hostkeys.Mismatch {
		t.Fatalf("real mismatch after the stale report: %v", res)
	}
}

// TestReportConfigRevisionSignature covers the IF-2 `config_revision` field
// of ADR-0050 decision 12 (FR-ACC-03): a report signed with the v2 input
// over its configuration revision verifies and pins, and the same report
// with the revision stripped or changed in the relay is dropped.
func TestReportConfigRevisionSignature(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	now := time.Now()
	jti := e.grant(now)
	hk := sshKey(t)
	r := hostkey.Report{ApplicationID: e.app.ID, GrantJTI: jti, HostKey: hk, CertificateSerial: e.serial, ObservedAt: now, ConfigRevision: 7}
	sum := sha256.Sum256(hostkey.SigningInput(r))
	sig, err := ecdsa.SignASN1(rand.Reader, e.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	msg := func(rev uint64) *edgev1.SshHostKeyReport {
		return &edgev1.SshHostKeyReport{ApplicationId: e.app.ID, GrantJti: jti, HostKey: hk,
			ObservedAt: timestamppb.New(now), CertificateSerial: e.serial, Signature: sig, ConfigRevision: rev}
	}
	for _, rev := range []uint64{0, 8} {
		if res := e.h.Report(ctx, e.ray, msg(rev)); res != hostkeys.Dropped {
			t.Fatalf("report with config_revision %d instead of 7: %v", rev, res)
		}
	}
	if res := e.h.Report(ctx, e.ray, msg(7)); res != hostkeys.Pinned {
		t.Fatalf("v2 report: %v", res)
	}
}

// TestReportConfigRevisionBeforePinReset_FR_ACC_03 covers ADR-0050 decision
// 12 (#123): a report whose config_revision is lower than the application's
// pin reset revision is dropped, pins nothing and writes no audit event,
// even with a grant issued after the reset; a report from the reset
// revision on pins; a report without a revision (a ray built before the
// field) is checked without the rule.
func TestReportConfigRevisionBeforePinReset_FR_ACC_03(t *testing.T) {
	ctx := context.Background()

	t.Run("first use", func(t *testing.T) {
		e := newEnv(t)
		e.resetPin() // so that the revision before the reset is not 0
		reset := e.resetPin()
		if a, err := store.GetApplication(ctx, e.st.Pool, e.app.ID, false); err != nil || a.SSHHostKeyResetRevision != reset {
			t.Fatalf("pin reset revision %d, want %d (%v)", a.SSHHostKeyResetRevision, reset, err)
		}
		now := time.Now().Add(time.Second)
		jti := e.grant(now)
		if res := e.h.Report(ctx, e.ray, e.reportRev(jti, sshKey(t), e.serial, e.key, now, reset-1)); res != hostkeys.Dropped {
			t.Fatalf("report from revision %d, before the reset %d: %v", reset-1, reset, res)
		}
		if _, ok := e.pinned(); ok {
			t.Fatal("a report from before the reset pinned")
		}
		if evs := e.events(); len(evs) != 0 || e.audited.Load() != 0 {
			t.Fatalf("a dropped report was audited: %v", evs)
		}
		if res := e.h.Report(ctx, e.ray, e.reportRev(jti, sshKey(t), e.serial, e.key, now, reset)); res != hostkeys.Pinned {
			t.Fatalf("report from the reset revision: %v", res)
		}
	})

	t.Run("without revision", func(t *testing.T) {
		e := newEnv(t)
		e.resetPin()
		now := time.Now().Add(time.Second)
		if res := e.h.Report(ctx, e.ray, e.report(e.grant(now), sshKey(t), e.serial, e.key, now)); res != hostkeys.Pinned {
			t.Fatalf("report with config_revision 0: %v", res)
		}
	})

	t.Run("pinned key", func(t *testing.T) {
		e := newEnv(t)
		now := time.Now().Add(time.Second)
		if res := e.h.Report(ctx, e.ray, e.report(e.grant(now), sshKey(t), e.serial, e.key, now)); res != hostkeys.Pinned {
			t.Fatalf("first report: %v", res)
		}
		reset := e.resetPin()
		now = time.Now().Add(2 * time.Second)
		jti := e.grant(now)
		// Neither a mismatch nor an audit, and it leaves the mismatch audit
		// slot to the real mismatch that follows.
		if res := e.h.Report(ctx, e.ray, e.reportRev(jti, sshKey(t), e.serial, e.key, now, reset-1)); res != hostkeys.Dropped {
			t.Fatalf("other key from before the reset: %v", res)
		}
		if evs := e.events(); len(evs) != 1 {
			t.Fatalf("the report from before the reset was audited: %v", evs)
		}
		if res := e.h.Report(ctx, e.ray, e.reportRev(jti, sshKey(t), e.serial, e.key, now, reset+1)); res != hostkeys.Mismatch {
			t.Fatalf("other key from after the reset: %v", res)
		}
	})

	t.Run("conditional write", func(t *testing.T) {
		// A reset that commits after the checks read the application is
		// still caught by the write itself.
		e := newEnv(t)
		e.resetPin() // so that the revision before the reset is not 0
		reset := e.resetPin()
		pin := []byte(`{"algorithm":"ssh-ed25519","fingerprint_sha256":"x","public_key":"` + sshKey(t) + `","source":"first_use","pinned_at":"2026-12-01T00:00:00Z"}`)
		later := time.Now().Add(time.Second)
		if ok, err := store.PinSSHHostKey(ctx, e.st.Pool, e.app.ID, e.group, pin, later, reset-1); err != nil || ok {
			t.Fatalf("write from revision %d before the reset %d: %v %v", reset-1, reset, ok, err)
		}
		if ok, err := store.PinSSHHostKey(ctx, e.st.Pool, e.app.ID, e.group, pin, later, reset); err != nil || !ok {
			t.Fatalf("write from the reset revision: %v %v", ok, err)
		}
	})
}
