package pki

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// softToken stands in for a PKCS#11 token shared by several control plane
// replicas: a key generated through one replica's ring is added to every
// replica's provider, and each replica switches on its own.
type softToken struct {
	mu        sync.Mutex
	initial   []byte
	providers []*envelope.SoftwareProvider
	destroyed []string
}

func newSoftToken(t *testing.T) *softToken {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return &softToken{initial: k}
}

// replica returns a provider on the token with the initial key current.
func (tok *softToken) replica(t *testing.T) (*envelope.Envelope, *softRing) {
	t.Helper()
	p, err := envelope.NewSoftwareProvider("test-master", tok.initial)
	if err != nil {
		t.Fatal(err)
	}
	en, err := envelope.New(p)
	if err != nil {
		t.Fatal(err)
	}
	tok.mu.Lock()
	tok.providers = append(tok.providers, p)
	tok.mu.Unlock()
	return en, &softRing{tok: tok, p: p}
}

func (tok *softToken) DestroyMasterKey(_ context.Context, label string) error {
	tok.mu.Lock()
	defer tok.mu.Unlock()
	tok.destroyed = append(tok.destroyed, label)
	return nil
}

type softRing struct {
	tok *softToken
	p   *envelope.SoftwareProvider
}

func (r *softRing) KeyID() string             { return r.p.KeyID() }
func (r *softRing) Rotate(label string) error { return r.p.Rotate(label) }
func (r *softRing) GenerateMasterKey(label string) error {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	r.tok.mu.Lock()
	defer r.tok.mu.Unlock()
	for _, p := range r.tok.providers {
		if err := p.AddKey(label, k); err != nil {
			return err
		}
	}
	return nil
}

var retireOpts = RetireMasterKeyOptions{Operator: "ops@example.com", Reason: "test"}

// rotationEnv is a PKI service whose master key can be rotated.
func rotationEnv(t *testing.T, tok *softToken, opts ...func(*Config, *Deps)) *env {
	t.Helper()
	en, ring := tok.replica(t)
	return newEnv(t, append([]func(*Config, *Deps){func(c *Config, d *Deps) {
		d.Envelope, d.MasterKeys, d.MasterKeyDestroyer = en, ring, tok
	}}, opts...)...)
}

// sealedKeyIDs returns the master key ID of every sealed value in WS11's
// tables, by row key.
func sealedKeyIDs(t *testing.T, e *env) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, q := range []struct{ sql, prefix, suffix string }{
		{`SELECT id, private_key_sealed FROM certificates WHERE private_key_sealed IS NOT NULL`, "certificates/", "/private_key"},
		{`SELECT id, key_sealed FROM acme_accounts`, "acme_accounts/", "/key"},
	} {
		rows, err := e.db.Query(e.ctx, q.sql)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id uuid.UUID
			var sealed []byte
			if err := rows.Scan(&id, &sealed); err != nil {
				t.Fatal(err)
			}
			k, err := envelope.KeyIDOf(sealed)
			if err != nil {
				t.Fatal(err)
			}
			out[q.prefix+id.String()+q.suffix] = k
		}
		rows.Close()
	}
	return out
}

func createSelfSigned(t *testing.T, e *env, name string) uuid.UUID {
	t.Helper()
	resp, err := e.s.AdminHandlers().CreateCertificate(e.ctx, adminapi.CreateCertificateRequestObject{Body: &adminapi.CertificateCreate{
		Name: name, Source: SourceSelfSigned, Hostnames: []string{name + ".access.example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	return *resp.(adminapi.CreateCertificate201JSONResponse).Body.Id
}

// insertACMEAccount stores an ACME account with a key sealed the way
// acmeClient seals it.
func insertACMEAccount(t *testing.T, e *env, email string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	sealed, err := e.s.env.Seal(e.ctx, []byte("account key "+email), accountKeyAAD(id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Exec(e.ctx, `INSERT INTO acme_accounts (id, directory_url, email, account_url, key_sealed) VALUES ($1, 'https://acme.example/dir', $2, 'https://acme.example/acct/1', $3)`,
		id, email, sealed); err != nil {
		t.Fatal(err)
	}
	return id
}

func rewrapUntilFinished(t *testing.T, e *env) RewrapReport {
	t.Helper()
	for range 20 {
		rep, err := e.s.RewrapMasterKeyIfDue(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Finished {
			return rep
		}
	}
	t.Fatal("re-wrap did not finish in 20 passes")
	return RewrapReport{}
}

// TestMasterKeyRotation_FR_CRT_04 covers the WS11 acceptance criterion
// "master key rotation re-wraps data keys without downtime" (FR-CRT-04,
// section 5.14, ADR-0046) for the start, switch, re-wrap and retire steps.
func TestMasterKeyRotation_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	e := rotationEnv(t, tok, func(c *Config, _ *Deps) { c.RewrapBatch = 2 })
	var certs []uuid.UUID
	for i := range 5 {
		certs = append(certs, createSelfSigned(t, e, fmt.Sprintf("app%d", i)))
	}
	acct := insertACMEAccount(t, e, "ops@example.com")

	if label, err := CurrentMasterKeyLabel(e.ctx, e.db); err != nil || label != "" {
		t.Fatalf("current label before any rotation: %q %v", label, err)
	}
	label, err := e.s.RotateMasterKey(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cur, err := CurrentMasterKeyLabel(e.ctx, e.db); err != nil || cur != label {
		t.Fatalf("current label %q, want %q (%v)", cur, label, err)
	}
	if e.s.ring.KeyID() != label {
		t.Fatalf("this replica seals under %q", e.s.ring.KeyID())
	}
	if len(e.audit.find("key_rotate", "success")) == 0 {
		t.Fatal("no key_rotate audit event at the start")
	}
	// A second rotation waits for the first one's re-wrap.
	if _, err := e.s.RotateMasterKey(e.ctx); problemCode(err) != "master_key_rotation_in_progress" {
		t.Fatalf("second rotation: %v", err)
	}
	// Retiring needs a finished re-wrap, and the current key never retires.
	if err := e.s.RetireMasterKey(e.ctx, "test-master", retireOpts); problemCode(err) != "master_key_rotation_in_progress" {
		t.Fatalf("retire before the re-wrap: %v", err)
	}
	if err := e.s.RetireMasterKey(e.ctx, label, retireOpts); problemCode(err) != "master_key_current" {
		t.Fatalf("retire the current key: %v", err)
	}

	// Nothing happens before every replica has had time to switch.
	if rep, err := e.s.RewrapMasterKeyIfDue(e.ctx); err != nil || rep.Ran {
		t.Fatalf("re-wrap before the switch grace: %+v %v", rep, err)
	}
	// A value sealed now is already under the new key.
	newer := createSelfSigned(t, e, "after")
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	rep := rewrapUntilFinished(t, e)
	if rep.Remaining != 0 || len(rep.Failed) != 0 || rep.Rewrapped != len(certs)+1 {
		t.Fatalf("report %+v, want %d re-wrapped", rep, len(certs)+1)
	}
	for k, id := range sealedKeyIDs(t, e) {
		if id != label {
			t.Errorf("%s still under %q", k, id)
		}
	}
	// Every value still opens to the same plaintext.
	snap, err := e.s.ServerCertificates(e.ctx)
	if err != nil || len(snap) != len(certs)+1 {
		t.Fatalf("snapshot after the re-wrap: %d %v", len(snap), err)
	}
	for _, c := range snap {
		tlsPairFromSnapshot(t, c.GetCertificateChain(), c.GetPrivateKey())
	}
	_ = newer
	var sealed []byte
	if err := e.db.QueryRow(e.ctx, `SELECT key_sealed FROM acme_accounts WHERE id = $1`, acct).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if pt, err := e.s.env.Open(e.ctx, sealed, accountKeyAAD(acct)); err != nil || string(pt) != "account key ops@example.com" {
		t.Fatalf("account key after the re-wrap: %q %v", pt, err)
	}
	if rep, err := e.s.RewrapMasterKeyIfDue(e.ctx); err != nil || rep.Ran {
		t.Fatalf("re-wrap after the rotation finished: %+v %v", rep, err)
	}

	keys, err := e.s.MasterKeys(e.ctx)
	if err != nil || len(keys) != 2 || keys[0].Label != "test-master" || keys[0].Current || !keys[1].Current ||
		keys[1].RewrapFinishedAt == nil || *keys[1].RewrapRemaining != 0 {
		t.Fatalf("master keys %+v %v", keys, err)
	}
	if err := e.s.RetireMasterKey(e.ctx, "test-master", retireOpts); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tok.destroyed, []string{"test-master"}) {
		t.Fatalf("destroyed %v", tok.destroyed)
	}
	if keys, _ := e.s.MasterKeys(e.ctx); keys[0].RetiredAt == nil {
		t.Fatal("retired key not marked")
	}
	if err := e.s.RetireMasterKey(e.ctx, "test-master", retireOpts); err != nil {
		t.Fatalf("repeated retire: %v", err)
	}
	if err := e.s.RetireMasterKey(e.ctx, "unknown", retireOpts); problemCode(err) != "master_key_not_found" {
		t.Fatalf("retire unknown: %v", err)
	}
	phases := map[string]bool{}
	for _, ev := range e.audit.find("key_rotate", "success") {
		if d, _ := ev["details"].(map[string]any); d["key"] == "master_key" {
			phases[d["phase"].(string)] = true
		}
	}
	if !phases["start"] || !phases["rewrap"] || !phases["retire"] {
		t.Fatalf("master key audit phases %v", phases)
	}
	// The next rotation is allowed again.
	if _, err := e.s.RotateMasterKey(e.ctx); err != nil {
		t.Fatal(err)
	}
}

// TestMasterKeyRotationReplicas_FR_CRT_04: a replica that has not switched
// yet keeps sealing under the old key, and its values are re-wrapped once it
// has; the re-wrap on a replica switches it first.
func TestMasterKeyRotationReplicas_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	a := rotationEnv(t, tok)
	enB, ringB := tok.replica(t)
	b, err := New(Config{AllowSoftwareKeys: true, TunnelEndpoints: []string{"tunnel.access.example.com:443"}},
		Deps{DB: a.db, Keys: a.keys, Envelope: enB, MasterKeys: ringB, MasterKeyDestroyer: tok, Audit: a.audit, Now: a.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	label, err := a.s.RotateMasterKey(a.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ringB.KeyID() != "test-master" {
		t.Fatal("replica b switched without polling")
	}
	// b has not polled: it seals under the old key, and a reads it.
	be := &env{s: b, db: a.db, ctx: a.ctx, clock: a.clock, audit: a.audit}
	createSelfSigned(t, be, "from-b")
	if ids := sealedKeyIDs(t, a); len(ids) != 1 || slices.Collect(maps.Values(ids))[0] != "test-master" {
		t.Fatalf("value sealed by b: %v", ids)
	}
	if snap, err := a.s.ServerCertificates(a.ctx); err != nil || len(snap) != 1 {
		t.Fatalf("a reads b's value: %v", err)
	}
	if switched, err := b.SyncMasterKey(a.ctx); err != nil || !switched || ringB.KeyID() != label {
		t.Fatalf("sync: %v %v %q", switched, err, ringB.KeyID())
	}
	if switched, _ := b.SyncMasterKey(context.Background()); switched {
		t.Fatal("second sync switched again")
	}
	a.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	rep := rewrapUntilFinished(t, be)
	if rep.Rewrapped != 1 {
		t.Fatalf("report %+v", rep)
	}
	for k, id := range sealedKeyIDs(t, a) {
		if id != label {
			t.Errorf("%s under %q", k, id)
		}
	}
}

// TestMasterKeyRotationFailedRow_FR_CRT_04: a value that cannot be opened
// does not stop the pass, is reported and audited by row key, and blocks
// retiring the old key.
func TestMasterKeyRotationFailedRow_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	e := rotationEnv(t, tok)
	good := createSelfSigned(t, e, "good")
	bad := createSelfSigned(t, e, "bad")
	// Move good's sealed key onto bad's row: its associated data no longer
	// matches, so it cannot be opened there.
	if _, err := e.db.Exec(e.ctx, `UPDATE certificates SET private_key_sealed = (SELECT private_key_sealed FROM certificates WHERE id = $1) WHERE id = $2`, good, bad); err != nil {
		t.Fatal(err)
	}
	label, err := e.s.RotateMasterKey(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	rep := rewrapUntilFinished(t, e)
	badKey := "certificates/" + bad.String() + "/private_key"
	if rep.Rewrapped != 1 || rep.Remaining != 1 || !slices.Equal(rep.Failed, []string{badKey}) {
		t.Fatalf("report %+v", rep)
	}
	if ids := sealedKeyIDs(t, e); ids["certificates/"+good.String()+"/private_key"] != label || ids[badKey] != "test-master" {
		t.Fatalf("key IDs %v", ids)
	}
	fails := e.audit.find("key_rotate", "failure")
	if len(fails) != 1 {
		t.Fatalf("failure audit events %v", fails)
	}
	if d := fails[0]["details"].(map[string]any); fmt.Sprint(d["failed"]) != fmt.Sprint([]any{badKey}) {
		t.Fatalf("audited failed rows %v", d["failed"])
	}
	if err := e.s.RetireMasterKey(e.ctx, "test-master", retireOpts); problemCode(err) != "master_key_unreadable_rows" {
		t.Fatalf("retire with an unreadable row: %v", err)
	}
	if len(tok.destroyed) != 0 {
		t.Fatal("key destroyed while a row is unreadable")
	}
	// A second rotation (A->B->C, review of !179): the unreadable row,
	// which names A, does not block retiring B forever; the operator
	// accepts it as unreadable.
	e.clock.Add(time.Minute)
	labelC, err := e.s.RotateMasterKey(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	rewrapUntilFinished(t, e)
	if ids := sealedKeyIDs(t, e); ids["certificates/"+good.String()+"/private_key"] != labelC {
		t.Fatalf("key IDs after the second rotation %v", ids)
	}
	if err := e.s.RetireMasterKey(e.ctx, label, retireOpts); problemCode(err) != "master_key_unreadable_rows" {
		t.Fatalf("retire B with an unreadable row: %v", err)
	}
	// The operator reviews the rows shown in the status and accepts exactly
	// that set; a digest of another set is refused.
	keys, err := e.s.MasterKeys(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	digest := keys[len(keys)-1].RewrapFailedDigest
	if digest != UnreadableDigest([]string{badKey}) {
		t.Fatalf("status digest %q", digest)
	}
	stale := retireOpts
	stale.AcceptUnreadableDigest = UnreadableDigest([]string{"certificates/" + uuid.NewString() + "/private_key"})
	if err := e.s.RetireMasterKey(e.ctx, label, stale); problemCode(err) != "master_key_unreadable_rows_changed" {
		t.Fatalf("retire with a stale digest: %v", err)
	}
	accept := retireOpts
	accept.AcceptUnreadableDigest = digest
	if err := e.s.RetireMasterKey(e.ctx, label, accept); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tok.destroyed, []string{label}) {
		t.Fatalf("destroyed %v", tok.destroyed)
	}
	accepted := false
	for _, ev := range e.audit.find("key_rotate", "success") {
		d, _ := ev["details"].(map[string]any)
		a, _ := ev["actor"].(map[string]any)
		if d["phase"] == "retire" && fmt.Sprint(d["accepted_unreadable"]) == fmt.Sprint([]any{badKey}) && a["id"] == "ops@example.com" {
			accepted = true
		}
	}
	if !accepted {
		t.Fatal("accepted unreadable rows not audited with the operator")
	}
	// Once the operator deletes the broken row, A retires without accepting.
	if _, err := e.db.Exec(e.ctx, `DELETE FROM certificates WHERE id = $1`, bad); err != nil {
		t.Fatal(err)
	}
	if err := e.s.RetireMasterKey(e.ctx, "test-master", retireOpts); err != nil {
		t.Fatal(err)
	}
}

// TestMasterKeyRetireUnsettled_FR_CRT_04: values a pass did not settle (here
// another owner's row lost to concurrent edits) refuse retirement even with
// acceptUnreadable, and a refused rotation start is audited.
func TestMasterKeyRetireUnsettled_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	stub := &stubRewrapper{}
	e := rotationEnv(t, tok, func(_ *Config, d *Deps) { d.Rewrappers = []contracts.SealedRewrapper{stub} })
	if _, err := e.s.RotateMasterKey(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RotateMasterKey(e.ctx); problemCode(err) != "master_key_rotation_in_progress" {
		t.Fatalf("second rotation: %v", err)
	}
	refusedAudited := false
	for _, ev := range e.audit.find("key_rotate", "failure") {
		if d, _ := ev["details"].(map[string]any); d["phase"] == "start" && d["reason"] == "master_key_rotation_in_progress" {
			refusedAudited = true
		}
	}
	if !refusedAudited {
		t.Fatal("refused rotation start not audited")
	}
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	rewrapUntilFinished(t, e)
	stub.remaining = 1
	if err := e.s.RetireMasterKey(e.ctx, "test-master", RetireMasterKeyOptions{Operator: "ops@example.com", AcceptUnreadableDigest: UnreadableDigest(nil)}); problemCode(err) != "master_key_in_use" {
		t.Fatalf("retire with an unsettled value: %v", err)
	}
	if len(tok.destroyed) != 0 {
		t.Fatal("key destroyed while in use")
	}
}

// stubRewrapper is another workstream's rewrapper.
type stubRewrapper struct {
	err       error
	remaining int
	calls     atomic.Int32
}

func (r *stubRewrapper) Name() string { return "test/stub" }
func (r *stubRewrapper) RewrapSealed(context.Context, contracts.RewrapRequest) (contracts.RewrapResult, error) {
	r.calls.Add(1)
	return contracts.RewrapResult{Remaining: r.remaining}, r.err
}

// TestMasterKeyRotationRegisteredRewrapper_FR_CRT_04: registered rewrappers
// run with WS11's own; an error that affects a whole rewrapper (here
// envelope.ErrNotTargetKey) leaves the rotation unfinished for a retry.
func TestMasterKeyRotationRegisteredRewrapper_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	stub := &stubRewrapper{err: envelope.ErrNotTargetKey}
	e := rotationEnv(t, tok, func(_ *Config, d *Deps) { d.Rewrappers = []contracts.SealedRewrapper{stub} })
	late := &stubRewrapper{}
	if err := e.s.RegisterRewrapper(late); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RotateMasterKey(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	if _, err := e.s.RewrapMasterKeyIfDue(e.ctx); !errors.Is(err, envelope.ErrNotTargetKey) {
		t.Fatalf("whole-rewrapper error: %v", err)
	}
	if keys, _ := e.s.MasterKeys(e.ctx); keys[1].RewrapFinishedAt != nil {
		t.Fatal("rotation finished despite the error")
	}
	stub.err = nil
	rep := rewrapUntilFinished(t, e)
	if rep.Remaining != 0 || late.calls.Load() == 0 {
		t.Fatalf("report %+v, registered rewrapper calls %d", rep, late.calls.Load())
	}
}

// TestMasterKeyRotationNoDowntime_FR_CRT_04 reads and writes sealed values
// continuously while a rotation runs on two replicas: no read or write
// fails, and at the end nothing is left under the old key.
func TestMasterKeyRotationNoDowntime_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	a := rotationEnv(t, tok, func(c *Config, _ *Deps) { c.RewrapBatch = 3 })
	enB, ringB := tok.replica(t)
	b, err := New(Config{AllowSoftwareKeys: true, RewrapBatch: 3, TunnelEndpoints: []string{"tunnel.access.example.com:443"}},
		Deps{DB: a.db, Keys: a.keys, Envelope: enB, MasterKeys: ringB, Audit: a.audit, Now: a.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	be := &env{s: b, db: a.db, ctx: a.ctx, clock: a.clock, audit: a.audit}
	var ids []uuid.UUID
	for i := range 12 {
		ids = append(ids, createSelfSigned(t, a, fmt.Sprintf("seed%d", i)))
	}

	ctx, stop := context.WithCancel(a.ctx)
	var wg sync.WaitGroup
	var ops, failures atomic.Int64
	var mu sync.Mutex
	var firstErr error
	fail := func(err error) {
		failures.Add(1)
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	for w, s := range []*Service{a.s, b, a.s, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := s.AdminHandlers()
			for i := 0; ctx.Err() == nil; i++ {
				// Renewing re-seals a new key: a write racing the re-wrap.
				id := ids[(w*5+i)%len(ids)]
				if _, err := h.RenewCertificate(ctx, adminapi.RenewCertificateRequestObject{Id: id}); err != nil && ctx.Err() == nil {
					fail(fmt.Errorf("renew: %w", err))
				}
				snap, err := s.ServerCertificates(ctx)
				if err != nil && ctx.Err() == nil {
					fail(fmt.Errorf("read: %w", err))
				} else if err == nil && len(snap) < len(ids) {
					fail(fmt.Errorf("read %d of %d certificates", len(snap), len(ids)))
				}
				ops.Add(1)
			}
		}()
	}

	time.Sleep(200 * time.Millisecond)
	label, err := a.s.RotateMasterKey(a.ctx)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	// b switches on its next poll, inside the grace.
	if _, err := b.SyncMasterKey(a.ctx); err != nil {
		t.Fatal(err)
	}
	a.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	var rep RewrapReport
	for i := 0; !rep.Finished; i++ {
		if i == 50 {
			t.Fatal("re-wrap did not finish under load")
		}
		r := []*env{a, be}[i%2]
		if rep, err = r.s.RewrapMasterKeyIfDue(a.ctx); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	stop()
	wg.Wait()
	if failures.Load() > 0 {
		t.Fatalf("%d of %d operations failed during the rotation, first: %v", failures.Load(), ops.Load(), firstErr)
	}
	if ops.Load() < 20 {
		t.Fatalf("only %d operations ran during the rotation", ops.Load())
	}
	for k, id := range sealedKeyIDs(t, a) {
		if id != label {
			t.Errorf("%s still under %q", k, id)
		}
	}
	if err := a.s.RetireMasterKey(a.ctx, "test-master", retireOpts); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d reads and writes during the rotation, %d values re-wrapped by the finishing pass", ops.Load(), rep.Rewrapped)
}

// TestCurrentMasterKeyLabelBeforeMigrations: before WS11's migrations the
// configured label stays current.
func TestCurrentMasterKeyLabelBeforeMigrations(t *testing.T) {
	e := newEnv(t)
	if _, err := e.db.Exec(e.ctx, `ALTER TABLE master_keys RENAME TO master_keys_hidden`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = e.db.Exec(e.ctx, `ALTER TABLE master_keys_hidden RENAME TO master_keys`) }()
	if l, err := CurrentMasterKeyLabel(e.ctx, e.db); err != nil || l != "" {
		t.Fatalf("label %q %v", l, err)
	}
	if _, err := e.s.RotateMasterKey(e.ctx); problemCode(err) != "master_key_rotation_unavailable" {
		t.Fatalf("rotation without a ring: %v", err)
	}
}

// TestMasterKeyRotationAsRuntimeRole_FR_CRT_04 runs a rotation with the
// runtime role's privileges (ADR-0006): master_keys and the re-wrap of
// certificates and ACME account keys need no more than migration 0021
// grants.
func TestMasterKeyRotationAsRuntimeRole_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	e := rotationEnv(t, tok, func(_ *Config, d *Deps) { d.DB = appPool(t, d.DB) })
	createSelfSigned(t, e, "app")
	insertACMEAccount(t, e, "ops@example.com")
	label, err := e.s.RotateMasterKey(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	if rep := rewrapUntilFinished(t, e); rep.Rewrapped != 2 || rep.Remaining != 0 {
		t.Fatalf("report %+v", rep)
	}
	for k, id := range sealedKeyIDs(t, e) {
		if id != label {
			t.Errorf("%s under %q", k, id)
		}
	}
	if err := e.s.RetireMasterKey(e.ctx, "test-master", retireOpts); err != nil {
		t.Fatal(err)
	}
}

// TestMasterKeyRetireOperatorRequired_FR_CRT_04: retiring names the operator.
func TestMasterKeyRetireOperatorRequired_FR_CRT_04(t *testing.T) {
	e := rotationEnv(t, newSoftToken(t))
	if err := e.s.RetireMasterKey(e.ctx, "test-master", RetireMasterKeyOptions{}); problemCode(err) != "operator_required" {
		t.Fatalf("retire without operator: %v", err)
	}
}

// flakyProvider is a token that is briefly unavailable.
type flakyProvider struct {
	*envelope.SoftwareProvider
	down atomic.Bool
}

func (f *flakyProvider) Unwrap(ctx context.Context, keyID string, wrapped []byte) ([]byte, error) {
	if f.down.Load() {
		return nil, errors.New("token unavailable")
	}
	return f.SoftwareProvider.Unwrap(ctx, keyID, wrapped)
}

// TestMasterKeyRewrapTransientError_FR_CRT_04: a transient token error is
// not counted as an unreadable row; it fails the call and the pass is
// retried, so the rotation finishes cleanly once the token is back.
func TestMasterKeyRewrapTransientError_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	_, ring := tok.replica(t)
	flaky := &flakyProvider{SoftwareProvider: ring.p}
	en, err := envelope.New(flaky)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(_ *Config, d *Deps) { d.Envelope, d.MasterKeys, d.MasterKeyDestroyer = en, ring, tok })
	createSelfSigned(t, e, "app")
	if _, err := e.s.RotateMasterKey(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	flaky.down.Store(true)
	if rep, err := e.s.RewrapMasterKeyIfDue(e.ctx); err == nil || rep.Finished || len(rep.Failed) != 0 {
		t.Fatalf("pass during a token outage: %+v %v", rep, err)
	}
	flaky.down.Store(false)
	if rep := rewrapUntilFinished(t, e); rep.Remaining != 0 || len(rep.Failed) != 0 || rep.Rewrapped != 1 {
		t.Fatalf("report after the outage %+v", rep)
	}
}

// TestMasterKeyRetirePerRewrapper_FR_CRT_04: one rewrapper's unsettled value
// is not hidden by another rewrapper's failed rows in the totals.
func TestMasterKeyRetirePerRewrapper_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	unsettled := &stubRewrapper{}
	failing := &failedStub{}
	e := rotationEnv(t, tok, func(_ *Config, d *Deps) {
		d.Rewrappers = []contracts.SealedRewrapper{unsettled, failing}
	})
	if _, err := e.s.RotateMasterKey(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(DefaultMasterKeySwitchGrace + time.Second)
	rewrapUntilFinished(t, e)
	// Totals: remaining 1 (unsettled) + 0, failed 1 (failing) would balance.
	unsettled.remaining = 1
	failing.rows = []string{"test/failing/1"}
	opts := retireOpts
	opts.AcceptUnreadableDigest = UnreadableDigest(failing.rows)
	if err := e.s.RetireMasterKey(e.ctx, "test-master", opts); problemCode(err) != "master_key_in_use" {
		t.Fatalf("retire with an unsettled value in another rewrapper: %v", err)
	}
}

// failedStub reports rows it cannot open (Remaining 0 is inconsistent on
// purpose: only the sum across rewrappers would balance).
type failedStub struct{ rows []string }

func (f *failedStub) Name() string { return "test/failing" }
func (f *failedStub) RewrapSealed(context.Context, contracts.RewrapRequest) (contracts.RewrapResult, error) {
	return contracts.RewrapResult{Failed: f.rows}, nil
}

// TestRegisterRewrapperRejectsNil_FR_CRT_04: a nil rewrapper, also a typed
// nil pointer, is rejected by RegisterRewrapper and in Deps.Rewrappers, so
// the rotation job never calls RewrapSealed on nil.
func TestRegisterRewrapperRejectsNil_FR_CRT_04(t *testing.T) {
	tok := newSoftToken(t)
	e := rotationEnv(t, tok)
	var typed *stubRewrapper
	for name, r := range map[string]contracts.SealedRewrapper{"nil": nil, "typed nil": typed} {
		if err := e.s.RegisterRewrapper(r); !errors.Is(err, errNilRewrapper) {
			t.Fatalf("%s: %v, want errNilRewrapper", name, err)
		}
		d := Deps{DB: e.db, Keys: NewMemoryKeyStore(), Audit: newAuditRecorder(t), Rewrappers: []contracts.SealedRewrapper{&stubRewrapper{}, r}}
		if _, err := New(Config{AllowSoftwareKeys: true}, d); !errors.Is(err, errNilRewrapper) {
			t.Fatalf("Deps.Rewrappers with %s: %v, want errNilRewrapper", name, err)
		}
	}
	if got := len(e.s.allRewrappers()); got != len(e.s.ownRewrappers()) {
		t.Fatalf("rewrappers after rejected registrations: %d", got)
	}
}
