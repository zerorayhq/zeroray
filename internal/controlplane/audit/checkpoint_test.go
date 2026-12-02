package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

var vectorsFile = filepath.Join("..", "..", "..", "api", "spec", "testdata", "audit-checkpoint", "vectors.json")

type vectorCase struct {
	Name     string          `json:"name"`
	Event    json.RawMessage `json:"event"`
	Expected string          `json:"expected"`
}

type vectors struct {
	ComponentCAPEM string       `json:"component_ca_pem"`
	SignerSeedHex  string       `json:"signer_seed_hex"`
	SignerKeyID    string       `json:"signer_key_id"`
	Cases          []vectorCase `json:"cases"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// vectorAnchors returns a TrustAnchors function with the test component CA
// of the checkpoint vectors.
func vectorAnchors(t *testing.T) func(context.Context) (*x509.CertPool, error) {
	t.Helper()
	v := loadVectors(t)
	block, _ := pem.Decode([]byte(v.ComponentCAPEM))
	if block == nil {
		t.Fatal("no CA certificate in the vectors")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return func(context.Context) (*x509.CertPool, error) { return pool, nil }
}

// vectorSigner signs like WS11's CheckpointSigner with the TEST-ONLY signer
// key of the vectors and the certificate chain of the valid case, which is
// valid from 2026-11-23T09:00Z to 2026-11-25T09:00Z.
type vectorSigner struct {
	key   ed25519.PrivateKey
	kid   string
	chain []string
	calls int
}

func newVectorSigner(t *testing.T) *vectorSigner {
	t.Helper()
	v := loadVectors(t)
	seed, err := hex.DecodeString(v.SignerSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	var valid struct {
		Details struct {
			Signature contracts.CheckpointSignature `json:"signature"`
		} `json:"details"`
	}
	for _, c := range v.Cases {
		if c.Name == "valid" {
			if err := json.Unmarshal(c.Event, &valid); err != nil {
				t.Fatal(err)
			}
		}
	}
	return &vectorSigner{key: ed25519.NewKeyFromSeed(seed), kid: v.SignerKeyID, chain: valid.Details.Signature.SignerCertificateChain}
}

func (s *vectorSigner) SignCheckpoint(_ context.Context, payload []byte) (*contracts.CheckpointSignature, error) {
	s.calls++
	in := append(append([]byte(CheckpointContext), 0x00), payload...)
	return &contracts.CheckpointSignature{
		Alg: "Ed25519", KeyID: s.kid, Value: b64.EncodeToString(ed25519.Sign(s.key, in)), SignerCertificateChain: s.chain,
	}, nil
}

// signerTime lies inside the validity of the vector signer certificate.
var signerTime = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// FR-AUD-03: the checkpoint signature checks reproduce every case of
// api/spec/testdata/audit-checkpoint/vectors.json (ADR-0009).
func TestCheckpointSignatureVectors_FR_AUD_03(t *testing.T) {
	v := loadVectors(t)
	pool, _ := vectorAnchors(t)(t.Context())
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			ev, err := decodeObject(c.Event)
			if err != nil {
				t.Fatal(err)
			}
			err = VerifyCheckpointSignature(ev, pool)
			var got string
			switch {
			case err == nil:
				got = "valid"
			case errors.Is(err, ErrBadSigner):
				got = "bad_signer"
			case errors.Is(err, ErrBadSignature):
				got = "bad_signature"
			default:
				got = err.Error()
			}
			if got != c.Expected {
				t.Fatalf("got %s, want %s", got, c.Expected)
			}
		})
	}
	// Without trust anchors nothing verifies.
	ev, _ := decodeObject(v.Cases[0].Event)
	if err := VerifyCheckpointSignature(ev, nil); !errors.Is(err, ErrBadSigner) {
		t.Fatalf("no anchors: %v", err)
	}
}

// storedEvent returns the decoded stored event with the given ID.
func (d *testDB) storedEvent(t *testing.T, id string) map[string]any {
	t.Helper()
	var s string
	if err := d.app.QueryRow(t.Context(), "SELECT event FROM audit_events WHERE id = $1", id).Scan(&s); err != nil {
		t.Fatal(err)
	}
	ev, err := decodeObject([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// ownerExec runs statements as the owner with the append-only triggers
// disabled, to simulate tampering by a database administrator.
func (d *testDB) ownerExec(t *testing.T, stmts ...string) {
	t.Helper()
	ctx := t.Context()
	tx, err := d.owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	all := append([]string{
		"ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete",
		"ALTER TABLE audit_checkpoints DISABLE TRIGGER audit_checkpoints_no_update_delete",
	}, stmts...)
	all = append(all,
		"ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete",
		"ALTER TABLE audit_checkpoints ENABLE TRIGGER audit_checkpoints_no_update_delete")
	for _, s := range all {
		if _, err := tx.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func appendDenies(t *testing.T, d *testDB, n int) []*commonv1.AuditRecord {
	t.Helper()
	var recs []*commonv1.AuditRecord
	for range n {
		recs = append(recs, accessEvent(t, "deny", signerTime, "u1"))
	}
	if err := d.store.Append(t.Context(), recs); err != nil {
		t.Fatal(err)
	}
	return recs
}

func checkpoint(t *testing.T, d *testDB) string {
	t.Helper()
	id, ok, err := d.store.WriteCheckpoint(t.Context())
	if err != nil || !ok {
		t.Fatalf("checkpoint: %v %v", ok, err)
	}
	return id
}

func wantBroken(t *testing.T, res adminapi.ChainVerification, id string, reason adminapi.ChainVerificationBrokenAtReason) {
	t.Helper()
	if res.Valid || res.BrokenAt == nil {
		t.Fatalf("not detected: %+v", res)
	}
	if res.BrokenAt.EventId.String() != id || res.BrokenAt.Reason != reason {
		t.Fatalf("broken at %s (%s), want %s (%s)", res.BrokenAt.EventId, res.BrokenAt.Reason, id, reason)
	}
}

func TestCheckpoints(t *testing.T) {
	c := startCluster(t)
	signed := func(sig contracts.CheckpointSigner) func(*Options) {
		return func(o *Options) {
			o.Signer = sig
			o.Now = func() time.Time { return signerTime }
		}
	}

	// FR-AUD-03: a checkpoint directly follows the event it covers, counts
	// the whole chain, carries a valid signature and verifies; a second
	// checkpoint without new events is skipped.
	t.Run("written and verified", func(t *testing.T) {
		sig := newVectorSigner(t)
		d := c.newDBWith(t, signed(sig))
		recs := appendDenies(t, d, 5)
		id := checkpoint(t, d)
		ev := d.storedEvent(t, id)
		det := ev["details"].(map[string]any)
		if det["through_event_id"] != recs[4].GetEventId() || det["through_hash"] != ev["prev_hash"] || det["event_count"] != json.Number("5") {
			t.Fatalf("checkpoint details %v, prev_hash %v", det, ev["prev_hash"])
		}
		if ev["time"] != "2026-11-24T12:00:00.000Z" {
			t.Fatalf("time %v", ev["time"])
		}
		pool, _ := vectorAnchors(t)(t.Context())
		if err := VerifyCheckpointSignature(ev, pool); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := d.store.WriteCheckpoint(t.Context()); ok || err != nil {
			t.Fatalf("second checkpoint without events: %v %v", ok, err)
		}
		appendDenies(t, d, 3)
		id2 := checkpoint(t, d)
		if n := d.storedEvent(t, id2)["details"].(map[string]any)["event_count"]; n != json.Number("9") {
			t.Fatalf("second checkpoint count %v, want 9", n)
		}
		if res := d.verify(t); !res.Valid || res.CheckedEvents != 10 || res.Checkpoint != nil {
			t.Fatalf("verify: %+v", res)
		}
	})

	// FR-AUD-03: emitters cannot place a checkpoint in the chain.
	t.Run("append refuses checkpoints", func(t *testing.T) {
		d := c.newDB(t)
		var cp []byte
		for _, ex := range chainExamples(t) {
			if isCheckpoint(ex.ev) {
				cp = ex.emitted(t)
			}
		}
		var rej *RejectedError
		if err := d.store.Append(t.Context(), []*commonv1.AuditRecord{record(t, cp)}); !errors.As(err, &rej) {
			t.Fatalf("got %v, want a rejection", err)
		}
		if n := len(d.storedEvents(t)); n != 0 {
			t.Fatalf("stored %d events", n)
		}
	})

	// FR-AUD-03: a checkpoint whose signature fails, or that cannot be
	// verified because no trust anchors are configured, breaks the chain
	// at that checkpoint.
	t.Run("bad checkpoint signature", func(t *testing.T) {
		d := c.newDBWith(t, signed(newVectorSigner(t)))
		appendDenies(t, d, 2)
		id := checkpoint(t, d)
		noAnchors, err := New(d.app, Options{})
		if err != nil {
			t.Fatal(err)
		}
		res, err := noAnchors.Verify(t.Context(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		wantBroken(t, res, id, adminapi.CheckpointSignature)

		// An emitter-style checkpoint with a forged count but valid shape.
		d2 := c.newDB(t)
		recs := appendDenies(t, d2, 2)
		var head string
		if err := d2.app.QueryRow(t.Context(), "SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&head); err != nil {
			t.Fatal(err)
		}
		forged := forgedCheckpoint(t, newVectorSigner(t), recs[1].GetEventId(), head, 7)
		if err := d2.store.appendRecords(t.Context(), []*commonv1.AuditRecord{forged}, true); err != nil {
			t.Fatal(err)
		}
		wantBroken(t, d2.verify(t), forged.GetEventId(), adminapi.MissingEvent)
	})

	// FR-AUD-03: modifying or deleting any stored event makes verification
	// fail and names the first broken entry, including the newest events
	// that no later event links to.
	t.Run("tampering detected", func(t *testing.T) {
		// Deleting the newest events together with their checkpoint.
		d := c.newDBWith(t, signed(newVectorSigner(t)))
		appendDenies(t, d, 3)
		cp := checkpoint(t, d)
		d.ownerExec(t, "DELETE FROM audit_events WHERE seq >= (SELECT seq FROM audit_events ORDER BY seq OFFSET 2 LIMIT 1)")
		wantBroken(t, d.verify(t), cp, adminapi.MissingEvent)

		// Changing a stored checkpoint (its count) and rehashing the chain
		// tail is caught by the signature.
		d2 := c.newDBWith(t, signed(newVectorSigner(t)))
		appendDenies(t, d2, 3)
		cp2 := checkpoint(t, d2)
		ev := d2.storedEvent(t, cp2)
		ev["details"].(map[string]any)["event_count"] = json.Number("2")
		h, err := chainHash(ev)
		if err != nil {
			t.Fatal(err)
		}
		ev["hash"] = h
		canon, _ := canonicalJSON(ev)
		d2.ownerExec(t,
			"UPDATE audit_events SET hash = '"+h+"', event = '"+string(canon)+"' WHERE id = '"+cp2+"'",
			"UPDATE audit_checkpoints SET hash = '"+h+"' WHERE event_id = '"+cp2+"'")
		res := d2.verify(t)
		if res.Valid || res.BrokenAt == nil || res.BrokenAt.EventId.String() != cp2 {
			t.Fatalf("changed checkpoint not detected: %+v", res)
		}

		// Deleting the newest events after a checkpoint is caught by the
		// verification job, which remembers how far it got.
		d3 := c.newDBWith(t, signed(newVectorSigner(t)))
		appendDenies(t, d3, 2)
		checkpoint(t, d3)
		tail := appendDenies(t, d3, 2)
		if res, err := d3.store.VerifyIncremental(t.Context()); err != nil || !res.Valid {
			t.Fatalf("first run: %+v %v", res, err)
		}
		more := appendDenies(t, d3, 1)
		if res, err := d3.store.VerifyIncremental(t.Context()); err != nil || !res.Valid || res.CheckedEvents != 1 {
			t.Fatalf("incremental run: %+v %v", res, err)
		}
		d3.ownerExec(t, "DELETE FROM audit_events WHERE id IN ('"+tail[1].GetEventId()+"', '"+more[0].GetEventId()+"')")
		res, err = d3.store.VerifyIncremental(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		wantBroken(t, res, more[0].GetEventId(), adminapi.MissingEvent)
	})

	// FR-AUD-03: after the events up to a checkpoint are pruned, the chain
	// verifies from the signed checkpoint, which is reported; removing
	// events without such a checkpoint is detected at the first remaining
	// event.
	t.Run("pruned chain", func(t *testing.T) {
		d := c.newDBWith(t, signed(newVectorSigner(t)))
		appendDenies(t, d, 4)
		cp := checkpoint(t, d)
		appendDenies(t, d, 2)
		cp2 := checkpoint(t, d)
		d.ownerExec(t, "DELETE FROM audit_events WHERE seq < (SELECT event_seq FROM audit_checkpoints WHERE event_id = '"+cp+"')")
		res := d.verify(t)
		if !res.Valid || res.Checkpoint == nil || res.Checkpoint.Id.String() != cp || !res.Checkpoint.SignatureValid || res.CheckedEvents != 4 {
			t.Fatalf("verify after pruning: %+v", res)
		}
		if ev := d.storedEvent(t, cp2); ev["details"].(map[string]any)["event_count"] != json.Number("7") {
			t.Fatalf("count after pruning %v", ev["details"])
		}

		d2 := c.newDBWith(t, signed(newVectorSigner(t)))
		recs := appendDenies(t, d2, 4)
		d2.ownerExec(t, "DELETE FROM audit_events WHERE id IN ('"+recs[0].GetEventId()+"', '"+recs[1].GetEventId()+"')")
		wantBroken(t, d2.verify(t), recs[2].GetEventId(), adminapi.MissingEvent)
	})

	// The background job writes checkpoints and verifies until stopped.
	t.Run("run", func(t *testing.T) {
		sig := newVectorSigner(t)
		d := c.newDBWith(t, func(o *Options) {
			signed(sig)(o)
			o.CheckpointInterval = 20 * time.Millisecond
			o.VerifyInterval = 20 * time.Millisecond
		})
		appendDenies(t, d, 2)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error)
		go func() { done <- d.store.Run(ctx) }()
		deadline := time.Now().Add(10 * time.Second)
		for {
			var n int
			if err := d.app.QueryRow(t.Context(), "SELECT count(*) FROM audit_checkpoints").Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no checkpoint written")
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if res := d.verify(t); !res.Valid {
			t.Fatalf("verify: %+v", res)
		}
	})
}

// forgedCheckpoint builds a correctly signed checkpoint record that claims
// count events through throughID.
func forgedCheckpoint(t *testing.T, sig *vectorSigner, throughID, throughHash string, count int64) *commonv1.AuditRecord {
	t.Helper()
	id := NewEventID()
	at := signerTime.Format(timeLayout)
	payload, err := checkpointPayload(id, at, throughID, throughHash, count)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := sig.SignCheckpoint(t.Context(), payload)
	chain := []any{}
	for _, c := range s.SignerCertificateChain {
		chain = append(chain, c)
	}
	rec, err := Event{
		ID: id, Time: signerTime, Class: ClassSystem, Action: "checkpoint", Outcome: OutcomeSuccess,
		Actor: Actor{Type: "system", ID: "forger"}, Component: ComponentControlPlane,
		Details: map[string]any{
			"through_event_id": throughID, "through_hash": throughHash, "event_count": count,
			"signature": map[string]any{"alg": s.Alg, "key_id": s.KeyID, "value": s.Value, "signer_certificate_chain": chain},
		},
	}.Record()
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// TestCheckpointIndexAppendOnly_FR_AUD_03: the checkpoint index refuses
// changes for every role, and the error names the index table.
func TestCheckpointIndexAppendOnly_FR_AUD_03(t *testing.T) {
	c := startCluster(t)
	d := c.newDBWith(t, func(o *Options) {
		o.Signer = newVectorSigner(t)
		o.Now = func() time.Time { return signerTime }
	})
	appendDenies(t, d, 1)
	checkpoint(t, d)
	for _, stmt := range []string{"UPDATE audit_checkpoints SET event_count = 9", "DELETE FROM audit_checkpoints", "TRUNCATE audit_checkpoints"} {
		_, err := d.owner.Exec(t.Context(), stmt)
		if err == nil || !strings.Contains(err.Error(), "audit_checkpoints is append-only") {
			t.Errorf("owner %q: got %v, want the audit_checkpoints append-only trigger", stmt, err)
		}
	}
}
