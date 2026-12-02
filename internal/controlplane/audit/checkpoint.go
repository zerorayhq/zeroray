package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// CheckpointContext is the context string of the checkpoint signature input
// (api/spec/audit-cef-mapping.md section 2.1, ADR-0009).
const CheckpointContext = "zeroray/audit-checkpoint/v1"

// CheckpointActorID is actor.id of the checkpoints this store writes.
const CheckpointActorID = "audit-checkpoint-job"

// ErrNoSigner is returned by WriteCheckpoint when no CheckpointSigner is
// configured.
var ErrNoSigner = errors.New("audit: no checkpoint signer configured")

// Errors of VerifyCheckpointSignature, named after the expected results of
// api/spec/testdata/audit-checkpoint/vectors.json.
var (
	ErrBadSigner    = errors.New("audit: checkpoint signer not trusted")
	ErrBadSignature = errors.New("audit: checkpoint signature does not verify")
)

const (
	maxSignerChain = 3
	maxSignerCert  = 2048
	signTimeout    = 10 * time.Second
)

var (
	b64         = base64.RawURLEncoding
	keyIDRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	signatureRe = regexp.MustCompile(`^[A-Za-z0-9_-]{86}$`)
	signerURI   = mtls.SignerID.String()
)

// checkpointPayload is the JCS of the signed members of a checkpoint
// (api/spec/audit-cef-mapping.md section 2.1).
func checkpointPayload(id, at, throughID, throughHash string, count int64) ([]byte, error) {
	return canonicalJSON(map[string]any{
		"checkpoint_id":    id,
		"time":             at,
		"through_event_id": throughID,
		"through_hash":     throughHash,
		"event_count":      json.Number(strconv.FormatInt(count, 10)),
	})
}

// checkpointFields are the members of a stored checkpoint event that
// verification needs.
type checkpointFields struct {
	id, time, throughID, throughHash string
	count                            int64
	sig                              map[string]any
}

// parseCheckpoint reads the members of a system.checkpoint event as decoded
// by decodeObject. ok is false when a member is missing or has the wrong
// type; the schema makes that impossible for stored events.
func parseCheckpoint(ev map[string]any) (checkpointFields, bool) {
	var f checkpointFields
	d, ok := ev["details"].(map[string]any)
	if !ok {
		return f, false
	}
	f.id, _ = ev["id"].(string)
	f.time, _ = ev["time"].(string)
	f.throughID, _ = d["through_event_id"].(string)
	f.throughHash, _ = d["through_hash"].(string)
	n, _ := d["event_count"].(json.Number)
	c, err := exactInteger(n)
	f.count = c
	f.sig, _ = d["signature"].(map[string]any)
	return f, err == nil && f.id != "" && f.time != "" && f.throughID != "" && f.throughHash != "" && f.sig != nil
}

// isCheckpoint reports whether a decoded event is a system.checkpoint.
func isCheckpoint(ev map[string]any) bool {
	return ev["class"] == ClassSystem && ev["action"] == "checkpoint"
}

// VerifyCheckpointSignature runs the checks of api/spec/audit-cef-mapping.md
// section 2.1 on a decoded system.checkpoint event. roots are the trusted
// component CA roots. It returns ErrBadSigner for a failure in steps 1 to 4
// and ErrBadSignature for step 5.
func VerifyCheckpointSignature(ev map[string]any, roots *x509.CertPool) error {
	f, ok := parseCheckpoint(ev)
	if !ok || roots == nil {
		return ErrBadSigner
	}
	alg, _ := f.sig["alg"].(string)
	kid, _ := f.sig["key_id"].(string)
	value, _ := f.sig["value"].(string)
	chainAny, _ := f.sig["signer_certificate_chain"].([]any)
	// Step 1: shapes.
	if alg != "Ed25519" || !keyIDRe.MatchString(kid) || !signatureRe.MatchString(value) ||
		len(chainAny) == 0 || len(chainAny) > maxSignerChain {
		return ErrBadSigner
	}
	at, err := time.Parse(time.RFC3339Nano, f.time)
	if err != nil {
		return ErrBadSigner
	}
	certs := make([]*x509.Certificate, 0, len(chainAny))
	for _, c := range chainAny {
		s, ok := c.(string)
		if !ok || len(s) > maxSignerCert {
			return ErrBadSigner
		}
		der, err := b64.DecodeString(s)
		if err != nil {
			return ErrBadSigner
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return ErrBadSigner
		}
		certs = append(certs, cert)
	}
	leaf := certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	// Step 2: path validation at the checkpoint's time, not now.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return ErrBadSigner
	}
	// Step 3: signer identity, key usage and only documentSigning.
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.URIs) != 1 || leaf.URIs[0].String() != signerURI ||
		len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 ||
		len(leaf.ExtKeyUsage) != 0 || len(leaf.UnknownExtKeyUsage) != 1 ||
		!leaf.UnknownExtKeyUsage[0].Equal(mtls.OIDExtKeyUsageSigning) {
		return ErrBadSigner
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	// Step 4: key_id names the leaf's key.
	if !ok || keyID(pub) != kid {
		return ErrBadSigner
	}
	// Step 5: the signature over context || 0x00 || payload.
	raw, err := b64.DecodeString(value)
	if err != nil {
		return ErrBadSigner
	}
	payload, err := checkpointPayload(f.id, f.time, f.throughID, f.throughHash, f.count)
	if err != nil {
		return ErrBadSignature
	}
	input := append(append([]byte(CheckpointContext), 0x00), payload...)
	if !ed25519.Verify(pub, input, raw) {
		return ErrBadSignature
	}
	return nil
}

// keyID is base64url without padding of the first 16 bytes of SHA-256 over
// the raw public key (IF-5 kid).
func keyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return b64.EncodeToString(sum[:16])
}

// WriteCheckpoint appends a signed system.checkpoint event that covers the
// whole chain up to the current head (ADR-0033). It holds the chain lock
// while it signs, so the checkpoint always follows the event it covers
// directly: its prev_hash equals details.through_hash. It writes nothing
// and returns written false when the chain is empty or its head is already
// a checkpoint.
func (s *Store) WriteCheckpoint(ctx context.Context) (id string, written bool, err error) {
	if s.signer == nil {
		return "", false, ErrNoSigner
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", ChainLockKey); err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: chain lock: %w", err)
	}
	var headSeq int64
	var headID, headHash, headClass, headAction string
	err = tx.QueryRow(ctx, `SELECT seq, id::text, hash, class, action FROM audit_events ORDER BY seq DESC LIMIT 1`).
		Scan(&headSeq, &headID, &headHash, &headClass, &headAction)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: read chain head: %w", err)
	}
	if headClass == ClassSystem && headAction == "checkpoint" {
		return "", false, nil
	}
	count, err := chainCount(ctx, tx, headSeq)
	if err != nil {
		return "", false, err
	}

	now := s.now().UTC().Truncate(time.Millisecond)
	id = NewEventID()
	at := now.Format(timeLayout)
	payload, err := checkpointPayload(id, at, headID, headHash, count)
	if err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: payload: %w", err)
	}
	sctx, cancel := context.WithTimeout(ctx, signTimeout)
	sig, err := s.signer.SignCheckpoint(sctx, payload)
	cancel()
	if err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: sign: %w", err)
	}
	chain := make([]any, len(sig.SignerCertificateChain))
	for i, c := range sig.SignerCertificateChain {
		chain[i] = c
	}
	rec, err := Event{
		ID: id, Time: now, Class: ClassSystem, Action: "checkpoint", Outcome: OutcomeSuccess,
		Actor:     Actor{Type: "system", ID: CheckpointActorID},
		Component: ComponentControlPlane,
		Details: map[string]any{
			"through_event_id": headID,
			"through_hash":     headHash,
			"event_count":      count,
			"signature": map[string]any{
				"alg": sig.Alg, "key_id": sig.KeyID, "value": sig.Value, "signer_certificate_chain": chain,
			},
		},
	}.Record()
	if err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: %w", err)
	}
	ev, err := parseEmitted(rec.GetEventJson())
	if err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: %w", err)
	}
	row, hash, err := chainRow(ev, headHash)
	if err != nil {
		return "", false, err
	}
	var seq int64
	err = tx.QueryRow(ctx, `INSERT INTO audit_events (id, time, class, action, outcome, actor_type, actor_id,
		target_type, target_id, session_id, request_id, component, prev_hash, hash, event)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING seq`, row...).Scan(&seq)
	if err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: insert event: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_checkpoints
		(event_id, event_seq, time, through_event_id, through_seq, through_hash, event_count, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, id, seq, now, headID, headSeq, headHash, count, hash); err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: insert index: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", false, fmt.Errorf("audit: checkpoint: commit: %w", err)
	}
	s.appended.Inc()
	return id, true, nil
}

// chainCount returns the number of chain events up to and including seq,
// counting events pruned before the first stored event: it starts from the
// latest checkpoint at or before seq when there is one.
func chainCount(ctx context.Context, tx pgx.Tx, seq int64) (int64, error) {
	var cpSeq, cpCount int64
	err := tx.QueryRow(ctx, `SELECT event_seq, event_count FROM audit_checkpoints
		WHERE event_seq <= $1 ORDER BY event_seq DESC LIMIT 1`, seq).Scan(&cpSeq, &cpCount)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		var n int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE seq <= $1`, seq).Scan(&n); err != nil {
			return 0, fmt.Errorf("audit: count events: %w", err)
		}
		return n, nil
	case err != nil:
		return 0, fmt.Errorf("audit: read checkpoint: %w", err)
	}
	var n int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE seq > $1 AND seq <= $2`, cpSeq, seq).Scan(&n); err != nil {
		return 0, fmt.Errorf("audit: count events: %w", err)
	}
	// The checkpoint event itself follows the event it covers.
	return cpCount + 1 + n, nil
}

// anchors returns the trusted component CA roots, or nil when none are
// configured.
func (s *Store) anchors(ctx context.Context) (*x509.CertPool, error) {
	if s.trustAnchors == nil {
		return nil, nil
	}
	return s.trustAnchors(ctx)
}

// UseCheckpointSigner sets the checkpoint signer and the trust anchors after
// New, for hosts that build the signer after the store (WS11's service
// itself writes audit events). Call it before Run.
func (s *Store) UseCheckpointSigner(signer contracts.CheckpointSigner, anchors func(context.Context) (*x509.CertPool, error)) {
	s.signer = signer
	s.trustAnchors = anchors
}
