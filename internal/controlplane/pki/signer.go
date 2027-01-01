package pki

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// Signature contexts. The signer key is one Ed25519 key in the token with
// three uses kept apart by these prefixes (ADR-0003 decision 5, ADR-0009).
const (
	signedMessageContext = "zeroray.signed.v1"
	checkpointContext    = "zeroray/audit-checkpoint/v1"
)

// signerKey is one row of ca_state with kind signer.
type signerKey struct {
	ID        uuid.UUID
	Label     string
	KeyID     string
	Cert      *x509.Certificate
	NotBefore time.Time
	NotAfter  time.Time
	SignFrom  time.Time
}

// RotateSignerIfDue creates a new signer key when there is none or the
// newest one is older than the rotation interval, and destroys keys whose
// validity window has ended (api/spec/access-grant.md section 4, ADR-0009).
// Every replica may run it periodically; an advisory lock serializes them.
// It reports whether a new key was created. It also runs the automatic
// steps of component CA root rotation (MaintainComponentCA, ADR-0047); their
// errors are logged and do not stop the signer rotation. Last, it signs the
// RootRotation messages for rays that are due and publishes a revision when
// they change (ADR-0094): the only place that catches time-based changes,
// such as a switch at sign_from, a newly active signer key, a message past
// half of its validity or one leaving the list. It also signs the
// revocations of revoked rays that have no signed form yet.
func (s *Service) RotateSignerIfDue(ctx context.Context) (bool, error) {
	if err := s.MaintainComponentCA(ctx); err != nil {
		s.log.WarnContext(ctx, "component CA maintenance", "error", err)
	}
	ca, err := s.ensureCA(ctx)
	if err != nil {
		return false, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockSigner); err != nil {
		return false, err
	}
	now := s.now().UTC().Truncate(time.Second)
	var newest *time.Time
	if err := tx.QueryRow(ctx, `SELECT max(not_before) FROM ca_state WHERE kind = 'signer' AND destroyed_at IS NULL AND not_after > $1`, now).Scan(&newest); err != nil {
		return false, err
	}
	var created *createdKey
	if newest == nil || !now.Before(newest.Add(s.cfg.SignerRotation)) {
		signFrom := now.Add(s.cfg.SignerPropagation)
		if newest == nil {
			// The first key has no predecessor to sign meanwhile.
			signFrom = now
		} else if oldEnd := newest.Add(2 * s.cfg.SignerRotation); signFrom.Add(MaxGrantLifetime).After(oldEnd) {
			// Rotation ran so late that grants signed by the old key during
			// the propagation delay would outlive its published window; the
			// new key signs at once instead.
			signFrom = now
		}
		if created, err = s.createSigner(ctx, tx, ca, now, signFrom); err != nil {
			return false, err
		}
	}
	rotated := created != nil
	expired, err := s.retireSigners(ctx, tx, now)
	if err != nil {
		s.discard(ctx, created)
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		s.discard(ctx, created)
		return false, err
	}
	if created != nil {
		s.auditSystem(ctx, created.event)
	}
	// Token objects of retired keys are destroyed after the commit; a key
	// whose destruction failed is retried on the next run because its row
	// keeps destroyed_at NULL until then.
	for _, k := range expired {
		if err := s.keys.Destroy(ctx, k.label); err != nil {
			s.log.WarnContext(ctx, "destroy retired signer key", "key_label", k.label, "error", err)
			continue
		}
		if _, err := s.db.Exec(ctx, `UPDATE ca_state SET destroyed_at = $2 WHERE id = $1`, k.id, s.now()); err != nil {
			s.log.WarnContext(ctx, "mark signer key destroyed", "key_label", k.label, "error", err)
		}
	}
	if rotated || len(expired) > 0 {
		s.signers.invalidate()
	}
	// The RootRotation messages for rays follow the phases, the signing key
	// and their own age (ADR-0094); a change publishes a revision.
	_, rrChanged, err := s.refreshRootRotations(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "sign ray root rotation messages", "error", err)
	}
	if _, err := s.signPendingRayRevocations(ctx); err != nil {
		s.log.WarnContext(ctx, "sign pending ray revocations", "error", err)
	}
	switch {
	case rotated || len(expired) > 0:
		s.changed(ctx, "signer key rotation")
	case rrChanged:
		s.changed(ctx, "ray root rotation messages")
	}
	return rotated, nil
}

// createdKey is a key generated in the token inside a transaction. Its audit
// event is written only after the commit, and the token object is destroyed
// when the transaction does not commit, so neither the audit log nor the
// token keeps a key that never existed.
type createdKey struct {
	label string
	event auditEvent
}

// discard destroys the token object of a key whose transaction failed.
func (s *Service) discard(ctx context.Context, k *createdKey) {
	if k == nil {
		return
	}
	if err := s.keys.Destroy(ctx, k.label); err != nil {
		s.log.WarnContext(ctx, "destroy key of failed transaction", "key_label", k.label, "error", err)
	}
}

func (s *Service) createSigner(ctx context.Context, tx pgx.Tx, ca *authority, now, signFrom time.Time) (*createdKey, error) {
	id, err := newID()
	if err != nil {
		return nil, err
	}
	label := "zeroray-signer-" + id.String()
	key, err := s.keys.Generate(ctx, label, AlgEd25519)
	if err != nil {
		return nil, err
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		_ = s.keys.Destroy(ctx, label)
		return nil, errors.New("pki: signer key is not Ed25519")
	}
	notAfter := now.Add(2 * s.cfg.SignerRotation)
	cert, err := s.issueLeaf(ctx, leafRequest{
		id: mtls.SignerID, pub: pub, lifetime: notAfter.Sub(now), ca: ca,
		unknownUsages: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning},
	})
	if err != nil {
		_ = s.keys.Destroy(ctx, label)
		return nil, err
	}
	keyID := keyIDOf(pub)
	if _, err := tx.Exec(ctx, `INSERT INTO ca_state (id, kind, key_label, key_id, certificate, not_before, not_after, sign_from)
		VALUES ($1, 'signer', $2, $3, $4, $5, $6, $7)`, id, label, keyID, cert.Raw, now, notAfter, signFrom); err != nil {
		_ = s.keys.Destroy(ctx, label)
		return nil, err
	}
	return &createdKey{label: label, event: auditEvent{action: "key_rotate", outcome: "success", actor: systemActor(),
		target:  &auditRef{Type: "grant_key", ID: keyID},
		details: map[string]any{"key": "signer", "key_id": keyID, "not_before": now.Format(time.RFC3339), "not_after": notAfter.Format(time.RFC3339)}}}, nil
}

type retired struct {
	id    uuid.UUID
	label string
}

// retireSigners returns signer keys whose window has ended and that still
// exist in the token. A retired key is destroyed so nobody with token
// access can sign backdated checkpoints (ADR-0009, consequences).
func (s *Service) retireSigners(ctx context.Context, tx pgx.Tx, now time.Time) ([]retired, error) {
	rows, err := tx.Query(ctx, `SELECT id, key_label FROM ca_state WHERE kind = 'signer' AND destroyed_at IS NULL AND not_after <= $1`, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (retired, error) {
		var k retired
		return k, r.Scan(&k.id, &k.label)
	})
}

// publishedSigners returns the signer keys inside their validity window,
// newest first: at most the current and the previous key.
func (s *Service) publishedSigners(ctx context.Context) ([]signerKey, error) {
	return s.publishedSignersIn(ctx, s.db)
}

// publishedSignersIn is publishedSigners reading through q.
func (s *Service) publishedSignersIn(ctx context.Context, q querier) ([]signerKey, error) {
	rows, err := q.Query(ctx, `SELECT id, key_label, key_id, certificate, not_before, not_after, sign_from FROM ca_state
		WHERE kind = 'signer' AND destroyed_at IS NULL AND not_before <= $1 AND not_after > $1
		ORDER BY not_before DESC LIMIT 2`, s.now())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (signerKey, error) {
		var (
			k   signerKey
			der []byte
		)
		if err := r.Scan(&k.ID, &k.Label, &k.KeyID, &der, &k.NotBefore, &k.NotAfter, &k.SignFrom); err != nil {
			return k, err
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return k, fmt.Errorf("pki: stored signer certificate: %w", err)
		}
		k.Cert = c
		return k, nil
	})
}

// activeSigner returns the key that signs now: the newest published key
// whose sign_from has passed. The published keys and the key store's
// signer of the chosen key are cached for at most signerCacheTTL, so that
// signing a grant reads neither the database nor the token's object list
// (NFR-PERF-03, ADR-0089 decision 4).
func (s *Service) activeSigner(ctx context.Context) (signerKey, crypto.Signer, error) {
	now := s.now()
	if k, signer, ok := s.signers.active(now); ok {
		return k, signer, nil
	}
	keys, err := s.publishedSigners(ctx)
	if err != nil {
		return signerKey{}, nil, err
	}
	for _, k := range keys {
		if !now.Before(k.SignFrom) {
			signer, err := s.keys.Signer(ctx, k.Label)
			if err != nil {
				return signerKey{}, nil, err
			}
			s.signers.store(now, keys, k.Label, signer)
			return k, signer, nil
		}
	}
	return signerKey{}, nil, errors.New("pki: no active signer key; call Bootstrap and RotateSignerIfDue")
}

// signerCacheTTL bounds how long a replica keeps signing with the key it
// chose after another replica published a newer one (ADR-0089 decision 4).
// It is far below the propagation delay, so a new key is used here at the
// latest signerCacheTTL after its sign_from.
const signerCacheTTL = 10 * time.Second

// signerCache holds the published signer keys and the signer of the active
// one. The zero value is empty.
type signerCache struct {
	mu     sync.Mutex
	at     time.Time
	keys   []signerKey
	label  string
	signer crypto.Signer
}

// active returns the cached active key when the cache is younger than
// signerCacheTTL and the key is usable: its window contains now, and its
// end is more than a grant lifetime plus the TTL away, so that a key that
// ends soon is always chosen from a fresh read.
func (c *signerCache) active(now time.Time) (signerKey, crypto.Signer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.signer == nil || now.Before(c.at) || now.Sub(c.at) >= signerCacheTTL {
		return signerKey{}, nil, false
	}
	for _, k := range c.keys {
		if now.Before(k.NotBefore) || !now.Before(k.NotAfter) || now.Before(k.SignFrom) {
			continue
		}
		if k.Label != c.label || k.NotAfter.Before(now.Add(MaxGrantLifetime+signerCacheTTL)) {
			return signerKey{}, nil, false
		}
		return k, c.signer, true
	}
	return signerKey{}, nil, false
}

func (c *signerCache) store(now time.Time, keys []signerKey, label string, signer crypto.Signer) {
	c.mu.Lock()
	c.at, c.keys, c.label, c.signer = now, keys, label, signer
	c.mu.Unlock()
}

// invalidate drops the cache: after a rotation on this replica, and after
// a failed signature, so a stale token handle is looked up again.
func (c *signerCache) invalidate() {
	c.mu.Lock()
	c.keys, c.label, c.signer = nil, "", nil
	c.mu.Unlock()
}

// sign signs input with the active key's signer and drops the cache when
// the signature fails.
func (s *Service) sign(signer crypto.Signer, input []byte) ([]byte, error) {
	sig, err := signer.Sign(rand.Reader, input, crypto.Hash(0))
	if err != nil {
		s.signers.invalidate()
	}
	return sig, err
}

// grantImplicitAssertion is the PASETO implicit assertion of access grants
// (api/spec/access-grant.md section 1).
const grantImplicitAssertion = "zeroray/access-grant/v1"

// MaxGrantLifetime is the lifetime of an access grant
// (api/spec/access-grant.md section 2).
const MaxGrantLifetime = 300 * time.Second

// maxGrantTokenSize is the longest complete grant token verifiers accept
// (api/spec/access-grant.md section 1).
const maxGrantTokenSize = 4096

// SignGrant signs an access grant payload with the active signer key and
// returns the complete v4.public token and the key ID (contracts.GrantSigner,
// api/spec/access-grant.md section 1). It picks the key, writes the footer
// {"kid":"<key ID>"} for that key and signs PAE("v4.public.", payload,
// footer, "zeroray/access-grant/v1") in one step, so a rotation cannot
// produce a footer naming another key, and no caller can obtain a signature
// over a SignedMessage or checkpoint input with the shared key (ADR-0014
// decision 6).
func (s *Service) SignGrant(ctx context.Context, payload []byte) (string, string, error) {
	if !json.Valid(payload) || len(payload) == 0 || payload[0] != '{' {
		return "", "", errors.New("pki: grant payload is not a JSON object")
	}
	k, signer, err := s.activeSigner(ctx)
	if err != nil {
		return "", "", err
	}
	footer := []byte(`{"kid":"` + k.KeyID + `"}`)
	sig, err := s.sign(signer, pae([]byte(grantHeader), payload, footer, []byte(grantImplicitAssertion)))
	if err != nil {
		return "", "", err
	}
	body := make([]byte, 0, len(payload)+len(sig))
	body = append(append(body, payload...), sig...)
	token := grantHeader + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(footer)
	if len(token) > maxGrantTokenSize {
		return "", "", fmt.Errorf("pki: grant token is %d bytes, more than %d", len(token), maxGrantTokenSize)
	}
	return token, k.KeyID, nil
}

const grantHeader = "v4.public."

// pae is the PASETO pre-authentication encoding: LE64(n), then LE64(len(p))
// || p for each piece, with the top bit of every LE64 cleared.
func pae(pieces ...[]byte) []byte {
	le64 := func(n uint64) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, n&^(1<<63))
		return b
	}
	out := le64(uint64(len(pieces)))
	for _, p := range pieces {
		out = append(out, le64(uint64(len(p)))...)
		out = append(out, p...)
	}
	return out
}

// Sign implements contracts.ConfigSigner (ADR-0003 decision 5): an Ed25519
// signature over "zeroray.signed.v1" || 0x00 || payloadType || 0x00 ||
// payload, with the signer certificate chain (leaf only; the component CA
// root is the trust anchor).
func (s *Service) Sign(ctx context.Context, payloadType string, payload []byte) (*commonv1.SignedMessage, error) {
	if payloadType == "" {
		return nil, errors.New("pki: payload type is required")
	}
	k, signer, err := s.activeSigner(ctx)
	if err != nil {
		return nil, err
	}
	return s.signMessage(signer, k.KeyID, [][]byte{k.Cert.Raw}, payloadType, payload)
}

// signMessage builds a SignedMessage signed by signer, whose key has the
// given key ID and signer certificate chain (leaf only).
func (s *Service) signMessage(signer crypto.Signer, keyID string, chain [][]byte, payloadType string, payload []byte) (*commonv1.SignedMessage, error) {
	input := make([]byte, 0, len(signedMessageContext)+2+len(payloadType)+len(payload))
	input = append(input, signedMessageContext...)
	input = append(input, 0)
	input = append(input, payloadType...)
	input = append(input, 0)
	input = append(input, payload...)
	sig, err := s.sign(signer, input)
	if err != nil {
		return nil, err
	}
	out := &commonv1.SignedMessage{
		PayloadType: payloadType,
		Payload:     append([]byte(nil), payload...),
		KeyId:       keyID,
		Signature:   sig,
	}
	for _, c := range chain {
		out.SignerCertificateChain = append(out.SignerCertificateChain, append([]byte(nil), c...))
	}
	return out, nil
}

// SignCheckpoint implements contracts.CheckpointSigner (ADR-0009).
func (s *Service) SignCheckpoint(ctx context.Context, payload []byte) (*contracts.CheckpointSignature, error) {
	k, signer, err := s.activeSigner(ctx)
	if err != nil {
		return nil, err
	}
	input := append(append([]byte(checkpointContext), 0), payload...)
	sig, err := s.sign(signer, input)
	if err != nil {
		return nil, err
	}
	return &contracts.CheckpointSignature{
		Alg:                    "Ed25519",
		KeyID:                  k.KeyID,
		Value:                  base64.RawURLEncoding.EncodeToString(sig),
		SignerCertificateChain: []string{base64.RawURLEncoding.EncodeToString(k.Cert.Raw)},
	}, nil
}

// GrantKeys returns the published signer keys as the IF-5 grant key set:
// at most the current and the previous key with their 48-hour windows
// (contracts.GrantKeySource, owned by WS11 per the coordinator decision on
// issue #37 and contract change #51, merged as #63).
func (s *Service) GrantKeys(ctx context.Context) (*edgev1.GrantKeySet, error) {
	keys, err := s.publishedSigners(ctx)
	if err != nil {
		return nil, err
	}
	set := &edgev1.GrantKeySet{}
	for _, k := range keys {
		pub, ok := k.Cert.PublicKey.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("pki: signer certificate key is not Ed25519")
		}
		set.Keys = append(set.Keys, &commonv1.GrantKey{
			KeyId:     k.KeyID,
			PublicKey: append([]byte(nil), pub...),
			NotBefore: timestamppb.New(k.NotBefore),
			NotAfter:  timestamppb.New(k.NotAfter),
		})
	}
	return set, nil
}

var (
	_ contracts.ConfigSigner     = (*Service)(nil)
	_ contracts.CheckpointSigner = (*Service)(nil)
	_ contracts.GrantKeySource   = (*Service)(nil)
	_ contracts.GrantSigner      = (*Service)(nil)
)
