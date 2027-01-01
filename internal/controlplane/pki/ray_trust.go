package pki

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/contracts/raytrust"
	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// Signed ray trust on the control plane side (ADR-0094, issue #427):
//
//   - Enrollment tokens record the fingerprints of the roots that may issue
//     their certificate (IF-1 ca_fingerprints): the current root, then a
//     published one.
//   - Every ray revocation gets a signed RayRevocation, signed once when the
//     ray is revoked or when the revocation is first replayed, and kept.
//   - Every root rotation gets a signed RootRotation message for its phase,
//     listed in TrustBundle.ray_root_rotations and EnrollResponse
//     .root_rotations from publish until raytrust.ListAfterEnd after its end.
//     It is signed again when its phase, the preferred signing key or
//     certificate, or (RETIRED) the set of live roots changes, and at half of
//     its validity.
//   - PUBLISHED, SWITCHED and WITHDRAWN verify against the previous root.
//     From the switch until the previous root retires, the signer key that
//     signs gets an endorsement signer certificate from the previous root
//     (mtls.RootEndorsementID), capped at the rotation's retire_after, so the
//     last one has expired by then. Endorsements live in
//     ca_root_endorsements, never among the leaves that hold a root back
//     (ADR-0047 decision 4).

// querier is what reads need of a pool or a transaction.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// rotationMinValidity is the shortest remaining validity of a signer
// certificate that still signs a RootRotation, and of a new endorsement
// certificate.
const rotationMinValidity = 2 * clockSkew

// tokenFingerprints returns the IF-1 ca_fingerprints of a token created
// now: the current root first, then a published root, if any. It is empty
// before the first root exists.
func (s *Service) tokenFingerprints(ctx context.Context) ([]string, error) {
	roots, err := s.loadRoots(ctx, s.db)
	if err != nil {
		return nil, err
	}
	phases, current := s.classify(roots)
	var out []string
	if current >= 0 {
		out = append(out, rootFingerprint(roots[current].der))
	}
	// roots are newest first; the published root that signs next is the
	// last published one in that order.
	for i := len(roots) - 1; i >= 0; i-- {
		if phases[i] == CAPhasePublished && len(out) < raytrust.MaxFingerprints {
			out = append(out, rootFingerprint(roots[i].der))
			break
		}
	}
	return out, nil
}

// rayRevocationCache holds the signed RayRevocation messages already read
// or written; they never change.
type rayRevocationCache struct {
	mu sync.Mutex
	m  map[string]*commonv1.SignedMessage
}

func (c *rayRevocationCache) get(rayID string) *commonv1.SignedMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[rayID]
}

func (c *rayRevocationCache) put(rayID string, m *commonv1.SignedMessage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*commonv1.SignedMessage{}
	}
	c.m[rayID] = m
}

// SignedRayRevocation returns the signed RayRevocation of the revoked ray
// rayID (IF-2 Revocation.signed_ray_revocation, ADR-0094 decision 2). The
// first call for a ray signs it with the active signer key, issued_at now
// and revoked_at as given, and stores it; every later call, on any replica,
// returns the stored message unchanged. The caller passes only rays that
// are revoked: a signed revocation makes the ray stop for good. The returned
// message must not be modified.
func (s *Service) SignedRayRevocation(ctx context.Context, rayID string, revokedAt time.Time) (*commonv1.SignedMessage, error) {
	if rayID == "" || len(rayID) > 128 {
		return nil, errors.New("pki: ray ID must be 1 to 128 bytes")
	}
	if m := s.rayRevs.get(rayID); m != nil {
		return m, nil
	}
	m, err := s.storedRayRevocation(ctx, rayID)
	if err != nil || m != nil {
		return m, err
	}
	raw, issued, err := s.signRayRevocation(ctx, rayID, revokedAt)
	if err != nil {
		return nil, err
	}
	// A concurrent signer on another replica may have won; its message is
	// the one every replica returns.
	if err := insertRayRevocation(ctx, s.db, rayID, revokedAt, issued, raw); err != nil {
		return nil, err
	}
	m, err = s.storedRayRevocation(ctx, rayID)
	if err == nil && m == nil {
		err = errors.New("pki: stored ray revocation not found")
	}
	return m, err
}

// pendingRayRevocationBatch bounds the revocations signPendingRayRevocations
// signs per run.
const pendingRayRevocationBatch = 100

// pendingRayRevocationTimeout bounds one backlog signature, so a hung token
// releases the backlog lock.
const pendingRayRevocationTimeout = 10 * time.Second

// signPendingRayRevocations signs the revocations of revoked rays that
// have no signed form yet, such as rays revoked before the upgrade, so that
// revocation streams find them signed instead of each signing the backlog.
// It signs at most pendingRayRevocationBatch per call and returns how many.
func (s *Service) signPendingRayRevocations(ctx context.Context) (int, error) {
	n := 0
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// One replica at a time works through the backlog, so the token
		// signs each revocation once; the others skip this run.
		var locked bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, lockRayRevocations).Scan(&locked); err != nil || !locked {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT s.name, s.revoked_at FROM ca_subjects s
			WHERE s.role = 'ray' AND s.revoked_at IS NOT NULL
			  AND NOT EXISTS (SELECT 1 FROM ray_revocation_messages m WHERE m.ray_id = s.name)
			ORDER BY s.revoked_at LIMIT $1`, pendingRayRevocationBatch)
		if err != nil {
			return err
		}
		type pending struct {
			id string
			at time.Time
		}
		todo, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pending, error) {
			var p pending
			return p, r.Scan(&p.id, &p.at)
		})
		if err != nil {
			return err
		}
		for _, p := range todo {
			at := p.at.UTC().Truncate(time.Second)
			sctx, cancel := context.WithTimeout(ctx, pendingRayRevocationTimeout)
			raw, issued, err := s.signRayRevocation(sctx, p.id, at)
			cancel()
			if err != nil {
				return err
			}
			if err := insertRayRevocation(ctx, tx, p.id, at, issued, raw); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// maxRayRevocationSigning bounds the ray revocation signatures in flight.
// A signature abandoned at its deadline keeps its slot until the token
// answers, so a hung token ties up at most this many goroutines and PKCS#11
// sessions; later callers fail at their deadline without calling the token.
const maxRayRevocationSigning = 4

// signRayRevocation signs a RayRevocation for rayID issued now and returns
// the serialized SignedMessage. It returns when ctx ends even if the token
// does not answer (crypto.Signer takes no context): the signature then
// finishes in its goroutine and its result is dropped. That goroutine keeps
// its pooled PKCS#11 session until the token call returns, because the
// session pool gets a session back only when the call that borrowed it is
// over (withSession), so no session is ever lent twice.
func (s *Service) signRayRevocation(ctx context.Context, rayID string, revokedAt time.Time) ([]byte, time.Time, error) {
	issued := s.now().UTC().Truncate(time.Second)
	rev := &tunnelv1.RayRevocation{RayId: rayID, IssuedAt: timestamppb.New(issued)}
	if !revokedAt.IsZero() {
		rev.RevokedAt = timestamppb.New(revokedAt)
	}
	payload, err := proto.Marshal(rev)
	if err != nil {
		return nil, time.Time{}, err
	}
	select {
	case s.rayRevSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, time.Time{}, fmt.Errorf("pki: sign ray revocation: %w", ctx.Err())
	}
	type result struct {
		m   *commonv1.SignedMessage
		err error
	}
	done := make(chan result, 1) // never blocks an abandoned signature
	go func() {
		defer func() { <-s.rayRevSlots }()
		m, err := s.Sign(ctx, raytrust.RayRevocationType, payload)
		done <- result{m, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return nil, time.Time{}, r.err
		}
		raw, err := proto.Marshal(r.m)
		return raw, issued, err
	case <-ctx.Done():
		return nil, time.Time{}, fmt.Errorf("pki: sign ray revocation: %w", ctx.Err())
	}
}

// insertRayRevocation stores a signed RayRevocation unless one exists.
func insertRayRevocation(ctx context.Context, q interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}, rayID string, revokedAt, issued time.Time, raw []byte) error {
	var revoked *time.Time
	if !revokedAt.IsZero() {
		revoked = &revokedAt
	}
	_, err := q.Exec(ctx, `INSERT INTO ray_revocation_messages (ray_id, revoked_at, issued_at, message)
		VALUES ($1, $2, $3, $4) ON CONFLICT (ray_id) DO NOTHING`, rayID, revoked, issued, raw)
	return err
}

func (s *Service) storedRayRevocation(ctx context.Context, rayID string) (*commonv1.SignedMessage, error) {
	var raw []byte
	err := s.db.QueryRow(ctx, `SELECT message FROM ray_revocation_messages WHERE ray_id = $1`, rayID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m := &commonv1.SignedMessage{}
	if err := proto.Unmarshal(raw, m); err != nil {
		return nil, fmt.Errorf("pki: stored ray revocation: %w", err)
	}
	s.rayRevs.put(rayID, m)
	return m, nil
}

// storedRotation is a row of ca_root_rotation_messages.
type storedRotation struct {
	phase      string
	keyID      string
	signerCert []byte
	trusted    []string
	issuedAt   time.Time
	expiresAt  time.Time
	message    []byte
	listed     bool
}

// rotationPhaseNames maps the phases to their column values.
var rotationPhaseNames = map[tunnelv1.RootRotationPhase]string{
	tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED: "published",
	tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED:  "switched",
	tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED:   "retired",
	tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_WITHDRAWN: "withdrawn",
}

// rotationSigner is a signer key with a certificate that chains to the
// endorsing root of a message.
type rotationSigner struct {
	key  signerKey
	cert *x509.Certificate
}

// RayRootRotations returns the signed RootRotation messages listed now
// (TrustBundle.ray_root_rotations, EnrollResponse.root_rotations), oldest
// rotation first. It only reads the stored messages that are listed and
// have not expired: signing happens in RotateSignerIfDue, RotateComponentCA
// and RetireComponentCA, which publish a configuration revision when the
// list changes, so every replica serves what the revision announced.
func (s *Service) RayRootRotations(ctx context.Context) ([]*commonv1.SignedMessage, error) {
	return s.storedRootRotations(ctx)
}

// signRootRotations signs the RootRotation messages of a phase change
// before the revision that carries it is published; a failure is logged,
// and the next signer job run signs them and publishes a revision.
func (s *Service) signRootRotations(ctx context.Context) {
	if _, _, err := s.refreshRootRotations(ctx); err != nil {
		s.log.WarnContext(ctx, "sign ray root rotation messages", "error", err)
	}
}

// storedRootRotations returns the listed messages that have not expired,
// without signing.
func (s *Service) storedRootRotations(ctx context.Context) ([]*commonv1.SignedMessage, error) {
	rows, err := s.db.Query(ctx, `SELECT m.message FROM ca_root_rotation_messages m JOIN ca_state c ON c.id = m.root_id
		WHERE m.listed AND m.expires_at > $1 ORDER BY c.sign_from, c.created_at`, s.now())
	if err != nil {
		return nil, err
	}
	raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, err
	}
	out := make([]*commonv1.SignedMessage, 0, len(raws))
	for _, raw := range raws {
		m := &commonv1.SignedMessage{}
		if err := proto.Unmarshal(raw, m); err != nil {
			return nil, fmt.Errorf("pki: stored root rotation: %w", err)
		}
		out = append(out, m)
	}
	return out, nil
}

// refreshRootRotations brings the stored RootRotation messages up to date
// under an advisory lock, so replicas sign each change once, and returns the
// listed messages and whether any of them or the listed set changed.
func (s *Service) refreshRootRotations(ctx context.Context) ([]*commonv1.SignedMessage, bool, error) {
	var (
		out     []*commonv1.SignedMessage
		changed bool
	)
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockRayTrust); err != nil {
			return err
		}
		var err error
		out, changed, err = s.refreshRootRotationsTx(ctx, tx)
		return err
	})
	return out, changed, err
}

func (s *Service) refreshRootRotationsTx(ctx context.Context, tx pgx.Tx) ([]*commonv1.SignedMessage, bool, error) {
	now := s.now().UTC().Truncate(time.Second)
	roots, err := s.loadRoots(ctx, tx)
	if err != nil {
		return nil, false, err
	}
	for i := range roots {
		if roots[i].previous != nil {
			continue
		}
		p := inferPrevious(roots, roots[i])
		if p == nil {
			continue
		}
		// A root created by a replica of the previous release during a
		// rolling upgrade has no rotation link; the rule of migration 0038
		// supplies it, and it is stored once.
		s.log.WarnContext(ctx, "component CA root without a rotation link; inferring its previous root",
			"root_fingerprint", rootFingerprint(roots[i].der), "previous_fingerprint", rootFingerprint(p.der))
		if _, err := tx.Exec(ctx, `UPDATE ca_state SET previous_id = $2 WHERE id = $1 AND previous_id IS NULL`, roots[i].id, p.id); err != nil {
			return nil, false, err
		}
		roots[i].previous = &p.id
	}
	byID := make(map[uuid.UUID]caRow, len(roots))
	for _, r := range roots {
		byID[r.id] = r
	}
	stored, err := loadStoredRotations(ctx, tx)
	if err != nil {
		return nil, false, err
	}
	keys, err := s.publishedSignersIn(ctx, tx)
	if err != nil {
		return nil, false, err
	}
	live := func(r caRow) bool { return r.destroyed == nil && now.Before(r.cert.NotAfter) }
	var liveFPs []string
	for _, r := range roots {
		if live(r) {
			liveFPs = append(liveFPs, rootFingerprint(r.der))
		}
	}

	var (
		out     []*commonv1.SignedMessage
		changed bool
		listed  = map[uuid.UUID]bool{}
	)
	// Oldest rotation first: roots are ordered newest first.
	for i := len(roots) - 1; i >= 0; i-- {
		next := roots[i]
		if next.previous == nil {
			continue
		}
		prev, ok := byID[*next.previous]
		if !ok {
			continue
		}
		phase, end, endorsing := rotationState(next, prev, now)
		if phase == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_UNSPECIFIED || !now.Before(next.cert.NotAfter) {
			continue
		}
		if end != nil && !now.Before(end.Add(raytrust.ListAfterEnd)) {
			continue
		}
		var trusted []string
		if phase == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED {
			trusted = slices.Clone(liveFPs)
			if fp := rootFingerprint(next.der); !slices.Contains(trusted, fp) {
				trusted = append(trusted, fp)
			}
			sort.Strings(trusted)
		}
		old := stored[next.id]
		// Each rotation in its own savepoint: one that fails keeps its
		// stored message and does not stop the others.
		msg, resigned, err := s.refreshOneRotation(ctx, tx, next, prev, endorsing, roots, keys, phase, trusted, old, now)
		if err != nil {
			s.log.WarnContext(ctx, "sign ray root rotation message; keeping the stored one", "root_fingerprint", rootFingerprint(next.der), "error", err)
			msg, resigned = nil, false
			if keepRotation(old, phase, trusted, now) {
				if msg, err = decodeStored(old); err != nil {
					return nil, false, err
				}
			}
		}
		if msg == nil {
			continue
		}
		changed = changed || resigned || old == nil || !old.listed
		listed[next.id] = true
		out = append(out, msg)
	}
	// Messages that leave the list.
	for id, st := range stored {
		if st.listed && !listed[id] {
			if _, err := tx.Exec(ctx, `UPDATE ca_root_rotation_messages SET listed = false, updated_at = now() WHERE root_id = $1`, id); err != nil {
				return nil, false, err
			}
			changed = true
		}
	}
	for id := range listed {
		if st := stored[id]; st != nil && !st.listed {
			if _, err := tx.Exec(ctx, `UPDATE ca_root_rotation_messages SET listed = true, updated_at = now() WHERE root_id = $1`, id); err != nil {
				return nil, false, err
			}
		}
	}
	return out, changed, nil
}

// inferPrevious returns the previous root of n by the rule of migration
// 0038: among the other roots that existed and were signing when n was
// created (sign_from at most a minute after n's not_before) and did not end
// withdrawn, the one with the latest sign_from. It returns nil for the first
// root.
func inferPrevious(roots []caRow, n caRow) *caRow {
	var best *caRow
	for i := range roots {
		p := &roots[i]
		if p.id == n.id || !p.cert.NotBefore.Before(n.cert.NotBefore) || p.signFrom.After(n.cert.NotBefore.Add(time.Minute)) ||
			!p.cert.NotAfter.After(n.cert.NotBefore) || (p.destroyed != nil && p.destroyed.Before(p.signFrom)) {
			continue
		}
		if best == nil || p.signFrom.After(best.signFrom) || (p.signFrom.Equal(best.signFrom) && p.cert.NotBefore.After(best.cert.NotBefore)) {
			best = p
		}
	}
	return best
}

// refreshOneRotation signs, when due, the message of the rotation from
// prev to next inside a savepoint of tx.
func (s *Service) refreshOneRotation(ctx context.Context, tx pgx.Tx, next, prev, endorsing caRow, roots []caRow, keys []signerKey,
	phase tunnelv1.RootRotationPhase, trusted []string, old *storedRotation, now time.Time) (*commonv1.SignedMessage, bool, error) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = sp.Rollback(ctx) }()
	var signer *rotationSigner
	if endorsing.destroyed == nil && now.Before(endorsing.cert.NotAfter) {
		if signer, err = s.rotationSignerFor(ctx, sp, endorsing, roots, keys, now); err != nil {
			return nil, false, err
		}
	}
	msg, resigned, err := s.rotationMessage(ctx, sp, next, prev, phase, trusted, signer, old, now)
	if err != nil {
		return nil, false, err
	}
	return msg, resigned, sp.Commit(ctx)
}

// keepRotation reports whether the stored message old may stay listed
// unchanged for a rotation now in phase with the trusted set: an unexpired
// message of the same phase and set, or an earlier PUBLISHED or SWITCHED
// while the new root is still trusted (SWITCHED or RETIRED now), which only
// adds a root the ray keeps. A PUBLISHED never outlives a withdrawal.
func keepRotation(old *storedRotation, phase tunnelv1.RootRotationPhase, trusted []string, now time.Time) bool {
	if old == nil || !now.Before(old.expiresAt) {
		return false
	}
	if old.phase == rotationPhaseNames[phase] && slices.Equal(old.trusted, trusted) {
		return true
	}
	return (old.phase == "published" || old.phase == "switched") &&
		(phase == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED || phase == tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED)
}

func decodeStored(old *storedRotation) (*commonv1.SignedMessage, error) {
	m := &commonv1.SignedMessage{}
	if err := proto.Unmarshal(old.message, m); err != nil {
		return nil, fmt.Errorf("pki: stored root rotation: %w", err)
	}
	return m, nil
}

// rotationState returns the phase of the rotation from prev to next at now,
// when the rotation ended (retirement of prev or withdrawal of next) and the
// root the message must verify against. UNSPECIFIED means there is nothing
// to list.
func rotationState(next, prev caRow, now time.Time) (tunnelv1.RootRotationPhase, *time.Time, caRow) {
	switch {
	case next.destroyed != nil && next.destroyed.Before(next.signFrom):
		// It never signed: an emergency rotation superseded it.
		return tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_WITHDRAWN, next.destroyed, prev
	case now.Before(next.signFrom):
		return tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_PUBLISHED, nil, prev
	case prev.destroyed == nil:
		return tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_SWITCHED, nil, prev
	default:
		return tunnelv1.RootRotationPhase_ROOT_ROTATION_PHASE_RETIRED, prev.destroyed, next
	}
}

func loadStoredRotations(ctx context.Context, q querier) (map[uuid.UUID]*storedRotation, error) {
	rows, err := q.Query(ctx, `SELECT root_id, phase, signer_key_id, signer_certificate, trusted, issued_at, expires_at, message, listed
		FROM ca_root_rotation_messages`)
	if err != nil {
		return nil, err
	}
	out := map[uuid.UUID]*storedRotation{}
	var id uuid.UUID
	var st storedRotation
	_, err = pgx.ForEachRow(rows, []any{&id, &st.phase, &st.keyID, &st.signerCert, &st.trusted, &st.issuedAt, &st.expiresAt, &st.message, &st.listed}, func() error {
		c := st
		out[id] = &c
		return nil
	})
	return out, err
}

// rotationSignerFor returns the signer key and certificate that sign a
// message endorsed by root, each key with its signer certificate when that
// chains to root or otherwise an endorsement certificate root issued for it:
// the active key, with a new endorsement certificate when root is a previous
// root and the key has none, or else another published key. It returns nil
// when nothing can sign.
func (s *Service) rotationSignerFor(ctx context.Context, tx pgx.Tx, root caRow, roots []caRow, keys []signerKey, now time.Time) (*rotationSigner, error) {
	var active *signerKey
	for i := range keys {
		if !now.Before(keys[i].SignFrom) {
			active = &keys[i]
			break
		}
	}
	endorsements, err := loadEndorsements(ctx, tx, root.id)
	if err != nil {
		return nil, err
	}
	usable := func(c *x509.Certificate) bool {
		return c != nil && c.CheckSignatureFrom(root.cert) == nil && !now.Before(c.NotBefore) && c.NotAfter.Sub(now) >= rotationMinValidity
	}
	find := func(k signerKey) *rotationSigner {
		if usable(k.Cert) {
			return &rotationSigner{key: k, cert: k.Cert}
		}
		if c := endorsements[k.ID]; usable(c) {
			return &rotationSigner{key: k, cert: c}
		}
		return nil
	}
	// The active key signs when it can, with an endorsement certificate
	// issued for it now if it needs one (each new signing key gets one,
	// ADR-0094 decision 3.2); older published keys only stand in.
	if active != nil {
		if rs := find(*active); rs != nil {
			return rs, nil
		}
		if endorsements[active.ID] == nil {
			if until, ok := s.endorsementUntil(root, roots, now); ok {
				c, err := s.issueEndorsement(ctx, tx, root, *active, until)
				if err != nil {
					return nil, err
				}
				if c != nil {
					return &rotationSigner{key: *active, cert: c}, nil
				}
			}
		}
	}
	for _, k := range keys {
		if rs := find(k); rs != nil {
			return rs, nil
		}
	}
	return nil, nil
}

// endorsementUntil returns the latest not_after of an endorsement
// certificate from root: the retire_after of the rotation that made root a
// previous root. It reports false when root is not a previous root between
// the switch and its retire_after.
func (s *Service) endorsementUntil(root caRow, roots []caRow, now time.Time) (time.Time, bool) {
	if root.destroyed != nil || now.Before(root.signFrom) {
		return time.Time{}, false
	}
	for _, r := range roots {
		if r.previous == nil || *r.previous != root.id || now.Before(r.signFrom) ||
			(r.destroyed != nil && r.destroyed.Before(r.signFrom)) {
			continue
		}
		until := r.signFrom.Add(s.cfg.retireSpan())
		return until, now.Before(until)
	}
	return time.Time{}, false
}

func loadEndorsements(ctx context.Context, q querier, rootID uuid.UUID) (map[uuid.UUID]*x509.Certificate, error) {
	rows, err := q.Query(ctx, `SELECT signer_id, certificate FROM ca_root_endorsements WHERE root_id = $1`, rootID)
	if err != nil {
		return nil, err
	}
	out := map[uuid.UUID]*x509.Certificate{}
	var (
		id  uuid.UUID
		der []byte
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &der}, func() error {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("pki: stored endorsement certificate: %w", err)
		}
		out[id] = c
		return nil
	})
	return out, err
}

// issueEndorsement issues the endorsement signer certificate of ADR-0094
// for key from root: the key's public key and not_before, not_after capped
// at until, identity mtls.RootEndorsementID and the document signing usage
// only. It returns nil when less than rotationMinValidity would remain.
func (s *Service) issueEndorsement(ctx context.Context, tx pgx.Tx, root caRow, key signerKey, until time.Time) (*x509.Certificate, error) {
	pub, ok := key.Cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("pki: signer certificate key is not Ed25519")
	}
	notAfter := key.Cert.NotAfter
	if until.Before(notAfter) {
		notAfter = until
	}
	if notAfter.After(root.cert.NotAfter) {
		notAfter = root.cert.NotAfter
	}
	if notAfter.Sub(s.now()) < rotationMinValidity {
		return nil, nil
	}
	rootSigner, err := s.keys.Signer(ctx, root.label)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	id := mtls.RootEndorsementID
	tmpl := &x509.Certificate{
		SerialNumber:       serial,
		Subject:            pkix.Name{Organization: []string{"ZeroRay"}, CommonName: string(id.Role) + "/" + id.Name},
		NotBefore:          key.Cert.NotBefore,
		NotAfter:           notAfter,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{mtls.OIDExtKeyUsageSigning},
		URIs:               []*url.URL{id.URL()},
		SubjectKeyId:       subjectKeyID(pub),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, pub, rootSigner)
	if err != nil {
		return nil, fmt.Errorf("pki: issue endorsement certificate: %w", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ca_root_endorsements (signer_id, root_id, certificate, not_before, not_after)
		VALUES ($1, $2, $3, $4, $5)`, key.ID, root.id, der, c.NotBefore, c.NotAfter); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "issued root endorsement certificate", "root_fingerprint", rootFingerprint(root.der),
		"signer_key_id", key.KeyID, "not_after", c.NotAfter)
	return c, nil
}

// rotationMessage returns the message to list for the rotation from prev
// to next in phase, signing and storing a new one when old is missing or
// due: another phase, another preferred signer, another trusted set, past
// half of its validity. Without a signer it keeps an unexpired old message
// of the same phase. It reports whether it signed.
func (s *Service) rotationMessage(ctx context.Context, tx pgx.Tx, next, prev caRow, phase tunnelv1.RootRotationPhase,
	trusted []string, signer *rotationSigner, old *storedRotation, now time.Time) (*commonv1.SignedMessage, bool, error) {
	name := rotationPhaseNames[phase]
	current := old != nil && old.phase == name && now.Before(old.expiresAt) && slices.Equal(old.trusted, trusted)
	due := !current || !now.Before(old.issuedAt.Add(old.expiresAt.Sub(old.issuedAt)/2))
	if current && signer != nil && (old.keyID != signer.key.KeyID || !bytes.Equal(old.signerCert, signer.cert.Raw)) {
		due = true
	}
	// issued_at never goes back for one root, even behind a replica whose
	// clock lags: a ray accepts only a later issued_at (ADR-0094 decision
	// 3.4).
	issued := now
	if old != nil && !issued.After(old.issuedAt) {
		issued = old.issuedAt.Add(time.Second)
	}
	var expires time.Time
	if signer != nil {
		expires = issued.Add(raytrust.MaxRootRotationValidity)
		if signer.cert.NotAfter.Before(expires) {
			expires = signer.cert.NotAfter.UTC().Truncate(time.Second)
		}
	}
	if !due || signer == nil || !expires.After(issued) {
		// Without a signer the stored message stays listed while
		// keepRotation allows it.
		if !keepRotation(old, phase, trusted, now) {
			return nil, false, nil
		}
		m, err := decodeStored(old)
		return m, false, err
	}
	prevSum := sha256.Sum256(prev.der)
	rr := &tunnelv1.RootRotation{
		RootCertificate:    next.der,
		PreviousRootSha256: prevSum[:],
		Phase:              phase,
		SignFrom:           timestamppb.New(next.signFrom),
		RetireAfter:        timestamppb.New(next.signFrom.Add(s.cfg.retireSpan())),
		IssuedAt:           timestamppb.New(issued),
		ExpiresAt:          timestamppb.New(expires),
		Emergency:          next.emergency,
	}
	for _, fp := range trusted {
		sum, err := hexSHA256(fp)
		if err != nil {
			return nil, false, err
		}
		rr.TrustedRootSha256 = append(rr.TrustedRootSha256, sum)
	}
	payload, err := proto.Marshal(rr)
	if err != nil {
		return nil, false, err
	}
	keySigner, err := s.keys.Signer(ctx, signer.key.Label)
	if err != nil {
		return nil, false, err
	}
	m, err := s.signMessage(keySigner, signer.key.KeyID, [][]byte{signer.cert.Raw}, raytrust.RootRotationType, payload)
	if err != nil {
		return nil, false, err
	}
	raw, err := proto.Marshal(m)
	if err != nil {
		return nil, false, err
	}
	if trusted == nil {
		trusted = []string{}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ca_root_rotation_messages
		(root_id, phase, signer_key_id, signer_certificate, trusted, issued_at, expires_at, message, listed, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, now())
		ON CONFLICT (root_id) DO UPDATE SET phase = EXCLUDED.phase, signer_key_id = EXCLUDED.signer_key_id,
			signer_certificate = EXCLUDED.signer_certificate, trusted = EXCLUDED.trusted, issued_at = EXCLUDED.issued_at,
			expires_at = EXCLUDED.expires_at, message = EXCLUDED.message, listed = true, updated_at = now()`,
		next.id, name, signer.key.KeyID, signer.cert.Raw, trusted, issued, expires, raw); err != nil {
		return nil, false, err
	}
	return m, true, nil
}

func hexSHA256(fp string) ([]byte, error) {
	b, err := hex.DecodeString(fp)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("pki: fingerprint %q is not a hex SHA-256", fp)
	}
	return b, nil
}
