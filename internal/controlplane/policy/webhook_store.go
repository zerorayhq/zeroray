package policy

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/envelope"
)

// EndpointRecord is one row of webhook_endpoints.
type EndpointRecord struct {
	ID                    string
	Name                  string
	URL                   string
	HMACSecret            []byte // sealed; nil when not set
	CABundlePEM           string
	TimeoutMS             int
	DefaultTTLSeconds     int
	InboundAuth           string // hmac or mutual_tls
	InboundClientIdentity string
	// InboundClientCAPEM holds the CA certificates that issue the external
	// system's client certificates (mutual_tls, ADR-0041).
	InboundClientCAPEM string
	LastSuccessAt      *time.Time
	LastErrorAt        *time.Time
	LastError          string
	Revision           int
	CreatedAt          time.Time
	UpdatedAt          time.Time
	UpdatedBy          string
}

// Verdict cache states (table webhook_verdicts).
const (
	StateAllow   = "allow"
	StateDeny    = "deny"
	StatePending = "pending" // a call is in flight
	StateError   = "error"   // the last call failed or timed out
)

// VerdictRecord is one row of webhook_verdicts: the cached verdict of one
// endpoint for one user and one set of request inputs. A row whose
// ExpiresAt passed counts as no verdict.
type VerdictRecord struct {
	EndpointID string
	IDPID      string
	Subject    string
	// InputsDigest is the digest of the decision-relevant inputs of the
	// call (inputsDigest): a verdict answers only decisions with the same
	// inputs (issue #273, ADR-0036 amendment of 2026-12-10). The empty
	// digest marks a user-wide deny pushed by user, which applies to every
	// request input of the user.
	InputsDigest string
	State        string
	Reason       string
	// SingleUse marks a verdict with ttl 0 (do not cache): the first
	// decision that reads it consumes it with ConsumeVerdict (issue #274).
	SingleUse bool
	ExpiresAt time.Time
	UpdatedAt time.Time
}

// WebhookDecision is one row of webhook_decisions.
type WebhookDecision struct {
	DecisionID   string
	EndpointID   string
	IDPID        string
	Subject      string
	InputsDigest string
	ExpiresAt    time.Time
}

// WebhookStore is the persistence of the webhook rule (tables
// webhook_endpoints, webhook_verdicts, webhook_decisions,
// webhook_deliveries; ADR-0036).
type WebhookStore interface {
	GetEndpoint(ctx context.Context, id string) (EndpointRecord, error)
	// ListEndpoints returns up to limit endpoints with ID greater than
	// after, in ID order.
	ListEndpoints(ctx context.Context, after string, limit int) ([]EndpointRecord, error)
	CreateEndpoint(ctx context.Context, e EndpointRecord) error
	// UpdateEndpoint replaces the row when its revision is e.Revision-1;
	// the health columns are kept.
	UpdateEndpoint(ctx context.Context, e EndpointRecord) error
	DeleteEndpoint(ctx context.Context, id string, revision int) error
	// SetEndpointHealth records the outcome of a call.
	SetEndpointHealth(ctx context.Context, id string, at time.Time, callErr string) error

	// Verdicts returns the unexpired cached verdicts of a user for the
	// given endpoints whose inputs digest is inputsDigest or empty (a
	// user-wide deny), in no particular order.
	Verdicts(ctx context.Context, idpID, subject, inputsDigest string, endpointIDs []string, now time.Time) ([]VerdictRecord, error)
	// PutVerdict inserts or replaces a verdict.
	PutVerdict(ctx context.Context, v VerdictRecord) error
	// PutUserVerdict applies a verdict pushed by user (webhook.yaml) to
	// the unexpired verdicts of the user for the endpoint, whatever their
	// inputs. A deny replaces every such row, pending calls and errors
	// included (fail closed); an allow replaces only rows that hold an
	// external verdict (allow or deny), so inputs the external system has
	// not judged yet never become allow and their own call still finishes.
	// A deny that may be cached (not SingleUse) is also stored
	// user-wide (empty inputs digest), so it answers inputs not seen
	// before; an allow removes a user-wide deny but never creates a
	// user-wide allow. v.InputsDigest is ignored.
	PutUserVerdict(ctx context.Context, v VerdictRecord, now time.Time) error
	// ConsumeVerdict deletes the single-use verdict v, identified by its
	// key and UpdatedAt, and reports whether it did: only the decision that
	// deleted it may use it.
	ConsumeVerdict(ctx context.Context, v VerdictRecord) (bool, error)
	// ClaimCall stores v (state pending) unless an unexpired row exists for
	// the endpoint, user and inputs digest, and reports whether it did:
	// only the claimant starts the call, so each user, endpoint and set of
	// inputs has at most one call in flight across all control plane
	// replicas.
	ClaimCall(ctx context.Context, v VerdictRecord, now time.Time) (bool, error)
	// FinishCall replaces the pending row of a call with v, where the call
	// is identified by the UpdatedAt of its claim (claimedAt, microsecond
	// precision). It reports false when that row is no longer pending: a
	// push answered first, or the claim expired and a newer call claimed
	// the row, which must not be overwritten.
	FinishCall(ctx context.Context, v VerdictRecord, claimedAt time.Time) (bool, error)

	InsertWebhookDecision(ctx context.Context, d WebhookDecision) error
	GetWebhookDecision(ctx context.Context, decisionID string, now time.Time) (WebhookDecision, error)
	// RecordDelivery stores a push delivery ID and reports false when the
	// endpoint already used it (replay).
	RecordDelivery(ctx context.Context, endpointID, deliveryID string, at time.Time) (bool, error)

	// UnexpiredGrants returns the grants of the user identified by IdP and
	// subject for the given applications that have not expired at now.
	UnexpiredGrants(ctx context.Context, idpID, subject string, applicationIDs []string, now time.Time) ([]GrantRecord, error)
	// PruneWebhooks deletes expired verdicts and decisions and delivery IDs
	// older than the replay window.
	PruneWebhooks(ctx context.Context, now time.Time) error

	// SealedSecrets returns up to limit endpoints with a sealed HMAC secret
	// whose ID sorts after after, in ID order (master key rotation,
	// FR-CRT-04).
	SealedSecrets(ctx context.Context, after string, limit int) ([]SealedSecret, error)
	// ReplaceSealedSecret stores a re-wrapped secret if the endpoint still
	// holds old, and reports whether it did; the revision does not change
	// because the plaintext does not.
	ReplaceSealedSecret(ctx context.Context, id string, old, sealed []byte) (bool, error)
	// CountSecretsNotUnder counts the sealed secrets not wrapped under the
	// master key keyID, malformed values included.
	CountSecretsNotUnder(ctx context.Context, keyID string) (int, error)
}

// SealedSecret is the sealed HMAC secret of one webhook endpoint.
type SealedSecret struct {
	EndpointID string
	Sealed     []byte
}

// deliveryWindow is how long push delivery IDs are kept (webhook.yaml:
// receivers keep the IDs of the last 10 minutes).
const deliveryWindow = 10 * time.Minute

type verdictKey struct{ endpoint, idp, subject, inputs string }

func keyOf(v VerdictRecord) verdictKey {
	return verdictKey{v.EndpointID, v.IDPID, v.Subject, v.InputsDigest}
}

type memWebhooks struct {
	endpoints  map[string]EndpointRecord
	verdicts   map[verdictKey]VerdictRecord
	decisions  map[string]WebhookDecision
	deliveries map[[2]string]time.Time
}

func (m *MemoryStore) wh() *memWebhooks {
	if m.webhooks == nil {
		m.webhooks = &memWebhooks{
			endpoints: map[string]EndpointRecord{}, verdicts: map[verdictKey]VerdictRecord{},
			decisions: map[string]WebhookDecision{}, deliveries: map[[2]string]time.Time{},
		}
	}
	return m.webhooks
}

// GetEndpoint implements WebhookStore.
func (m *MemoryStore) GetEndpoint(_ context.Context, id string) (EndpointRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.wh().endpoints[id]
	if !ok {
		return EndpointRecord{}, contracts.ErrNotFound
	}
	return e, nil
}

// ListEndpoints implements WebhookStore.
func (m *MemoryStore) ListEndpoints(_ context.Context, after string, limit int) ([]EndpointRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []EndpointRecord
	for _, e := range m.wh().endpoints {
		if e.ID > after {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b EndpointRecord) int { return strings.Compare(a.ID, b.ID) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) endpointNameTaken(name, except string) bool {
	for _, e := range m.wh().endpoints {
		if e.ID != except && strings.EqualFold(e.Name, name) {
			return true
		}
	}
	return false
}

// CreateEndpoint implements WebhookStore.
func (m *MemoryStore) CreateEndpoint(_ context.Context, e EndpointRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.endpointNameTaken(e.Name, "") {
		return ErrNameTaken
	}
	m.wh().endpoints[e.ID] = e
	return nil
}

// UpdateEndpoint implements WebhookStore.
func (m *MemoryStore) UpdateEndpoint(_ context.Context, e EndpointRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.wh().endpoints[e.ID]
	if !ok {
		return contracts.ErrNotFound
	}
	if cur.Revision != e.Revision-1 {
		return ErrRevisionMismatch
	}
	if m.endpointNameTaken(e.Name, e.ID) {
		return ErrNameTaken
	}
	e.LastSuccessAt, e.LastErrorAt, e.LastError = cur.LastSuccessAt, cur.LastErrorAt, cur.LastError
	m.wh().endpoints[e.ID] = e
	return nil
}

// DeleteEndpoint implements WebhookStore.
func (m *MemoryStore) DeleteEndpoint(_ context.Context, id string, revision int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	cur, ok := w.endpoints[id]
	if !ok {
		return contracts.ErrNotFound
	}
	if cur.Revision != revision {
		return ErrRevisionMismatch
	}
	delete(w.endpoints, id)
	for k := range w.verdicts {
		if k.endpoint == id {
			delete(w.verdicts, k)
		}
	}
	for k, d := range w.decisions {
		if d.EndpointID == id {
			delete(w.decisions, k)
		}
	}
	return nil
}

// SetEndpointHealth implements WebhookStore.
func (m *MemoryStore) SetEndpointHealth(_ context.Context, id string, at time.Time, callErr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.wh().endpoints[id]
	if !ok {
		return nil
	}
	if callErr == "" {
		e.LastSuccessAt = &at
	} else {
		e.LastErrorAt, e.LastError = &at, callErr
	}
	m.wh().endpoints[id] = e
	return nil
}

// Verdicts implements WebhookStore.
func (m *MemoryStore) Verdicts(_ context.Context, idpID, subject, inputsDigest string, endpointIDs []string, now time.Time) ([]VerdictRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []VerdictRecord
	for _, id := range endpointIDs {
		for _, d := range []string{inputsDigest, ""} {
			if v, ok := m.wh().verdicts[verdictKey{id, idpID, subject, d}]; ok && v.ExpiresAt.After(now) {
				out = append(out, v)
			}
			if inputsDigest == "" {
				break
			}
		}
	}
	return out, nil
}

// PutVerdict implements WebhookStore.
func (m *MemoryStore) PutVerdict(_ context.Context, v VerdictRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.wh().endpoints[v.EndpointID]; !ok {
		return contracts.ErrNotFound
	}
	m.wh().verdicts[keyOf(v)] = v
	return nil
}

// PutUserVerdict implements WebhookStore.
func (m *MemoryStore) PutUserVerdict(_ context.Context, v VerdictRecord, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	if _, ok := w.endpoints[v.EndpointID]; !ok {
		return contracts.ErrNotFound
	}
	for k, cur := range w.verdicts {
		if k.endpoint != v.EndpointID || k.idp != v.IDPID || k.subject != v.Subject || k.inputs == "" || !cur.ExpiresAt.After(now) {
			continue
		}
		if v.State == StateAllow && cur.State != StateAllow && cur.State != StateDeny {
			continue
		}
		u := v
		u.InputsDigest = k.inputs
		w.verdicts[k] = u
	}
	wide := v
	wide.InputsDigest = ""
	switch {
	case v.State == StateDeny && !v.SingleUse:
		w.verdicts[keyOf(wide)] = wide
	case v.State == StateAllow:
		delete(w.verdicts, keyOf(wide))
	}
	return nil
}

// ConsumeVerdict implements WebhookStore.
func (m *MemoryStore) ConsumeVerdict(_ context.Context, v VerdictRecord) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyOf(v)
	cur, ok := m.wh().verdicts[k]
	if !ok || !cur.SingleUse || !cur.UpdatedAt.Equal(v.UpdatedAt) {
		return false, nil
	}
	delete(m.wh().verdicts, k)
	return true, nil
}

// ClaimCall implements WebhookStore.
func (m *MemoryStore) ClaimCall(_ context.Context, v VerdictRecord, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.wh().endpoints[v.EndpointID]; !ok {
		return false, contracts.ErrNotFound
	}
	k := keyOf(v)
	if cur, ok := m.wh().verdicts[k]; ok && cur.ExpiresAt.After(now) {
		return false, nil
	}
	m.wh().verdicts[k] = v
	return true, nil
}

// FinishCall implements WebhookStore.
func (m *MemoryStore) FinishCall(_ context.Context, v VerdictRecord, claimedAt time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyOf(v)
	if cur, ok := m.wh().verdicts[k]; !ok || cur.State != StatePending || !cur.UpdatedAt.Equal(claimedAt) {
		return false, nil
	}
	m.wh().verdicts[k] = v
	return true, nil
}

// InsertWebhookDecision implements WebhookStore.
func (m *MemoryStore) InsertWebhookDecision(_ context.Context, d WebhookDecision) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.wh().decisions[d.DecisionID] = d
	return nil
}

// GetWebhookDecision implements WebhookStore.
func (m *MemoryStore) GetWebhookDecision(_ context.Context, decisionID string, now time.Time) (WebhookDecision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.wh().decisions[decisionID]
	if !ok || !d.ExpiresAt.After(now) {
		return WebhookDecision{}, contracts.ErrNotFound
	}
	return d, nil
}

// RecordDelivery implements WebhookStore.
func (m *MemoryStore) RecordDelivery(_ context.Context, endpointID, deliveryID string, at time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := [2]string{endpointID, deliveryID}
	if _, ok := m.wh().deliveries[k]; ok {
		return false, nil
	}
	m.wh().deliveries[k] = at
	return true, nil
}

// UnexpiredGrants implements WebhookStore.
func (m *MemoryStore) UnexpiredGrants(_ context.Context, idpID, subject string, applicationIDs []string, now time.Time) ([]GrantRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []GrantRecord
	for _, g := range m.grants {
		if g.IDPID == idpID && g.Subject == subject && g.ExpiresAt.After(now) && slices.Contains(applicationIDs, g.ApplicationID) {
			out = append(out, g)
		}
	}
	slices.SortFunc(out, func(a, b GrantRecord) int { return strings.Compare(a.JTI, b.JTI) })
	return out, nil
}

// PruneWebhooks implements WebhookStore.
func (m *MemoryStore) PruneWebhooks(_ context.Context, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	for k, v := range w.verdicts {
		if !v.ExpiresAt.After(now) {
			delete(w.verdicts, k)
		}
	}
	for k, d := range w.decisions {
		if !d.ExpiresAt.After(now) {
			delete(w.decisions, k)
		}
	}
	for k, at := range w.deliveries {
		if at.Add(deliveryWindow).Before(now) {
			delete(w.deliveries, k)
		}
	}
	return nil
}

// PostgreSQL implementation (migrations db/migrations/ws3/0015_policy_webhooks.sql and
// 0035_webhook_verdict_inputs.sql).

const endpointSelect = `SELECT id::text, name, url, hmac_secret, ca_bundle_pem, timeout_ms, default_ttl_seconds, inbound_auth,
	inbound_client_identity, inbound_client_ca_pem, last_success_at, last_error_at, coalesce(last_error, ''), revision, created_at, updated_at, updated_by
	FROM webhook_endpoints`

func scanEndpoint(row pgx.Row) (EndpointRecord, error) {
	var e EndpointRecord
	err := row.Scan(&e.ID, &e.Name, &e.URL, &e.HMACSecret, &e.CABundlePEM, &e.TimeoutMS, &e.DefaultTTLSeconds, &e.InboundAuth,
		&e.InboundClientIdentity, &e.InboundClientCAPEM, &e.LastSuccessAt, &e.LastErrorAt, &e.LastError, &e.Revision, &e.CreatedAt, &e.UpdatedAt, &e.UpdatedBy)
	return e, err
}

// GetEndpoint implements WebhookStore.
func (s *PGStore) GetEndpoint(ctx context.Context, id string) (EndpointRecord, error) {
	if !resourceIDPattern.MatchString(id) {
		return EndpointRecord{}, contracts.ErrNotFound
	}
	e, err := scanEndpoint(s.Pool.QueryRow(ctx, endpointSelect+` WHERE id = $1`, id))
	return e, notFoundIf(err)
}

// ListEndpoints implements WebhookStore.
func (s *PGStore) ListEndpoints(ctx context.Context, after string, limit int) ([]EndpointRecord, error) {
	rows, err := s.Pool.Query(ctx, endpointSelect+` WHERE ($1 = '' OR id::text > $1) ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EndpointRecord
	for rows.Next() {
		e, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CreateEndpoint implements WebhookStore.
func (s *PGStore) CreateEndpoint(ctx context.Context, e EndpointRecord) error {
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO webhook_endpoints (id, name, url, hmac_secret, ca_bundle_pem, timeout_ms, default_ttl_seconds,
		inbound_auth, inbound_client_identity, revision, created_at, updated_at, updated_by, inbound_client_ca_pem)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
			e.ID, e.Name, e.URL, e.HMACSecret, e.CABundlePEM, e.TimeoutMS, e.DefaultTTLSeconds, e.InboundAuth, e.InboundClientIdentity,
			e.Revision, e.CreatedAt, e.UpdatedAt, e.UpdatedBy, e.InboundClientCAPEM); err != nil {
			return err
		}
		return appendAdminAudit(ctx, tx)
	})
	if isUnique(err) {
		return ErrNameTaken
	}
	return err
}

// UpdateEndpoint implements WebhookStore.
func (s *PGStore) UpdateEndpoint(ctx context.Context, e EndpointRecord) error {
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE webhook_endpoints SET name = $2, url = $3, hmac_secret = $4, ca_bundle_pem = $5, timeout_ms = $6,
		default_ttl_seconds = $7, inbound_auth = $8, inbound_client_identity = $9, revision = $10, updated_at = $11, updated_by = $12,
		inbound_client_ca_pem = $13
		WHERE id = $1 AND revision = $10 - 1`,
			e.ID, e.Name, e.URL, e.HMACSecret, e.CABundlePEM, e.TimeoutMS, e.DefaultTTLSeconds, e.InboundAuth, e.InboundClientIdentity,
			e.Revision, e.UpdatedAt, e.UpdatedBy, e.InboundClientCAPEM)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNoRow
		}
		return appendAdminAudit(ctx, tx)
	})
	if isUnique(err) {
		return ErrNameTaken
	}
	if errors.Is(err, errNoRow) {
		if _, err := s.GetEndpoint(ctx, e.ID); err != nil {
			return err
		}
		return ErrRevisionMismatch
	}
	return err
}

// DeleteEndpoint implements WebhookStore.
func (s *PGStore) DeleteEndpoint(ctx context.Context, id string, revision int) error {
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM webhook_endpoints WHERE id = $1 AND revision = $2`, id, revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNoRow
		}
		return appendAdminAudit(ctx, tx)
	})
	if errors.Is(err, errNoRow) {
		if _, err := s.GetEndpoint(ctx, id); err != nil {
			return err
		}
		return ErrRevisionMismatch
	}
	return err
}

// SetEndpointHealth implements WebhookStore.
func (s *PGStore) SetEndpointHealth(ctx context.Context, id string, at time.Time, callErr string) error {
	var err error
	if callErr == "" {
		_, err = s.Pool.Exec(ctx, `UPDATE webhook_endpoints SET last_success_at = $2 WHERE id = $1`, id, at)
	} else {
		_, err = s.Pool.Exec(ctx, `UPDATE webhook_endpoints SET last_error_at = $2, last_error = $3 WHERE id = $1`, id, at, callErr)
	}
	return err
}

// Verdicts implements WebhookStore.
func (s *PGStore) Verdicts(ctx context.Context, idpID, subject, inputsDigest string, endpointIDs []string, now time.Time) ([]VerdictRecord, error) {
	if len(endpointIDs) == 0 || !resourceIDPattern.MatchString(idpID) {
		return nil, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT endpoint_id::text, inputs_digest, state, reason, single_use, expires_at, updated_at FROM webhook_verdicts
		WHERE idp_id = $1 AND subject = $2 AND endpoint_id::text = ANY($3) AND expires_at > $4 AND inputs_digest IN ($5, '')`,
		idpID, subject, endpointIDs, now, inputsDigest)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (VerdictRecord, error) {
		v := VerdictRecord{IDPID: idpID, Subject: subject}
		return v, r.Scan(&v.EndpointID, &v.InputsDigest, &v.State, &v.Reason, &v.SingleUse, &v.ExpiresAt, &v.UpdatedAt)
	})
}

// upsertVerdict is the INSERT of a verdict row that replaces the row with
// the same key; a ClaimCall adds a WHERE clause.
const upsertVerdict = `INSERT INTO webhook_verdicts (endpoint_id, idp_id, subject, inputs_digest, state, reason, single_use, expires_at, updated_at)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	ON CONFLICT (endpoint_id, idp_id, subject, inputs_digest) DO UPDATE SET state = EXCLUDED.state, reason = EXCLUDED.reason,
		single_use = EXCLUDED.single_use, expires_at = EXCLUDED.expires_at, updated_at = EXCLUDED.updated_at`

func verdictArgs(v VerdictRecord) []any {
	return []any{v.EndpointID, v.IDPID, v.Subject, v.InputsDigest, v.State, v.Reason, v.SingleUse, v.ExpiresAt, v.UpdatedAt}
}

// PutVerdict implements WebhookStore.
func (s *PGStore) PutVerdict(ctx context.Context, v VerdictRecord) error {
	_, err := s.Pool.Exec(ctx, upsertVerdict, verdictArgs(v)...)
	return foreignKeyNotFound(err)
}

// PutUserVerdict implements WebhookStore.
func (s *PGStore) PutUserVerdict(ctx context.Context, v VerdictRecord, now time.Time) error {
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE webhook_verdicts SET state = $4, reason = $5, single_use = $6, expires_at = $7, updated_at = $8
			WHERE endpoint_id = $1 AND idp_id = $2 AND subject = $3 AND inputs_digest <> '' AND expires_at > $9
				AND ($4 = 'deny' OR state IN ('allow', 'deny'))`,
			v.EndpointID, v.IDPID, v.Subject, v.State, v.Reason, v.SingleUse, v.ExpiresAt, v.UpdatedAt, now); err != nil {
			return err
		}
		wide := v
		wide.InputsDigest = ""
		switch {
		case v.State == StateDeny && !v.SingleUse:
			_, err := tx.Exec(ctx, upsertVerdict, verdictArgs(wide)...)
			return err
		case v.State == StateAllow:
			_, err := tx.Exec(ctx, `DELETE FROM webhook_verdicts WHERE endpoint_id = $1 AND idp_id = $2 AND subject = $3 AND inputs_digest = ''`,
				v.EndpointID, v.IDPID, v.Subject)
			return err
		}
		return nil
	})
	return foreignKeyNotFound(err)
}

// ConsumeVerdict implements WebhookStore.
func (s *PGStore) ConsumeVerdict(ctx context.Context, v VerdictRecord) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM webhook_verdicts
		WHERE endpoint_id = $1 AND idp_id = $2 AND subject = $3 AND inputs_digest = $4 AND single_use AND updated_at = $5`,
		v.EndpointID, v.IDPID, v.Subject, v.InputsDigest, v.UpdatedAt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ClaimCall implements WebhookStore.
func (s *PGStore) ClaimCall(ctx context.Context, v VerdictRecord, now time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, upsertVerdict+` WHERE webhook_verdicts.expires_at <= $10`, append(verdictArgs(v), now)...)
	if err != nil {
		return false, foreignKeyNotFound(err)
	}
	return tag.RowsAffected() == 1, nil
}

// FinishCall implements WebhookStore.
func (s *PGStore) FinishCall(ctx context.Context, v VerdictRecord, claimedAt time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE webhook_verdicts SET state = $5, reason = $6, single_use = $7, expires_at = $8, updated_at = $9
		WHERE endpoint_id = $1 AND idp_id = $2 AND subject = $3 AND inputs_digest = $4 AND state = 'pending' AND updated_at = $10`,
		append(verdictArgs(v), claimedAt)...)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// InsertWebhookDecision implements WebhookStore.
func (s *PGStore) InsertWebhookDecision(ctx context.Context, d WebhookDecision) error {
	_, err := s.Pool.Exec(ctx, `INSERT INTO webhook_decisions (decision_id, endpoint_id, idp_id, subject, inputs_digest, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (decision_id) DO NOTHING`, d.DecisionID, d.EndpointID, d.IDPID, d.Subject, d.InputsDigest, d.ExpiresAt)
	return foreignKeyNotFound(err)
}

// GetWebhookDecision implements WebhookStore.
func (s *PGStore) GetWebhookDecision(ctx context.Context, decisionID string, now time.Time) (WebhookDecision, error) {
	if !resourceIDPattern.MatchString(decisionID) {
		return WebhookDecision{}, contracts.ErrNotFound
	}
	d := WebhookDecision{DecisionID: decisionID}
	err := s.Pool.QueryRow(ctx, `SELECT endpoint_id::text, idp_id::text, subject, inputs_digest, expires_at FROM webhook_decisions
		WHERE decision_id = $1 AND expires_at > $2`, decisionID, now).Scan(&d.EndpointID, &d.IDPID, &d.Subject, &d.InputsDigest, &d.ExpiresAt)
	return d, notFoundIf(err)
}

// RecordDelivery implements WebhookStore.
func (s *PGStore) RecordDelivery(ctx context.Context, endpointID, deliveryID string, at time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `INSERT INTO webhook_deliveries (endpoint_id, delivery_id, received_at) VALUES ($1, $2, $3)
		ON CONFLICT DO NOTHING`, endpointID, deliveryID, at)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// UnexpiredGrants implements WebhookStore.
func (s *PGStore) UnexpiredGrants(ctx context.Context, idpID, subject string, applicationIDs []string, now time.Time) ([]GrantRecord, error) {
	if len(applicationIDs) == 0 || !resourceIDPattern.MatchString(idpID) {
		return nil, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT jti::text, session_id::text, user_id::text, application_id::text, ray_group_id::text, ctx,
		issued_at, expires_at FROM access_grants
		WHERE idp_id = $1 AND subject = $2 AND application_id::text = ANY($3) AND expires_at > $4 ORDER BY jti`,
		idpID, subject, applicationIDs, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GrantRecord
	for rows.Next() {
		g := GrantRecord{IDPID: idpID, Subject: subject}
		if err := rows.Scan(&g.JTI, &g.SessionID, &g.UserID, &g.ApplicationID, &g.RayGroupID, &g.Ctx, &g.IssuedAt, &g.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// PruneWebhooks implements WebhookStore.
func (s *PGStore) PruneWebhooks(ctx context.Context, now time.Time) error {
	for _, q := range []string{
		`DELETE FROM webhook_verdicts WHERE expires_at <= $1`,
		`DELETE FROM webhook_decisions WHERE expires_at <= $1`,
		`DELETE FROM webhook_deliveries WHERE received_at < $1::timestamptz - interval '10 minutes'`,
	} {
		if _, err := s.Pool.Exec(ctx, q, now); err != nil {
			return err
		}
	}
	return nil
}

// SealedSecrets implements WebhookStore.
func (m *MemoryStore) SealedSecrets(_ context.Context, after string, limit int) ([]SealedSecret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []SealedSecret
	for id, e := range m.wh().endpoints {
		if e.HMACSecret != nil && id > after {
			out = append(out, SealedSecret{EndpointID: id, Sealed: bytes.Clone(e.HMACSecret)})
		}
	}
	slices.SortFunc(out, func(a, b SealedSecret) int { return strings.Compare(a.EndpointID, b.EndpointID) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ReplaceSealedSecret implements WebhookStore.
func (m *MemoryStore) ReplaceSealedSecret(_ context.Context, id string, old, sealed []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.wh().endpoints[id]
	if !ok || !bytes.Equal(e.HMACSecret, old) {
		return false, nil
	}
	e.HMACSecret = bytes.Clone(sealed)
	m.wh().endpoints[id] = e
	return true, nil
}

// CountSecretsNotUnder implements WebhookStore.
func (m *MemoryStore) CountSecretsNotUnder(_ context.Context, keyID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.wh().endpoints {
		if e.HMACSecret == nil {
			continue
		}
		if k, err := envelope.KeyIDOf(e.HMACSecret); err != nil || k != keyID {
			n++
		}
	}
	return n, nil
}

// secretKeyID is the master key ID inside a sealed value (envelope format
// v1: version byte 1, key ID length, key ID), NULL when malformed.
const secretKeyID = `CASE WHEN length(hmac_secret) < 2 OR get_byte(hmac_secret, 0) <> 1
	OR length(hmac_secret) < 2 + get_byte(hmac_secret, 1) THEN NULL
	ELSE substring(hmac_secret FROM 3 FOR get_byte(hmac_secret, 1)) END`

// SealedSecrets implements WebhookStore.
func (s *PGStore) SealedSecrets(ctx context.Context, after string, limit int) ([]SealedSecret, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text, hmac_secret FROM webhook_endpoints
		WHERE hmac_secret IS NOT NULL AND ($1 = '' OR id > $1::uuid) ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SealedSecret, error) {
		var v SealedSecret
		return v, r.Scan(&v.EndpointID, &v.Sealed)
	})
}

// ReplaceSealedSecret implements WebhookStore.
func (s *PGStore) ReplaceSealedSecret(ctx context.Context, id string, old, sealed []byte) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE webhook_endpoints SET hmac_secret = $3 WHERE id = $1::uuid AND hmac_secret = $2`, id, old, sealed)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// CountSecretsNotUnder implements WebhookStore.
func (s *PGStore) CountSecretsNotUnder(ctx context.Context, keyID string) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM webhook_endpoints
		WHERE hmac_secret IS NOT NULL AND (`+secretKeyID+`) IS DISTINCT FROM $1::bytea`, []byte(keyID)).Scan(&n)
	return n, err
}
