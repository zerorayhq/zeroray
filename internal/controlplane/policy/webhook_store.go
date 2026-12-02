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
// endpoint for one user. A row whose ExpiresAt passed counts as no verdict.
type VerdictRecord struct {
	EndpointID string
	IDPID      string
	Subject    string
	State      string
	Reason     string
	ExpiresAt  time.Time
	UpdatedAt  time.Time
}

// WebhookDecision is one row of webhook_decisions.
type WebhookDecision struct {
	DecisionID string
	EndpointID string
	IDPID      string
	Subject    string
	ExpiresAt  time.Time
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
	// given endpoints, keyed by endpoint ID.
	Verdicts(ctx context.Context, idpID, subject string, endpointIDs []string, now time.Time) (map[string]VerdictRecord, error)
	// PutVerdict inserts or replaces a verdict.
	PutVerdict(ctx context.Context, v VerdictRecord) error
	// ClaimCall stores v (state pending) unless an unexpired row exists for
	// the endpoint and user, and reports whether it did: only the claimant
	// starts the call, so each user and endpoint has at most one call in
	// flight across all control plane replicas.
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

type verdictKey struct{ endpoint, idp, subject string }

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
func (m *MemoryStore) Verdicts(_ context.Context, idpID, subject string, endpointIDs []string, now time.Time) (map[string]VerdictRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]VerdictRecord{}
	for _, id := range endpointIDs {
		if v, ok := m.wh().verdicts[verdictKey{id, idpID, subject}]; ok && v.ExpiresAt.After(now) {
			out[id] = v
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
	m.wh().verdicts[verdictKey{v.EndpointID, v.IDPID, v.Subject}] = v
	return nil
}

// ClaimCall implements WebhookStore.
func (m *MemoryStore) ClaimCall(_ context.Context, v VerdictRecord, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.wh().endpoints[v.EndpointID]; !ok {
		return false, contracts.ErrNotFound
	}
	k := verdictKey{v.EndpointID, v.IDPID, v.Subject}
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
	k := verdictKey{v.EndpointID, v.IDPID, v.Subject}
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

// PostgreSQL implementation (migration db/migrations/ws3/0015_policy_webhooks.sql).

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
func (s *PGStore) Verdicts(ctx context.Context, idpID, subject string, endpointIDs []string, now time.Time) (map[string]VerdictRecord, error) {
	out := map[string]VerdictRecord{}
	if len(endpointIDs) == 0 || !resourceIDPattern.MatchString(idpID) {
		return out, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT endpoint_id::text, state, reason, expires_at, updated_at FROM webhook_verdicts
		WHERE idp_id = $1 AND subject = $2 AND endpoint_id::text = ANY($3) AND expires_at > $4`, idpID, subject, endpointIDs, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		v := VerdictRecord{IDPID: idpID, Subject: subject}
		if err := rows.Scan(&v.EndpointID, &v.State, &v.Reason, &v.ExpiresAt, &v.UpdatedAt); err != nil {
			return nil, err
		}
		out[v.EndpointID] = v
	}
	return out, rows.Err()
}

// PutVerdict implements WebhookStore.
func (s *PGStore) PutVerdict(ctx context.Context, v VerdictRecord) error {
	_, err := s.Pool.Exec(ctx, `INSERT INTO webhook_verdicts (endpoint_id, idp_id, subject, state, reason, expires_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (endpoint_id, idp_id, subject) DO UPDATE SET state = EXCLUDED.state, reason = EXCLUDED.reason,
			expires_at = EXCLUDED.expires_at, updated_at = EXCLUDED.updated_at`,
		v.EndpointID, v.IDPID, v.Subject, v.State, v.Reason, v.ExpiresAt, v.UpdatedAt)
	return foreignKeyNotFound(err)
}

// ClaimCall implements WebhookStore.
func (s *PGStore) ClaimCall(ctx context.Context, v VerdictRecord, now time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `INSERT INTO webhook_verdicts (endpoint_id, idp_id, subject, state, reason, expires_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (endpoint_id, idp_id, subject) DO UPDATE SET state = EXCLUDED.state, reason = EXCLUDED.reason,
			expires_at = EXCLUDED.expires_at, updated_at = EXCLUDED.updated_at
		WHERE webhook_verdicts.expires_at <= $8`,
		v.EndpointID, v.IDPID, v.Subject, v.State, v.Reason, v.ExpiresAt, v.UpdatedAt, now)
	if err != nil {
		return false, foreignKeyNotFound(err)
	}
	return tag.RowsAffected() == 1, nil
}

// FinishCall implements WebhookStore.
func (s *PGStore) FinishCall(ctx context.Context, v VerdictRecord, claimedAt time.Time) (bool, error) {
	tag, err := s.Pool.Exec(ctx, `UPDATE webhook_verdicts SET state = $4, reason = $5, expires_at = $6, updated_at = $7
		WHERE endpoint_id = $1 AND idp_id = $2 AND subject = $3 AND state = 'pending' AND updated_at = $8`,
		v.EndpointID, v.IDPID, v.Subject, v.State, v.Reason, v.ExpiresAt, v.UpdatedAt, claimedAt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// InsertWebhookDecision implements WebhookStore.
func (s *PGStore) InsertWebhookDecision(ctx context.Context, d WebhookDecision) error {
	_, err := s.Pool.Exec(ctx, `INSERT INTO webhook_decisions (decision_id, endpoint_id, idp_id, subject, expires_at)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (decision_id) DO NOTHING`, d.DecisionID, d.EndpointID, d.IDPID, d.Subject, d.ExpiresAt)
	return foreignKeyNotFound(err)
}

// GetWebhookDecision implements WebhookStore.
func (s *PGStore) GetWebhookDecision(ctx context.Context, decisionID string, now time.Time) (WebhookDecision, error) {
	if !resourceIDPattern.MatchString(decisionID) {
		return WebhookDecision{}, contracts.ErrNotFound
	}
	d := WebhookDecision{DecisionID: decisionID}
	err := s.Pool.QueryRow(ctx, `SELECT endpoint_id::text, idp_id::text, subject, expires_at FROM webhook_decisions
		WHERE decision_id = $1 AND expires_at > $2`, decisionID, now).Scan(&d.EndpointID, &d.IDPID, &d.Subject, &d.ExpiresAt)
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
