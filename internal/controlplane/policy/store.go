package policy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zerorayhq/zeroray/internal/contracts"
)

// Policy kinds (Admin API PolicyKind).
const (
	KindPolicy    = "policy"
	KindSubPolicy = "sub_policy"
)

// PolicyRecord is one row of policies joined with its current version
// (section 7.1, tables policies and policy_versions).
type PolicyRecord struct {
	ID          string
	Name        string
	Description string
	Kind        string
	Enabled     bool
	Version     int // current document version
	Revision    int // bumped on every change; the ETag
	Document    json.RawMessage
	CreatedAt   time.Time
	UpdatedAt   time.Time
	UpdatedBy   string
	// ManagedBy is the ownership marker (ADR-0085 decision 8); nil when
	// no tool manages the policy. It is kept on the policy, not on its
	// immutable versions, so a change of the marker alone creates no new
	// version.
	ManagedBy *ManagedBy
}

// ManagedBy is the ownership marker of a policy (columns managed_by_tool
// and managed_by_id). It is data only; nothing restricts writes to a
// marked policy.
type ManagedBy struct {
	Tool string
	// ID is the tool's opaque reference; nil when the marker has none.
	ID *string
}

// PolicyFilter narrows ListPolicies. Kind and Query are ignored when
// empty; ManagedByTool and ManagedByID match exactly and are ignored when
// nil. All set members combine with AND.
type PolicyFilter struct {
	Kind, Query                string
	ManagedByTool, ManagedByID *string
}

// match reports whether p passes the filter.
func (f PolicyFilter) match(p PolicyRecord) bool {
	if f.Kind != "" && p.Kind != f.Kind {
		return false
	}
	if f.Query != "" && !strings.Contains(strings.ToLower(p.Name), strings.ToLower(f.Query)) {
		return false
	}
	if f.ManagedByTool != nil && (p.ManagedBy == nil || p.ManagedBy.Tool != *f.ManagedByTool) {
		return false
	}
	if f.ManagedByID != nil && (p.ManagedBy == nil || p.ManagedBy.ID == nil || *p.ManagedBy.ID != *f.ManagedByID) {
		return false
	}
	return true
}

// PolicyVersionRecord is one immutable row of policy_versions.
type PolicyVersionRecord struct {
	PolicyID  string
	Version   int
	Document  json.RawMessage
	CreatedAt time.Time
	CreatedBy string
}

// GrantRecord is one row of access_grants.
type GrantRecord struct {
	JTI           string
	SessionID     string
	UserID        string
	ApplicationID string
	RayGroupID    string
	Ctx           string
	// IssuedAt is the grant's iat on insert; PGStore records the database
	// clock instead (ADR-0050 decision 5), so a read returns that time.
	IssuedAt  time.Time
	ExpiresAt time.Time
	// DecidedAt is the database clock (Store.Clock) read before the
	// decision read the application. PGStore records it as issued_at, so a
	// grant whose issue time is after an application's pin reset was
	// decided on the application as it was after that reset (ADR-0050
	// decision 5, #164). Zero records now() of the inserting transaction.
	DecidedAt time.Time
	// IDPID and Subject identify the session user at the identity provider,
	// for pushed webhook denies by user (IF-9). Empty for grants issued
	// before migration 0015.
	IDPID   string
	Subject string
}

// Revocation target kinds (IF-2 Revocation.target).
const (
	TargetSession     = "session"
	TargetUser        = "user"
	TargetApplication = "application"
	TargetGrant       = "grant"
	TargetRay         = "ray"
)

// RevocationRecord is one row of revocations.
type RevocationRecord struct {
	Sequence uint64
	Kind     string // Target*
	// Target is the session record ID, user ID, application ID, jti or
	// ray ID.
	Target string
	// SessionTokenSHA256 is set for session revocations.
	SessionTokenSHA256 []byte
	Reason             int32 // edgev1.RevocationReason
	RevokedAt          time.Time
	KeepUntil          *time.Time // nil: no end (rays)
}

// Errors of the store.
var (
	ErrRevisionMismatch = errors.New("policy store: revision mismatch")
	ErrNameTaken        = errors.New("policy store: name taken")
)

// Store is the persistence of WS3 (tables policies, policy_versions,
// access_grants, revocations). The
// PostgreSQL implementation is PGStore; MemoryStore serves tests.
type Store interface {
	GetPolicy(ctx context.Context, id string) (PolicyRecord, error)
	// ListPolicies returns up to limit policies with ID greater than after,
	// in ID order, filtered by f (kind, a case-insensitive name substring
	// and the exact ownership marker members).
	ListPolicies(ctx context.Context, f PolicyFilter, after string, limit int) ([]PolicyRecord, error)
	CreatePolicy(ctx context.Context, p PolicyRecord) error
	// UpdatePolicy replaces the row when its revision is p.Revision-1. When
	// newVersion is true it also appends version p.Version. The scope
	// revocations revs commit in the same transaction; a store that can
	// read the commit time sets their RevokedAt and KeepUntil from it.
	UpdatePolicy(ctx context.Context, p PolicyRecord, newVersion bool, revs []RevocationRecord) error
	DeletePolicy(ctx context.Context, id string, revision int) error
	// ListPolicyVersions returns versions below before (0: newest), newest
	// first.
	ListPolicyVersions(ctx context.Context, id string, before, limit int) ([]PolicyVersionRecord, error)
	GetPolicyVersion(ctx context.Context, id string, version int) (PolicyVersionRecord, error)
	// PoliciesReferencing returns the IDs of policies whose current
	// document references id directly.
	PoliciesReferencing(ctx context.Context, id string) ([]string, error)

	InsertGrant(ctx context.Context, g GrantRecord) error
	// Clock returns the store's clock: the database clock (now()) for
	// PostgreSQL, the time of day for the memory store.
	Clock(ctx context.Context) (time.Time, error)
	GetGrant(ctx context.Context, jti string) (GrantRecord, error)

	// InsertRevocation stores r and returns its sequence number.
	InsertRevocation(ctx context.Context, r RevocationRecord) (uint64, error)
	// ActiveRevocations returns revocations whose keep_until is after now
	// or unset, in sequence order.
	ActiveRevocations(ctx context.Context, now time.Time) ([]RevocationRecord, error)

	// Prune deletes grants and revocations whose retention ended before
	// now.
	Prune(ctx context.Context, now time.Time) error

	WebhookStore
}

// MemoryStore is an in-memory Store for tests and fakes.
type MemoryStore struct {
	mu       sync.Mutex
	policies map[string]PolicyRecord
	versions map[string][]PolicyVersionRecord
	grants   map[string]GrantRecord
	revs     []RevocationRecord
	seq      uint64
	webhooks *memWebhooks
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		policies: map[string]PolicyRecord{}, versions: map[string][]PolicyVersionRecord{},
		grants: map[string]GrantRecord{},
	}
}

func clone(b []byte) []byte { return slices.Clone(b) }

// GetPolicy implements Store.
func (m *MemoryStore) GetPolicy(_ context.Context, id string) (PolicyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.policies[id]
	if !ok {
		return PolicyRecord{}, contracts.ErrNotFound
	}
	return p, nil
}

// ListPolicies implements Store.
func (m *MemoryStore) ListPolicies(_ context.Context, f PolicyFilter, after string, limit int) ([]PolicyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []PolicyRecord
	for _, p := range m.policies {
		if p.ID <= after || !f.match(p) {
			continue
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b PolicyRecord) int { return strings.Compare(a.ID, b.ID) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) nameTaken(name, except string) bool {
	for _, p := range m.policies {
		if p.ID != except && strings.EqualFold(p.Name, name) {
			return true
		}
	}
	return false
}

// CreatePolicy implements Store.
func (m *MemoryStore) CreatePolicy(_ context.Context, p PolicyRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nameTaken(p.Name, "") {
		return ErrNameTaken
	}
	p.Document = clone(p.Document)
	m.policies[p.ID] = p
	m.versions[p.ID] = []PolicyVersionRecord{{PolicyID: p.ID, Version: p.Version, Document: p.Document, CreatedAt: p.UpdatedAt, CreatedBy: p.UpdatedBy}}
	return nil
}

// UpdatePolicy implements Store.
func (m *MemoryStore) UpdatePolicy(_ context.Context, p PolicyRecord, newVersion bool, revs []RevocationRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.policies[p.ID]
	if !ok {
		return contracts.ErrNotFound
	}
	if cur.Revision != p.Revision-1 {
		return ErrRevisionMismatch
	}
	if m.nameTaken(p.Name, p.ID) {
		return ErrNameTaken
	}
	p.Document = clone(p.Document)
	m.policies[p.ID] = p
	if newVersion {
		m.versions[p.ID] = append(m.versions[p.ID], PolicyVersionRecord{PolicyID: p.ID, Version: p.Version, Document: p.Document, CreatedAt: p.UpdatedAt, CreatedBy: p.UpdatedBy})
	}
	for _, r := range revs {
		m.seq++
		r.Sequence = m.seq
		m.revs = append(m.revs, r)
	}
	return nil
}

// DeletePolicy implements Store.
func (m *MemoryStore) DeletePolicy(_ context.Context, id string, revision int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.policies[id]
	if !ok {
		return contracts.ErrNotFound
	}
	if cur.Revision != revision {
		return ErrRevisionMismatch
	}
	delete(m.policies, id)
	delete(m.versions, id)
	return nil
}

// ListPolicyVersions implements Store.
func (m *MemoryStore) ListPolicyVersions(_ context.Context, id string, before, limit int) ([]PolicyVersionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.policies[id]; !ok {
		return nil, contracts.ErrNotFound
	}
	var out []PolicyVersionRecord
	vs := m.versions[id]
	for i := len(vs) - 1; i >= 0 && len(out) < limit; i-- {
		if before == 0 || vs[i].Version < before {
			out = append(out, vs[i])
		}
	}
	return out, nil
}

// GetPolicyVersion implements Store.
func (m *MemoryStore) GetPolicyVersion(_ context.Context, id string, version int) (PolicyVersionRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range m.versions[id] {
		if v.Version == version {
			return v, nil
		}
	}
	return PolicyVersionRecord{}, contracts.ErrNotFound
}

// PoliciesReferencing implements Store.
func (m *MemoryStore) PoliciesReferencing(_ context.Context, id string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, p := range m.policies {
		if slices.Contains(documentRefs(p.Document), id) {
			out = append(out, p.ID)
		}
	}
	slices.Sort(out)
	return out, nil
}

// Clock implements Store.
func (m *MemoryStore) Clock(context.Context) (time.Time, error) { return time.Now(), nil }

// InsertGrant implements Store.
func (m *MemoryStore) InsertGrant(_ context.Context, g GrantRecord) error {
	if !g.DecidedAt.IsZero() {
		g.IssuedAt = g.DecidedAt // as PGStore records issued_at
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.grants[g.JTI] = g
	return nil
}

// GetGrant implements Store.
func (m *MemoryStore) GetGrant(_ context.Context, jti string) (GrantRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[jti]
	if !ok {
		return GrantRecord{}, contracts.ErrNotFound
	}
	return g, nil
}

// InsertRevocation implements Store.
func (m *MemoryStore) InsertRevocation(_ context.Context, r RevocationRecord) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	r.Sequence = m.seq
	m.revs = append(m.revs, r)
	return r.Sequence, nil
}

// ActiveRevocations implements Store.
func (m *MemoryStore) ActiveRevocations(_ context.Context, now time.Time) ([]RevocationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []RevocationRecord
	for _, r := range m.revs {
		if r.KeepUntil == nil || r.KeepUntil.After(now) {
			out = append(out, r)
		}
	}
	return out, nil
}

// Prune implements Store.
func (m *MemoryStore) Prune(_ context.Context, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for j, g := range m.grants {
		if g.ExpiresAt.Add(30 * time.Second).Before(now) {
			delete(m.grants, j)
		}
	}
	m.revs = slices.DeleteFunc(m.revs, func(r RevocationRecord) bool { return r.KeepUntil != nil && !r.KeepUntil.After(now) })
	return nil
}

// documentRefs returns the sub-policy IDs a stored document references, or
// nil when it does not parse.
func documentRefs(doc json.RawMessage) []string {
	d, err := parseDocument(doc)
	if err != nil {
		return nil
	}
	return d.Refs()
}
