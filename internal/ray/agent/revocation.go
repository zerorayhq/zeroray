package agent

import (
	"errors"
	"sync"
	"time"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// RevocationList is the ray's revocation list (IF-3 Revoke, IF-5
// section 3 step 9, ADR-0010): revoked grants by jti and revoked session,
// user and application scopes, each kept until its keep_until.
type RevocationList struct {
	mu     sync.RWMutex
	jtis   map[string]time.Time // jti -> keep_until
	scopes map[string]scope     // "kind/id" -> scope
}

type scope struct {
	revokedAt time.Time
	keepUntil time.Time
}

// NewRevocationList returns an empty list. The list is shared by all tunnels
// of the ray; whether a tunnel has delivered its initial Revoke (IF-3
// README, "Initial revocation list") is tracked per tunnel by the caller.
func NewRevocationList() *RevocationList {
	return &RevocationList{jtis: map[string]time.Time{}, scopes: map[string]scope{}}
}

// Apply adds the entries of one Revoke message and drops expired entries. Malformed scope entries are a protocol error; the
// valid entries are still applied, so a bad entry never weakens the list.
func (l *RevocationList) Apply(r *tunnelv1.Revoke, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var bad error
	for _, g := range r.GetGrants() {
		if g.GetJti() == "" || g.GetKeepUntil() == nil {
			bad = errors.New("agent: revoked grant without jti or keep_until")
			continue
		}
		if ku := g.GetKeepUntil().AsTime(); ku.After(l.jtis[g.GetJti()]) {
			l.jtis[g.GetJti()] = ku
		}
	}
	for _, s := range r.GetScopes() {
		key := scopeKey(s)
		if key == "" || s.GetRevokedAt() == nil || s.GetKeepUntil() == nil {
			bad = errors.New("agent: revoked scope without target, revoked_at or keep_until")
			continue
		}
		cur, ok := l.scopes[key]
		next := scope{revokedAt: s.GetRevokedAt().AsTime(), keepUntil: s.GetKeepUntil().AsTime()}
		if ok {
			// Keep the widest coverage: the latest revoked_at covers more
			// grants, the latest keep_until keeps it longer.
			if cur.revokedAt.After(next.revokedAt) {
				next.revokedAt = cur.revokedAt
			}
			if cur.keepUntil.After(next.keepUntil) {
				next.keepUntil = cur.keepUntil
			}
		}
		l.scopes[key] = next
	}
	l.pruneLocked(now)
	return bad
}

// Covers reports whether an entry revokes the grant (IF-5 step 9). A session
// scope revokes regardless of iat; user and application scopes revoke grants
// with iat at or before revoked_at.
func (l *RevocationList) Covers(c *GrantClaims) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if _, ok := l.jtis[c.JTI]; ok {
		return true
	}
	if _, ok := l.scopes["session/"+c.SessionID]; ok {
		return true
	}
	for _, k := range []string{"user/" + c.UserID, "application/" + c.AppID} {
		if s, ok := l.scopes[k]; ok && !c.IssuedAt.After(s.revokedAt) {
			return true
		}
	}
	return false
}

// Len returns the number of entries, for metrics and tests.
func (l *RevocationList) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.jtis) + len(l.scopes)
}

func (l *RevocationList) pruneLocked(now time.Time) {
	for k, ku := range l.jtis {
		if now.After(ku) {
			delete(l.jtis, k)
		}
	}
	for k, s := range l.scopes {
		if now.After(s.keepUntil) {
			delete(l.scopes, k)
		}
	}
}

func scopeKey(s *tunnelv1.RevokedScope) string {
	switch t := s.GetTarget().(type) {
	case *tunnelv1.RevokedScope_SessionId:
		if t.SessionId != "" {
			return "session/" + t.SessionId
		}
	case *tunnelv1.RevokedScope_UserId:
		if t.UserId != "" {
			return "user/" + t.UserId
		}
	case *tunnelv1.RevokedScope_ApplicationId:
		if t.ApplicationId != "" {
			return "application/" + t.ApplicationId
		}
	}
	return ""
}
