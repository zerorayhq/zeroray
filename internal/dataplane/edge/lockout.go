package edge

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// auditTimeLayout is the RFC 3339 form with milliseconds that the IF-8
// audit event schema requires.
const auditTimeLayout = "2006-01-02T15:04:05.000Z"

// auditLockout records that a rate limit refused a client (section 8.3:
// "lockout events are audited", FR-AUD-01). The limiter reports at most one
// refusal per key and lockoutAuditWindow, so a client hammering a locked
// bucket, or pacing itself just above the limit, produces one event per
// window and not one per request.
//
// For the per-IP limiter, scope is "client_ip", s is nil and the details
// carry the request path. For the per-session decision limiter, scope is
// "session", s is the session of the cached grant and the details carry the
// operation instead of a path.
//
// Class auth admits only user, admin, system and external actors (IF-8):
// without a known user the data plane is the "system" actor, identified
// by its replica name.
func (e *Edge) auditLockout(_ context.Context, rc *edgev1.RequestContext, scope string, where map[string]any, s *edgev1.Session) {
	id := uuid.Must(uuid.NewV7()).String()
	actor := map[string]any{"type": "system", "id": e.replicaName()}
	details := map[string]any{
		"scope":            scope,
		"limit_per_second": rateLimitPerSecond,
		"burst":            rateLimitBurst,
		"window_seconds":   int(lockoutAuditWindow / time.Second),
	}
	for k, v := range where {
		details[k] = v
	}
	ev := map[string]any{
		"id":        id,
		"time":      e.clock().UTC().Format(auditTimeLayout),
		"class":     "auth",
		"action":    "lockout",
		"outcome":   "failure",
		"component": "dataplane",
		"actor":     actor,
		"details":   details,
	}
	if uid := s.GetUser().GetUserId(); uid != "" {
		ev["actor"] = map[string]any{"type": "user", "id": uid}
		if isResourceID(s.GetSessionId()) {
			ev["session_id"] = s.GetSessionId()
		}
	}
	if rid := rc.GetRequestId(); rid != "" {
		ev["request_id"] = rid
	}
	src := map[string]any{}
	if ip := rc.GetClientIp(); ip != "" {
		src["ip"] = ip
	}
	if ua := rc.GetUserAgent(); ua != "" {
		if len(ua) > 1024 {
			ua = ua[:1024]
		}
		src["user_agent"] = ua
	}
	if len(src) > 0 {
		ev["source"] = src
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	e.logger.Warn("rate limit lockout", "scope", scope, "details", where, "client_ip", rc.GetClientIp())
	e.events.Emit(&commonv1.AuditRecord{EventId: id, EventJson: raw})
}

// sessionLockout is the PEP hook for the per-session decision limiter.
func (e *Edge) sessionLockout(ctx context.Context, rc *edgev1.RequestContext, s *edgev1.Session) {
	e.auditLockout(ctx, rc, "session", map[string]any{"operation": "authorize"}, s)
}

// ipLockout audits a lockout of the per-IP limiter on an HTTP request.
func (e *Edge) ipLockout(r *http.Request) {
	e.auditLockout(r.Context(), requestContext(r), "client_ip", map[string]any{"path": r.URL.Path}, nil)
}

func (e *Edge) replicaName() string {
	if e.replica != "" {
		return e.replica
	}
	return "dataplane"
}

// isResourceID reports whether id is a canonical lowercase UUIDv7, the form
// the audit schema requires for session_id.
func isResourceID(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u.Version() == 7 && u.String() == id
}
