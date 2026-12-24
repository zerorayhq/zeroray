package pki

import (
	"context"
	"encoding/json"
	"net/netip"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// auditEvent is a system class event of IF-8 (api/schema/audit-event.json)
// emitted by the PKI.
type auditEvent struct {
	action    string // ray_enroll, dataplane_join, lockout, certificate_issue, certificate_renew, certificate_failure, key_rotate
	outcome   string // success or failure
	actor     auditRef
	target    *auditRef
	clientIP  string
	requestID string
	details   map[string]any
}

type auditRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

func systemActor() auditRef { return auditRef{Type: "system", ID: "pki"} }

// auditSystem appends one event. Audit failures are logged and do not undo
// the operation: the outcome already happened, and WS9's sink is durable
// and retried by its own callers.
func (s *Service) auditSystem(ctx context.Context, e auditEvent) {
	id, err := newID()
	if err != nil {
		s.log.ErrorContext(ctx, "audit event ID", "error", err)
		return
	}
	ev := map[string]any{
		"id":        id.String(),
		"time":      s.now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"class":     "system",
		"action":    e.action,
		"outcome":   e.outcome,
		"actor":     e.actor,
		"component": "controlplane",
		"details":   e.details,
	}
	if ev["details"] == nil {
		ev["details"] = map[string]any{}
	}
	if e.target != nil {
		ev["target"] = e.target
	}
	if ip, err := netip.ParseAddr(e.clientIP); err == nil {
		ev["source"] = map[string]any{"ip": ip.Unmap().String()}
	}
	reqID := e.requestID
	if reqID == "" {
		reqID = logging.RequestID(ctx)
	}
	if logging.ValidRequestID(reqID) {
		ev["request_id"] = reqID
	}
	b, err := json.Marshal(ev)
	if err != nil {
		s.log.ErrorContext(ctx, "encode audit event", "error", err)
		return
	}
	if err := s.audit.Append(ctx, []*commonv1.AuditRecord{{EventId: id.String(), EventJson: b}}); err != nil {
		s.log.ErrorContext(ctx, "append audit event", "action", e.action, "outcome", e.outcome, "error", err)
	}
}
