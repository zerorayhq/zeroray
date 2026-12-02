package identity

import (
	"encoding/json"
	"net/netip"
	"time"
	"unicode/utf8"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// IF-8 audit event as emitted by the control plane (api/schema/audit-event.json).
// prev_hash and hash are added by the audit store.
type auditEvent struct {
	ID        string         `json:"id"`
	Time      string         `json:"time"`
	Class     string         `json:"class"`
	Action    string         `json:"action"`
	Outcome   string         `json:"outcome"`
	Actor     auditActor     `json:"actor"`
	Source    *auditSource   `json:"source,omitempty"`
	Target    *auditTarget   `json:"target,omitempty"`
	SessionID string         `json:"session_id,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
	Component string         `json:"component"`
	Details   map[string]any `json:"details"`
}

type auditActor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	IdP  string `json:"idp,omitempty"`
}

type auditSource struct {
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

type auditTarget struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Audit classes, outcomes and actor types used by this package.
const (
	classAuth  = "auth"
	classAdmin = "admin"

	outcomeSuccess = "success"
	outcomeFailure = "failure"

	actorUser   = "user"
	actorAdmin  = "admin"
	actorSystem = "system"
	actorToken  = "api_token"
)

// redacted replaces secret values in audit details (IF-8).
const redacted = "[redacted]"

// requestSource is the client context of a request, for audit entries.
type requestSource struct {
	ClientIP  string
	UserAgent string
	RequestID string
}

func sourceFromContext(rc *edgev1.RequestContext) requestSource {
	if rc == nil {
		return requestSource{}
	}
	return requestSource{ClientIP: rc.GetClientIp(), UserAgent: rc.GetUserAgent(), RequestID: rc.GetRequestId()}
}

func (s *Service) newEvent(class, action, outcome string, actor auditActor, src requestSource) *auditEvent {
	ev := &auditEvent{
		ID:        newID(),
		Time:      s.now().UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z"),
		Class:     class,
		Action:    action,
		Outcome:   outcome,
		Actor:     actor,
		Component: "controlplane",
		Details:   map[string]any{},
	}
	ev.Actor.ID = truncate(ev.Actor.ID, 256)
	if ev.Actor.ID == "" {
		ev.Actor.ID = "unknown"
	}
	ev.Actor.Name = truncate(ev.Actor.Name, 256)
	if src.RequestID != "" && logging.ValidRequestID(src.RequestID) {
		ev.RequestID = src.RequestID
	}
	var source auditSource
	if ip, err := netip.ParseAddr(src.ClientIP); err == nil {
		source.IP = ip.Unmap().String()
	}
	source.UserAgent = truncate(src.UserAgent, 1024)
	if source != (auditSource{}) {
		ev.Source = &source
	}
	return ev
}

// truncate cuts s to at most n runes.
func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// marshalEvent encodes an event for the outbox.
func marshalEvent(ev *auditEvent) ([]byte, error) { return json.Marshal(ev) }

// sessionActor is the audit actor for a session user.
func sessionActor(sess *sessionRow) auditActor {
	t := actorUser
	if sess.Kind == sessionKindAdmin {
		t = actorAdmin
	}
	name := sess.Email
	if name == "" {
		name = sess.Username
	}
	return auditActor{Type: t, ID: sess.UserID, Name: name, IdP: sess.IdpID}
}
