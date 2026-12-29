package policy

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy"
)

// newID returns a UUIDv7 (ADR-0005).
func newID() string { return uuid.Must(uuid.NewV7()).String() }

// auditEvent is an IF-8 event (api/schema/audit-event.json) without the
// chain members, which the audit store adds.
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
	IDP  string `json:"idp,omitempty"`
}

type auditSource struct {
	IP        string `json:"ip,omitempty"`
	Country   string `json:"country,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

type auditTarget struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// decisionRecord collects what an access.allow or access.deny event needs.
type decisionRecord struct {
	at            time.Time
	decisionID    string
	session       *edgev1.Session
	reqCtx        *edgev1.RequestContext
	clientIP      string // canonical, empty when unknown
	country       string // GeoIP country of clientIP, empty when unknown
	applicationID string
	appHostname   string
	policyID      string
	policyVersion int
	result        policy.Result
	reason        string // deny reason; empty on allow
	grantJTI      string
	renewal       bool
	// temporaryGrantID is set when the allow depends on a temporary grant
	// (ADR-0069 decision 6).
	temporaryGrantID string
	// pendingGrant is an issued grant whose record is written with the
	// audit event (ADR-0089 decision 5).
	pendingGrant *GrantRecord
	// phases times the phases of the decision (ADR-0090 decision 3).
	phases phaseTimes
}

// record builds the IF-8 event of one decision (FR-AUD-01) with the
// decision trace (section 7.4 item 6).
func (d decisionRecord) record() (*commonv1.AuditRecord, error) {
	ev := auditEvent{
		ID:        newID(),
		Time:      d.at.UTC().Format("2006-01-02T15:04:05.000Z"),
		Class:     "access",
		Component: "controlplane",
		Target:    &auditTarget{Type: "application", ID: d.applicationID, Name: d.appHostname},
		Details:   map[string]any{"decision_id": d.decisionID},
	}
	if u := d.session.GetUser(); u != nil {
		name := u.GetEmail()
		if name == "" {
			name = u.GetDisplayName()
		}
		ev.Actor = auditActor{Type: "user", ID: u.GetUserId(), Name: truncate(name, 256), IDP: u.GetIdpId()}
		ev.SessionID = d.session.GetSessionId()
	}
	if c := d.reqCtx; c != nil {
		src := &auditSource{IP: d.clientIP, UserAgent: truncate(c.GetUserAgent(), 1024)}
		if *src != (auditSource{}) {
			ev.Source = src
		}
		if requestIDPattern.MatchString(c.GetRequestId()) {
			ev.RequestID = c.GetRequestId()
		}
	}
	if d.policyID != "" {
		ev.Details["policy_id"] = d.policyID
		if d.policyVersion > 0 {
			ev.Details["policy_version"] = d.policyVersion
		}
	}
	if d.renewal {
		ev.Details["renewal"] = true
	}
	if d.result.Evaluated || len(d.result.Trace) > 0 {
		ev.Details["trace"] = d.result.Trace
	}
	if d.result.DecidingPath != "" {
		ev.Details["deciding_node"] = d.result.DecidingPath
	}
	if d.reason == "" {
		ev.Action, ev.Outcome = "allow", "success"
		ev.Details["grant_jti"] = d.grantJTI
		if d.temporaryGrantID != "" {
			ev.Details["temporary_grant_id"] = d.temporaryGrantID
		}
	} else {
		ev.Action, ev.Outcome = "deny", "failure"
		ev.Details["reason"] = d.reason
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return &commonv1.AuditRecord{EventId: ev.ID, EventJson: b}, nil
}

// base returns the actor, source, session and request ID of the decision's
// user and request for an event of class access.
func (d decisionRecord) base(action string) auditEvent {
	ev := auditEvent{
		ID: newID(), Time: d.at.UTC().Format("2006-01-02T15:04:05.000Z"), Class: "access", Action: action, Outcome: "success",
		Component: "controlplane",
		Target:    &auditTarget{Type: "application", ID: d.applicationID, Name: d.appHostname},
		Details:   map[string]any{},
	}
	if u := d.session.GetUser(); u != nil {
		name := u.GetEmail()
		if name == "" {
			name = u.GetDisplayName()
		}
		ev.Actor = auditActor{Type: "user", ID: u.GetUserId(), Name: truncate(name, 256), IDP: u.GetIdpId()}
		ev.SessionID = d.session.GetSessionId()
	}
	if c := d.reqCtx; c != nil {
		src := &auditSource{IP: d.clientIP, Country: d.country, UserAgent: truncate(c.GetUserAgent(), 1024)}
		if *src != (auditSource{}) {
			ev.Source = src
		}
		if requestIDPattern.MatchString(c.GetRequestId()) {
			ev.RequestID = c.GetRequestId()
		}
	}
	return ev
}

// grantUse builds the IF-8 access.grant_use event of a dependent allow
// (ADR-0069 decision 9); the store writes it once per session and grant.
func (d decisionRecord) grantUse(temporaryGrantID, requestID, jti string) (*grantUse, error) {
	ev := d.base("grant_use")
	ev.Details = map[string]any{
		"access_request_id": requestID, "temporary_grant_id": temporaryGrantID,
		"decision_id": d.decisionID, "grant_jti": jti,
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return &grantUse{sessionID: d.session.GetSessionId(), eventID: ev.ID, event: b}, nil
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
