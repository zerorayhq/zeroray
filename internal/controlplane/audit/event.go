package audit

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
)

// Event classes of IF-8 (specification section 5.10).
const (
	ClassAccess = "access"
	ClassAuth   = "auth"
	ClassAdmin  = "admin"
	ClassSystem = "system"
)

// Outcomes of IF-8.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
)

// Emitting components of IF-8.
const (
	ComponentControlPlane = "controlplane"
	ComponentDataPlane    = "dataplane"
	ComponentRay          = "ray"
)

// Event is an IF-8 audit event as an emitter builds it, without prev_hash
// and hash, which only the audit store adds. Its JSON members are exactly
// the properties of api/schema/audit-event.json; a test fails when either
// side gains a member the other lacks, so an unknown field cannot reach the
// store unnoticed.
//
// Which members and details an action requires is fixed by the schema;
// Record checks them.
type Event struct {
	// ID is a UUIDv7; NewEventID returns one. It is the idempotency key,
	// so a retry must reuse it.
	ID string `json:"id"`
	// Time is when the event happened; it is written in UTC with
	// millisecond precision.
	Time      time.Time      `json:"time"`
	Class     string         `json:"class"`
	Action    string         `json:"action"`
	Outcome   string         `json:"outcome"`
	Actor     Actor          `json:"actor"`
	Source    *Source        `json:"source,omitempty"`
	Target    *Target        `json:"target,omitempty"`
	SessionID string         `json:"session_id,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
	Component string         `json:"component"`
	Details   map[string]any `json:"details"`
}

// Actor is who performed the action.
type Actor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	IdP  string `json:"idp,omitempty"`
}

// Source is the client the action came from.
type Source struct {
	IP        string `json:"ip,omitempty"`
	Country   string `json:"country,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// Target is the object the action was about.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// timeLayout is RFC 3339 in UTC with exactly three fractional digits, as
// IF-8 requires.
const timeLayout = "2006-01-02T15:04:05.000Z"

// MarshalJSON writes the event as IF-8 JSON: time in the IF-8 layout and an
// empty details object when Details is nil.
func (e Event) MarshalJSON() ([]byte, error) {
	type plain Event
	details := e.Details
	if details == nil {
		details = map[string]any{}
	}
	return json.Marshal(struct {
		plain
		Time    string         `json:"time"`
		Details map[string]any `json:"details"`
	}{plain(e), e.Time.UTC().Format(timeLayout), details})
}

// Record encodes the event for AuditSink.Append and the telemetry streams
// (IF-2 ReportEvents) and validates it against IF-8, so an emitter learns
// about a malformed event in its own tests. The error is a
// *ValidationError for a non-conforming event.
func (e Event) Record() (*commonv1.AuditRecord, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if _, err := parseEmitted(data); err != nil {
		return nil, err
	}
	return &commonv1.AuditRecord{EventId: e.ID, EventJson: data}, nil
}

// NewEventID returns a new UUIDv7 (RFC 9562) in canonical lowercase form.
func NewEventID() string {
	var b [16]byte
	_, _ = rand.Read(b[6:])              // crypto/rand.Read never returns an error.
	ms := uint64(time.Now().UnixMilli()) // #nosec G115 -- times before 1970 do not occur.
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(b[0:6], ts[2:8])
	b[6] = 0x70 | (b[6] & 0x0f) // version 7
	b[8] = 0x80 | (b[8] & 0x3f) // RFC 9562 variant
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
