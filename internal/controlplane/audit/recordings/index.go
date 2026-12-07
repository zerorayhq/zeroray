package recordings

import (
	"encoding/json"
	"regexp"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// requestIDRe is the request ID format of section 5.11.
var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// rowColumns are the columns indexRow.dest scans, in order.
const rowColumns = `id::text, session_id::text, user_ref, application_id::text, application_name, protocol, mode,
	request_id, state, started_at, ended_at, end_reason, chunk_count, size_bytes, chunk_list_sha256,
	audit_event_id::text, retention_days, retention_until, wrapped_key, delete_event_id IS NOT NULL,
	integrity_verified, integrity_checked_at`

// indexRow is one row of recordings.
type indexRow struct {
	ID              string
	SessionID       string
	UserRef         []byte
	ApplicationID   string
	ApplicationName *string
	Protocol        string
	Mode            string
	RequestID       *string
	State           string
	StartedAt       time.Time
	EndedAt         *time.Time
	EndReason       *string
	ChunkCount      int64
	SizeBytes       int64
	ChunkList       *string
	AuditEventID    *string
	RetentionDays   int
	RetentionUntil  *time.Time
	WrappedKey      []byte
	// Deleting is true once a deletion has been claimed (delete_event_id set).
	Deleting bool
	// Verified and CheckedAt are the result and time of the last integrity
	// check (storeCheck), nil until a check ran (FR-REC-03, #218).
	Verified  *bool
	CheckedAt *time.Time
}

func (r *indexRow) dest() []any {
	return []any{&r.ID, &r.SessionID, &r.UserRef, &r.ApplicationID, &r.ApplicationName, &r.Protocol, &r.Mode,
		&r.RequestID, &r.State, &r.StartedAt, &r.EndedAt, &r.EndReason, &r.ChunkCount, &r.SizeBytes, &r.ChunkList,
		&r.AuditEventID, &r.RetentionDays, &r.RetentionUntil, &r.WrappedKey, &r.Deleting,
		&r.Verified, &r.CheckedAt}
}

func (r *indexRow) user() adminapi.UserRef {
	var u adminapi.UserRef
	_ = json.Unmarshal(r.UserRef, &u)
	return u
}

// toAPI is the IF-1 representation. integrity.verified is the stored result
// of the last integrity check, null if none ran yet.
func (r *indexRow) toAPI() adminapi.Recording {
	out := adminapi.Recording{
		Id:         uuid.MustParse(r.ID),
		SessionId:  uuid.MustParse(r.SessionID),
		User:       r.user(),
		Mode:       adminapi.RecordingMode(r.Mode),
		State:      adminapi.RecordingState(r.State),
		StartedAt:  r.StartedAt.UTC(),
		EndedAt:    r.EndedAt,
		EndReason:  r.EndReason,
		ChunkCount: int(r.ChunkCount),
		SizeBytes:  int(r.SizeBytes),
	}
	if out.EndedAt != nil {
		t := out.EndedAt.UTC()
		out.EndedAt = &t
	}
	out.Application.Id = uuid.MustParse(r.ApplicationID)
	out.Application.Name = r.ApplicationName
	out.Application.Protocol = adminapi.RecordingApplicationProtocol(r.Protocol)
	if r.AuditEventID != nil {
		id := uuid.MustParse(*r.AuditEventID)
		out.Integrity.AuditEventId = &id
	}
	out.Integrity.Verified = r.Verified
	// While a recording is still being written, retention runs from now.
	if r.RetentionUntil != nil {
		out.RetentionUntil = r.RetentionUntil.UTC()
	} else {
		out.RetentionUntil = time.Now().UTC().AddDate(0, 0, r.RetentionDays)
	}
	return out
}
