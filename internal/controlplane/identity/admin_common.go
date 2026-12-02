package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// apiProblem builds an RFC 9457 problem body (ADR-0005 decision 10).
func apiProblem(ctx context.Context, status int, name, title, code, detail string) adminapi.Problem {
	p := adminapi.Problem{
		Type:   "urn:zeroray:problem:" + name,
		Title:  title,
		Status: status,
	}
	if code != "" {
		p.Code = &code
	}
	if detail != "" {
		p.Detail = &detail
	}
	if id := logging.RequestID(ctx); id != "" {
		p.RequestId = &id
	}
	return p
}

func problemNotFound(ctx context.Context) adminapi.Problem {
	return apiProblem(ctx, http.StatusNotFound, "not-found", "Not found", "not_found", "The resource does not exist.")
}

func problemBadRequest(ctx context.Context, detail string) adminapi.Problem {
	return apiProblem(ctx, http.StatusBadRequest, "bad-request", "Invalid request", "invalid_argument", detail)
}

func problemConflict(ctx context.Context, detail string) adminapi.Problem {
	return apiProblem(ctx, http.StatusConflict, "conflict", "Conflict", "conflict", detail)
}

func problemUnauthorized(ctx context.Context) adminapi.Problem {
	return apiProblem(ctx, http.StatusUnauthorized, "unauthenticated", "Authentication required", "unauthenticated",
		"Authentication is required.")
}

func problemPreconditionFailed(ctx context.Context) adminapi.Problem {
	return apiProblem(ctx, http.StatusPreconditionFailed, "precondition-failed", "Precondition failed", "etag_mismatch",
		"The resource changed since it was read.")
}

func problemPreconditionRequired(ctx context.Context) adminapi.Problem {
	return apiProblem(ctx, http.StatusPreconditionRequired, "precondition-required", "Precondition required",
		"if_match_required", "If-Match is required.")
}

// validationError collects field errors for a 422 response.
type validationError struct {
	fields []struct {
		Detail  string `json:"detail"`
		Pointer string `json:"pointer"`
	}
}

func (v *validationError) add(pointer, detail string) {
	v.fields = append(v.fields, struct {
		Detail  string `json:"detail"`
		Pointer string `json:"pointer"`
	}{detail, pointer})
}

func (v *validationError) empty() bool { return len(v.fields) == 0 }

func (v *validationError) problem(ctx context.Context) adminapi.Problem {
	p := apiProblem(ctx, http.StatusUnprocessableEntity, "validation-failed", "Validation failed", "validation_failed",
		"The request body is not valid.")
	p.Errors = &v.fields
	return p
}

// pageCursor is the opaque list cursor: the sort key of the last item.
type pageCursor struct {
	T  time.Time `json:"t"`
	ID string    `json:"id"`
}

func encodeCursor(t time.Time, id string) *string {
	b, _ := json.Marshal(pageCursor{T: t, ID: id})
	s := base64.RawURLEncoding.EncodeToString(b)
	return &s
}

func decodeCursor(s *string) (*pageCursor, bool) {
	if s == nil || *s == "" {
		return nil, true
	}
	b, err := base64.RawURLEncoding.DecodeString(*s)
	if err != nil {
		return nil, false
	}
	var c pageCursor
	if json.Unmarshal(b, &c) != nil || !validResourceID(c.ID) {
		return nil, false
	}
	return &c, true
}

func pageLimit(l *int) int {
	if l == nil || *l <= 0 {
		return 50
	}
	return min(*l, 200)
}

// toAuditMap converts an API representation to IF-8 details values (no
// floats, secrets already replaced by *_set flags).
func toAuditMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return map[string]any{}
	}
	return m
}

// notifyConfig announces a configuration change to WS1 (best effort; the
// change is committed already).
func (s *Service) notifyConfig(ctx context.Context, reason string) {
	if s.notifier == nil {
		return
	}
	if err := s.notifier.ConfigChanged(context.WithoutCancel(ctx), reason); err != nil {
		s.log.Error("identity: announce configuration change", slog.String("reason", reason), slog.Any("error", err))
	}
}

func ptr[T any](v T) *T { return &v }
