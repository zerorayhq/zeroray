package problem

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/platform/logging"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestMappings(t *testing.T) {
	want := map[Kind]struct {
		http int
		grpc codes.Code
	}{
		KindInvalidArgument:    {400, codes.InvalidArgument},
		KindUnauthenticated:    {401, codes.Unauthenticated},
		KindPermissionDenied:   {403, codes.PermissionDenied},
		KindNotFound:           {404, codes.NotFound},
		KindConflict:           {409, codes.AlreadyExists},
		KindPreconditionFailed: {412, codes.FailedPrecondition},
		KindTooManyRequests:    {429, codes.ResourceExhausted},
		KindUnavailable:        {503, codes.Unavailable},
		KindDeadlineExceeded:   {504, codes.DeadlineExceeded},
		KindNotImplemented:     {501, codes.Unimplemented},
		KindInternal:           {500, codes.Internal},
	}
	if len(Kinds()) != len(want) {
		t.Fatalf("Kinds() has %d entries, test covers %d", len(Kinds()), len(want))
	}
	for k, w := range want {
		if k.HTTPStatus() != w.http || k.GRPCCode() != w.grpc || k.Title() == "" {
			t.Errorf("%s: got %d %s", k, k.HTTPStatus(), k.GRPCCode())
		}
		// Round trip through gRPC keeps the kind.
		back := FromGRPC(GRPCStatus(New(k, "d")))
		if back.Kind != k || back.Detail != "d" {
			t.Errorf("%s: gRPC round trip gave %s %q", k, back.Kind, back.Detail)
		}
	}
	if Kind("bogus").HTTPStatus() != 500 {
		t.Error("unknown kind must map to 500")
	}
}

func TestWriteProblemDetails(t *testing.T) {
	cause := errors.New("pq: password authentication failed for user secretuser")
	err := fmt.Errorf("handler: %w", &Error{
		Kind:   KindInvalidArgument,
		Detail: "slug is invalid",
		Fields: []FieldError{{Pointer: "/slug", Detail: "must be lowercase"}},
		Err:    cause,
	})
	if !errors.Is(err, cause) || KindOf(err) != KindInvalidArgument {
		t.Fatal("error chain broken")
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/applications", nil)
	req = req.WithContext(logging.WithRequestID(context.Background(), "rid-1"))
	rec := httptest.NewRecorder()
	Write(rec, req, err)

	if rec.Code != 400 || rec.Header().Get("Content-Type") != ContentType {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if strings.Contains(rec.Body.String(), "secretuser") {
		t.Fatal("internal cause leaked to client")
	}
	var d Details
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Type != "urn:zeroray:problem:bad-request" || d.Status != 400 || d.Title == "" ||
		d.Detail != "slug is invalid" || d.Instance != "/api/v1/applications" || d.RequestID != "rid-1" ||
		len(d.Errors) != 1 || d.Errors[0].Pointer != "/slug" || d.Code != string(KindInvalidArgument) {
		t.Fatalf("unexpected body %+v", d)
	}
}

func TestPlainErrorsBecomeInternal(t *testing.T) {
	rec := httptest.NewRecorder()
	Write(rec, nil, errors.New("connection refused to 10.0.0.5"))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	s, _ := status.FromError(GRPCStatus(errors.New("boom")))
	if s.Code() != codes.Internal || s.Message() != "Internal error" {
		t.Fatalf("got %s %q", s.Code(), s.Message())
	}
	if GRPCStatus(nil) != nil || FromGRPC(nil) != nil {
		t.Fatal("nil must map to nil")
	}
	if FromGRPC(status.Error(codes.Aborted, "x")).Kind != KindConflict {
		t.Fatal("Aborted must map to conflict")
	}
}

// TestSpecificTypeAndCode checks that a handler can select a contract-defined
// problem type and code, and that both stay URN-safe.
func TestSpecificTypeAndCode(t *testing.T) {
	d := From(&Error{Kind: KindPreconditionFailed, Type: "precondition-failed", Code: "etag_mismatch"})
	if d.Type != TypeBase+"precondition-failed" || d.Code != "etag_mismatch" || d.Status != 412 {
		t.Fatalf("got %+v", d)
	}
	d = From(&Error{Kind: KindInvalidArgument, Type: "Bad Type!", Code: "x y"})
	if d.Type != TypeBase+"bad-request" || d.Code != string(KindInvalidArgument) {
		t.Fatalf("invalid overrides not ignored: %+v", d)
	}
	for _, k := range Kinds() {
		if !strings.HasPrefix(From(New(k, "")).Type, "urn:zeroray:problem:") || !validName(k.TypeName(), '-') {
			t.Errorf("%s: type %q", k, From(New(k, "")).Type)
		}
	}
}
