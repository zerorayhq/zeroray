package audit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/contracts/contracttest"
	"github.com/zerorayhq/zeroray/internal/contracts/oas"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

const adminBase = "/api/admin/v1"

// serveAdmin serves the audit operations of the Admin API the way WS1
// assembles the server, with a stand-in for WS1's authentication: any
// credential passes, none gives 401.
func serveAdmin(t *testing.T, s *Store) *httptest.Server {
	t.Helper()
	h := contracts.AdminHandlers{AuditEventsHandlers: s}
	r := chi.NewRouter()
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		problem.Write(w, r, problem.New(problem.KindNotFound, "no such path"))
	})
	adminapi.HandlerWithOptions(adminapi.NewStrictHandler(h, nil), adminapi.ChiServerOptions{
		BaseURL:    adminBase,
		BaseRouter: r,
		Middlewares: []adminapi.MiddlewareFunc{func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == "" {
					problem.Write(w, r, problem.New(problem.KindUnauthenticated, "credentials required"))
					return
				}
				next.ServeHTTP(w, r)
			})
		}},
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			problem.Write(w, r, problem.Wrap(err, problem.KindInvalidArgument, "invalid parameter"))
		},
	})
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv
}

// otherOperations lists every Admin API operation outside the audit area,
// which other workstreams implement and test.
func otherOperations(t *testing.T, keep ...string) []string {
	t.Helper()
	doc, err := oas.Load(oas.Admin)
	if err != nil {
		t.Fatal(err)
	}
	var skip []string
	for _, op := range doc.Operations {
		found := false
		for _, k := range keep {
			found = found || k == op.ID
		}
		if !found {
			skip = append(skip, op.ID)
		}
	}
	return skip
}

func get(t *testing.T, srv *httptest.Server, path string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+adminBase+path, nil)
	req.Header.Set("Authorization", "Bearer test-only")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp.StatusCode, []byte(b.String())
}

type page struct {
	Items      []map[string]any `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

func TestAdminAPI(t *testing.T) {
	c := startCluster(t)

	// FR-AUD-01: the IF-1 contract suite passes for the audit operations,
	// with the contract's example event stored so list and get succeed.
	t.Run("contract suite", func(t *testing.T) {
		d := c.newDB(t)
		doc, err := oas.Load(oas.Admin)
		if err != nil {
			t.Fatal(err)
		}
		op, _ := doc.Operation("getAuditEvent")
		var example map[string]any
		ok, has := op.SuccessResponse()
		if !has || ok.Example == nil {
			t.Fatal("getAuditEvent has no success example")
		}
		if err := json.Unmarshal(ok.Example.Body, &example); err != nil {
			t.Fatal(err)
		}
		delete(example, "prev_hash")
		delete(example, "hash")
		raw, _ := json.Marshal(example)
		// The suite requests the shared ResourceId parameter example, so the
		// same event is also stored under that ID.
		example["id"] = "0190a5c4-1234-7abc-8def-0123456789ab"
		raw2, _ := json.Marshal(example)
		if err := d.store.Append(t.Context(), []*commonv1.AuditRecord{record(t, raw), record(t, raw2)}); err != nil {
			t.Fatal(err)
		}
		srv := serveAdmin(t, d.store)
		ops := []string{"listAuditEvents", "getAuditEvent", "verifyAuditChain"}
		contracttest.RunREST(t, contracttest.RESTTarget{
			Contract:       oas.Admin,
			BaseURL:        srv.URL,
			Client:         srv.Client(),
			Authenticate:   contracttest.DummyCredentials(oas.Admin),
			Skip:           otherOperations(t, ops...), // other workstreams' areas
			RequireSuccess: ops,
		})
	})

	// FR-AUD-01: allow, deny and session-end events written through the
	// AuditSink come back from GET /audit-events, newest first, filtered and
	// paginated, byte for byte as stored.
	t.Run("list and filters", func(t *testing.T) {
		d := c.newDB(t)
		base := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
		var recs []*commonv1.AuditRecord
		actions := []string{"allow", "deny", "session_end", "allow", "deny"}
		for i, a := range actions {
			actor := "alice"
			if i%2 == 1 {
				actor = "bob"
			}
			recs = append(recs, accessEvent(t, a, base.Add(time.Duration(i)*time.Second), actor))
		}
		if err := d.store.Append(t.Context(), recs); err != nil {
			t.Fatal(err)
		}
		srv := serveAdmin(t, d.store)
		ids := func(path string) []string {
			t.Helper()
			code, body := get(t, srv, path)
			if code != http.StatusOK {
				t.Fatalf("%s: %d %s", path, code, body)
			}
			var p page
			if err := json.Unmarshal(body, &p); err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, it := range p.Items {
				out = append(out, it["id"].(string))
			}
			return out
		}
		id := func(i int) string { return recs[i].GetEventId() }
		eq := func(path string, want ...string) {
			t.Helper()
			got := ids(path)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("%s: got %v, want %v", path, got, want)
			}
		}
		eq("/audit-events", id(4), id(3), id(2), id(1), id(0))
		eq("/audit-events?action=deny", id(4), id(1))
		eq("/audit-events?class=access&outcome=failure", id(4), id(1))
		eq("/audit-events?class=admin")
		eq("/audit-events?actor_id=bob", id(3), id(1))
		eq("/audit-events?target_id=0193a6f0-0000-7000-8000-00000000a001", id(4), id(3), id(2), id(1), id(0))
		eq("/audit-events?session_id=0193a6f0-0000-7000-8000-00000000d001", id(4), id(3), id(2), id(1), id(0))
		eq("/audit-events?session_id=0193a6f0-0000-7000-8000-00000000d002")
		from := url.QueryEscape(base.Add(time.Second).Format(time.RFC3339))
		to := url.QueryEscape(base.Add(3 * time.Second).Format(time.RFC3339))
		eq("/audit-events?from="+from+"&to="+to, id(2), id(1))

		// Pagination walks the whole list without gaps or repeats.
		var walked []string
		path := "/audit-events?limit=2"
		for {
			code, body := get(t, srv, path)
			if code != http.StatusOK {
				t.Fatalf("%s: %d %s", path, code, body)
			}
			var p page
			if err := json.Unmarshal(body, &p); err != nil {
				t.Fatal(err)
			}
			for _, it := range p.Items {
				walked = append(walked, it["id"].(string))
			}
			if p.NextCursor == nil {
				break
			}
			path = "/audit-events?limit=2&cursor=" + url.QueryEscape(*p.NextCursor)
		}
		if strings.Join(walked, ",") != strings.Join([]string{id(4), id(3), id(2), id(1), id(0)}, ",") {
			t.Errorf("pagination: %v", walked)
		}

		// Get returns the stored canonical JSON, so the hash recomputes.
		code, body := get(t, srv, "/audit-events/"+id(2))
		if code != http.StatusOK {
			t.Fatalf("get: %d %s", code, body)
		}
		ev, err := decodeObject(body)
		if err != nil {
			t.Fatal(err)
		}
		if h, _ := chainHash(ev); h != ev["hash"] {
			t.Fatalf("hash of returned event does not recompute")
		}
		if code, _ := get(t, srv, "/audit-events/0193a6f0-0000-7000-8000-0000000000ff"); code != http.StatusNotFound {
			t.Fatalf("unknown ID: %d", code)
		}

		// Malformed queries are refused with problem details.
		for _, q := range []string{"limit=0", "limit=201", "cursor=not-a-cursor", "cursor=" + encodeCursor(0),
			"class=bogus", "actor_id=" + strings.Repeat("a", 257), "target_id=" + strings.Repeat("é", 257)} {
			code, body := get(t, srv, "/audit-events?"+q)
			if code != http.StatusBadRequest || !strings.Contains(string(body), "urn:zeroray:problem:bad-request") {
				t.Errorf("%s: %d %s", q, code, body)
			}
		}

		bad := url.QueryEscape(base.Format(time.RFC3339))
		if code, body := get(t, srv, "/audit-events:verify?from="+bad+"&to="+bad); code != http.StatusBadRequest {
			t.Errorf("verify from = to: %d %s", code, body)
		}

		// Verification over the API.
		code, body = get(t, srv, "/audit-events:verify")
		var v adminapi.ChainVerification
		if code != http.StatusOK || json.Unmarshal(body, &v) != nil || !v.Valid || v.CheckedEvents != 5 {
			t.Fatalf("verify: %d %s", code, body)
		}
	})
}
