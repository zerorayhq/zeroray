package adminapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	admin "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
)

// stubDataPlanes serves GET /dataplanes with an empty list; the other
// operations are not called.
type stubDataPlanes struct{ contracts.DataPlanesHandlers }

func (stubDataPlanes) ListDataPlanes(context.Context, admin.ListDataPlanesRequestObject) (admin.ListDataPlanesResponseObject, error) {
	return admin.ListDataPlanes200JSONResponse{Items: []admin.DataPlane{}}, nil
}

// TestDataPlanesArea covers ADR-0049 (#128, IF-1 "Data planes"): the area
// answers 501 until WS11's handlers are plugged in, and is served by them
// afterwards.
func TestDataPlanesArea(t *testing.T) {
	h := newHarness(t)
	if resp, b := h.do(t, http.MethodGet, "/dataplanes", "", ""); resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("without WS11: %d %s", resp.StatusCode, b)
	}
	s := *h.server
	s.Hosted.DataPlanesHandlers = stubDataPlanes{}
	handler, err := s.Handler()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	h = &harness{pool: h.pool, server: &s, http: srv}
	if resp, b := h.do(t, http.MethodGet, "/dataplanes", "", ""); resp.StatusCode != http.StatusOK || !strings.Contains(string(b), `"items":[]`) {
		t.Fatalf("with WS11: %d %s", resp.StatusCode, b)
	}
}
