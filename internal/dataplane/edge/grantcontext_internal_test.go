package edge

import (
	"context"
	"net/http"
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy/grant"
)

// TestPEPRequestUsesGrantOfItsOwnContext covers section 7.5 (a change of
// client IP or user agent forces re-authorization) and FR-ACC-01: a request
// is served only with a grant issued for its own client context. A request
// that took a cached grant under context C1 and dials only after a
// concurrent re-authorization of the same session and application under C2
// must not open a stream carrying the C2 grant; its dial fails instead.
func TestPEPRequestUsesGrantOfItsOwnContext(t *testing.T) {
	f := newDegradedFixture(t)
	c1 := &edgev1.RequestContext{ClientIp: "198.51.100.1", UserAgent: "test"}
	c2 := &edgev1.RequestContext{ClientIp: "198.51.100.2", UserAgent: "test"}
	h2, err := grant.ContextHash(c2.GetClientIp(), c2.GetUserAgent())
	if err != nil {
		t.Fatal(err)
	}

	// The C1 request has passed the decision and holds its grant ...
	g1, err := f.authorize("alice-token", c1)
	if err != nil {
		t.Fatal(err)
	}
	// ... when a request of the same session from C2 re-authorizes.
	g2, err := f.authorize("alice-token", c2)
	if err != nil {
		t.Fatal(err)
	}

	// Now the C1 request dials, directly and through its transport.
	before := f.tunnels.count()
	if c, err := g1.e.dial(context.Background()); err == nil {
		_ = c.Close()
		t.Fatal("a request authorized under C1 dialed after the re-authorization under C2")
	}
	req, err := http.NewRequest(http.MethodGet, "http://app.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := g1.Transport().RoundTrip(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("the transport of the C1 grant reached the tunnel after the re-authorization under C2")
	}
	if n := f.tunnels.count() - before; n != 0 {
		t.Fatalf("%d streams opened for the C1 request, want 0", n)
	}

	// The C2 request dials with its own grant.
	if err := f.dial(g2); err != nil {
		t.Fatalf("the C2 grant does not dial: %v", err)
	}
	f.tunnels.mu.Lock()
	last := f.tunnels.opens[len(f.tunnels.opens)-1]
	f.tunnels.mu.Unlock()
	c, err := f.pep.verifyGrant(last.GetAccessGrant(), f.clock(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Ctx != h2 {
		t.Fatal("the C2 request dialed with a grant of another context")
	}
}
